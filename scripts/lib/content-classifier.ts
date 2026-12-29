/**
 * Content block/mark TYPE classifier for the document/part layer (B1b-2).
 *
 * Given a parsed, strict-JSON content value (`{version, blocks:[...]}`), it walks
 * the content tree and classifies every block type and every text-node mark type
 * against the reader's recognized vocabulary, applying the three State-Machine
 * §5.4.2 rows that key off block/mark type recognition:
 *
 *   - Unknown NAMESPACED block/mark type (a well-formed `ns:name`, e.g.
 *     `forms:input`, `myorg:flag`) — IGNORE, render a fallback (block) or the
 *     unmarked text (mark). Open-world forward compatibility (Content Blocks §5,
 *     §5.1). State-invariant.
 *   - Unknown BARE, non-namespaced block/mark type (e.g. a misspelled core
 *     `itlaic`, or any unrecognized type that is not a well-formed namespaced
 *     identifier) — REJECT. §5.1 line 1017 frames the bare-vs-namespaced split
 *     explicitly; a misspelled core type must not be silently accepted as an
 *     unknown mark. State-invariant.
 *   - Structurally malformed block/mark of a KNOWN type — WARNING in draft/review
 *     (§5.4.2). The FROZEN/PUBLISHED escalation to INTEGRITY-ERROR is gated on a
 *     valid signature per §5.3 and lands in B3; this classifier delivers only the
 *     state-invariant unknown-type rows and the draft/review malformation column.
 *
 * WHAT "KNOWN" MEANS. A type is known iff it is in the vocabulary passed in, which
 * `supportedVocabulary` narrows to the extensions the reader supports. The vocabulary is
 * derived from content.schema.json and passed as a PARAMETER — this module holds no
 * schema-derived module state, mirroring structural-constraints.ts.
 *
 * WHAT "NAMESPACED" MEANS. A type is namespaced iff it matches the schema's
 * extension-type pattern `^[A-Za-z0-9_-]+:[A-Za-z0-9._:-]+$` — the exact form
 * content.schema.json's open escape admits for an unknown type. Classification is
 * therefore FAIL-CLOSED and schema-aligned: only a well-formed namespaced
 * identifier earns the lenient IGNORE; every other unrecognized type (a bare word,
 * a colon-malformed string like `:x` or `x:`, or a missing/non-string type) is a
 * bare unknown and REJECTs. This matches what a reader validating against
 * content.schema.json concludes: such a value satisfies neither a known-type branch
 * nor the open-escape pattern.
 *
 * INTERIORS. The walk interprets the interior of a CORE block, and of an extension block or
 * mark whose extension the reader supports (Content Blocks §5; `extension-content.ts` says
 * where each nests its blocks). An unknown namespaced block is IGNORE, "render a fallback"
 * (§5.4.2), so its interior is not read as CDX; an unknown bare block already REJECTs. The
 * walk never descends generically: a codeBlock `tokens[]` entry has a `type` and is no block.
 *
 * SCOPE (B1b-2). Type classification of every block and mark, plus:
 *   - "malformed known BLOCK" = a CORE block violating the structural constraints
 *     JSON Schema cannot express — upward containment and figure/definitionItem
 *     cardinality (structural-constraints.ts `checkBlock`, reused verbatim) — or
 *     carrying a node-bearing field of the wrong shape (`children`/`subfigures`/`marks`
 *     present but not an array; `caption` present but neither array nor string; a
 *     `subfigures` element that is not an object), a shape defect that also hides its
 *     contents from the walk;
 *   - "malformed known MARK" = a known mark used in a structurally invalid form:
 *     the three CORE structured marks (`link`, `anchor`, `math`) missing a required
 *     field, a core string mark (bold/italic/…) used as an object, or a structured
 *     mark used as a bare string.
 *   - "malformed EXTENSION block or mark" = one its extension's schema refuses for a required
 *     field, a value's type or an allowed value (DD-029).
 * Other content structural rules structural-constraints.ts
 * already implements for the content part — notably anchor-range (`checkAnchors`,
 * `start < end`) — are NOT applied here; a dangling/invalid content anchor belongs to
 * the reference-resolver row, which owns anchor POSITION validity from B1b-3c-1a.
 *
 * SCOPE (B1b-3c-1a). `checkContentRoot` adds the content part's ROOT ENVELOPE (03 §2.2):
 * an object carrying a string `version` and an array `blocks`, REJECT in every state. It
 * is a sibling of `classifyContent`, not part of it — the envelope is checked even when
 * the type walk cannot run, which is the whole point, since a non-array `blocks` is
 * exactly what silences that walk. NFC normalization of content strings now lives in
 * canonicalize.ts as a stored-byte pre-scan, not here. The disposition VALUES for the codes
 * below are authoritative in conformance/errors.json.
 */

import { loadSchema } from './ajv-utils.js';
import { deriveExtensionTypes, nestedBlocks, type ExtensionType } from './extension-content.js';
import { MAX_CANONICALIZATION_DEPTH } from './canonicalize.js';
import {
  type Finding,
  isRecord,
  findBlockTypeEnum,
  checkBlock,
  ROOT_DOCUMENT,
} from './structural-constraints.js';

/** The block/mark classifier defect codes (registered in conformance/errors.json). */
export const CLASSIFIER_CODE = {
  BLOCK_TYPE_UNKNOWN_BARE: 'CDX-E-BLOCK-TYPE-UNKNOWN-BARE',
  BLOCK_TYPE_UNKNOWN_NAMESPACED: 'CDX-E-BLOCK-TYPE-UNKNOWN-NAMESPACED',
  BLOCK_MALFORMED: 'CDX-E-BLOCK-MALFORMED',
  EXTENSION_BLOCK_MALFORMED: 'CDX-E-EXTENSION-BLOCK-MALFORMED',
  MARK_TYPE_UNKNOWN_BARE: 'CDX-E-MARK-TYPE-UNKNOWN-BARE',
  MARK_TYPE_UNKNOWN_NAMESPACED: 'CDX-E-MARK-TYPE-UNKNOWN-NAMESPACED',
  MARK_MALFORMED: 'CDX-E-MARK-MALFORMED',
  EXTENSION_MARK_MALFORMED: 'CDX-E-EXTENSION-MARK-MALFORMED',
  CONTENT_ROOT_MALFORMED: 'CDX-E-CONTENT-ROOT-MALFORMED',
} as const;

/**
 * The schema's extension-type pattern (content.schema.json `$defs/block` open
 * escape and `$defs/textNode` marks open escape). A type is "namespaced" iff it
 * matches — a non-empty prefix, a colon, and a non-empty suffix.
 */
export const NAMESPACED_TYPE = /^[A-Za-z0-9_-]+:[A-Za-z0-9._:-]+$/;

/** The reader's recognized content vocabulary, derived from content.schema.json. */
export interface ContentVocabulary {
  /** Every recognized block type (core + registered namespaced). */
  blockTypes: ReadonlySet<string>;
  /** Every recognized mark identifier (the 7 core string marks + structured marks). */
  knownMarks: ReadonlySet<string>;
  /** The core marks that are valid as a bare string (bold, italic, …). */
  stringMarks: ReadonlySet<string>;
  /**
   * Block types whose `children` are TEXT NODES — the text-bearing blocks of Anchors and
   * References §3, the only blocks a character-offset anchor may target. Derived from the
   * schema rather than listed, like its three siblings, because the distinction is not
   * visible in a node: an empty `paragraph` and an empty `blockquote` are both
   * `{type, id, children: []}` and differ only in `type`.
   */
  textBearingTypes: ReadonlySet<string>;
  /** The registered extension block types whose interior the reader judges. */
  extensionBlocks: ReadonlyMap<string, ExtensionType>;
  /** The registered extension marks whose interior the reader judges, prefixed or not. */
  extensionMarks: ReadonlyMap<string, ExtensionType>;
  /** Unprefixed marks of extensions the reader does not support, ignored in any form. */
  ignoredMarks: ReadonlySet<string>;
}

/** The core marks that are objects; isMalformedKnownMark has an arm for each. */
const CORE_STRUCTURED_MARKS = new Set(['link', 'anchor', 'math']);

/**
 * The vocabulary of a reader that supports only these extensions (Content Blocks §5). A
 * prefixed type of any other becomes an unknown namespaced one; an unprefixed mark stays
 * known, because an unknown bare mark would REJECT, and is ignored.
 */
export function supportedVocabulary(vocab: ContentVocabulary, extensions: ReadonlySet<string>): ContentVocabulary {
  const supported = (types: ReadonlyMap<string, ExtensionType>): ReadonlyMap<string, ExtensionType> =>
    new Map([...types].filter(([, t]) => extensions.has(t.extension)));
  const extensionBlocks = supported(vocab.extensionBlocks);
  const extensionMarks = supported(vocab.extensionMarks);
  const known = (types: ReadonlySet<string>, kept: ReadonlyMap<string, ExtensionType>): ReadonlySet<string> =>
    new Set([...types].filter((t) => !NAMESPACED_TYPE.test(t) || kept.has(t)));
  return {
    ...vocab,
    blockTypes: known(vocab.blockTypes, extensionBlocks),
    knownMarks: known(vocab.knownMarks, extensionMarks),
    extensionBlocks,
    extensionMarks,
    ignoredMarks: new Set([...vocab.extensionMarks.keys()].filter((t) => !NAMESPACED_TYPE.test(t) && !extensionMarks.has(t))),
  };
}

/**
 * Whether a block's `type`, or a mark's when `inMarks`, is a namespaced one outside the
 * vocabulary. It tests the type alone: the caller establishes that the node is a block or mark.
 */
export function isUnrecognizedNamespaced(node: Record<string, unknown>, inMarks: boolean, vocab: ContentVocabulary): boolean {
  const known = inMarks ? vocab.knownMarks : vocab.blockTypes;
  return typeof node.type === 'string' && NAMESPACED_TYPE.test(node.type) && !known.has(node.type);
}

/** One classification finding: the defect code, a JSON-path-ish locator, and detail. */
export interface ClassifierFinding {
  code: string;
  where: string;
  detail: string;
}

/**
 * Locate the recognized mark enum (`$defs/knownMarkTypes.enum`) in a content
 * schema — the 7 core string marks plus the 13 structured mark identifiers. Pure.
 */
export function findMarkTypeEnum(schema: unknown): string[] | null {
  const km = (schema as { $defs?: { knownMarkTypes?: { enum?: unknown } } })?.$defs?.knownMarkTypes?.enum;
  return Array.isArray(km) ? km.filter((v): v is string => typeof v === 'string') : null;
}

// Collect every string-valued `enum` array anywhere in a schema node.
function collectStringEnums(node: unknown, out: string[][]): void {
  if (Array.isArray(node)) {
    for (const item of node) collectStringEnums(item, out);
    return;
  }
  if (node === null || typeof node !== 'object') return;
  const obj = node as Record<string, unknown>;
  if (Array.isArray(obj.enum) && obj.enum.every((v) => typeof v === 'string')) {
    out.push(obj.enum as string[]);
  }
  for (const v of Object.values(obj)) collectStringEnums(v, out);
}

/**
 * Every `$ref` an `items` schema resolves through — the direct one, and the members of an
 * `allOf` that NARROWS it.
 *
 * The `allOf` arm is not defensive generality. `codeBlock` states its children as
 * `items: { allOf: [{ $ref: .../textNode }, { … marks forbidden … }] }`, because §4's
 * "exactly one marks-free text node" is a text node PLUS a restriction, and that is how JSON
 * Schema spells a restriction. Matching only a direct `$ref` therefore dropped `codeBlock`
 * from the text-bearing set although Anchors & References §3 names it outright — so an anchor
 * into a code block was reported "not a text-bearing block" on conformant content, and an
 * out-of-bounds one was downgraded from the WARNING §7.2 tabulates to the null-disposition
 * structural code. A block type that constrains its text children is still text-bearing.
 */
function itemsRefs(items: unknown): string[] {
  if (typeof items !== 'object' || items === null) return [];
  const direct = (items as { $ref?: unknown }).$ref;
  const refs = typeof direct === 'string' ? [direct] : [];
  const branches = (items as { allOf?: unknown[] }).allOf;
  if (Array.isArray(branches)) {
    for (const b of branches) {
      const r = (b as { $ref?: unknown })?.$ref;
      if (typeof r === 'string') refs.push(r);
    }
  }
  return refs;
}

/**
 * Block types whose `children.items` resolve to a text node — §3's text-bearing set.
 * Structural, like the three sibling derivations, so it tracks the schema instead of restating
 * it — though note the mechanism is a scan of every `$defs` entry carrying an `allOf`, not a walk
 * of the block dispatch. That is wider than it needs to be and happens to be harmless: all five
 * types reach `textNode` through `$defs.block`'s branches. The scan sees only THIS schema's
 * `$defs`, which leaves out `semantic:ref` as Anchors and References §3 requires (DD-028).
 *
 * §3's enumeration ("`paragraph`, `heading`, `figcaption`, `definitionTerm`, and
 * `codeBlock`") is prose and reads "such as", so it is not itself the definition — the
 * definition is "a block whose `children` are text nodes", which is what this derives. The
 * two must nevertheless agree, and test-document-verdict.ts pins the derived set against
 * §3's list so a divergence fails loudly rather than silently narrowing what an anchor may
 * address.
 */
export function findTextBearingTypes(schema: unknown): string[] {
  const defs = (schema as { $defs?: Record<string, unknown> })?.$defs ?? {};
  const out: string[] = [];
  for (const def of Object.values(defs)) {
    const branches = (def as { allOf?: unknown[] })?.allOf;
    if (!Array.isArray(branches)) continue;
    for (const branch of branches) {
      const props = (branch as { properties?: Record<string, unknown> })?.properties;
      const items = (props?.children as { items?: unknown })?.items;
      const typeConst = (props?.type as { const?: unknown })?.const;
      if (typeof typeConst === 'string' && itemsRefs(items).some((r) => r.endsWith('/textNode'))) {
        out.push(typeConst);
      }
    }
  }
  return out;
}

/**
 * Locate the core STRING-mark enum in a content schema — the marks valid as a bare
 * string. Identified structurally as the string enum containing `bold` and
 * `italic` but NOT `link`, which uniquely distinguishes it from `knownMarkTypes`
 * (which also lists the structured marks) and from every other enum in the schema.
 * Pure.
 */
export function findStringMarkEnum(schema: unknown): string[] | null {
  const enums: string[][] = [];
  collectStringEnums(schema, enums);
  return enums.find((e) => e.includes('bold') && e.includes('italic') && !e.includes('link')) ?? null;
}

/**
 * Derive the recognized content vocabulary from content.schema.json. Reads the
 * schema (so a caller that already parameterizes its checkers keeps this at its
 * edge, like the reference adapter's READER_SUPPORT). Throws if the schema does not
 * yield all three sets, so schema drift fails loudly rather than silently
 * narrowing recognition to nothing (which would reject every block).
 */
export function deriveContentVocabulary(): ContentVocabulary {
  const schema = loadSchema('content.schema.json') as { $defs?: { block?: unknown } };
  const blockList = findBlockTypeEnum(schema.$defs?.block);
  const markList = findMarkTypeEnum(schema);
  const stringList = findStringMarkEnum(schema);
  const textBearingList = findTextBearingTypes(schema);
  // Throw on an empty text-bearing set for the same reason as its siblings, and the guard
  // earns more here: an empty blockTypes REJECTs every block, which is unmissable, whereas
  // an empty textBearingTypes makes every anchor position INVALID — a null-disposition
  // code that moves no document verdict at all. The quiet failure needs the loud guard.
  // It is not sufficient, though: a PARTIAL schema refactor yields a non-empty but wrong
  // set, which no throw can catch, so test-document-verdict.ts pins the set itself.
  if (!blockList?.length || !markList?.length || !stringList?.length || !textBearingList.length) {
    throw new Error('content-classifier: could not derive the block/mark vocabulary from content.schema.json');
  }
  const { blocks: extensionBlocks, marks: extensionMarks } = deriveExtensionTypes(schema);
  // A registered type with no derived rule would be known and never judged.
  const missing = [
    ...blockList.filter((t) => NAMESPACED_TYPE.test(t) && !extensionBlocks.has(t)),
    ...markList.filter((t) => !stringList.includes(t) && !CORE_STRUCTURED_MARKS.has(t) && !extensionMarks.has(t)),
  ];
  if (missing.length > 0) throw new Error(`content-classifier: no extension schema for ${missing.join(', ')}`);
  return {
    blockTypes: new Set(blockList),
    knownMarks: new Set(markList),
    stringMarks: new Set(stringList),
    textBearingTypes: new Set(textBearingList),
    extensionBlocks,
    extensionMarks,
    ignoredMarks: new Set(),
  };
}

/**
 * True iff a mark of a KNOWN type is structurally malformed for that type. Covers
 * the core vocabulary content.schema.json defines directly; `ExtensionType.defect` covers the
 * extension marks.
 */
function isMalformedKnownMark(type: string, mark: Record<string, unknown>, stringMarks: ReadonlySet<string>): boolean {
  switch (type) {
    case 'link':
      return typeof mark.href !== 'string'; // linkMark requires href
    case 'anchor':
      return typeof mark.id !== 'string'; // anchorMark requires id
    case 'math':
      return typeof mark.format !== 'string' || typeof mark.source !== 'string'; // mathMark requires format + source
    default:
      // A core string mark (bold, italic, …) is valid only as a bare string, so an
      // object carrying its type is malformed.
      return stringMarks.has(type);
  }
}

/**
 * True iff a node carries a node-bearing field of the wrong schema shape:
 * `children`/`subfigures`/`marks` present but not an array, or `caption` present but
 * neither an array nor a string. Such a field is a structural malformation AND hides
 * its contents from the walk's descent, so it must be flagged rather than silently
 * skipped — otherwise the "unknown bare type REJECTs" guarantee would depend on
 * well-formed containers. Applied both to a block and to each `subfigure` object (the
 * one intermediate container in the core content model that holds node-bearing arrays).
 */
function hasMalformedContainer(node: Record<string, unknown>): boolean {
  return (
    ('children' in node && !Array.isArray(node.children)) ||
    ('subfigures' in node && !Array.isArray(node.subfigures)) ||
    ('marks' in node && !Array.isArray(node.marks)) ||
    ('caption' in node && !Array.isArray(node.caption) && typeof node.caption !== 'string')
  );
}

/**
 * Check the content part's ROOT ENVELOPE (03 §2.2, §7.1 item 5): the parsed value is an
 * object carrying `version` (string) and `blocks` (array). REJECT in every state
 * (§5.4.2's dedicated row), because a `blocks` that is not an array withdraws every
 * content-level row in that table at once — `classifyContent`'s trailing guard walks the
 * tree only when `blocks` IS an array, so one bracket turns a document the table rejects
 * into one that reports nothing, while the id stays computable and a signature over it
 * still verifies.
 *
 * The root is deliberately OPEN: content.schema.json declares no root
 * `additionalProperties: false`, and the published corpus relies on that (the
 * non-representable-number fixtures carry an extra root key), so an unrecognized member
 * is NOT a defect here.
 *
 * The `version` VALUE is not checked, only its type. content.schema.json constrains it to
 * `^\d+\.\d+$`, but a well-formed field carrying a bad value ("0.1.0", "9.9") is a
 * different defect class from a missing or mistyped one, and §5.4.2 assigns it no row —
 * its version rows govern the manifest's `cdx` version, not the content model's. Reporting
 * it would mean choosing a disposition the specification does not state.
 */
export function checkContentRoot(value: unknown): ClassifierFinding[] {
  if (!isRecord(value)) {
    return [{
      code: CLASSIFIER_CODE.CONTENT_ROOT_MALFORMED,
      where: 'content',
      detail: `content root is a ${value === null ? 'null' : Array.isArray(value) ? 'array' : typeof value}, not an object`,
    }];
  }
  const bad: string[] = [];
  if (!('version' in value)) bad.push('`version` is absent');
  else if (typeof value.version !== 'string') bad.push(`\`version\` is a ${value.version === null ? 'null' : typeof value.version}, not a string`);
  if (!('blocks' in value)) bad.push('`blocks` is absent');
  else if (!Array.isArray(value.blocks)) bad.push(`\`blocks\` is a ${value.blocks === null ? 'null' : typeof value.blocks}, not an array`);
  if (bad.length === 0) return [];
  return [{ code: CLASSIFIER_CODE.CONTENT_ROOT_MALFORMED, where: 'content', detail: bad.join('; ') }];
}

/**
 * Classify every block type and mark type in a parsed content value, returning one
 * finding per detected defect (the caller resolves each `code` to its §5.4
 * disposition via conformance/errors.json and takes the MAX). A well-formed content
 * tree yields no findings.
 */
export function classifyContent(value: unknown, vocab: ContentVocabulary): ClassifierFinding[] {
  const { blockTypes, knownMarks, stringMarks } = vocab;
  const out: ClassifierFinding[] = [];
  const push = (code: string, where: string, detail: string): void => {
    out.push({ code, where, detail });
  };

  // --- the interior of a supported extension's block or mark (§5) -------------
  const judgeExtension = (
    node: Record<string, unknown>,
    type: string,
    extension: ExtensionType,
    code: string,
    where: string,
    depth: number,
  ): void => {
    const defect = extension.defect(node);
    if (defect !== null) push(code, where, `'${type}':${defect}`);
    for (const { elements, where: at } of nestedBlocks(node, extension)) walk(elements, type, `${where}${at}`, depth);
  };

  // --- mark-type classification (§5.1) ---------------------------------------
  // A mark is a bare string (a core string mark or an unknown namespaced string)
  // or a typed object (a structured mark or an unknown namespaced object). `depth` is that of
  // any block the mark carries.
  const classifyMark = (m: unknown, where: string, depth: number): void => {
    if (typeof m === 'string') {
      if (stringMarks.has(m) || vocab.ignoredMarks.has(m)) return;
      if (knownMarks.has(m)) {
        push(CLASSIFIER_CODE.MARK_MALFORMED, where, `known mark '${m}' used as a bare string`);
        return;
      }
      if (NAMESPACED_TYPE.test(m)) {
        push(CLASSIFIER_CODE.MARK_TYPE_UNKNOWN_NAMESPACED, where, `unknown namespaced mark '${m}'`);
        return;
      }
      push(CLASSIFIER_CODE.MARK_TYPE_UNKNOWN_BARE, where, `unknown bare mark '${m}'`);
      return;
    }
    if (isRecord(m)) {
      const type = m.type;
      if (typeof type !== 'string') {
        push(CLASSIFIER_CODE.MARK_TYPE_UNKNOWN_BARE, where, 'mark object has no string type');
        return;
      }
      if (knownMarks.has(type)) {
        if (isMalformedKnownMark(type, m, stringMarks)) {
          push(CLASSIFIER_CODE.MARK_MALFORMED, where, `structurally malformed '${type}' mark`);
        }
        const extension = vocab.extensionMarks.get(type);
        if (extension) judgeExtension(m, type, extension, CLASSIFIER_CODE.EXTENSION_MARK_MALFORMED, where, depth);
        return;
      }
      if (isUnrecognizedNamespaced(m, true, vocab)) {
        push(CLASSIFIER_CODE.MARK_TYPE_UNKNOWN_NAMESPACED, where, `unknown namespaced mark '${type}'`);
        return;
      }
      push(CLASSIFIER_CODE.MARK_TYPE_UNKNOWN_BARE, where, `unknown bare mark '${type}'`);
      return;
    }
    // A mark that is neither a string nor an object (a number/boolean/null).
    push(CLASSIFIER_CODE.MARK_TYPE_UNKNOWN_BARE, where, `mark is a ${m === null ? 'null' : typeof m}, not a string or object`);
  };

  // --- content-tree walk -----------------------------------------------------
  // A single position-aware walk over the block tree. It descends ONLY through the
  // node-bearing positions the schemas define (for a core block `children`, `subfigures[]`'s
  // `children`, and the rich-text `caption` arrays), never into `tokens`, `attributes`,
  // `signer`, … — so a typed non-block (e.g. a codeBlock `tokens[]`
  // highlightToken whose `type` is "keyword") is never misread as a bare block.
  //
  // A mark is classified on the text node that carries it, so no separate whole-tree mark pass
  // (which would reach into opaque interiors) is needed.
  //
  // `parentType` is the nearest enclosing recognized block or mark, so checkBlock's
  // upward-containment rule sees the right parent. `depth` bounds the recursion:
  // JSON.parse (part-loader.ts) accepts arbitrarily deep content, so an unbounded
  // recursive walk is a native-stack-overflow DoS — the same hazard canonicalize.ts
  // guards with assertBoundedDepth before its recursive walks. Here the walk stops
  // descending at the bound so it cannot overflow; content nested past it is not
  // further classified in this slice. Its rejection as a resource-limit violation is
  // NOT enforced here — it arrives with the hashing / resource-bound work (§5.3;
  // B1b-3). The residual (a bare block nested past the bound escaping classification)
  // needs 256 levels of nested blocks, orders of magnitude beyond real content.
  const walk = (elements: unknown[], parentType: string, where: string, depth: number): void => {
    if (depth > MAX_CANONICALIZATION_DEPTH) return; // recursion bound (see above)
    elements.forEach((el, i) => {
      const w = `${where}[${i}]`;
      if (!isRecord(el)) {
        // A non-object where a block was required: no type to classify and no
        // namespace to defer rendering to → fail closed (bare unrecognized).
        push(CLASSIFIER_CODE.BLOCK_TYPE_UNKNOWN_BARE, w, `block position holds a ${el === null ? 'null' : typeof el}, not an object`);
        return;
      }
      const type = el.type;
      if (typeof type === 'string' && blockTypes.has(type)) {
        const extension = vocab.extensionBlocks.get(type);
        if (extension) {
          judgeExtension(el, type, extension, CLASSIFIER_CODE.EXTENSION_BLOCK_MALFORMED, w, depth + 1);
          return;
        }
        // CORE known block: interpret its interior with the core content model. Check
        // the structural constraints JSON Schema cannot express, plus a container-shape
        // check — a node-bearing field present but not of its schema shape (arrays for
        // children/subfigures/marks; string-or-array for caption; object elements in
        // subfigures) is a structural malformation AND would otherwise silently hide its
        // contents from the descent below, so the "unknown bare type REJECTs" guarantee
        // must not depend on well-formed containers. Both map to the malformed-known
        // WARNING (draft/review).
        const findings: Finding[] = [];
        checkBlock(el, parentType, w, findings);
        // Shape-check the block AND each of its subfigures (an object that itself
        // holds node-bearing `children`/`caption` arrays); a non-object subfigure
        // element is malformed too. A wrong-shape container would otherwise hide its
        // contents from the descent below.
        const badContainer =
          hasMalformedContainer(el) ||
          (Array.isArray(el.subfigures) && el.subfigures.some((sf) => !isRecord(sf) || hasMalformedContainer(sf)));
        if (findings.length > 0 || badContainer) {
          const detail = findings.map((f) => f.message).join('; ') || 'a node-bearing field (children/subfigures/marks/caption) is present but not of its array/string shape';
          push(CLASSIFIER_CODE.BLOCK_MALFORMED, w, detail);
        }
        // Classify the marks this block carries (marks belong to text nodes).
        if (Array.isArray(el.marks)) el.marks.forEach((m, j) => classifyMark(m, `${w}.marks[${j}]`, depth + 1));
        // Descend into the CORE block's interpreted child content only.
        if (Array.isArray(el.children)) walk(el.children, type, `${w}.children`, depth + 1);
        if (Array.isArray(el.caption)) walk(el.caption, type, `${w}.caption`, depth + 1); // figure/subfigure rich caption (text nodes)
        if (Array.isArray(el.subfigures)) {
          el.subfigures.forEach((sf, j) => {
            if (!isRecord(sf)) return;
            if (Array.isArray(sf.children)) walk(sf.children, type, `${w}.subfigures[${j}].children`, depth + 1);
            if (Array.isArray(sf.caption)) walk(sf.caption, type, `${w}.subfigures[${j}].caption`, depth + 1);
          });
        }
        return;
      }
      if (isUnrecognizedNamespaced(el, false, vocab)) {
        // Unknown namespaced block: IGNORE, render a fallback. Opaque — not descended.
        push(CLASSIFIER_CODE.BLOCK_TYPE_UNKNOWN_NAMESPACED, w, `unknown namespaced block type '${type}'`);
        return;
      }
      // Unknown bare block (bare/misspelled type, colon-malformed, or missing/non-string
      // type): REJECT. Opaque — the document is refused, so its interior is moot.
      push(
        CLASSIFIER_CODE.BLOCK_TYPE_UNKNOWN_BARE,
        w,
        typeof type === 'string' ? `unknown bare block type '${type}'` : 'block has no string type',
      );
    });
  };

  if (isRecord(value) && Array.isArray(value.blocks)) {
    walk(value.blocks, ROOT_DOCUMENT, 'blocks', 1);
  }
  return out;
}
