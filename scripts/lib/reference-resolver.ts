/**
 * Reference resolution for the document layer (B1b-3b-1, extended by B1b-3b-2) — the §5.4.2
 * dangling-reference rows, plus the shared-namespace uniqueness rule of Anchors &
 * References §7.2.
 *
 * Every checker is a PURE function over parsed JSON that returns `ResolverFinding`s; none
 * reads the filesystem or holds module-level state, so both a gate and the conformance
 * reference adapter can import it — the same discipline as structural-constraints.ts.
 *
 * WHAT RESOLVES AGAINST WHAT. The document carries ONE uniqueness-checked identifier
 * namespace (Anchors & References §4; Document Hashing §4.3.1 item 5): block ids, `anchor`
 * mark ids, equation-line ids and subfigure ids. `canonicalize.ts` `collectDefinedIds` is
 * the single definition of membership — this module never re-derives it, because a
 * namespace that drifted from the canonicalizer's would resolve references against a set
 * the document ID was never computed over.
 *
 * FOUR ROWS, THREE DISPOSITIONS. §5.4.2's preamble splits references by whether they are
 * part of the document's addressing layer or resolved at render time, and the frozen
 * column differs:
 *   - a CORE ANCHOR (a `link` mark `href` beginning `#`) is signed content's internal
 *     consistency → WARNING in draft/review, INTEGRITY-ERROR when frozen (B3);
 *   - an EXTENSION-BLOCK TARGET FIELD (`academic:proof.of`, `academic:theorem.uses[]`,
 *     `semantic:ref.target`, `presentation:reference.target`) is carried under the same
 *     row, but under a SEPARATE code — §5.4.2's preamble names only *marks* in its
 *     extension-cross-reference carve-out while 03a §11 groups these block fields with the
 *     cross-reference mechanisms, so which side they fall on is genuinely contested. Two
 *     codes let B3 settle the frozen column without re-pointing a published code
 *     (conformance/errors.json is append-only);
 *   - an EXTENSION CROSS-REFERENCE MARK (`academic:theorem-ref`/`equation-ref`/
 *     `algorithm-ref` `target`) resolves at render time to inject a label or number, so a
 *     dangling one degrades rendering only → WARNING in EVERY state;
 *   - an OUT-OF-HASH ANNOTATION ANCHOR (a collaboration comment/change anchor, a phantom
 *     cluster anchor, a core annotation anchor) points INTO content from bytes no
 *     signature covers → WARNING in every state.
 * B1b-3b-2 adds three more, each resolving against a namespace that is NOT the content-anchor
 * one, which is why they waited for the parts that carry those namespaces:
 *   - an ASSET REFERENCE (`image`/`svg` `src`, `signature` `image`, a `link` mark `href`)
 *     resolves against the ASSET MAP the category indexes build → WARNING in draft/review,
 *     INTEGRITY-ERROR when frozen (B3), because §5.4.2 defines the row as a canonicalization
 *     error, i.e. a failure of the very resolution the document ID depends on;
 *   - a PRESENTATION REFERENCE (`blockId`/`blockRefs`/`blockIds`) points INTO content from a
 *     part outside the document-hash boundary → WARNING in every state (04 §13.4);
 *   - a CITATION or GLOSSARY mark resolves against the bibliography / glossary namespaces
 *     carried by the projection-bound side files → WARNING in every state, the same row and
 *     reasoning as the academic cross-reference marks above.
 * A duplicate id is an error in every state (03a §7.2), which §5.4.2's preamble maps onto
 * §5.4's dispositions — the one INTEGRITY-ERROR this layer can assign without B2/B3 trust
 * material, since it is state-invariant.
 *
 * A POSITION defect takes the SAME ROW as a dangle in the field carrying it, which is why
 * the out-of-range arm has one code per row rather than one code (`POSITION_OUT_OF_RANGE_CODE`).
 * The row is a property of the field — of what the reference is FOR — not of which half of it
 * failed, so a reference whose target is missing and one whose offset is stale are disposed of
 * alike. The structural arm is the exception, and only because §5.4.2 assigns it no row at all.
 *
 * THE REFERENCE SET MIRRORS `rewriteIds`. `canonicalize.ts` `rewriteIds` enumerates
 * exactly which fields hold a Content Anchor URI; MARK_REFERENCE_FIELDS and
 * BLOCK_REFERENCE_FIELDS below are that same enumeration, split by §5.4.2 row. Keep the two
 * in step: a field the canonicalizer rewrites but this module ignores is a reference that can
 * dangle unreported, and one this module resolves but the canonicalizer leaves alone
 * addresses a different namespace and would be reported dangling wrongly. Only ONE direction
 * is guarded — `test-document-verdict.ts`'s per-row table fails if a field is dropped from
 * the tables below, but nothing catches a field added to `rewriteIds` alone, and the cost of
 * that drift rose when these tables started deciding which §5.4.2 row a position defect takes.
 * Beneath `attributes` the canonicalizer rewrites these fields and this module skips them (DD-025).
 *
 * Extension-block interiors are walked because the canonicalizer relabels ids in them. What is
 * not reported inside one of an unrecognized type: State Machine §5.4.3, DD-027.
 */

import {
  collectDefinedIds,
  type WalkContext,
  walkContentNodes,
  isPlainObject,
  isPackagedAssetRef,
  normalizePath,
  assertBoundedDepth,
  MAX_CANONICALIZATION_DEPTH,
} from './canonicalize.js';
import { categoryOfAssetPath } from './asset-index.js';
import { isUnrecognizedNamespaced, type ContentVocabulary } from './content-classifier.js';
import { compareDigits } from './decimal-digits.js';

/** Defect codes this resolver assigns (registered in conformance/errors.json). */
export const RESOLVER_CODE = {
  ID_COLLISION: 'CDX-E-ID-COLLISION',
  ANCHOR_DANGLING: 'CDX-E-ANCHOR-DANGLING',
  BLOCK_REFERENCE_DANGLING: 'CDX-E-BLOCK-REFERENCE-DANGLING',
  CROSS_REFERENCE_DANGLING: 'CDX-E-CROSS-REFERENCE-DANGLING',
  ANNOTATION_ANCHOR_DANGLING: 'CDX-E-ANNOTATION-ANCHOR-DANGLING',
  ASSET_REFERENCE_DANGLING: 'CDX-E-ASSET-REFERENCE-DANGLING',
  PRESENTATION_REFERENCE_DANGLING: 'CDX-E-PRESENTATION-REFERENCE-DANGLING',
  CITATION_REFERENCE_DANGLING: 'CDX-E-CITATION-REFERENCE-DANGLING',
  GLOSSARY_REFERENCE_DANGLING: 'CDX-E-GLOSSARY-REFERENCE-DANGLING',
  FOOTNOTE_REFERENCE_DANGLING: 'CDX-E-FOOTNOTE-REFERENCE-DANGLING',
  FOOTNOTE_REFERENCE_AMBIGUOUS: 'CDX-E-FOOTNOTE-REFERENCE-AMBIGUOUS',
  LEGAL_CATEGORY_UNLISTED: 'CDX-E-LEGAL-CATEGORY-UNLISTED',
  ANCHOR_POSITION_INVALID: 'CDX-E-ANCHOR-POSITION-INVALID',
  ANCHOR_POSITION_OUT_OF_RANGE: 'CDX-E-ANCHOR-POSITION-OUT-OF-RANGE',
  BLOCK_REFERENCE_POSITION_OUT_OF_RANGE: 'CDX-E-BLOCK-REFERENCE-POSITION-OUT-OF-RANGE',
  CROSS_REFERENCE_POSITION_OUT_OF_RANGE: 'CDX-E-CROSS-REFERENCE-POSITION-OUT-OF-RANGE',
  ANNOTATION_ANCHOR_POSITION_INVALID: 'CDX-E-ANNOTATION-ANCHOR-POSITION-INVALID',
} as const;

export interface ResolverFinding {
  code: string;
  /** JSON-ish path to the offending node, for diagnostics only. */
  where: string;
  detail: string;
}

/**
 * What an id in the shared namespace NAMES, for §7.3's position rules:
 *   - `anchor-mark` — defined by an `anchor` mark. §2.2: a named anchor already denotes a
 *     position, so a reference to it MUST NOT carry one. Nothing can be out of range.
 *   - `text-bearing` — a block whose children are text nodes (§3). `textLength` is its
 *     concatenated text in CODE POINTS. Length 0 is legitimate (an empty paragraph).
 *   - `other` — any other member: a container block, an equation line, a subfigure. §3
 *     requires a character-offset anchor to target a text-bearing block, so a position
 *     here is INVALID rather than out of range — and offset 0, which no length bound
 *     would reject, is still invalid.
 *   - `unrecognized` — a node that is, or sits within, a block or mark of an unrecognized
 *     type. Whether a position fits it is not reported (State Machine §5.4.3).
 */
export type AnchorTargetKind = 'anchor-mark' | 'text-bearing' | 'other' | 'unrecognized';

export interface AnchorTarget {
  kind: AnchorTargetKind;
  /** Concatenated text content in code points; 0 unless `kind` is `text-bearing`. */
  textLength: number;
}

/**
 * Classify the node defining an id. Supplied to `collectDefinedIds` as its `classify`
 * option so the classification rides the walk that builds the namespace — the key set is
 * then equal to `ids` by construction, and no walk can admit an id the other rejects.
 *
 * Text-bearing is decided by BOTH the block type and the child shape, deliberately. The
 * type alone is not enough (a `paragraph` whose children are blocks is malformed, not
 * text-bearing); the shape alone is not enough either, because `children: []` is
 * structurally identical on a `paragraph` and a `blockquote` — they differ only in `type`
 * — so a purely structural test calls an empty container text-bearing and accepts a
 * position against it. Conjoined, a wrong vocabulary that ADDS a container type is still
 * caught by the shape half, leaving only the drop direction, which the pinned set in
 * test-document-verdict.ts covers.
 *
 * Length is in code points (§3: "A character is one Unicode scalar value"); `.length`
 * would mis-measure every astral character.
 */
export function classifyAnchorTarget(
  textBearingTypes: ReadonlySet<string>,
): (node: Record<string, unknown>, ctx: WalkContext) => AnchorTarget {
  return (node, ctx) => {
    if (ctx.unrecognized) return { kind: 'unrecognized', textLength: 0 };
    if (ctx.inMarks) return { kind: 'anchor-mark', textLength: 0 };
    const children = node.children;
    if (
      typeof node.type === 'string' &&
      textBearingTypes.has(node.type) &&
      Array.isArray(children) &&
      children.every((c) => isPlainObject(c) && c.type === 'text' && typeof c.value === 'string')
    ) {
      const text = children.map((c) => (c as Record<string, unknown>).value as string).join('');
      return { kind: 'text-bearing', textLength: [...text].length };
    }
    return { kind: 'other', textLength: 0 };
  };
}

/**
 * The POSITION component of a Content Anchor URI — the part `anchorTargetId` discards.
 * `#id` carries none; `#id/15` is a point; `#id/10-25` is a range. Anything else after the
 * first `/` is malformed: the URI grammar (§2.1, and anchor.schema.json's
 * `contentAnchorUri` pattern) admits only those three shapes, so `#p1/x`, `#p1/-5` and
 * `#p1/1-2-3` are structural defects rather than positions to bounds-check.
 *
 * Returned separately from the target id because the two are checked against different
 * things: the id against the namespace, the position against the target's kind and length.
 */
type AnchorPosition =
  | { kind: 'none' }
  | { kind: 'point'; offset: number }
  /**
   * `digits` carries the range bounds as they were WRITTEN, or null where they cannot be
   * recovered. REQUIRED, not optional, so a future producer must decide which it has rather
   * than defaulting into the imprecise path by omission — an implicit discriminator is what
   * the rest of this module's design exists to avoid.
   *
   * Null for the OBJECT form, and the reason is a limit rather than a preference: `JSON.parse`
   * has already rounded those bounds to doubles by the time this sees them, so the authored
   * digits are gone and there is nothing more precise to keep. That is NOT the same as the
   * comparison being exact — an implementation parsing JSON with arbitrary-precision integers
   * (the Python oracle does) orders `{start: 9007199254740992, end: 9007199254740993}`
   * correctly where this cannot. Unobservable today because out of hash both arms carry one
   * code (see `resolveAnnotationAnchors`); it becomes observable the moment the object form
   * gains a hashed-content caller, where the arms differ. Recovering it needs a raw-text JSON
   * parse, which is a larger change than the divergence currently justifies.
   */
  | { kind: 'range'; start: number; end: number; digits: { start: string; end: string } | null }
  | { kind: 'malformed'; raw: string };

function anchorPosition(value: string): AnchorPosition {
  const slash = value.indexOf('/');
  if (slash === -1) return { kind: 'none' };
  const raw = value.slice(slash + 1);
  const point = /^(\d+)$/.exec(raw);
  if (point) return { kind: 'point', offset: Number(point[1]) };
  const range = /^(\d+)-(\d+)$/.exec(raw);
  if (range) {
    return { kind: 'range', start: Number(range[1]), end: Number(range[2]), digits: { start: range[1], end: range[2] } };
  }
  return { kind: 'malformed', raw };
}

/**
 * The position a ContentAnchor OBJECT expresses (§2.2's field table). The object form is
 * where §2.2's combination rule bites: "A ContentAnchor MUST have either no position
 * fields (block-level), `offset` only (point), or both `start` and `end` (range). An
 * anchor with `offset` alongside `start`/`end` is invalid." A half-range (`start` without
 * `end`) is invalid for the same reason — it names no interval.
 *
 * Non-integer and negative values are rejected here rather than in `checkAnchorPosition`
 * because only the object form can express them; the URI grammar admits `\d+` alone.
 */
function contentAnchorPosition(obj: Record<string, unknown>): AnchorPosition {
  const hasOffset = obj.offset !== undefined;
  const hasStart = obj.start !== undefined;
  const hasEnd = obj.end !== undefined;
  if (!hasOffset && !hasStart && !hasEnd) return { kind: 'none' };
  if (hasOffset && (hasStart || hasEnd)) return { kind: 'malformed', raw: 'offset alongside start/end' };
  // DIAGNOSTIC ONLY, and deliberately kept. Deleting this line changes no verdict: a half
  // range falls through to the numeric guard below, where the absent half is not a number and
  // the same code is reported — measured, and no test in this repo can catch its removal, so
  // do not read the tests as covering it. What it buys is the message: "start without end"
  // names the rule §2.2 states, where "start=0, end=undefined" reads like an internal error.
  if (hasStart !== hasEnd) return { kind: 'malformed', raw: hasStart ? 'start without end' : 'end without start' };
  if (hasOffset) {
    const o = obj.offset;
    if (typeof o !== 'number' || !Number.isInteger(o) || o < 0) return { kind: 'malformed', raw: `offset=${JSON.stringify(o)}` };
    return { kind: 'point', offset: o };
  }
  const s = obj.start;
  const e = obj.end;
  if (typeof s !== 'number' || !Number.isInteger(s) || s < 0 || typeof e !== 'number' || !Number.isInteger(e) || e < 0) {
    return { kind: 'malformed', raw: `start=${JSON.stringify(s)}, end=${JSON.stringify(e)}` };
  }
  return { kind: 'range', start: s, end: e, digits: null };
}

/** What is wrong with a position, if anything — the two arms report it under their own codes. */
type PositionVerdict = { bad: 'invalid' | 'out-of-range'; detail: string } | null;

/**
 * Validate one anchor position against what its target names (03a §2.2, §3, §7.3).
 *
 * `target` is undefined when the id resolves to nothing: the dangling row already owns
 * that, so bounds are not checked — but a STRUCTURAL defect in the position is still
 * reported, because `#gone/10-5` is malformed whether or not `gone` exists, and gating it
 * on resolution would let a dangling reference hide a second defect.
 *
 * `end === textLength` is VALID: §7.3 says a position MUST NOT EXCEED the text length, and
 * a half-open interval ending at the length selects through the final character.
 */
function checkAnchorPosition(pos: AnchorPosition, target: AnchorTarget | undefined): PositionVerdict {
  if (pos.kind === 'none') return null;
  if (pos.kind === 'malformed') return { bad: 'invalid', detail: `position "${pos.raw}" is not a valid offset or range` };
  if (pos.kind === 'range') {
    // Exact where the bounds were written as digits (see compareDigits); the object form's
    // bounds are already doubles, so `<` on them is exact too.
    const ordered = pos.digits === null ? (pos.start < pos.end ? -1 : 1) : compareDigits(pos.digits.start, pos.digits.end);
    if (ordered >= 0) {
      // Reported as WRITTEN, not as parsed: a bound beyond 2^53 prints rounded, which would
      // show two different bounds as the same number and read like a reader bug.
      const [s, e] = pos.digits === null ? [String(pos.start), String(pos.end)] : [pos.digits.start, pos.digits.end];
      return { bad: 'invalid', detail: `range start (${s}) is not less than end (${e})` };
    }
  }
  if (target === undefined) return null; // unresolved: the dangling row owns it
  if (target.kind === 'unrecognized') return null;
  if (target.kind === 'anchor-mark') {
    return { bad: 'invalid', detail: 'target names an `anchor` mark, which already denotes a position, so it MUST NOT carry one' };
  }
  if (target.kind === 'other') {
    return { bad: 'invalid', detail: 'target is not a text-bearing block, so it has no text content for a character offset to address' };
  }
  const max = pos.kind === 'point' ? pos.offset : pos.end;
  if (max > target.textLength) {
    return { bad: 'out-of-range', detail: `position ${max} exceeds the target block's text length (${target.textLength} code points)` };
  }
  return null;
}

/** `CollectOptions.isUnrecognized` for one vocabulary. */
function recognizer(vocab: ContentVocabulary): (node: Record<string, unknown>, inMarks: boolean) => boolean {
  return (node, inMarks) => isUnrecognizedNamespaced(node, inMarks, vocab);
}

/**
 * The id component of a Content Anchor URI (`#id[/offset[-end]]`), or null when the value
 * is not an internal reference at all. Mirrors `rewriteContentAnchor`: a value that does
 * not begin `#` (an external URL, a cross-document reference) addresses nothing in this
 * document and is left alone.
 */
function anchorTargetId(value: string): string | null {
  if (!value.startsWith('#')) return null;
  const slash = value.indexOf('/');
  return slash === -1 ? value.slice(1) : value.slice(1, slash);
}

/**
 * The three §5.4.2 rows a Content Anchor URI field can take, named by the dangling code
 * each row carries. A field's row is a property of the FIELD, not of what goes wrong in
 * it: the same row disposes of a target that does not exist and of a position that runs
 * off the end of one that does.
 */
type ReferenceRowCode =
  | typeof RESOLVER_CODE.ANCHOR_DANGLING
  | typeof RESOLVER_CODE.BLOCK_REFERENCE_DANGLING
  | typeof RESOLVER_CODE.CROSS_REFERENCE_DANGLING;

/** One reference-bearing field: which node carries it, and which code a dangle earns. */
interface ReferenceField {
  /** Block/mark `type` this field belongs to. */
  type: string;
  field: string;
  /** True when the field holds an ARRAY of Content Anchor URIs rather than one. */
  many?: boolean;
  code: ReferenceRowCode;
}

/**
 * The Content Anchor URI fields of `canonicalize.ts` `rewriteIds`, split by §5.4.2 row.
 * `anchor` mark `id` is absent by design: it DEFINES an id, it does not reference one.
 */
const MARK_REFERENCE_FIELDS: ReferenceField[] = [
  { type: 'link', field: 'href', code: RESOLVER_CODE.ANCHOR_DANGLING },
  { type: 'academic:theorem-ref', field: 'target', code: RESOLVER_CODE.CROSS_REFERENCE_DANGLING },
  { type: 'academic:equation-ref', field: 'target', code: RESOLVER_CODE.CROSS_REFERENCE_DANGLING },
  { type: 'academic:algorithm-ref', field: 'target', code: RESOLVER_CODE.CROSS_REFERENCE_DANGLING },
];

const BLOCK_REFERENCE_FIELDS: ReferenceField[] = [
  { type: 'academic:proof', field: 'of', code: RESOLVER_CODE.BLOCK_REFERENCE_DANGLING },
  { type: 'academic:theorem', field: 'uses', many: true, code: RESOLVER_CODE.BLOCK_REFERENCE_DANGLING },
  { type: 'semantic:ref', field: 'target', code: RESOLVER_CODE.BLOCK_REFERENCE_DANGLING },
  { type: 'presentation:reference', field: 'target', code: RESOLVER_CODE.BLOCK_REFERENCE_DANGLING },
];

/**
 * The OUT-OF-RANGE code each row carries — three, mirroring the three dangling codes,
 * because the disposition of an out-of-range position follows the FIELD's §5.4.2 row and
 * those rows do not agree once B3 lights the frozen column.
 *
 * A `link` href takes the core-anchor row, which ESCALATES to INTEGRITY-ERROR when frozen
 * (03a §7.2 states it directly). An `academic:*-ref` mark takes the extension-cross-reference
 * row, which §5.4.2 makes WARNING in EVERY state, its preamble giving the reason — such a
 * mark is resolved at render time, so a dangling one "degrades rendering only (the signed
 * bytes remain intact and hash-verified)". Emitting one code across both rows would publish a
 * single disposition for two rows that diverge, and post-B3 a theorem-ref whose target is
 * MISSING would stay a WARNING while one that merely names a stale offset became an
 * INTEGRITY-ERROR — the milder defect disposed of more harshly than the worse one.
 *
 * The extension-block fields take the third code for the reason
 * `CDX-E-BLOCK-REFERENCE-DANGLING`'s own note gives about its row: which side of the
 * escalating/non-escalating line they fall on is genuinely contested, and separating the
 * codes is what lets B3 settle that without re-pointing a published one, which
 * conformance/errors.json's append-only policy forbids. Splitting is only available BEFORE
 * publication of a disposition, which is why it is done here rather than deferred with the
 * escalation itself.
 *
 * Keyed on `field.code` rather than declared per row so the two can never disagree: a
 * position code is defined by the row, and `ReferenceRowCode` makes the map total at compile
 * time, so a new reference field cannot be added without deciding which row its positions
 * take.
 *
 * `CDX-E-ANCHOR-POSITION-INVALID` deliberately does NOT split. Its disposition is null —
 * §5.4.2 assigns the structural arm no row at all — and a null disposition contributes
 * nothing to a verdict, so it cannot invert between rows in any state. Splitting it would
 * publish three codes recording the same absence of a rule.
 */
const POSITION_OUT_OF_RANGE_CODE: Record<ReferenceRowCode, string> = {
  [RESOLVER_CODE.ANCHOR_DANGLING]: RESOLVER_CODE.ANCHOR_POSITION_OUT_OF_RANGE,
  [RESOLVER_CODE.BLOCK_REFERENCE_DANGLING]: RESOLVER_CODE.BLOCK_REFERENCE_POSITION_OUT_OF_RANGE,
  [RESOLVER_CODE.CROSS_REFERENCE_DANGLING]: RESOLVER_CODE.CROSS_REFERENCE_POSITION_OUT_OF_RANGE,
};

/**
 * Resolve every Content Anchor reference in the parsed CONTENT part against the ids that
 * part defines, and report duplicate definitions.
 *
 * `content` is the RAW stored value, not canonicalized output, so the walk applies the
 * canonicalizer's own erasures (`rawInput`): a derived field `canon` deletes — notably the
 * opaque `crdt` payload — is not content, and marks byte-identical within one text node
 * collapse exactly as §4.3.1 item 3 collapses them. Without that, this module would report
 * collisions and dangling references on documents `computeDocumentId` accepts.
 *
 * `vocab` is the derived vocabulary, for §3's text-bearing test and for telling which types
 * are recognized; it is threaded in rather than re-derived here so this module carries no
 * schema read. The classifier it builds rides the id walk (see `classifyAnchorTarget`).
 * `targets` is returned alongside the
 * findings for the same reason the namespace is: the out-of-hash pass checks positions too and
 * must see the identical view of what each id names.
 *
 * `assetMap` is the document's resolved asset map, and it is not optional in spirit: whether
 * two adjacent text nodes MERGE depends on whether their `link` hrefs resolve to the same
 * asset hash, so without it every packaged-asset href keys alike and adjacent nodes
 * over-merge — hiding a real id collision. Omit it only where the map genuinely cannot be
 * built (an absent or malformed index), which is the conservative direction: a missed
 * collision rather than a false INTEGRITY-ERROR.
 *
 * Throws `CanonicalizationError` if the tree is nested deeper than the canonicalizer
 * accepts — the walk is recursive, so the bound is checked iteratively up front rather
 * than risking a native stack overflow (Container Format §5.3).
 */
export function resolveContentReferences(
  content: unknown,
  vocab: ContentVocabulary,
  assetMap?: ReadonlyMap<string, string>,
): { findings: ResolverFinding[]; ids: ReadonlySet<string>; targets: ReadonlyMap<string, AnchorTarget> } {
  assertBoundedDepth(content, MAX_CANONICALIZATION_DEPTH);

  const findings: ResolverFinding[] = [];
  // ONE walk builds both the namespace and the per-id classification §7.3 needs. They must
  // not come from two walks: an earlier revision collected targets separately and omitted
  // `rawInput`, so ids inside a `crdt` payload — content canonicalization deletes outright
  // — became anchor targets, letting a decoy shadow a real block and silence a genuine
  // finding. Sharing the walk makes the key set equal to `ids` by construction.
  const { ids, duplicates, classified } = collectDefinedIds(content, {
    rawInput: true,
    assetMap,
    isUnrecognized: recognizer(vocab),
    classify: classifyAnchorTarget(vocab.textBearingTypes),
  });
  const targets = classified as ReadonlyMap<string, AnchorTarget>;

  // Anchors & References §7.2: an id colliding in the shared namespace is an Error in
  // every state. Reported per distinct colliding id, not per repeat occurrence.
  for (const id of new Set(duplicates)) {
    findings.push({
      code: RESOLVER_CODE.ID_COLLISION,
      where: 'content',
      detail: `id "${id}" is defined more than once in the shared identifier namespace`,
    });
  }

  const defined = new Set(ids);
  const report = (field: ReferenceField, value: unknown, where: string): void => {
    if (typeof value !== 'string') return;
    const target = anchorTargetId(value);
    if (target === null) return; // not an internal reference at all
    if (!defined.has(target)) {
      findings.push({
        code: field.code,
        where,
        detail: `${field.type} ${field.field} "${value}" resolves to no block or anchor id in this document`,
      });
    }
    // B1b-3c-1a: the position half (§2.2, §3, §7.3), independent of whether the id
    // resolved — `#gone/10-5` is malformed either way, and gating on resolution would let
    // a dangling reference conceal a second defect. The out-of-range arm takes the same
    // §5.4.2 row as the dangle above it (POSITION_OUT_OF_RANGE_CODE); the structural arm
    // takes one code across all three rows, having no disposition to diverge.
    const verdict = checkAnchorPosition(anchorPosition(value), targets.get(target));
    if (verdict !== null) {
      findings.push({
        code: verdict.bad === 'invalid' ? RESOLVER_CODE.ANCHOR_POSITION_INVALID : POSITION_OUT_OF_RANGE_CODE[field.code],
        where,
        detail: `${field.type} ${field.field} "${value}": ${verdict.detail}`,
      });
    }
  };

  walkContentNodes(
    content,
    (node, ctx) => {
      if (ctx.blocked || ctx.unrecognized || typeof node.type !== 'string') return; // State Machine §5.4.3
      for (const field of ctx.inMarks ? MARK_REFERENCE_FIELDS : BLOCK_REFERENCE_FIELDS) {
        if (node.type !== field.type) continue;
        const value = node[field.field];
        if (field.many) {
          if (!Array.isArray(value)) continue;
          value.forEach((v, i) => report(field, v, `${field.type}.${field.field}[${i}]`));
        } else {
          report(field, value, `${field.type}.${field.field}`);
        }
      }
    },
    { rawInput: true, assetMap, isUnrecognized: recognizer(vocab) },
  );

  // The namespace is returned alongside the findings because the caller needs it for the
  // out-of-hash anchor pass; recollecting it would re-walk the tree and re-serialize every
  // mark a third time. `targets` rides along for the same reason — that pass checks
  // positions too, and it must see the identical view of what each id names.
  return { findings, ids: defined, targets };
}

/**
 * The top-level arrays of the out-of-hash annotation parts, and the anchor-bearing fields
 * each element declares. Enumerated from the schemas rather than swept generically, and
 * that restraint is the point: a generic "every `blockId`, every `#…` string" sweep
 * false-positives by construction, and §5.4.3 forbids escalating an out-of-hash layer's
 * internal-graph defect at all.
 *   - phantoms.schema.json `phantomContent.blocks` is a FULL core content tree, so a
 *     phantom's own `link`/`anchor` marks address the phantom's interior, not the document;
 *   - collaboration.schema.json `change.before`/`.after` are verbatim block snapshots
 *     (`additionalProperties: true`) — a delete record's snapshot naming content that no
 *     longer exists is its whole purpose;
 *   - phantoms `connection.target` is a PHANTOM id and `academic:algorithm-ref.line` is a
 *     line label, neither of which lives in the content namespace.
 * `change.position.{before,after}` are BARE block ids ("Block ID to insert after"), not
 * Content Anchor URIs, so they resolve directly. A `reply` carries no anchor of its own.
 */
interface AnchorSource {
  /** Top-level array in the part. */
  array: string;
  /** Path from an element to a ContentAnchor object or Content Anchor URI. */
  anchorField?: string;
  /** Path from an element to an object of BARE block-id fields. */
  blockIdObject?: { field: string; keys: string[] };
}

const ANNOTATION_ANCHOR_SOURCES: AnchorSource[] = [
  { array: 'annotations', anchorField: 'anchor' }, // security/annotations.json
  { array: 'comments', anchorField: 'anchor' }, // collaboration/comments.json
  { array: 'changes', anchorField: 'anchor', blockIdObject: { field: 'position', keys: ['before', 'after'] } },
  { array: 'clusters', anchorField: 'anchor' }, // phantoms/clusters.json
];

/**
 * Resolve the anchors an out-of-hash annotation layer points into content with, against
 * the content's identifier namespace (§5.4.2 "Dangling anchor originating in an
 * out-of-hash annotation layer" — WARNING in every state, since the layer's bytes are in
 * no signature scope so its failure cannot signal tampering).
 *
 * `ids` is the content's defined namespace, from `collectDefinedIds(content, {rawInput:
 * true})`; `where` names the part, for diagnostics. `targets` is the per-id classification from
 * `resolveContentReferences`, and it is REQUIRED: defaulting it to an empty map silently
 * degrades this pass to structural checks alone, so every bounds and kind finding would go
 * missing with no error.
 */
export function resolveAnnotationAnchors(
  part: unknown,
  ids: ReadonlySet<string>,
  where: string,
  targets: ReadonlyMap<string, AnchorTarget>,
): ResolverFinding[] {
  const findings: ResolverFinding[] = [];
  if (!isPlainObject(part)) return findings;

  const report = (target: string | null, at: string): void => {
    if (target === null || ids.has(target)) return;
    findings.push({
      code: RESOLVER_CODE.ANNOTATION_ANCHOR_DANGLING,
      where: at,
      detail: `anchor target "${target}" resolves to no block or anchor id in the content`,
    });
  };

  /**
   * The position half, for an anchor originating OUTSIDE the document hash. One code
   * covers the structural defects, the out-of-bounds case, and every anchor-bearing field
   * of every layer — where hashed content splits the same defects four ways (one
   * structural code, and one out-of-range code per §5.4.2 reference row). Each of those
   * splits exists to keep dispositions that MAY DIVERGE once B3 lights the frozen column
   * separable under an append-only vocabulary. Here there is nothing to keep separable:
   * every arm and every field takes the out-of-hash annotation row, WARNING in every
   * state, so a split would record a distinction the specification does not make.
   */
  const reportPosition = (pos: AnchorPosition, target: string | null, at: string): void => {
    const verdict = checkAnchorPosition(pos, target === null ? undefined : targets.get(target));
    if (verdict === null) return;
    findings.push({
      code: RESOLVER_CODE.ANNOTATION_ANCHOR_POSITION_INVALID,
      where: at,
      detail: verdict.detail,
    });
  };

  for (const source of ANNOTATION_ANCHOR_SOURCES) {
    const elements = part[source.array];
    if (!Array.isArray(elements)) continue;

    elements.forEach((element, i) => {
      if (!isPlainObject(element)) return;
      const at = `${where}.${source.array}[${i}]`;

      if (source.anchorField !== undefined) {
        const anchor = element[source.anchorField];
        // Every position enumerated above is schema-typed as a ContentAnchor OBJECT
        // (`required: [blockId]`, `additionalProperties: false`), so `blockId` is the
        // declared form. The string branch below accepts the equivalent `#id[/offset]`
        // URI too — deliberately permissive, since a layer spelling its anchor that way
        // still points into content and a dangling one still degrades rendering.
        if (isPlainObject(anchor) && typeof anchor.blockId === 'string') {
          report(anchor.blockId, `${at}.${source.anchorField}.blockId`);
          reportPosition(contentAnchorPosition(anchor), anchor.blockId, `${at}.${source.anchorField}`);
        } else if (typeof anchor === 'string') {
          // The URI spelling of the same thing. Its position is checked too — a layer that
          // writes `#p1/20-25` where the block has five characters has the same stale
          // anchor as one that writes `{blockId, start, end}`.
          const target = anchorTargetId(anchor);
          report(target, `${at}.${source.anchorField}`);
          if (target !== null) reportPosition(anchorPosition(anchor), target, `${at}.${source.anchorField}`);
        }
      }

      if (source.blockIdObject !== undefined) {
        const holder = element[source.blockIdObject.field];
        if (!isPlainObject(holder)) return;
        for (const key of source.blockIdObject.keys) {
          const value = holder[key];
          if (typeof value === 'string') report(value, `${at}.${source.blockIdObject.field}.${key}`);
        }
      }
    });
  }

  return findings;
}

// ---------------------------------------------------------------------------
// Asset references (§5.4.2 "Dangling asset reference"; 05 §3.2; 06 §4.3.1 item 2)
// ---------------------------------------------------------------------------

/**
 * Resolve every packaged-asset reference in the content tree against the document's asset
 * map, reporting the ones that resolve to nothing.
 *
 * This row is defined by the canonicalizer's behaviour — §5.4.2 calls it "a canonicalization
 * error once the ID is computed" — so the pass mirrors `canon` node for node rather than
 * sweeping for `assets/`-looking strings:
 *   - `image` / `svg` `src` and `signature` `image`, each honouring the `external` flag
 *     those nodes carry out of schema (05 §9.2);
 *   - a `link` mark's `href`, taken from the TEXT node that owns the marks array, because
 *     `canon` resolves link hrefs only inside `normalizeMarks`, which it calls under
 *     `case 'text'` alone. A `link` sitting in some other node's `marks` is not resolved by
 *     the canonicalizer and so cannot dangle. `external` is deliberately NOT honoured here:
 *     `normalizeMarks` passes `false` unconditionally, so the flag exempts a link mark from
 *     nothing.
 * A mark itself, and anything beneath it outside its block-content arrays, is skipped
 * (`ctx.inTextMarks`): `canon` carries that material as authored, so an `image` node parked
 * inside a marks array has its `src` left verbatim. One inside such an array is resolved.
 * Anything beneath `attributes` is skipped too (`ctx.blocked`; Document Hashing §4.3.1 item 2).
 *
 * `unresolvableCategories` are the categories whose index could not be loaded. A reference
 * into one of those is INDETERMINATE, not dangling — reporting it would turn one missing
 * index into a finding per reference, and would claim a defect the document may not have.
 */
export function resolveAssetReferences(
  content: unknown,
  assetMap: ReadonlyMap<string, string>,
  unresolvableCategories: ReadonlySet<string>,
): ResolverFinding[] {
  const findings: ResolverFinding[] = [];

  const report = (value: unknown, external: boolean, where: string): void => {
    if (external) return; // explicitly external (05 §9.2), so it addresses no packaged asset
    if (!isPackagedAssetRef(value)) return; // a `#` anchor, a URL, or a non-`assets/` path
    const normalized = normalizePath(value as string);
    if (assetMap.has(normalized)) return;
    const category = categoryOfAssetPath(normalized);
    if (category !== null && unresolvableCategories.has(category)) return; // indeterminate
    findings.push({
      code: RESOLVER_CODE.ASSET_REFERENCE_DANGLING,
      where,
      detail: `asset reference "${String(value)}" resolves to no registered asset`,
    });
  };

  walkContentNodes(
    content,
    (node, ctx) => {
      if (ctx.inTextMarks || ctx.blocked) return; // canon carries this as authored
      switch (node.type) {
        case 'image':
        case 'svg':
          report(node.src, node.external === true, `${node.type}.src`);
          break;
        case 'signature':
          report(node.image, node.external === true, 'signature.image');
          break;
        case 'text': {
          if (!Array.isArray(node.marks)) break;
          // Deduplicated by href: `normalizeMarks` collapses byte-identical marks within one
          // text node (§4.3.1 item 3), so two identical dangling link marks are ONE mark to
          // the canonicalizer and must not read as two defects.
          const seen = new Set<string>();
          node.marks.forEach((m, i) => {
            if (!isPlainObject(m) || m.type !== 'link' || typeof m.href !== 'string') return;
            if (seen.has(m.href)) return;
            seen.add(m.href);
            report(m.href, false, `text.marks[${i}].href`);
          });
          break;
        }
      }
    },
    { rawInput: true, assetMap },
  );

  return findings;
}

// ---------------------------------------------------------------------------
// Presentation references (§5.4.2 "Dangling presentation reference"; 04 §13.4)
// ---------------------------------------------------------------------------

/**
 * Resolve a presentation part's references into content, against the content's identifier
 * namespace. WARNING in EVERY state: 04 §13.4 — "Because presentation is outside the
 * document-hash boundary, a dangling presentation reference degrades rendering but never
 * impugns document integrity, in any state." The reader omits the rule and renders the
 * affected content with default styling.
 *
 * One traversal serves both file shapes, since a precise layout uses the same
 * `pages[].elements[].blockId` positioning as a reactive `paginated` one:
 *   - `pages[].elements[]` — a `pageElement`'s `blockId`, and a `flowElement`'s `blockIds[]`;
 *   - `sections[].blockRefs[]`.
 * All three are named by 04 §13.4 and by the §5.4.2 row; §13.4 additionally states they
 * are the complete set of fields WITHIN a presentation-layer or precise-layout file that
 * reference content blocks. The prose and the row
 * formerly enumerated only `blockId` and `blockRefs`; this resolver covered `blockIds`
 * anyway, and the erratum brought the specification into line with it rather than the
 * reverse. Same disposition for all three: WARNING in every state.
 *
 * These are BARE block ids (`anchor.schema.json`'s `identifier`), not Content Anchor URIs, so they
 * resolve directly against `ids` with no `#` stripping.
 */
export function resolvePresentationReferences(part: unknown, ids: ReadonlySet<string>, where: string): ResolverFinding[] {
  const findings: ResolverFinding[] = [];
  if (!isPlainObject(part)) return findings;

  const report = (value: unknown, at: string): void => {
    if (typeof value !== 'string' || ids.has(value)) return;
    findings.push({
      code: RESOLVER_CODE.PRESENTATION_REFERENCE_DANGLING,
      where: at,
      detail: `presentation reference "${value}" targets no content block`,
    });
  };

  const pages = part.pages;
  if (Array.isArray(pages)) {
    pages.forEach((page, p) => {
      if (!isPlainObject(page) || !Array.isArray(page.elements)) return;
      page.elements.forEach((element, e) => {
        if (!isPlainObject(element)) return;
        const at = `${where}.pages[${p}].elements[${e}]`;
        report(element.blockId, `${at}.blockId`);
        if (Array.isArray(element.blockIds)) {
          element.blockIds.forEach((b, i) => report(b, `${at}.blockIds[${i}]`));
        }
      });
    });
  }

  const sections = part.sections;
  if (Array.isArray(sections)) {
    sections.forEach((section, s) => {
      if (!isPlainObject(section) || !Array.isArray(section.blockRefs)) return;
      section.blockRefs.forEach((b, i) => report(b, `${where}.sections[${s}].blockRefs[${i}]`));
    });
  }

  return findings;
}

// ---------------------------------------------------------------------------
// Extension cross-reference namespaces (§5.4.2 row "Dangling extension
// cross-reference", the citation and glossary marks)
// ---------------------------------------------------------------------------

/**
 * The identifier namespaces a `citation` or `glossary` mark addresses — SEPARATE from the
 * content-anchor namespace, which is exactly why §4.3.1 item 5 leaves both "as authored"
 * rather than relabelling them. A citation key is not a block id and must never be resolved
 * against one.
 *
 * `null` means the namespace is INDETERMINATE rather than empty: the document declares a
 * bibliography or glossary side file that could not be loaded, so its ids are unknown and no
 * mark can honestly be called dangling. An empty SET, by contrast, means the document
 * genuinely defines no such ids, and a mark referencing one does not resolve.
 */
export interface SemanticNamespaces {
  bibliography: ReadonlySet<string> | null;
  glossary: ReadonlySet<string> | null;
  /**
   * The `semantic:footnote` blocks a `footnote` mark resolves against (§4.5.2).
   *
   * NOT a flat string set like the two above, and never `null`. Those two resolve against a
   * namespace that may come from a declared side file, so an unloadable file makes the
   * namespace INDETERMINATE and nothing is reported dangling. A footnote's targets are
   * purely in-document — §4.5.2 names no side file — so the namespace is always
   * establishable, and there is no indeterminate case to model.
   */
  footnotes: FootnoteTargets;
}

/**
 * The three keys §4.5.2 resolves a `footnote` mark by, with the MULTIPLICITY of each marker
 * — not just its presence.
 *
 * Multiplicity is the point: §4.5.2 requires a marker to be unique ("and — absent `id`s —
 * no two may share a `number` or a `symbol`") and tells a reader that finds a marker
 * resolving to more than one block to warn and take the first in document order. A plain set
 * would resolve such a mark silently and lose the defect.
 *
 * Block `id`s are not counted: a repeat inside the shared identifier namespace is
 * CDX-E-ID-COLLISION, and one outside it (§4.3.1 item 5) is a gap OQ-007 records. §4.3.1
 * item 5 leaves these ids as authored, so an id match holds on the canonical form.
 */
export interface FootnoteTargets {
  ids: ReadonlySet<string>;
  /** marker value → how many `semantic:footnote` blocks carry it, less those in `uncounted`. */
  numbers: ReadonlyMap<number, number>;
  symbols: ReadonlyMap<string, number>;
  /** Marker values of either kind carried inside an unrecognized block or mark. */
  uncounted: ReadonlySet<number | string>;
}

/**
 * Collect the bibliography namespace a `citation` mark's `refs` resolve against.
 *
 * PRECEDENCE, NOT UNION. Semantic Extension §4.4: a `citation`'s `refs` "resolve against the
 * document's authoritative bibliography source: the external `semantic/bibliography.json`
 * when the manifest declares `semantic.bibliography`; otherwise the inline `entries` of the
 * document's `semantic:bibliography` block. When an external bibliography is declared it is
 * the single authoritative source and inline `entries` are NOT consulted, so the two cannot
 * diverge." Unioning them would accept a `ref` naming an inline entry the authoritative file
 * omits — a dangling reference reported clean.
 *
 * The inline arm is the same namespace §4.3.1 item 5 names when it leaves "a
 * `semantic:bibliography` entry's CSL citation key (in `entries`; referenced by a `citation`
 * mark)" as authored rather than relabelling it.
 */
export function collectBibliographyIds(
  content: unknown,
  sideFile: unknown,
  externalDeclared: boolean,
  assetMap?: ReadonlyMap<string, string>,
): Set<string> {
  const ids = new Set<string>();
  const addEntries = (entries: unknown): void => {
    if (!Array.isArray(entries)) return;
    for (const entry of entries) {
      if (isPlainObject(entry) && typeof entry.id === 'string') ids.add(entry.id);
    }
  };
  if (externalDeclared) {
    if (isPlainObject(sideFile)) addEntries(sideFile.entries);
    return ids;
  }
  walkContentNodes(
    content,
    (node, ctx) => {
      if (!ctx.blocked && node.type === 'semantic:bibliography') addEntries(node.entries);
    },
    { rawInput: true, assetMap },
  );
  return ids;
}

/**
 * Collect the glossary namespace a `glossary` mark's `ref` — and a `semantic:term`'s `see[]`
 * — resolve against.
 *
 * PRECEDENCE, NOT UNION, and the fallback is IN-DOCUMENT. Semantic Extension §8.3 states the
 * two rules exactly: (1) when the manifest declares an external glossary, "that file is
 * authoritative … a `glossary` `ref` (or a `see`) resolves against the file's term `id`s";
 * (2) "Otherwise, the in-document `semantic:term` blocks are the source … a `glossary` `ref`
 * (or a `see`) resolves against their `id`s." Treating rule 2's namespace as empty would
 * report a dangling glossary reference on every document that defines its terms inline —
 * the common case for a document carrying no external glossary at all.
 *
 * A SPECIFICATION TENSION, now RESOLVED BY ERRATUM: §4.3.1 item 5 formerly relabelled a
 * `semantic:term` block's `id` to `b<n>` (it is a block id in the shared namespace) while
 * leaving a `glossary` `ref` as authored, so after canonicalization the two could never
 * match, and running resolution over RAW stored content was the only reading under which
 * §8.3 rule 2 meant anything. Item 5 now leaves such a block id as authored
 * (`PRESERVED_ID_BLOCK_TYPES`), so the two match on the canonical form as well.
 *
 * This walk still runs over raw stored content — that is what the resolver is given — but it
 * now AGREES with the canonical form rather than diverging from it. The raw walk must still
 * mirror every `canon` transform that changes which ids exist (see `CollectOptions.rawInput`);
 * preserving an id changes none of them.
 */
export function collectGlossaryIds(
  content: unknown,
  sideFile: unknown,
  externalDeclared: boolean,
  assetMap?: ReadonlyMap<string, string>,
): Set<string> {
  const ids = new Set<string>();
  if (externalDeclared) {
    if (!isPlainObject(sideFile) || !Array.isArray(sideFile.terms)) return ids;
    for (const term of sideFile.terms) {
      if (isPlainObject(term) && typeof term.id === 'string') ids.add(term.id);
    }
    return ids;
  }
  walkContentNodes(
    content,
    (node, ctx) => {
      if (!ctx.blocked && node.type === 'semantic:term' && typeof node.id === 'string') ids.add(node.id);
    },
    { rawInput: true, assetMap },
  );
  return ids;
}

/**
 * Resolve the `citation` and `glossary` marks §5.4.2's extension-cross-reference row names
 * alongside the `academic:*-ref` marks already covered by `CDX-E-CROSS-REFERENCE-DANGLING`.
 * WARNING in every state, for the reason the §5.4.2 preamble gives: such a reference is
 * resolved at render time to inject a label or definition, so a dangling one degrades
 * rendering while the signed bytes stay intact and hash-verified.
 *
 * Two codes rather than one, and neither reuses `CDX-E-CROSS-REFERENCE-DANGLING`: that code's
 * published summary enumerates the three academic marks specifically, and
 * conformance/errors.json is append-only, so its meaning cannot be widened after the fact.
 *
 * `semantic:term.see[]` ("Related term IDs") is resolved with the glossary marks — §4.3.1
 * item 5 lists it among the identifiers addressing other namespaces, so it is a
 * cross-reference of exactly this kind.
 *
 * `assetMap` is threaded for the same reason `resolveContentReferences` needs it: these
 * marks live in text nodes' `marks` arrays, and whether two adjacent text nodes MERGE
 * depends on whether their `link` hrefs resolve to the same asset. Without the map the walk
 * over-merges, and a `citation` on the absorbed node is never resolved — a missed finding on
 * a document where the canonicalizer keeps the two nodes apart.
 */
/**
 * Collect the `semantic:footnote` blocks a `footnote` mark resolves against (§4.5.2).
 *
 * The walk uses `rawInput` like its siblings, and must mirror every `canon` transform that
 * changes which nodes exist (see `CollectOptions.rawInput`) — a walk that misses one reports
 * a dangling footnote on a document the canonicalizer resolves.
 *
 * A block contributes each key it carries, independently: a block with an `id` AND a
 * `number` is reachable by either, which is exactly what §4.5.2's precedence rule needs.
 *
 * A block inside an unrecognized block or mark resolves a marker but is not counted, so it
 * cannot make one ambiguous (DD-027).
 */
export function collectFootnoteTargets(
  content: unknown,
  vocab: ContentVocabulary,
  assetMap?: ReadonlyMap<string, string>,
): FootnoteTargets {
  const ids = new Set<string>();
  const numbers = new Map<number, number>();
  const symbols = new Map<string, number>();
  const uncounted = new Set<number | string>();

  walkContentNodes(
    content,
    (node, ctx) => {
      if (ctx.blocked || ctx.inMarks || node.type !== 'semantic:footnote') return;
      if (typeof node.id === 'string') ids.add(node.id);
      if (ctx.unrecognized) {
        if (typeof node.number === 'number') uncounted.add(node.number);
        if (typeof node.symbol === 'string') uncounted.add(node.symbol);
        return;
      }
      // Count every occurrence, including the first: the count IS the ambiguity test.
      if (typeof node.number === 'number') numbers.set(node.number, (numbers.get(node.number) ?? 0) + 1);
      if (typeof node.symbol === 'string') symbols.set(node.symbol, (symbols.get(node.symbol) ?? 0) + 1);
    },
    { rawInput: true, assetMap, isUnrecognized: recognizer(vocab) },
  );

  return { ids, numbers, symbols, uncounted };
}

/**
 * Resolve one `footnote` mark against the document's footnote blocks (§4.5.2).
 *
 * §4.5.2 orders the keys: "when both the mark and a block carry an `id`, the mark's `id`
 * MUST equal the block's `id` (id match takes precedence); otherwise the mark resolves by
 * its marker value".
 *
 * Where the mark carries an `id` that matches NO block, this falls back to the marker rather
 * than reporting immediately. That is the charitable reading, taken deliberately, and the
 * strict one ("resolves ... by a single key", so an `id` that matches nothing is itself the
 * dangling reference) is at least as well supported — arguably better, since it is the only
 * reading under which §4.5.2's MUST can be violated at all; the charitable reading effectively
 * re-reads "when both ... carry an `id`" as "when both carry an `id` AND they match", which
 * makes the MUST unfalsifiable.
 *
 * Two reasons to record rather than settle, neither of which is "the fallback is safer" — that
 * argument is circular, since under the strict reading the document is NOT resolvable:
 *   - the repo's standing rule under an unsettled reading is to prefer the non-reporting arm,
 *     rather than invent a defect the specification does not clearly assign;
 *   - no published fixture or vector carries the disputed shape, and the fixture comparator is
 *     a subset check, so a third-party reader implementing the STRICT reading still passes the
 *     corpus. The choice constrains nobody but this implementation.
 * Note the divergence is warn-vs-silent, not WARNING-vs-WARNING: under the charitable reading
 * nothing is reported at all.
 */
function resolveFootnoteMark(mark: Record<string, unknown>, targets: FootnoteTargets): 'resolved' | 'ambiguous' | 'dangling' | 'keyless' {
  // A mark carrying NO resolution key is not a reference whose target is absent — it is a
  // structurally malformed mark of a known type (§4.5.1 requires "either `number` or
  // `symbol`"), which §5.4.2's malformed-block/mark row disposes of at WARNING in
  // draft/review and INTEGRITY-ERROR when frozen. Reporting it as dangling would file it
  // under the extension-cross-reference row instead, whose WARNING holds in EVERY state.
  const hasKey =
    typeof mark.id === 'string' || typeof mark.number === 'number' || typeof mark.symbol === 'string';
  if (!hasKey) return 'keyless';

  if (typeof mark.id === 'string' && targets.ids.has(mark.id)) return 'resolved';

  if (typeof mark.number === 'number') {
    const n = targets.numbers.get(mark.number) ?? 0;
    if (n > 1) return 'ambiguous';
    if (n === 1 || targets.uncounted.has(mark.number)) return 'resolved';
  }
  if (typeof mark.symbol === 'string') {
    const n = targets.symbols.get(mark.symbol) ?? 0;
    if (n > 1) return 'ambiguous';
    if (n === 1 || targets.uncounted.has(mark.symbol)) return 'resolved';
  }
  return 'dangling';
}

export function resolveSemanticReferences(
  content: unknown,
  namespaces: SemanticNamespaces,
  vocab: ContentVocabulary,
  assetMap?: ReadonlyMap<string, string>,
): ResolverFinding[] {
  const findings: ResolverFinding[] = [];

  const report = (value: unknown, ids: ReadonlySet<string> | null, code: string, kind: string, where: string): void => {
    if (ids === null) return; // the namespace could not be established; not a dangling ref
    if (typeof value !== 'string' || ids.has(value)) return;
    findings.push({ code, where, detail: `${kind} reference "${value}" resolves to no ${kind} entry` });
  };

  walkContentNodes(
    content,
    (node, ctx) => {
      if (ctx.blocked || ctx.unrecognized) return; // State Machine §5.4.3
      if (ctx.inMarks && node.type === 'citation' && Array.isArray(node.refs)) {
        node.refs.forEach((r, i) =>
          report(r, namespaces.bibliography, RESOLVER_CODE.CITATION_REFERENCE_DANGLING, 'citation', `citation.refs[${i}]`),
        );
      }
      if (ctx.inMarks && node.type === 'glossary') {
        report(node.ref, namespaces.glossary, RESOLVER_CODE.GLOSSARY_REFERENCE_DANGLING, 'glossary', 'glossary.ref');
      }
      if (!ctx.inMarks && node.type === 'semantic:term' && Array.isArray(node.see)) {
        node.see.forEach((s, i) =>
          report(s, namespaces.glossary, RESOLVER_CODE.GLOSSARY_REFERENCE_DANGLING, 'glossary', `semantic:term.see[${i}]`),
        );
      }
      if (ctx.inMarks && node.type === 'footnote') {
        const outcome = resolveFootnoteMark(node, namespaces.footnotes);
        // 'keyless' is deliberately silent here: see resolveFootnoteMark.
        if (outcome === 'dangling') {
          findings.push({
            code: RESOLVER_CODE.FOOTNOTE_REFERENCE_DANGLING,
            where: 'footnote',
            detail: `footnote mark resolves to no semantic:footnote block`,
          });
        } else if (outcome === 'ambiguous') {
          findings.push({
            code: RESOLVER_CODE.FOOTNOTE_REFERENCE_AMBIGUOUS,
            where: 'footnote',
            detail: `footnote marker resolves to more than one semantic:footnote block; the first in document order is used`,
          });
        }
      }
    },
    { rawInput: true, assetMap, isUnrecognized: recognizer(vocab) },
  );

  return findings;
}

/**
 * The categories that the document's Tables of Authorities list, or null when a citation of
 * any category is in place (Legal Extension §5, DD-034).
 */
function listedLegalCategories(
  content: unknown,
  vocab: ContentVocabulary,
  assetMap?: ReadonlyMap<string, string>,
): ReadonlySet<string> | null {
  const listed = new Set<string>();
  let judged = false;
  let everyCategory = false;
  walkContentNodes(
    content,
    (node, ctx) => {
      if (ctx.blocked || ctx.inMarks || node.type !== 'legal:tableOfAuthorities') return;
      if (!ctx.unrecognized) judged = true;
      const keys = Array.isArray(node.categories) ? node.categories.map((c) => (isPlainObject(c) ? c.key : undefined)) : [undefined];
      for (const key of keys) {
        if (typeof key === 'string') listed.add(key);
        else everyCategory = true;
      }
    },
    { rawInput: true, assetMap, isUnrecognized: recognizer(vocab) },
  );
  return judged && !everyCategory ? listed : null;
}

/** Report each `legal:cite` whose category no Table of Authorities lists (Legal Extension §5). */
export function resolveLegalCitations(
  content: unknown,
  vocab: ContentVocabulary,
  assetMap?: ReadonlyMap<string, string>,
): ResolverFinding[] {
  const listed = listedLegalCategories(content, vocab, assetMap);
  if (listed === null) return [];
  const findings: ResolverFinding[] = [];
  walkContentNodes(
    content,
    (node, ctx) => {
      if (ctx.blocked || ctx.unrecognized || !ctx.inMarks || node.type !== 'legal:cite') return;
      if (typeof node.category !== 'string' || listed.has(node.category)) return;
      findings.push({
        code: RESOLVER_CODE.LEGAL_CATEGORY_UNLISTED,
        where: 'legal:cite.category',
        detail: `no Table of Authorities lists the category "${node.category}"`,
      });
    },
    { rawInput: true, assetMap, isUnrecognized: recognizer(vocab) },
  );
  return findings;
}
