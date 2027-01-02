/**
 * Defect -> disposition mapper for the document/part layer (B1b), the analogue of
 * archive-verdict.ts one layer up.
 *
 * Given the archive bytes and the container reader's entry set, it loads the CDX
 * parts in memory (part-loader.ts), applies the §5.4.2 / §5.4.3 part-layer failure
 * classes, and resolves each detected defect to the disposition the SPECIFICATION
 * assigns (via the shared resolver, verdict.ts, over conformance/errors.json). The
 * document-level verdict is the most severe (MAX) over per-finding dispositions —
 * the same suite convention as the container layer.
 *
 * SCOPE (B1b-1, Tier 1): the manifest / part-load spine —
 *   - strict-JSON part loading: duplicate keys REJECT in every state (§5.4.3, any
 *     part), via part-loader.ts; a non-representable hashed number REJECTs in every
 *     state (§5.4.3) — applied here to the hashed content part, not to the manifest,
 *     which is not part of the document hash;
 *   - the manifest: absent / unparseable (or not a JSON object) / a malformed
 *     required field / an off-enum state, all REJECT (§5.4.2), reusing
 *     manifest-projection's validateManifestCore;
 *   - version support: an unsupported MAJOR REJECTs, an unsupported MINOR WARNs;
 *   - extension support: an unsupported REQUIRED extension REJECTs, an unsupported
 *     OPTIONAL one is IGNOREd (classified fail-closed — see below);
 *   - the required content part's presence AND parseability: a present-but-unparseable
 *     content part (syntax error, or a decompression / resource-limit failure) REJECTs
 *     in every state, since the content and document identity cannot be established
 *     (§5.4.1; §4.3.2).
 * SCOPE (B1b-2, Tier 2): the content block/mark type classifier — over the parsed
 * content value, every block type and text-node mark type is classified against the
 * reader's recognized vocabulary (content-classifier.ts): an unknown BARE type
 * REJECTs, an unknown NAMESPACED type is IGNOREd, and a structurally malformed
 * KNOWN block/mark WARNs (§5.4.2 rows for §5/§5.1).
 * SCOPE (B1b-3a, Tier 3 part 1): the "declared vs computed" half of the §5.4.2 "File
 * `hash` or document-ID mismatch" row — the file-level content.hash is verified
 * against the exact stored content bytes (§5.1), and, for a document carrying a real
 * (non-pending) id, the canonical document ID is recomputed (canonicalize.ts) and
 * compared to manifest.id (§4.4/§6.3).
 * SCOPE (B1b-3b-1, Tier 3 part 2): presence of required and path-only-referenced parts,
 * and reference resolution —
 *   - the Dublin Core part: referenced but absent, unparseable, or missing a required
 *     term (§3.3.1/§3.3.2), all WARN. An absent `metadata`/`metadata.dublinCore` FIELD is
 *     not here — that is a malformed manifest, REJECT. Loaded once, shared with the id
 *     recompute;
 *   - a manifest reference carrying a path but NO hash — `provenance`, `metadata.jsonld`,
 *     the collaboration comment/change files, the phantom clusters — whose target is
 *     absent WARNs in every state: it binds nothing, so it cannot signal tampering;
 *   - reference resolution over the content tree (reference-resolver.ts): a dangling
 *     core anchor, a dangling extension-block target field, and a dangling extension
 *     cross-reference mark each WARN, and a duplicate id in the shared namespace is an
 *     INTEGRITY-ERROR in every state (Anchors & References §7.2);
 *   - out-of-hash annotation parts: unparseable WARNs, and an anchor pointing at no
 *     content id WARNs, both state-invariantly.
 * SCOPE (B1b-3b-2, Tier 3 part 3): the hash-BOUND material outside the content part —
 *   - asset categories (asset-index.ts): each category's index is loaded from its DERIVED
 *     path (05 §3.1) and hash-verified, then every asset and image variant it lists is
 *     checked for presence and against its own hash, size and type (05 §11.1). A category whose
 *     index cannot be loaded is INDETERMINATE, which suspends both its asset references and
 *     the document-ID recompute rather than reporting defects the document may not have;
 *   - the document-ID recompute now RECEIVES those index texts. Before this slice it passed
 *     none, so `buildAssetMap` threw for any `manifest.assets` and every asset-bearing
 *     document silently skipped its id verification inside the catch below;
 *   - dangling asset references (§5.4.2's canonicalization-error row) and the citation /
 *     glossary cross-reference namespaces carried by the projection-bound side files;
 *   - declared `presentation[]` layers: presence, file hash, and the dangling `blockId` /
 *     `blockRefs` row — the last state-invariant, since presentation sits outside the
 *     document-hash boundary (04 §13.4). An UNDECLARED presentation file is reported too:
 *     no hash binds it, and §5.4.2's preamble refuses to treat it as a benign out-of-hash
 *     layer;
 *   - extension config-slot `{path, hash}` side files: presence and hash, over exactly the
 *     set the projection binds, plus the declarations that attempt a binding and fail.
 * SCOPE (B1b-3c-1a): content-part validity beyond the block/mark type rows —
 *   - the content ROOT ENVELOPE (03 §2.2): an object carrying a string `version` and an
 *     array `blocks`, REJECT in every state. Checked independently of the type walk,
 *     because a non-array `blocks` is exactly what silences that walk;
 *   - §4.3.2's stored-byte TEXT invariants — NFC and well-formed Unicode — as a
 *     pre-canonicalization scan over the raw content part and the five PROJECTED Dublin
 *     Core terms, REJECT in every state. A scan, not a check inside canonicalization:
 *     `validateStoredByteInvariants` runs after `canon`, which throws on a
 *     dangling asset reference, so reporting from there would let a WARNING suppress a
 *     state-invariant REJECT;
 *   - anchor POSITION validity (03a §2.2/§3/§7.3) on the same walk that already resolves
 *     Content Anchor URIs, plus the ContentAnchor objects of the out-of-hash annotation
 *     layers.
 * Still deferred: 04 §13.5's precise-layout coverage gap.
 * WARN above is the draft and review disposition.
 * The disposition VALUES are authoritative in errors.json, never invented here.
 */

import { loadPart, hasEntry, type PartLoad } from './part-loader.js';
import { PRESENTATION_TYPES, declarationDefects, hasHashConflict, isArchiveRelativePath, malformedReferences, manifestPaths, extensionDataFiles, validateManifestCore, scanConfigFileReferences } from './manifest-projection.js';
import {
  isPlainObject,
  CanonicalizationError,
  firstNonRepresentableNumber,
  collectStoredTextViolations,
  hashBytes,
  canonicalContent,
  jcsOf,
  contentIdDefect,
  nestingExceeded,
  algorithmOf,
  isValidContentHash,
} from './canonicalize.js';
import {
  resolveContentReferences,
  resolveAnnotationAnchors,
  resolveAssetReferences,
  resolvePresentationReferences,
  resolveLegalCitations,
  resolveSemanticReferences,
  collectBibliographyIds,
  collectGlossaryIds,
  collectFootnoteTargets,
  RESOLVER_CODE,
  type SemanticNamespaces,
  type AnchorTarget,
} from './reference-resolver.js';
import { derivedIndexPath, hashOrNull, remember, verifyAssetIndexes } from './asset-index.js';
import { resolveVerdict, type LayerVerdict, type VerdictFinding } from './verdict.js';
import { classifyContent, supportedVocabulary, checkContentRoot, type ContentVocabulary } from './content-classifier.js';
import { isLocked } from './disposition.js';
import { SIGNATURE_CODE, signatureVerdict, type Check, type SignatureReport } from './signature-verdict.js';
import type { Certificate } from './x509.js';
import type { ArchiveResult } from './zip-reader.js';

/** Document-layer defect codes this mapper assigns (registered in errors.json). */
export const CODE = {
  MANIFEST_ABSENT: 'CDX-E-MANIFEST-ABSENT',
  MANIFEST_UNPARSEABLE: 'CDX-E-MANIFEST-UNPARSEABLE',
  CONTENT_PART_MISSING: 'CDX-E-CONTENT-PART-MISSING',
  CONTENT_PART_UNPARSEABLE: 'CDX-E-CONTENT-PART-UNPARSEABLE',
  PART_DUPLICATE_KEYS: 'CDX-E-PART-DUPLICATE-KEYS',
  PART_NUMBER_NON_REPRESENTABLE: 'CDX-E-PART-NUMBER-NON-REPRESENTABLE',
  VERSION_MAJOR_UNSUPPORTED: 'CDX-E-VERSION-MAJOR-UNSUPPORTED',
  VERSION_MINOR_UNSUPPORTED: 'CDX-E-VERSION-MINOR-UNSUPPORTED',
  EXTENSION_REQUIRED_UNSUPPORTED: 'CDX-E-EXTENSION-REQUIRED-UNSUPPORTED',
  EXTENSION_OPTIONAL_UNSUPPORTED: 'CDX-E-EXTENSION-OPTIONAL-UNSUPPORTED',
  EXTENSION_DATA_VERSION_MISMATCH: 'CDX-E-EXTENSION-DATA-VERSION-MISMATCH',
  FILE_HASH_MISMATCH: 'CDX-E-FILE-HASH-MISMATCH',
  DOCUMENT_ID_MISMATCH: 'CDX-E-DOCUMENT-ID-MISMATCH',
  DOCUMENT_ID_UNCOMPUTABLE: 'CDX-E-DOCUMENT-ID-UNCOMPUTABLE',
  PART_NESTING_EXCEEDED: 'CDX-E-PART-NESTING-EXCEEDED',
  // Reused for a mistyped `metadata` / `metadata.dublinCore`: those ARE malformed manifest
  // references, and §5.4.2 rejects a mistyped required manifest field.
  MANIFEST_REFERENCE_MALFORMED: 'CDX-E-MANIFEST-REFERENCE-MALFORMED',
  MANIFEST_FIELD_MISSING: 'CDX-E-MANIFEST-FIELD-MISSING',
  MANIFEST_ID_MALFORMED: 'CDX-E-MANIFEST-ID-MALFORMED',
  MANIFEST_TIMESTAMP_MALFORMED: 'CDX-E-MANIFEST-TIMESTAMP-MALFORMED',
  METADATA_PART_MISSING: 'CDX-E-METADATA-PART-MISSING',
  METADATA_PART_UNPARSEABLE: 'CDX-E-METADATA-PART-UNPARSEABLE',
  METADATA_TERM_MISSING: 'CDX-E-METADATA-TERM-MISSING',
  PART_MISSING_UNBOUND: 'CDX-E-PART-MISSING-UNBOUND',
  EXTENSION_DATA_PART_UNPARSEABLE: 'CDX-E-EXTENSION-DATA-PART-UNPARSEABLE',
  PART_MISSING_BOUND: 'CDX-E-PART-MISSING-BOUND',
  PRESENTATION_HASH_MISMATCH: 'CDX-E-PRESENTATION-HASH-MISMATCH',
  PRESENTATION_UNDECLARED: 'CDX-E-PRESENTATION-UNDECLARED',
  PRESENTATION_TYPE_MISMATCH: 'CDX-E-PRESENTATION-TYPE-MISMATCH',
  PRESENTATION_STALE: 'CDX-E-PRESENTATION-STALE',
  ACCESS_CONTROL_HASH_MISMATCH: 'CDX-E-ACCESS-CONTROL-HASH-MISMATCH',
  MANIFEST_LINEAGE_MALFORMED: 'CDX-E-MANIFEST-LINEAGE-MALFORMED',
  CONFIG_PART_MISSING: 'CDX-E-CONFIG-PART-MISSING',
  CONFIG_FILE_HASH_MISMATCH: 'CDX-E-CONFIG-FILE-HASH-MISMATCH',
  CONFIG_REFERENCE_UNBOUND: 'CDX-E-CONFIG-REFERENCE-UNBOUND',
  MANIFEST_PATH_TRAVERSAL: 'CDX-E-MANIFEST-PATH-TRAVERSAL',
  MANIFEST_REFERENCE_HASH_CONFLICT: 'CDX-E-MANIFEST-REFERENCE-HASH-CONFLICT',
} as const;

/**
 * Where a presentation or precise-layout file lives (04 §12.1: "Precise layouts are stored
 * in `presentation/layouts/`"). Swept by PREFIX so the undeclared-layout check does not
 * depend on an enumerated filename, exactly as OUT_OF_HASH_DIRECTORIES is swept.
 */
const PRESENTATION_DIRECTORY = 'presentation/';

/**
 * Out-of-hash extension data parts addressed by CONVENTION rather than by a manifest
 * reference (extensions overview, "Extension Data Files"; the annotations schema's own
 * `$id` description names `security/annotations.json`). The directories are swept by
 * PREFIX: §5.4.2's row is "a collaboration, phantom, or form data file", and an extension
 * is free to add files to its own directory, so membership is by location rather than by
 * an enumerated filename. Everything OUTSIDE these locations stays IGNORE (§5.4.2,
 * unrecognized file) — which is why `security/` is not a swept prefix: `signatures.json`
 * and `encryption.json` are trust material, not annotation data.
 */
const OUT_OF_HASH_DIRECTORIES = ['collaboration/', 'phantoms/', 'forms/'];
const OUT_OF_HASH_FILES = ['security/annotations.json'];

/** Term names the metadata projection carries as strings, and as string arrays (§4.3.1). */
const PROJECTED_STRING_TERMS = ['title', 'description'] as const;
const PROJECTED_ARRAY_TERMS = ['creator', 'subject', 'language'] as const;

/**
 * Classify a loaded Dublin Core part.
 *
 * `malformed` covers everything `projectMetadata` REJECTS — a non-object `terms`, a
 * string term of the wrong type, or an array term that is neither a string nor an array
 * of strings. The metadata then cannot enter the document ID.
 *
 * `missing-term` is the narrower §3.3.1/§3.3.2 requirement: `title` a non-empty string,
 * `creator` at least one value. The part still projects, so the id stays verifiable.
 * Malformed is tested FIRST — a wrong-typed required term is unprojectable, not merely absent.
 */
type DublinCoreDefect = 'malformed' | 'missing-term' | null;

function dublinCoreDefect(dublinCore: Record<string, unknown>): DublinCoreDefect {
  const terms = dublinCore.terms;
  if (terms === undefined) return 'missing-term'; // projects as {}, but title/creator are absent
  if (!isPlainObject(terms)) return 'malformed';
  for (const term of PROJECTED_STRING_TERMS) {
    const v = terms[term];
    if (v !== undefined && typeof v !== 'string') return 'malformed';
  }
  for (const term of PROJECTED_ARRAY_TERMS) {
    const v = terms[term];
    if (v === undefined || typeof v === 'string') continue;
    if (!Array.isArray(v) || !v.every((e) => typeof e === 'string')) return 'malformed';
  }
  if (typeof terms.title !== 'string' || terms.title === '') return 'missing-term';
  const creator = terms.creator;
  const hasCreator =
    (typeof creator === 'string' && creator !== '') ||
    (Array.isArray(creator) && creator.some((c) => typeof c === 'string' && c !== ''));
  return hasCreator ? null : 'missing-term';
}

/** Whether `lineage` is malformed (State Machine §5.4.2). */
function lineageMalformed(lineage: unknown): boolean {
  if (lineage === undefined || lineage === null) return false;
  if (!isPlainObject(lineage)) return true;
  const { parent = null, ancestors = [], mergedFrom = [] } = lineage;
  return (parent !== null && !isValidContentHash(parent))
    || [ancestors, mergedFrom].some((ids) => !Array.isArray(ids) || !ids.every(isValidContentHash));
}

export type { VerdictFinding };
export interface DocumentVerdict extends LayerVerdict {
  /** The state of each signature, where the reader looked at the signatures. */
  signatures?: SignatureReport[];
}

/**
 * The reader's support envelope: the single major version it implements, the
 * highest minor version it fully understands, and the extension ids it supports, each
 * with the highest major version of it. A real reader parameterizes the version/extension degradation rows off
 * exactly this; the reference adapter derives it from its declared capabilities.
 */
export interface ReaderSupport {
  major: number;
  minor: number;
  extensions: ReadonlyMap<string, number>;
  /** The self-certifying DIDs that the reader's configuration pins (Security Extension §3.11). */
  trustedDids: ReadonlySet<string>;
  /** The certificates that the reader trusts for signatures (Security Extension §3.9), or undefined if it evaluates none. */
  trustedCertificates: readonly Certificate[] | undefined;
  /** The time of the verification, in milliseconds of Unix time. */
  time: number;
}

/** The major version a version string starts with, or null if it starts with none. */
function majorVersion(version: unknown): number | null {
  const major = typeof version === 'string' ? /^(\d+)(?:\.|$)/.exec(version) : null;
  return major === null ? null : Number(major[1]);
}

/** The array that holds the layout in a file of each reactive type (Presentation Layers §13.3). */
const LAYOUT_ARRAY = { paginated: 'pages', continuous: 'sections', responsive: 'breakpoints' };

/** Whether a layout file has the given type and the structure of that type (Presentation Layers §13.3). */
function isLayoutOfType(file: unknown, type: string): file is Record<string, unknown> {
  if (!isPlainObject(file)) return false;
  if (type === 'precise') return file.presentationType === type && Array.isArray(file.pages) && file.pages.length > 0;
  return file.type === type && Object.entries(LAYOUT_ARRAY).every(([owner, member]) => (owner === type ? Array.isArray(file[member]) : file[member] === undefined));
}

/**
 * The extensions this reader supports for a document: its own, less any the manifest declares at a
 * later major version or at none (extensions overview, "Reader behavior on version skew").
 */
function supportedExtensions(declared: unknown, support: ReaderSupport): ReadonlySet<string> {
  const out = new Set(support.extensions.keys());
  for (const ext of Array.isArray(declared) ? declared : []) {
    if (!isPlainObject(ext) || typeof ext.id !== 'string' || typeof ext.version !== 'string') continue;
    const major = majorVersion(ext.version);
    const highest = support.extensions.get(ext.id);
    if (major === null || (highest !== undefined && major > highest)) out.delete(ext.id);
  }
  return out;
}

/**
 * Compute the document-layer verdict for an archive whose container layer has
 * already been read. `archive.entries` is the central-directory entry set;
 * `bytes` is the raw archive so parts can be decompressed in memory on demand.
 * `support` is the reader's version/extension support envelope; `registered` is the
 * block/mark vocabulary of content.schema.json (content-classifier.ts), narrowed here to the
 * extensions the reader supports.
 *
 * Container-layer findings are NOT re-mapped here — the caller composes the two
 * verdicts (max over both), so a container REJECT blocks the document regardless of
 * the part-layer read. This function reports only the part-layer findings it detects.
 */
export function documentVerdict(bytes: Buffer, archive: ArchiveResult, support: ReaderSupport, registered: ContentVocabulary): DocumentVerdict {
  const codes: string[] = [];
  const add = (code: string): void => {
    codes.push(code);
  };

  // Every part is inflated at most once: the Dublin Core, out-of-hash and duplicate-key
  // sweeps otherwise walk overlapping path sets and would decompress the same entry
  // repeatedly.
  const loads = new Map<string, PartLoad>();
  const load = (path: string): PartLoad => {
    let part = loads.get(path);
    if (part === undefined) {
      part = loadPart(bytes, archive.entries, path);
      loads.set(path, part);
    }
    return part;
  };

  // --- Manifest: presence + strict-JSON parse (§5.4.2 / §5.4.3) --------------
  const m = load('manifest.json');
  if (m.status === 'absent') {
    add(CODE.MANIFEST_ABSENT);
    return resolveVerdict(codes); // no manifest => nothing further can be established
  }
  if (m.status === 'unobtainable') {
    // The manifest is PRESENT but compressed with a permitted method this reader has not
    // implemented. Nothing about the document can be established, yet it is not defective —
    // the container layer reports the entry integrity-indeterminate and §5.4.2 note 6
    // forbids reporting it missing. Blaming the document for the reader's capability
    // envelope is precisely what note 6 exists to prevent.
    return resolveVerdict(codes);
  }
  if (m.status === 'defect') {
    // A duplicate-key defect (=> PART-DUPLICATE-KEYS, state-invariant REJECT,
    // §5.4.3) is attributed to that class; a bare JSON syntax error is the
    // "manifest unparseable" row (§5.4.2).
    add(m.code ?? CODE.MANIFEST_UNPARSEABLE);
    return resolveVerdict(codes); // an unusable manifest blocks the load
  }
  if (!isPlainObject(m.value)) {
    // Valid JSON, but not a manifest object (an array or scalar) — unparseable AS A
    // MANIFEST (§5.4.2, the "manifest ... unparseable" row); projectManifest treats
    // the same input the same way.
    add(CODE.MANIFEST_UNPARSEABLE);
    return resolveVerdict(codes);
  }
  const manifest = m.value;

  // --- Required manifest fields (cdx / state / content) — §5.4.2 -------------
  // Reuse manifest-projection's core validator: an off-enum state or a malformed
  // required field is a REJECT in every state. Unlike projectManifest, this applies
  // to a pending-id draft too (there is no projection, but the field rules stand).
  let core;
  try {
    core = validateManifestCore(manifest);
  } catch (err) {
    add(err instanceof CanonicalizationError && err.code ? err.code : CODE.MANIFEST_UNPARSEABLE);
    return resolveVerdict(codes); // a malformed required field blocks the load
  }

  // --- Version support (§5.4.2) ----------------------------------------------
  // core.cdx is a validated "<major>.<minor>" string. An unsupported MAJOR is a
  // REJECT (the reader cannot assume it understands the format); an unsupported
  // MINOR is a WARNING (process known fields, ignore unknown additions).
  const [major, minor] = core.cdx.split('.').map((n) => parseInt(n, 10));
  if (major !== support.major) {
    add(CODE.VERSION_MAJOR_UNSUPPORTED);
    return resolveVerdict(codes, core.state); // an unknown major version blocks further interpretation
  }
  if (minor > support.minor) {
    add(CODE.VERSION_MINOR_UNSUPPORTED);
  }

  // --- The other required fields: `id`, `created`, `modified`, `phantoms.clusters` (§5.4.2) ---
  for (const field of ['id', 'created', 'modified']) {
    const value = manifest[field];
    if (value === undefined) add(CODE.MANIFEST_FIELD_MISSING);
    else if (field === 'id' && value !== 'pending' && !isValidContentHash(value)) add(CODE.MANIFEST_ID_MALFORMED);
    else if (typeof value !== 'string') add(CODE.MANIFEST_TIMESTAMP_MALFORMED);
  }
  if (isPlainObject(manifest.phantoms) && manifest.phantoms.clusters === undefined) add(CODE.MANIFEST_FIELD_MISSING);

  // --- An ID still pending after draft (§5.4.2; Document Hashing §7.2) -------
  if (manifest.id === 'pending' && core.state !== 'draft') add(CODE.DOCUMENT_ID_MISMATCH);

  // --- Unsafe manifest paths (§5.4.2) ----------------------------------------
  // The arms below skip an unsafe path, so that its target is not also called missing.
  const declaredPaths = manifestPaths(manifest);
  const unsafePaths = new Set(declaredPaths.filter((ref) => !isArchiveRelativePath(ref)));
  if (unsafePaths.size > 0) add(CODE.MANIFEST_PATH_TRAVERSAL);

  // --- Malformed references, declarations and lineage (§5.4.2) ----------------
  for (const code of [...malformedReferences(manifest), ...declarationDefects(manifest)]) add(code);
  if (lineageMalformed(manifest.lineage)) add(CODE.MANIFEST_LINEAGE_MALFORMED);

  // --- Extension support (§5.4.2) --------------------------------------------
  // An unsupported REQUIRED extension REJECTs; an unsupported OPTIONAL one is
  // IGNOREd. Classified FAIL-CLOSED: an entry counts as optional only when
  // `required` is explicitly `false`; a missing or non-boolean `required` is
  // treated as required, so a malformed entry cannot silently downgrade an
  // unsupported namespace from REJECT to IGNORE.
  const supported = supportedExtensions(manifest.extensions, support);
  const vocab = supportedVocabulary(registered, supported);
  const extensions = manifest.extensions;
  if (Array.isArray(extensions)) {
    for (const ext of extensions) {
      if (isPlainObject(ext) && typeof ext.id === 'string' && !supported.has(ext.id)) {
        add(ext.required === false ? CODE.EXTENSION_OPTIONAL_UNSUPPORTED : CODE.EXTENSION_REQUIRED_UNSUPPORTED);
      }
    }
  }

  // --- Extension data files' own versions (§5.4.2) ---------------------------
  const dataFiles = extensionDataFiles(manifest);
  const named = new Set([core.content.path, ...declaredPaths]);
  for (const { name } of archive.entries) {
    const directory = OUT_OF_HASH_DIRECTORIES.find((dir) => name.startsWith(dir));
    if (directory === undefined || !name.endsWith('.json') || named.has(name)) continue;
    // The `version` of a phantom asset index is not the extension's (phantoms.schema.json, `assetIndex`).
    if (name.startsWith('phantoms/assets/')) continue;
    dataFiles.push({ extension: `cdx.${directory.slice(0, -1)}`, path: name });
  }
  // No reference into a file set aside, and no anchor in it, is judged (DD-031).
  const setAside = new Set<string>();
  for (const { extension, path } of dataFiles) {
    const part = load(path);
    const version = part.status === 'ok' && isPlainObject(part.value) ? part.value.version : undefined;
    if (typeof version !== 'string') continue;
    // The anchors in a file under OUT_OF_HASH_DIRECTORIES are resolved even by a reader that
    // does not support the extension, by the rules of major version 0.
    const later = (majorVersion(version) ?? 0) > (support.extensions.get(extension) ?? 0);
    if (later) setAside.add(path);
    if (!supported.has(extension)) continue;
    const declared = (Array.isArray(extensions) ? extensions : [])
      .filter((ext) => isPlainObject(ext) && ext.id === extension && typeof ext.version === 'string')
      .map((ext) => ext.version);
    if (later || (declared.length > 0 && !declared.includes(version))) add(CODE.EXTENSION_DATA_VERSION_MISMATCH);
  }

  // --- Required metadata: the Dublin Core part and its terms (§5.4.2) --------
  // Loaded HERE rather than inside the document-ID recompute below, so one load serves
  // both the missing-metadata row and the id basis. Three ways the PART-level row fires:
  // the named part is absent, it is present but unparseable (or not an object), or it
  // omits a required term. A manifest that names no Dublin Core at all is NOT this row —
  // see the absent-field arm below.
  // (§5.4.2 note 5: an ENCRYPTED part mapped to a stored `.enc` entry satisfies presence
  // and MUST NOT fire a missing-part row. This reader does not map encrypted parts.)
  let dublinCore = '{}';
  let dcResolvable = true;
  // MISTYPED is not the same as absent. `metadata` is a required manifest field and
  // `metadata.dublinCore` a required member of it, so a present-but-wrong-typed one is
  // unambiguously §5.4.2's "Manifest ... missing or MISTYPING a required field" REJECT —
  // the arm below only ever applies to genuine absence. Without this, replacing
  // `"dublinCore": "…"` with an object reports the wrong code and quietly switches the id
  // recompute to an empty-metadata basis. Since the erratum the DISPOSITION is REJECT
  // either way, so do not read this guard as the thing carrying it.
  const metadata = manifest.metadata;
  const dcRef = isPlainObject(metadata) ? metadata.dublinCore : undefined;
  const referenceMistyped = (metadata !== undefined && !isPlainObject(metadata)) || (dcRef !== undefined && typeof dcRef !== 'string');
  if (referenceMistyped) {
    add(CODE.MANIFEST_REFERENCE_MALFORMED);
    // The DECLARATION is unusable, so the metadata basis is indeterminate — not empty.
    // Falling through to the absent arm would both misreport (the document does declare
    // metadata) and recompute the id over `{}`, manufacturing the spurious mismatch this
    // block avoids for a referenced-but-unloadable part.
    dcResolvable = false;
  } else if (typeof dcRef !== 'string') {
    // ABSENT REQUIRED FIELD, not a part-level metadata defect: `metadata` is required by
    // the manifest schema and `dublinCore` is required within it, so a manifest carrying
    // neither is malformed exactly as one missing `content` is — §5.4.2's "Manifest ...
    // missing ... a required field" REJECT. This arm covers both an absent `metadata` and
    // a present `metadata` with no `dublinCore`; the spec's metadata row is explicitly
    // PART-level and does not reach either.
    //
    // NO EARLY RETURN. Sibling REJECT arms above exit, but findings are push-only and the
    // disposition resolves once at the end, so a return here would buy nothing and would
    // silently switch off every later pass for this document — the block/mark classifier,
    // reference resolution, verifyAssetIndexes, the duplicate-key sweep and the file-hash
    // and document-ID recompute. `{}` remains the correct id basis (§4.3.1 projects absent metadata
    // as empty), so `dcResolvable` stays true and the recompute below still runs.
    add(CODE.MANIFEST_FIELD_MISSING);
  } else if (unsafePaths.has(dcRef)) {
    dcResolvable = false;
  } else {
    const dc = load(dcRef);
    // Before the shape checks: a projected term holding a deep value is also malformed.
    if (dc.status === 'ok' && nestingExceeded(dc.value)) add(CODE.PART_NESTING_EXCEEDED);
    if (dc.status === 'absent') {
      add(CODE.METADATA_PART_MISSING);
      dcResolvable = false; // the id was computed over the real terms; `{}` would be a different document
    } else if (dc.status === 'unobtainable') {
      // Present, intact, undecodable HERE. Not a missing-metadata defect (§5.4.2 note 6),
      // but the id basis is indeterminate, so the recompute is suspended exactly as it is
      // for a referenced-but-unloadable DC part.
      dcResolvable = false;
    } else if (dc.status === 'defect') {
      // A CODED defect is a part-agnostic state-invariant REJECT (duplicate keys),
      // reported once by the any-part sweep below; `code: null` is the uncoded parse or
      // decompression failure that this row's unparseable arm owns.
      if (dc.code === null) add(CODE.METADATA_PART_UNPARSEABLE);
      dcResolvable = false;
    } else if (!isPlainObject(dc.value)) {
      // Parseable but not a Dublin Core object: projectMetadata rejects it, so the id
      // basis is indeterminate too.
      add(CODE.METADATA_PART_UNPARSEABLE);
      dcResolvable = false;
    } else {
      const defect = dublinCoreDefect(dc.value);
      if (defect === 'malformed') {
        // Unprojectable: the metadata cannot enter the document ID, so the id basis is
        // indeterminate.
        add(CODE.METADATA_PART_UNPARSEABLE);
        dcResolvable = false;
      } else {
        dublinCore = dc.text;
        if (defect === 'missing-term') add(CODE.METADATA_TERM_MISSING);
        // B1b-3c-1a: §4.3.2's stored-byte TEXT invariants over the metadata half of the
        // hashed basis. Scoped to the PROJECTED terms alone — §4.3.1 keeps only these five,
        // so a non-NFC `terms.rights` never enters the document ID and must not reject the
        // document. This is the same scope `validateStoredByteInvariants` sees.
        const terms = isPlainObject(dc.value) && isPlainObject(dc.value.terms) ? dc.value.terms : {};
        for (const term of [...PROJECTED_STRING_TERMS, ...PROJECTED_ARRAY_TERMS]) {
          const violation = collectStoredTextViolations(terms[term]);
          if (violation !== null) {
            add(violation.code);
            break; // one violation is enough, as the content scan above does (both REJECT)
          }
        }
      }
    }
  }

  // --- Referenced parts OUTSIDE the hash and projection (§5.4.2) -------------
  // A manifest reference carrying a path but NO hash binds nothing: it is neither in the
  // document hash nor in the manifest projection, so a missing target degrades a layer
  // rather than impugning integrity — WARNING in every state. The hash-BOUND references
  // (a presentation layer, an asset index) are a different row and arrive in B1b-3b-2.
  const collaboration = isPlainObject(manifest.collaboration) ? manifest.collaboration : undefined;
  const phantoms = isPlainObject(manifest.phantoms) ? manifest.phantoms : undefined;
  const security = isPlainObject(manifest.security) ? manifest.security : undefined;
  // `metadata.custom` is an open map of path references (manifest schema: "Custom
  // metadata references"), so its values are path-only references like the named ones.
  const customMetadata = isPlainObject(metadata) && isPlainObject(metadata.custom) ? Object.values(metadata.custom) : [];
  const isSafePath = (ref: unknown): ref is string => typeof ref === 'string' && !unsafePaths.has(ref);
  const refsBesideSignatures = [
    manifest.provenance,
    isPlainObject(metadata) ? metadata.jsonld : undefined,
    ...customMetadata,
    collaboration?.comments,
    collaboration?.changes,
    phantoms?.clusters,
    security?.encryption,
  ].filter(isSafePath);
  const unboundRefs = [...refsBesideSignatures, security?.signatures].filter(isSafePath);
  for (const ref of unboundRefs) {
    if (!hasEntry(archive.entries, ref)) add(CODE.PART_MISSING_UNBOUND);
  }

  // --- The access-control file: presence, parsing and hash (§5.4.2; Security Extension §9.9) ---
  const accessControl = isPlainObject(security?.accessControl) ? security.accessControl : {};
  if (typeof accessControl.path === 'string' && !unsafePaths.has(accessControl.path)) {
    const part = load(accessControl.path);
    if (part.status === 'absent' || (part.status === 'defect' && part.code === null)) {
      add(CODE.PART_MISSING_BOUND);
    } else if (part.status === 'ok' && isValidContentHash(accessControl.hash)) {
      const actual = hashOrNull(algorithmOf(accessControl.hash), part.bytes);
      if (actual !== null && actual !== accessControl.hash) add(CODE.ACCESS_CONTROL_HASH_MISMATCH);
    }
  }

  // --- Asset categories: index load + the 05 §8.1 hash chain (§5.4.2) --------
  // Runs BEFORE the content part, for two reasons. The asset map decides whether two
  // adjacent text nodes MERGE (a `link` href resolves to its asset hash before the mark
  // sets are compared, §4.3.1 items 2-4), so the raw content walk below cannot report id
  // collisions honestly without it. And the map is what the dangling-asset-reference row
  // resolves against. Depends only on `manifest.assets`, so it is unconditional: a document
  // whose content part is missing still has verifiable asset hashes.
  const assetResult = verifyAssetIndexes(manifest, archive.entries, bytes, load);
  for (const f of assetResult.findings) add(f.code);
  const assetsResolvable = assetResult.unresolvable.size === 0 && assetResult.assetMap !== null;
  /** The map for the categories that DID load — enough to resolve their own references. */
  const assetMap = assetResult.assetMap ?? new Map<string, string>();
  /**
   * The map the raw CONTENT WALK may use, and only a COMPLETE one qualifies.
   *
   * A partial map is worse than no map for merge purposes. `mergeKeyOf` resolves an href it
   * can find to a real hash and falls back to a placeholder for one it cannot, so with one
   * category missing two adjacent text nodes whose links point into DIFFERENT categories key
   * differently and fail to merge — while the canonicalizer, holding every index, resolves
   * both to the same hash and merges them. The raw walk then reports a duplicate id the
   * canonicalizer does not: a FALSE CDX-E-ID-COLLISION, an INTEGRITY-ERROR on a document
   * `computeDocumentId` accepts, which is the single worst outcome this layer can produce.
   * Passing `undefined` instead restores the documented conservative fallback — every
   * packaged href keys alike, so the walk over-merges and can only MISS a collision.
   */
  const trustedAssetMap = assetsResolvable ? assetMap : undefined;

  // The recomputed document ID against the declared one, for the signatures below. Until it is
  // recomputed it is a mismatch, as for a document that a defect leaves without an ID (Security
  // Extension §3.7 step 1), or indeterminate where this reader cannot decompress a part that it needs.
  const contentStatus = load(core.content.path).status;
  const metadataUnobtainable = !dcResolvable && typeof dcRef === 'string' && load(dcRef).status === 'unobtainable';
  const hasNoId =
    !isValidContentHash(manifest.id) || contentStatus === 'absent' || contentStatus === 'defect' || (!dcResolvable && !metadataUnobtainable);
  let documentId: Check = !hasNoId && (contentStatus === 'unobtainable' || metadataUnobtainable) ? 'indeterminate' : 'mismatch';

  // --- Extension config-slot side files: presence + hash (§5.4.2) ------------
  // The projection's own walk (Security Extension §9.7), so this check and the signature
  // read the same set.
  //
  // §5.4.2's row for a MISSING or unparseable one is settled by erratum: the out-of-hash
  // row's examples formerly named these files while its "path-only" qualifier excluded a
  // `{path, hash}` declaration, and the examples were removed — the hash-bound row governs.
  const configScan = scanConfigFileReferences(manifest);
  if (hasHashConflict(manifest, configScan.byPath)) add(CODE.MANIFEST_REFERENCE_HASH_CONFLICT);
  for (const { kind } of configScan.defects) add(kind === 'unbound' ? CODE.CONFIG_REFERENCE_UNBOUND : CODE.MANIFEST_PATH_TRAVERSAL);
  /** Loaded config side files by path, for the namespaces the semantic marks resolve against. */
  const configValues = new Map<string, unknown>();
  for (const [path, hashes] of configScan.byPath) {
    const part = load(path);
    if (part.status === 'absent') {
      add(CODE.CONFIG_PART_MISSING);
      continue;
    }
    if (part.status === 'unobtainable') {
      // Present but not decodable by this reader: §5.4.2 note 6 forbids the missing-part
      // row here. The namespace it carries stays indeterminate (`configValues` is left
      // unset), which suspends the citation/glossary rows rather than reporting them.
      continue;
    }
    if (part.status === 'defect') {
      // A coded defect (duplicate keys) is the any-part sweep's state-invariant REJECT; an
      // uncoded parse failure leaves the file unusable, which for a hash-bound side file is
      // the same practical outcome as its absence.
      if (part.code === null) add(CODE.CONFIG_PART_MISSING);
      continue;
    }
    configValues.set(path, part.value);
    // The declared hash pins the exact stored bytes (§5.1), so hash the bytes, never the
    // re-encoded text. An algorithm this runtime cannot compute leaves the file
    // integrity-INDETERMINATE, which is neither a mismatch nor clean. Under conflicting
    // declarations the bytes are wrong only when none of them matches.
    try {
      if (hashes.every((hash) => hashBytes(algorithmOf(hash), part.bytes) !== hash)) add(CODE.CONFIG_FILE_HASH_MISMATCH);
    } catch (err) {
      if (!(err instanceof CanonicalizationError)) throw err;
    }
  }

  // The bibliography and glossary namespaces a `citation` / `glossary` mark resolves
  // against. `null` is INDETERMINATE, not empty: the document declares a side file that
  // is not usable, so its ids are unknown and no mark can honestly be called
  // dangling. A document declaring no side file at all gets an empty set instead — there
  // the marks genuinely resolve to nothing.
  const semanticSlot = isPlainObject(manifest.semantic) ? manifest.semantic : undefined;
  const sideFileState = (slot: unknown): { declared: boolean; value: unknown } => {
    const path = isPlainObject(slot) ? slot.path : undefined;
    if (typeof path !== 'string') return { declared: false, value: undefined };
    if (setAside.has(path)) return { declared: true, value: undefined };
    // `configValues` holds only the refs the PROJECTION binds — exactly `{path, hash}`,
    // nothing more, nothing less (manifest-projection.ts `isFileReference`). A declaration
    // written path-only, or carrying a third member, is therefore absent from it while still
    // naming a file that is present and perfectly loadable. Reading only `configValues` would
    // leave such a document with an indeterminate namespace and silently switch the ENTIRE
    // citation or glossary row off — the wrong response to a declaration that binds less than
    // it should. So fall back to loading by path. (semantic.schema.json requires both members,
    // so this shape is non-conformant; the Semantic Extension README nonetheless contemplates
    // a path-only declaration, and its hash-binding defect is a separate matter from whether
    // the namespace can be established.)
    const cached = configValues.get(path);
    if (cached !== undefined) return { declared: true, value: cached };
    const part = load(path);
    return { declared: true, value: part.status === 'ok' ? part.value : undefined };
  };
  const bibliographyFile = sideFileState(semanticSlot?.bibliography);
  const glossaryFile = sideFileState(semanticSlot?.glossary);

  // --- Required content part: presence + strict-JSON parse -------------------
  // The content part is required in every state (§5.4.2 "Missing the required
  // content part" => REJECT). Its path was validated safe by validateManifestCore.
  //
  // The content's identifier namespace, once known, is what an out-of-hash annotation
  // layer's anchors resolve against (below). Null while it cannot be established.
  let contentIds: ReadonlySet<string> | null = null;
  // What each content id NAMES (an anchor mark, a text-bearing block and its length, or
  // neither), for the anchor-position rules of 03a section 7.3. Collected with the id
  // namespace and shared with the out-of-hash annotation pass, so both arms judge a
  // position against exactly the same view of the content.
  let anchorTargets: ReadonlyMap<string, AnchorTarget> = new Map();
  if (!hasEntry(archive.entries, core.content.path)) {
    add(CODE.CONTENT_PART_MISSING);
  } else {
    const c = load(core.content.path);
    if (c.status === 'defect') {
      // A coded state-invariant reject (duplicate keys), or — for an uncoded parse /
      // decompression / resource-limit failure — the required content part cannot
      // yield a JSON value, so the document's content and identity cannot be
      // established: REJECT in every state (§5.4.1; §4.3.2 requires canonical JSON).
      // Symmetric with the manifest path above.
      add(c.code ?? CODE.CONTENT_PART_UNPARSEABLE);
    } else if (c.status === 'ok') {
      // State-invariant (§5.4.3), so it applies whatever the document's id.
      if (firstNonRepresentableNumber(c.value, true) !== null) add(CODE.PART_NUMBER_NON_REPRESENTABLE);
      // B1b-3c-1a: the OTHER stored-byte invariant of §4.3.2 — NFC and well-formed Unicode
      // — on the same terms and for the same reason as the number scan above. A
      // pre-canonicalization scan, NOT a check hung off the document-ID recompute:
      // `validateStoredByteInvariants` runs after `canon`, which throws
      // on a dangling asset reference, so relying on it would let a WARNING suppress this
      // state-invariant REJECT.
      const textViolation = collectStoredTextViolations(c.value);
      if (textViolation !== null) add(textViolation.code);
      // Scanned here too, since an unloadable asset index suspends the canonicalization below.
      if (nestingExceeded(c.value)) add(CODE.PART_NESTING_EXCEEDED);
      // B1b-3c-1a: the content ROOT ENVELOPE (03 §2.2), REJECT in every state. Runs BEFORE
      // the type walk and independently of it: a non-array `blocks` is precisely what
      // silences that walk, so an envelope check gated on the walk having run would report
      // nothing on the defect that matters most.
      for (const f of checkContentRoot(c.value)) add(f.code);
      // B1b-2: classify every block/mark type in the parsed content tree. An unknown
      // bare type REJECTs, an unknown namespaced type is IGNOREd, a malformed known
      // block/mark WARNs (§5.4.2, §5/§5.1). resolveVerdict maps each code's disposition.
      for (const f of classifyContent(c.value, vocab)) add(f.code);

      // --- B1b-3b-1: reference resolution over the content tree ------------------
      // Runs BEFORE the id recompute below so a duplicate id surfaces as its own
      // finding: canonicalization stops at the first defect it meets, so an earlier one
      // would hide it.
      // resolveContentReferences walks RAW stored content, applying the canonicalizer's
      // own erasures so it cannot report a collision computeDocumentId would accept.
      try {
        // The asset map is passed so the walk merges adjacent text nodes exactly as canon
        // does; without it every packaged-asset href keys alike and the walk over-merges,
        // hiding a real id collision (see CollectOptions.assetMap).
        const resolved = resolveContentReferences(c.value, vocab, trustedAssetMap);
        for (const f of resolved.findings) add(f.code);
        contentIds = resolved.ids;
        anchorTargets = resolved.targets;

        // --- B1b-3b-2: dangling asset references (§5.4.2) --------------------
        // Only where the map is trustworthy. With an unresolvable category the map is
        // partial, and reporting against it would turn one missing index into a dangling
        // finding for every reference into that category. `resolveAssetReferences` also
        // suppresses per-category, so this outer guard covers only the whole-map failure.
        if (assetResult.assetMap !== null) {
          for (const f of resolveAssetReferences(c.value, assetMap, assetResult.unresolvable)) add(f.code);
        }

        // --- extension cross-references: citation / glossary / footnote / legal (§5.4.2) ---
        // Semantic Extension §4.4 / §8.3 make each namespace a PRECEDENCE, not a union: the
        // external side file when the manifest declares one, the in-document
        // `semantic:bibliography` entries / `semantic:term` blocks otherwise. `declared` is
        // therefore passed through, never inferred from whether a value happened to load.
        if (supported.has('cdx.semantic')) {
          const namespaces: SemanticNamespaces = {
            bibliography: bibliographyFile.declared && bibliographyFile.value === undefined
              ? null
              : collectBibliographyIds(c.value, bibliographyFile.value, bibliographyFile.declared, trustedAssetMap),
            glossary: glossaryFile.declared && glossaryFile.value === undefined
              ? null
              : collectGlossaryIds(c.value, glossaryFile.value, glossaryFile.declared, trustedAssetMap),
            // No precedence and no `null` arm: §4.5.2 gives footnotes no side file, so the
            // namespace is purely in-document and always establishable.
            footnotes: collectFootnoteTargets(c.value, vocab, trustedAssetMap),
          };
          for (const f of resolveSemanticReferences(c.value, namespaces, vocab, trustedAssetMap)) add(f.code);
        }
        for (const f of resolveLegalCitations(c.value, vocab, trustedAssetMap)) add(f.code);
      } catch (err) {
        // Content nested deeper than the canonicalizer accepts: references and the id
        // namespace are both indeterminate. The nesting scan above has reported it.
        if (!(err instanceof CanonicalizationError)) throw err;
      }

      // --- B1b-3a: file-hash + document-ID recompute ("declared vs computed") ----
      // Both run only on a present-AND-parseable content part: c.bytes are the exact
      // stored bytes (§5.1), and computeDocumentId re-parses `content`, so a parseable
      // part means it can only throw a typed CanonicalizationError (never a bare
      // SyntaxError). An unparseable/dup-key content is already the dominant REJECT.

      // File-hash mismatch (§5.4.2 row "File `hash` … mismatch"; §5.1/§6.3): the file
      // hash pins the EXACT stored bytes, so hash c.bytes directly, not the re-encoded
      // text. content.hash was validated well-formed by validateManifestCore, so
      // algorithmOf won't throw — but hashBytes → nodeHashName throws for an algorithm
      // this runtime cannot compute (blake3), which is integrity-INDETERMINATE, not a
      // mismatch and not clean; no 3a fixture exercises it (capability-scoped away in
      // the adapter), so the reader simply cannot verify and emits nothing.
      try {
        if (hashBytes(algorithmOf(core.content.hash), c.bytes) !== core.content.hash) {
          add(CODE.FILE_HASH_MISMATCH);
        }
      } catch (err) {
        if (!(err instanceof CanonicalizationError)) throw err;
      }

      // Document-ID mismatch (§5.4.2 same row; §4.4/§6.3), not state-gated: a draft carrying
      // a real, stale id is still a WARNING. Metadata enters the id (§4.3.1), so while it cannot
      // be loaded, comparing against a substitute basis would manufacture a mismatch. An asset
      // enters the id only where the content refers to it, and a reference into a category that
      // is not given here stops the canonicalization.
      let canonical: string | null = null;
      if (dcResolvable) {
        const loaded = JSON.stringify({ assets: Object.fromEntries(Object.keys(assetResult.indexTexts).map((category) => [category, {}])) });
        // Canonicalized whether or not there is a declared id to compare: content that cannot
        // be canonicalized has no document ID in any state. Only the first failure surfaces
        // here; a defect that has its own scan does not depend on this.
        try {
          canonical = jcsOf(canonicalContent({ manifest: loaded, content: c.text, dublinCore, assetIndexes: assetResult.indexTexts }));
        } catch (err) {
          if (!(err instanceof CanonicalizationError)) throw err;
          if (assetsResolvable || err.code !== RESOLVER_CODE.ASSET_REFERENCE_DANGLING) {
            add(err.code ?? CODE.DOCUMENT_ID_UNCOMPUTABLE);
          } else if (!hasNoId) {
            documentId = 'indeterminate';
          }
        }
        if (canonical !== null && isValidContentHash(manifest.id)) {
          try {
            const recomputed = hashBytes(algorithmOf(manifest.id), Buffer.from(canonical, 'utf8'));
            documentId = recomputed === manifest.id ? 'match' : 'mismatch';
            if (documentId === 'mismatch') add(CODE.DOCUMENT_ID_MISMATCH);
          } catch (err) {
            // An id algorithm this runtime cannot compute is a limit of the reader, not a
            // defect of the document.
            if (!(err instanceof CanonicalizationError)) throw err;
            documentId = 'indeterminate';
          }
        }
      }
      if (canonical === null) {
        const defect = contentIdDefect(c.value, trustedAssetMap);
        const unobtainable = new Set([...assetResult.unresolvable].filter((category) => load(derivedIndexPath(category)).status === 'unobtainable'));
        if (defect !== undefined) add(defect);
        if (defect !== undefined || resolveAssetReferences(c.value, assetMap, unobtainable).length > 0) documentId = 'mismatch';
      }
    }
  }

  // --- Declared presentation layers (§5.4.2) ---------------------------------
  // A `manifest.presentation[]` entry is a `{type, path, hash}` reference the projection
  // binds (Security Extension §9.7), so its absence is the hash-BOUND missing-part row and
  // its hash mismatch is the file-hash row. Runs unconditionally — a document with no
  // readable content part still declares presentation layers whose bytes are verifiable.
  //
  // The DANGLING-reference row inside such a layer is different in kind: 04 §13.4 puts
  // presentation outside the document-hash boundary, so a stale `blockId` degrades rendering
  // and never impugns integrity, in ANY state. It needs the content's identifier namespace,
  // so it is gated on that having been established — the same gate the annotation-anchor
  // pass below uses.
  const declaredPresentation = new Set<string>();
  const presentation = manifest.presentation;
  if (Array.isArray(presentation)) {
    for (const entry of presentation) {
      if (!isPlainObject(entry) || typeof entry.path !== 'string') continue;
      declaredPresentation.add(entry.path);
      if (unsafePaths.has(entry.path)) continue;
      const part = load(entry.path);
      if (part.status === 'absent') {
        add(CODE.PART_MISSING_BOUND);
        continue;
      }
      if (part.status === 'unobtainable') {
        // Present and intact; this reader lacks the decoder for a method §3.2 permits.
        // §5.4.2 note 6 forbids the missing-part row here — reporting a hash-bound part
        // missing because of the READER's capability envelope would, on a frozen document,
        // become an INTEGRITY-ERROR accusing an intact archive of tampering. The container
        // layer reports the entry integrity-indeterminate, which is the honest statement.
        continue;
      }
      if (part.status === 'defect') {
        // A coded defect is the any-part sweep's state-invariant REJECT; an uncoded parse
        // failure leaves a hash-bound part unusable, the same practical outcome as absence.
        if (part.code === null) add(CODE.PART_MISSING_BOUND);
        continue;
      }
      if (isValidContentHash(entry.hash)) {
        try {
          if (hashBytes(algorithmOf(entry.hash), part.bytes) !== entry.hash) add(CODE.PRESENTATION_HASH_MISMATCH);
        } catch (err) {
          if (!(err instanceof CanonicalizationError)) throw err;
        }
      }
      if (typeof entry.type === 'string' && PRESENTATION_TYPES.has(entry.type)) {
        if (!isLayoutOfType(part.value, entry.type)) add(CODE.PRESENTATION_TYPE_MISMATCH);
        else if (entry.type === 'precise' && isLocked(manifest.state) && (!isValidContentHash(part.value.contentHash) || part.value.contentHash !== manifest.id)) {
          add(CODE.PRESENTATION_STALE);
        }
      }
      if (contentIds !== null) {
        for (const f of resolvePresentationReferences(part.value, contentIds, entry.path)) add(f.code);
      }
    }
  }

  // An UNDECLARED presentation or precise-layout file (04 §12): it carries no bound hash, so
  // no manifest-covering signature attests it, and §5.4.2's preamble expressly refuses to
  // treat it as a benign out-of-hash layer — "an injected layout is an attempt to alter
  // signed content". The normative requirement it backs is that a renderer MUST NOT present
  // such a file as the document's appearance.
  //
  // Membership is decided by the file's own DISCRIMINATOR, not merely by its location. A
  // location-only sweep would collide with §5.4.2's "Unrecognized file or directory in the
  // archive → IGNORE" row and report a WARNING for any unrelated byte someone parked under
  // `presentation/`. What 04 §12 actually warns about is a file a renderer could MISTAKE for
  // authoritative appearance, and 04 §13.3 names exactly what makes it one: a precise layout
  // carries `presentationType`, a reactive presentation carries a `type` of
  // `paginated`, `continuous`, or `responsive`. Anything else under the directory
  // stays IGNORE, except a `.json` file that the manifest does not name and that cannot be
  // parsed (07 §5.4.2).
  const namedByManifest = new Set<string>([core.content.path, ...declaredPaths, ...unboundRefs, ...configScan.byPath.keys()]);
  for (const entry of archive.entries) {
    if (!entry.name.startsWith(PRESENTATION_DIRECTORY) || entry.name.endsWith('/')) continue;
    if (declaredPresentation.has(entry.name)) continue;
    const part = load(entry.name);
    if (part.status === 'defect' && part.code === null && entry.name.endsWith('.json') && !namedByManifest.has(entry.name)) add(CODE.PRESENTATION_UNDECLARED);
    // A repeated key does not hide the discriminator from a renderer.
    const value = part.status === 'defect' && part.code === CODE.PART_DUPLICATE_KEYS && part.bytes !== undefined
      ? JSON.parse(part.bytes.toString('utf8')) as unknown
      : part.status === 'ok' ? part.value : undefined;
    if (!isPlainObject(value)) continue;
    const { presentationType, type } = value;
    if ([presentationType, type].some((name) => typeof name === 'string' && PRESENTATION_TYPES.has(name))) add(CODE.PRESENTATION_UNDECLARED);
  }

  // --- Out-of-hash extension data parts (§5.4.2) -----------------------------
  // Two rows over the same part set. Both are WARNING in EVERY state: these bytes are in
  // no signature scope and in no hash, so their failure cannot signal tampering
  // (extensions overview, Integrity Status; §5.4.3's out-of-hash-layer rule).
  //   - present but UNPARSEABLE => the missing-or-unparseable out-of-hash data row. Runs
  //     unconditionally: it does not depend on the content part.
  //   - anchors that point INTO content => the dangling out-of-hash anchor row. Needs the
  //     content's identifier namespace, so it runs only where that could be established.
  //     Usually that means the content part is absent or unparseable and the document
  //     already REJECTs. It can also mean content nested past the depth bound,
  //     which is rejected above.
  // A part MISSING at a manifest-declared path is the unbound-reference row above, not
  // here — `load` reports it absent and this sweep skips it.
  const outOfHashPaths = new Set<string>();
  for (const entry of archive.entries) {
    if (!entry.name.endsWith('.json')) continue;
    if (OUT_OF_HASH_FILES.includes(entry.name) || OUT_OF_HASH_DIRECTORIES.some((dir) => entry.name.startsWith(dir))) {
      outOfHashPaths.add(entry.name);
    }
  }
  // Every path-only manifest reference too, wherever it points — the same set whose
  // ABSENCE is the row above. Covering absence but not corruption would report the
  // milder defect and stay silent on the worse one, and it would miss a part placed
  // outside its conventional directory. (The projection-BOUND side files — a semantic
  // bibliography or glossary, academic numbering — are a different row and arrive in
  // B1b-3b-2 with the rest of the hash-bound part handling.)
  // A reader without the security extension does not judge the signatures file as such (§5.4.2 note 1).
  if (!supported.has('cdx.security') && typeof security?.signatures === 'string') outOfHashPaths.delete(security.signatures);
  for (const ref of supported.has('cdx.security') ? unboundRefs : refsBesideSignatures) outOfHashPaths.add(ref);
  // The manifest and content parts have their own rows; sweeping them here would
  // double-report one defect under two codes.
  outOfHashPaths.delete('manifest.json');
  outOfHashPaths.delete(core.content.path);

  // ANCHOR resolution is scoped more tightly than the unparseable check. The unparseable
  // row applies to any out-of-hash data part, but only an ANNOTATION layer anchors into
  // content, and reference-resolver.ts resolves solely the positions those schemas
  // declare. Running it over every path-only reference would read an unrelated part — a
  // provenance record that happened to carry a `changes` array, say — as an annotation
  // layer, which is exactly the location discipline the resolver argues for.
  const annotationPaths = new Set<string>(OUT_OF_HASH_FILES);
  for (const path of outOfHashPaths) {
    if (OUT_OF_HASH_DIRECTORIES.some((dir) => path.startsWith(dir))) annotationPaths.add(path);
  }
  for (const ref of [collaboration?.comments, collaboration?.changes, phantoms?.clusters]) {
    if (typeof ref === 'string') annotationPaths.add(ref);
  }
  for (const path of [...outOfHashPaths].sort()) {
    const p = load(path);
    if (p.status === 'defect') {
      // As above: a coded defect (a duplicate key) is the state-invariant REJECT the
      // sweep below reports; `code: null` is the uncoded parse failure this row owns.
      if (p.code === null) add(CODE.EXTENSION_DATA_PART_UNPARSEABLE);
    } else if (p.status === 'ok' && contentIds !== null && annotationPaths.has(path) && !setAside.has(path)) {
      for (const f of resolveAnnotationAnchors(p.value, contentIds, path, anchorTargets)) add(f.code);
    }
  }

  // --- Duplicate keys in ANY part (§5.4.3, state-invariant) ------------------
  // "Any part containing an object with duplicate keys MUST be rejected before
  // hashing or verification, in every state" — a split-view substitution vector,
  // and §5.4.3 explicitly overrides the per-state table. The manifest and content
  // parts are checked above; sweep every OTHER JSON part (Dublin Core, and any
  // presentation / asset-index / extension part) for the same defect. A legitimate
  // document has no duplicate key anywhere, so this never false-rejects. (The
  // non-representable-NUMBER rule is NOT swept: only the content part is free-form
  // hashed content — Dublin Core projects string terms only, §4.6 — so a number
  // outside the content part is not a hashed number.)
  // Swept by extension OR by manifest declaration: a JSON part is not obliged to be
  // named `.json` (relativePath permits any name). The arms above delegate their CODED
  // defects to this sweep, so a part it skipped would lose a state-invariant REJECT entirely.
  for (const entry of archive.entries) {
    if (!entry.name.endsWith('.json') && !namedByManifest.has(entry.name)) continue;
    if (entry.name === 'manifest.json' || entry.name === core.content.path) continue;
    const p = load(entry.name);
    if (p.status === 'defect' && p.code === CODE.PART_DUPLICATE_KEYS) add(p.code);
  }

  // --- Signatures (Security Extension §3.7, State Machine §5.4.2) -------------
  const signaturesPath = typeof security?.signatures === 'string' && !unsafePaths.has(security.signatures) ? security.signatures : undefined;
  if (!supported.has('cdx.security')) {
    const stored = typeof security?.signatures === 'string' && hasEntry(archive.entries, security.signatures);
    if (isLocked(core.state) && !stored) add(SIGNATURE_CODE.NONE_VALID); // §5.4.2 note 1
    return resolveVerdict(codes, core.state);
  }
  const signaturesPart = signaturesPath !== undefined && !setAside.has(signaturesPath) ? load(signaturesPath) : undefined;
  // Each file is hashed once per algorithm: any number of signatures can name it (Container Format §5.3).
  const digestsOf = remember((path) => {
    const part = load(path);
    const stored = part.status === 'ok' || part.status === 'defect' ? part.bytes : undefined;
    return remember((algorithm) => (stored === undefined ? undefined : hashOrNull(algorithm, stored)));
  });
  const checkFile = (path: string, hash: string): Check => {
    if (load(path).status === 'unobtainable') return 'indeterminate';
    const digest = digestsOf(path)(algorithmOf(hash));
    if (digest === null) return 'indeterminate';
    return digest === hash ? 'match' : 'mismatch';
  };
  const signed = signatureVerdict({
    manifest,
    manifestText: m.text,
    file: signaturesPart?.status === 'ok' ? signaturesPart.value : undefined,
    fileUnobtained: signaturesPart?.status === 'unobtainable',
    documentId,
    checkFile,
    trustedDids: support.trustedDids,
    trustedCertificates: support.trustedCertificates,
    time: support.time,
  });
  for (const code of signed.codes) add(code);
  return { ...resolveVerdict(codes, core.state), signatures: signed.signatures };
}
