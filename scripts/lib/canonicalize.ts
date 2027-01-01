/**
 * Reference canonicalizer for CDX document IDs.
 *
 * Implements the normative canonical-form construction and serialization of
 * spec/core/06-document-hashing.md §4 (with the metadata projection of
 * 08-metadata.md §6 and the asset-path resolution of 05-asset-embedding.md §3).
 * It is a *shared library* (like ./part-schema.ts): the example/KAT checks and
 * any tooling that needs a document ID resolve it through this one module, so
 * they cannot drift from each other.
 *
 * The document ID is an explicit *transform* of the stored parts — the stored
 * files are never modified, and the ID is distinct from the file-level
 * `content.hash` (which pins exact bytes). See §2.1 / §4.1.
 *
 * Design notes (why raw text in, not parsed objects):
 *  - Duplicate object keys MUST be rejected before hashing (§4.3.2 item 3), but
 *    `JSON.parse` is last-wins and a reviver cannot observe duplicates. So this
 *    module parses the raw text itself (see `parseStrictJson`). Callers pass the
 *    raw JSON text of each part.
 *  - RFC 8785 (JCS) serialization — especially number production — is delegated
 *    to the `canonicalize` package; it is never hand-rolled here.
 */

import canonicalize from 'canonicalize';
import * as crypto from 'crypto';

/**
 * Thrown for any input that cannot be canonicalized per §4.3.
 *
 * The optional `code` is a stable, language-independent defect identifier from
 * the conformance vocabulary (`conformance/errors.json`). It exists so a
 * known-answer vector can assert *which defect* was detected without asserting
 * on an English message — the message stays free to change, the code does not.
 *
 * Codes are **diagnostics, not normativity**: the specification mandates
 * dispositions (State Machine §5.4), never error identifiers, and a conforming
 * implementation is free to use its own internal errors. Codes are assigned at
 * the throw sites a conformance vector exercises; sites without a vector carry
 * no code yet, and `code` is therefore optional by design.
 */
export class CanonicalizationError extends Error {
  readonly code?: string;
  constructor(message: string, code?: string) {
    super(message);
    this.name = 'CanonicalizationError';
    this.code = code;
  }
}

/**
 * Maximum nesting depth of canonical content. Canonicalization walks the content
 * tree with native recursion (canon, id-relabel, reference-rewrite, byte-invariant
 * validation, JCS serialization), so an unbounded depth is a stack-overflow DoS on
 * document open/sign/verify. This bound is checked iteratively up front, before any
 * recursive walk runs, so a deep input is rejected with a typed CanonicalizationError
 * — never an untyped RangeError a verifier catching only the typed error would miss.
 * Real documents nest a few tens deep at most; this leaves ample headroom while
 * staying well below the native stack limit. This bounds the recursion-overflow
 * (depth) axis; total node count and single-string size are bounded upstream by the
 * container size limits (Container Format §5.2/§5.3 resource bounds).
 */
export const MAX_CANONICALIZATION_DEPTH = 256;

// ---------------------------------------------------------------------------
// Hash algorithm handling (§3)
// ---------------------------------------------------------------------------

/** Hex-digest length per algorithm (§3.2; mirrors anchor.schema contentHash). */
const HEX_DIGEST_LENGTH: Readonly<Record<string, number>> = {
  sha256: 64,
  sha384: 96,
  sha512: 128,
  'sha3-256': 64,
  'sha3-512': 128,
  blake3: 64,
};

/** The CDX-permitted hash algorithms (§3.2). The single allowlist tooling picks
 *  a file-hash algorithm from; a name outside this set is not a valid CDX digest
 *  algorithm even when the host runtime's crypto library would accept it (md5, …). */
export const KNOWN_ALGORITHMS = Object.keys(HEX_DIGEST_LENGTH);

/**
 * Extract the algorithm from an `algorithm:hexdigest` value (e.g. the manifest
 * `id`). Throws on `"pending"`, a missing prefix, or an unknown algorithm — the
 * algorithm is always derived from the value's own prefix, never hardcoded
 * (§3.3).
 */
export function algorithmOf(value: string): string {
  if (typeof value !== 'string') {
    throw new CanonicalizationError(`expected an "algorithm:hexdigest" string, got ${typeof value}`);
  }
  const idx = value.indexOf(':');
  if (idx <= 0) {
    throw new CanonicalizationError(`value "${value}" has no "algorithm:" prefix (a pending or unset id has no algorithm)`);
  }
  const algorithm = value.slice(0, idx);
  if (!KNOWN_ALGORITHMS.includes(algorithm)) {
    throw new CanonicalizationError(`unknown hash algorithm "${algorithm}" in "${value}"`);
  }
  return algorithm;
}

/** True iff `h` is a well-formed `algorithm:hexdigest` of the right length. */
export function isValidContentHash(h: unknown): h is string {
  if (typeof h !== 'string') return false;
  const idx = h.indexOf(':');
  if (idx <= 0) return false;
  const algorithm = h.slice(0, idx);
  const digest = h.slice(idx + 1);
  // Object.hasOwn, not a bare index: a hash prefix of '__proto__'/'constructor' must
  // not resolve to an inherited value (the unguarded-lookup class hardened elsewhere).
  const expected = Object.hasOwn(HEX_DIGEST_LENGTH, algorithm) ? HEX_DIGEST_LENGTH[algorithm] : undefined;
  return expected !== undefined && digest.length === expected && /^[0-9a-f]+$/.test(digest);
}

/**
 * Compute `algorithm:hexdigest` over raw bytes, resolving the algorithm through
 * the same `nodeHashName` allowlist `computeDocumentId` uses — so an algorithm the
 * runtime cannot compute (`blake3`, or one absent from this runtime's `crypto`)
 * throws a typed `CanonicalizationError` rather than silently producing a wrong
 * digest. The single place a file-level hash is computed: the document mapper's
 * file-hash verification (State Machine §5.4.2 "File `hash` … mismatch"; §5.1) and
 * the document-ID hashing therefore cannot drift on algorithm handling.
 */
export function hashBytes(algorithm: string, data: Buffer): string {
  const hashName = nodeHashName(algorithm);
  return `${algorithm}:${crypto.createHash(hashName).update(data).digest('hex')}`;
}

/** Resolve an algorithm to its Node `crypto` hash name, or throw if unusable. */
function nodeHashName(algorithm: string): string {
  if (!KNOWN_ALGORITHMS.includes(algorithm)) {
    throw new CanonicalizationError(`unknown hash algorithm "${algorithm}"`);
  }
  if (algorithm === 'blake3') {
    // Optional algorithm (§3.2) with no Node `crypto` implementation.
    throw new CanonicalizationError('hash algorithm "blake3" is not available in this implementation');
  }
  if (!crypto.getHashes().includes(algorithm)) {
    throw new CanonicalizationError(`hash algorithm "${algorithm}" is not available in this runtime`);
  }
  return algorithm;
}

// ---------------------------------------------------------------------------
// Strict JSON parsing — rejects duplicate object keys (§4.3.2 item 3)
// ---------------------------------------------------------------------------

/**
 * The text of `bytes`. Throws where they are not UTF-8: replacing the invalid octets would give
 * different files the same text, and so the same document ID (§4.3.2 item 4). A byte order mark
 * is kept, so that text with one is not JSON.
 */
export function strictUtf8(bytes: Uint8Array): string {
  return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
}

/**
 * Parse JSON with the standard value semantics of `JSON.parse`, but reject any
 * object containing duplicate keys (anywhere in the tree). `JSON.parse` is used
 * for the values (numbers, strings, structure); a separate structural scan of
 * the raw text detects duplicates that `JSON.parse` would otherwise silently
 * collapse last-wins.
 */
export function parseStrictJson(text: string): unknown {
  let value: unknown;
  try {
    value = JSON.parse(text); // syntax validation + canonical value semantics
  } catch (err) {
    // JSON.parse can throw an untyped RangeError when an input exhausts a parser
    // resource limit (an over-long string, or — on a runtime with a recursive parser
    // — deep nesting); convert it to the module's typed error so a verifier catching
    // only CanonicalizationError does not crash (Container Format §5.3 resource bounds).
    if (err instanceof RangeError) {
      throw new CanonicalizationError('input exceeds a parser resource limit');
    }
    throw err;
  }
  detectDuplicateKeys(text); // structural duplicate-key scan over the (now valid) text
  return value;
}

/** Index just past the closing quote of the JSON string starting at `start`. */
function stringEnd(text: string, start: number): number {
  let i = start + 1;
  while (i < text.length) {
    const c = text[i];
    if (c === '\\') {
      i += 2; // skip the escaped character
      continue;
    }
    if (c === '"') return i + 1;
    i++;
  }
  throw new CanonicalizationError('unterminated string while scanning for duplicate keys');
}

interface ScanFrame {
  kind: 'object' | 'array';
  keys?: Set<string>;
  expectingKey?: boolean;
}

const STRUCTURAL_OR_WS = new Set([' ', '\t', '\n', '\r', ',', '{', '}', '[', ']', ':', '"']);

function detectDuplicateKeys(text: string): void {
  const stack: ScanFrame[] = [];
  const top = (): ScanFrame | undefined => (stack.length ? stack[stack.length - 1] : undefined);
  let i = 0;
  const n = text.length;
  while (i < n) {
    const c = text[i];
    if (c === ' ' || c === '\t' || c === '\n' || c === '\r') {
      i++;
      continue;
    }
    if (c === '{') {
      stack.push({ kind: 'object', keys: new Set(), expectingKey: true });
      i++;
      continue;
    }
    if (c === '[') {
      stack.push({ kind: 'array' });
      i++;
      continue;
    }
    if (c === '}' || c === ']') {
      stack.pop();
      i++;
      continue;
    }
    if (c === ',') {
      const t = top();
      if (t && t.kind === 'object') t.expectingKey = true;
      i++;
      continue;
    }
    if (c === ':') {
      const t = top();
      if (t && t.kind === 'object') t.expectingKey = false;
      i++;
      continue;
    }
    if (c === '"') {
      const end = stringEnd(text, i);
      const raw = text.slice(i, end);
      i = end;
      const t = top();
      if (t && t.kind === 'object' && t.expectingKey) {
        const key = JSON.parse(raw) as string; // decode escapes so "a" === "a"
        if (t.keys!.has(key)) {
          throw new CanonicalizationError(`duplicate object key ${JSON.stringify(key)}`, 'CDX-E-PART-DUPLICATE-KEYS');
        }
        t.keys!.add(key);
      }
      continue;
    }
    // number / true / false / null — skip the whole token
    while (i < n && !STRUCTURAL_OR_WS.has(text[i])) i++;
  }
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

export interface DocumentParts {
  /** Raw JSON text of `manifest.json`. */
  manifest: string;
  /** Raw JSON text of the content part (`manifest.content.path`). */
  content: string;
  /** Raw JSON text of the Dublin Core part (`manifest.metadata.dublinCore`). */
  dublinCore: string;
  /**
   * Raw JSON text of each asset index, keyed by the *category* it registers —
   * i.e. the key under `manifest.assets`. A category present in `manifest.assets`
   * but absent here is an error.
   */
  assetIndexes?: Record<string, string>;
}

export interface CanonicalizeOptions {
  /**
   * Validate the canonical structure for the stored-byte invariants (NFC,
   * well-formed Unicode, safe-integer bounds) and throw on violation. Default
   * true. Validation never *normalizes* — it only rejects (§4.3.2).
   */
  validate?: boolean;
}

/**
 * Reject content nested deeper than `maxDepth` with a typed CanonicalizationError.
 * Traverses iteratively with an explicit stack, so the check itself never recurses
 * and cannot overflow while measuring depth. `depth` counts nested containers
 * (objects/arrays); scalars are leaves. A structure exactly `maxDepth` containers
 * deep is accepted; one level deeper is rejected.
 */
export function assertBoundedDepth(root: unknown, maxDepth: number): void {
  const stack: Array<{ node: unknown; depth: number }> = [{ node: root, depth: 1 }];
  while (stack.length > 0) {
    const { node, depth } = stack.pop()!;
    if (node === null || typeof node !== 'object') continue;
    if (depth > maxDepth) {
      throw new CanonicalizationError(`content nesting exceeds the maximum depth of ${maxDepth}`, 'CDX-E-PART-NESTING-EXCEEDED');
    }
    const children = Array.isArray(node) ? node : Object.values(node as Record<string, unknown>);
    for (const child of children) stack.push({ node: child, depth: depth + 1 });
  }
}

/** True iff `value` nests past the bound canonicalization accepts. */
export function nestingExceeded(value: unknown): boolean {
  try {
    assertBoundedDepth(value, MAX_CANONICALIZATION_DEPTH);
    return false;
  } catch (err) {
    if (err instanceof CanonicalizationError) return true;
    throw err;
  }
}

/**
 * Build the two-slot canonical content `{ content, metadata }` (§4.2) from the
 * raw document parts. Always returns both slots; `metadata` may be `{}`.
 */
export function canonicalContent(parts: DocumentParts, options: CanonicalizeOptions = {}): unknown {
  const validate = options.validate !== false;

  const manifest = parseStrictJson(parts.manifest);
  const content = parseStrictJson(parts.content);
  const dublinCore = parseStrictJson(parts.dublinCore);

  // Bound nesting depth *before* any recursive walk (canon, id-relabel,
  // reference-rewrite, byte-invariant validation, JCS) so a deep input is rejected
  // with a typed error instead of overflowing the native stack (Container Format
  // §5.3 resource bounds). Both deep-walked inputs are guarded: `content`, and
  // `dublinCore` — projectMetadata copies its term arrays by reference, so a deeply
  // nested Dublin Core term reaches validateStoredByteInvariants and jcsOf verbatim.
  // (manifest and asset indexes only yield scalar path/hash strings, never deep.)
  assertBoundedDepth(content, MAX_CANONICALIZATION_DEPTH);
  assertBoundedDepth(dublinCore, MAX_CANONICALIZATION_DEPTH);

  const assetMap = buildAssetMap(manifest, parts.assetIndexes);
  const metadata = projectMetadata(dublinCore);
  const canonicalizedContent = canon(content, { resolveAsset: (ref, external) => resolveAssetRef(ref, assetMap, external) });

  // Validate stored-byte invariants (NFC, well-formed Unicode, safe integers) on
  // the transformed content *before* alpha-renaming, so the original id bytes are
  // checked before §4.3.1's relabeling replaces them with canonical names.
  if (validate) {
    // Separately: under the envelope's `content` key an array root would read as block content.
    validateStoredByteInvariants(canonicalizedContent);
    validateStoredByteInvariants(metadata);
  }

  // Canonicalize identifiers: relabel block/anchor ids to position-based names
  // and rewrite the Content Anchor URI references to them (§4.3.1 item 5).
  return { content: alphaRenameIds(canonicalizedContent), metadata };
}

/**
 * The code of a defect that leaves the content without a document ID (§4.3.1), if the content alone
 * shows one. It needs neither the metadata nor every asset index, so it can tell where
 * `canonicalContent` cannot run. An asset reference that does not resolve is not judged.
 */
export function contentIdDefect(content: unknown, assetMap?: ReadonlyMap<string, string>): string | undefined {
  try {
    assertBoundedDepth(content, MAX_CANONICALIZATION_DEPTH);
    alphaRenameIds(canon(content, { resolveAsset: comparisonPass(assetMap).resolveAsset }));
    return undefined;
  } catch (err) {
    if (err instanceof CanonicalizationError) return err.code;
    throw err;
  }
}

/**
 * Compute the document ID as `algorithm:hexdigest` (§4.4). `algorithm` is
 * derived by the caller from the value's own prefix — e.g.
 * `computeDocumentId(parts, algorithmOf(manifest.id))`.
 */
export function computeDocumentId(parts: DocumentParts, algorithm: string, options?: CanonicalizeOptions): string {
  const hashName = nodeHashName(algorithm); // fail fast on an unusable algorithm
  const canonical = canonicalContent(parts, options);
  const serialized = jcsOf(canonical);
  const digest = crypto.createHash(hashName).update(serialized, 'utf8').digest('hex');
  return `${algorithm}:${digest}`;
}

// ---------------------------------------------------------------------------
// Metadata projection (§4.3.1 "Metadata projection"; 08 §6)
// ---------------------------------------------------------------------------

/** Term names projected as strings, and as arrays, respectively. */
const STRING_TERMS = ['title', 'description'] as const;
const ARRAY_TERMS = ['creator', 'subject', 'language'] as const;

function projectMetadata(dublinCore: unknown): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  if (!isPlainObject(dublinCore)) {
    throw new CanonicalizationError('Dublin Core part must be a JSON object');
  }
  const terms = dublinCore.terms;
  if (terms === undefined) return out; // absent terms → no projected metadata
  // A malformed term (a non-object `terms`, or a term of the wrong type) is rejected,
  // not silently dropped: dropping would let a malformed value and an absent one
  // project to the same bytes and thus the same document ID (a malleability seam).
  if (!isPlainObject(terms)) {
    throw new CanonicalizationError('Dublin Core `terms` must be an object');
  }

  for (const term of STRING_TERMS) {
    const v = terms[term];
    if (v === undefined) continue;
    if (typeof v !== 'string') {
      throw new CanonicalizationError(`Dublin Core term "${term}" must be a string`);
    }
    if (v !== '') out[term] = v; // omit ""
  }
  for (const term of ARRAY_TERMS) {
    const v = terms[term];
    if (v === undefined) continue; // absent → omit; a present null is malformed (rejected below)
    if (typeof v === 'string') {
      if (v === '') continue; // wholly empty
      out[term] = [v]; // coerce scalar to a one-element array
    } else if (Array.isArray(v)) {
      if (!v.every((e) => typeof e === 'string')) {
        throw new CanonicalizationError(`Dublin Core term "${term}" array must contain only strings`);
      }
      // Drop empty ("") elements; a term left with no elements is omitted, like a
      // wholly-empty array (§4.3.1: non-empty array elements are preserved verbatim).
      const nonEmpty = v.filter((e) => e !== '');
      if (nonEmpty.length === 0) continue; // wholly empty (before or after dropping)
      out[term] = nonEmpty; // non-empty elements, in authored order
    } else {
      throw new CanonicalizationError(`Dublin Core term "${term}" must be a string or array of strings`);
    }
    // any other shape is left out (schema constrains these to string|string[])
  }
  return out;
}

// ---------------------------------------------------------------------------
// Asset resolution (§4.3.1 "Resolve asset references"; 05 §3)
// ---------------------------------------------------------------------------

/**
 * Map each registered asset's archive path to its content hash. The archive
 * path is the category directory — `assets/` + the key under `manifest.assets`
 * — joined with the asset's index `path` (§4.3.1 item 2). Per-category index
 * model (05 §3.1): `manifest.assets[<category>].index` points at that
 * category's index file, supplied here as `parts.assetIndexes[<category>]`.
 *
 * Exported as the SINGLE definition of which archive path carries which asset hash — the
 * discipline `collectDefinedIds` holds for the identifier namespace. A consumer that
 * re-derived this mapping would resolve references against a set the document ID was never
 * computed over. Note it registers from the INDEX's entries, never from the archive's
 * bytes: an asset listed in the index but absent from the archive still RESOLVES (to its
 * declared hash), because §4.3.1 item 2 binds the declared hash into the ID rather than the
 * bytes — such an asset is a missing hash-bound part (07 §5.4.2), not a dangling reference.
 */
export function buildAssetMap(manifest: unknown, assetIndexes?: Record<string, string>): Map<string, string> {
  const map = new Map<string, string>();
  const assets = isPlainObject(manifest) ? manifest.assets : undefined;
  if (!isPlainObject(assets)) return map; // no registered assets

  for (const category of Object.keys(assets)) {
    if (!isValidPathSegment(category)) {
      throw new CanonicalizationError(`manifest.assets category "${category}" is not a valid path segment`);
    }
    const raw = assetIndexes !== undefined && Object.hasOwn(assetIndexes, category) ? assetIndexes[category] : undefined;
    if (raw === undefined) {
      throw new CanonicalizationError(`no asset index supplied for category "${category}" declared in manifest.assets`);
    }
    const index = parseStrictJson(raw);
    const entries = isPlainObject(index) ? index.assets : undefined;
    if (!Array.isArray(entries)) continue;

    for (const entry of entries) {
      if (!isPlainObject(entry)) continue;
      const p = entry.path;
      const h = entry.hash;
      // Register any entry carrying both its own path and hash — including an
      // `aliasOf` entry that does so. Entries without a path or hash (e.g. a
      // pure alias) cannot be referenced by path, so they are skipped.
      if (typeof p !== 'string' || typeof h !== 'string') continue;
      if (!isValidContentHash(h)) {
        throw new CanonicalizationError(`asset "${String(entry.id ?? p)}" in category "${category}" has a malformed hash "${h}"`);
      }
      const archivePath = normalizePath(`assets/${category}/${p}`);
      const existing = map.get(archivePath);
      if (existing !== undefined && existing !== h) {
        // Two entries resolve to one archive path with different hashes — the
        // reference would resolve ambiguously (order-dependent), so reject.
        throw new CanonicalizationError(`asset archive path "${archivePath}" is registered with conflicting hashes`);
      }
      map.set(archivePath, h);
    }
  }
  return map;
}

/**
 * Resolve one content asset reference to its content hash, or return it
 * verbatim when it is not a packaged-asset path (§4.3.1 item 2). `external` is
 * the carve-out flag carried (out of schema, per 05 §9.2) on image/svg/
 * signature nodes; link marks have no such flag and pass `false`.
 */
function resolveAssetRef(ref: string, assetMap: Map<string, string>, external: boolean): string {
  if (external) return ref; // explicitly external
  if (ref.startsWith('#')) return ref; // internal Content Anchor reference
  if (/^[A-Za-z][A-Za-z0-9+.-]*:/.test(ref)) return ref; // carries a URL scheme

  const normalized = normalizePath(ref);
  const hit = assetMap.get(normalized);
  if (hit !== undefined) return hit;

  if (ref.startsWith('assets/') || normalized.startsWith('assets/')) {
    const detail = assetMap.size === 0 ? ' (no assets are registered in the manifest)' : '';
    throw new CanonicalizationError(`asset reference "${ref}" resolves to no registered asset${detail}`, 'CDX-E-ASSET-REFERENCE-DANGLING');
  }
  return ref; // not a packaged-asset path
}

// ---------------------------------------------------------------------------
// Block-content positions (§4.3.1 item 4, §4.3.2 item 2)
// ---------------------------------------------------------------------------

/**
 * The property names whose declared array items are block or text content.
 *
 * WHY THIS EXISTS. §4.3.1 item 4 merges "adjacent sibling text nodes", and §4.3.2 item 2
 * binds "each maximal run of adjacent text nodes within a BLOCK-CONTENT ARRAY" — the arrays
 * enumerated in item 4, reached by field name rather than by owner type. Both rules are
 * therefore properties of WHERE a node sits, not of what it looks like. Implemented on element
 * SHAPE instead — "is this object `{type:"text", value:string}`?" — they reach any array whose
 * members happen to resemble text nodes, and canonicalization then REJECTS conformant
 * documents: two authored `attributes.semantic` values, each individually in NFC, are merged
 * and the merged string fails the per-string check.
 *
 * DERIVED, NOT INVENTED. `scripts/check-block-content-positions.ts` derives the set from the
 * published schemas and fails on any disagreement. Transcribed
 * rather than read at runtime because this module is a specification's reference canonicalizer
 * and stays a pure function of its inputs — no filesystem, no schema loader (which imports
 * FROM here, so reading one would also be a cycle).
 *
 * KEYS, NOT (type, key) PAIRS. Several content arrays hang off sub-objects that carry no
 * `type` at all — an `academic:exercise` part, a `solution`, a phantom's content — so a map
 * keyed on the parent's type cannot reach them. The looser key match costs nothing: the
 * `children` arrays it additionally admits (`list`, `table`, `tableRow`, `figure`,
 * `definitionList`, `definitionItem`) are schema-forbidden from holding a text node at all, so
 * neither rule can fire there on conformant content.
 */
export const BLOCK_CONTENT_KEYS: ReadonlySet<string> = new Set([
  'blocks',    // the root content array, and a phantom's content
  'caption',   // figure, subfigure — a rich caption array, not the string form
  'children',  // every text-bearing and container block, core and extension
  'content',   // a `presentation:footnote` mark's body
  'hints',     // academic exercise and exercise part
  'preamble',  // academic exercise set
]);

/**
 * `attributes` is a hard barrier regardless of the key beneath it. Content Blocks §3.1 makes
 * it a CLOSED set of authored values — `dir`, `lang`, `writingMode`, `style`, `semantic` —
 * so an object there shaped like a text node is data that merely
 * resembles inline content. The barrier is needed because `attributes.semantic` is a JSON-LD
 * annotation with `additionalProperties: true`, so an author may legitimately put a member
 * named `children` inside it; without the barrier the key match alone would readmit exactly
 * the false REJECT this scoping exists to remove.
 */
export const CONTENT_BARRIER_KEY = 'attributes';

/** True iff an array at this position holds block content (see BLOCK_CONTENT_KEYS). */
function isBlockContentPosition(key: string | null | undefined, at: MarkPosition, blocked: boolean): boolean {
  return at === null && !blocked && isBlockContentKey(key ?? null);
}

/** The field-name half of that test. */
function isBlockContentKey(key: string | null): boolean {
  return key !== null && BLOCK_CONTENT_KEYS.has(key);
}

// ---------------------------------------------------------------------------
// Content transform (§4.3.1 "Content transforms")
// ---------------------------------------------------------------------------

/** Maps a content asset reference to what the canonical form carries in its place. */
type AssetResolver = (ref: string, external: boolean) => string;

/** What one run of the content transform carries down the tree. */
interface TransformPass {
  resolveAsset: AssetResolver;
  /** Set where nodes are only compared. A `marks` that is not an array then stays as authored. */
  comparing?: boolean;
  /**
   * Marks already transformed, by identity. A raw walk compares marks at every nesting
   * level, and without this each comparison transforms the whole subtree again.
   */
  seenMarks?: WeakMap<object, unknown>;
}

/**
 * §4.3.1 items 1 to 4. `attributes` is not entered: none of them applies beneath it
 * (docs/design-decisions.md DD-024). Those values are shared with the input, not copied.
 */
function canon(value: unknown, pass: TransformPass, key: string | null = null): unknown {
  if (Array.isArray(value)) {
    const mapped = value.map((v) => canon(v, pass, key));
    // §4.3.1 item 4, scoped to block content. `key` is the property this array was reached
    // by. See BLOCK_CONTENT_KEYS for why the rule is a property of position, not of element
    // shape.
    return isBlockContentKey(key) ? mergeAdjacentText(mapped) : mapped;
  }
  if (!isPlainObject(value)) {
    return value;
  }

  const obj: Record<string, unknown> = { ...value };
  const type = obj.type;

  if (typeof type === 'string') {
    // Strip transient collaboration sync state from any block or text node (§4.1a).
    delete obj.crdt;

    switch (type) {
      case 'measurement':
        delete obj.display; // derived human-readable rendering (§4.3.1 item 1)
        break;
      case 'codeBlock':
        delete obj.tokens; // regenerable syntax highlighting (§4.3.1 item 1)
        break;
      case 'image':
      case 'svg':
        if (typeof obj.src === 'string') {
          obj.src = pass.resolveAsset(obj.src, obj.external === true);
        }
        break;
      case 'signature':
        if (typeof obj.image === 'string') {
          obj.image = pass.resolveAsset(obj.image, obj.external === true);
        }
        break;
      case 'text':
        if (obj.marks !== undefined) {
          if (!Array.isArray(obj.marks)) {
            if (pass.comparing) break;
            throw new CanonicalizationError('the `marks` of a text node is not an array, so the content has no document ID', 'CDX-E-DOCUMENT-ID-UNCOMPUTABLE');
          }
          const marks = normalizeMarks(obj.marks, pass);
          if (marks.length === 0) delete obj.marks; // omit empty (absent ≡ [])
          else obj.marks = marks;
        }
        break;
    }
  }

  // A text node's `marks` are already final.
  for (const key of Object.keys(obj)) {
    if (type === 'text' && key === 'marks') continue;
    if (key === CONTENT_BARRIER_KEY) continue;
    obj[key] = canon(obj[key], pass, key);
  }
  return obj;
}

/**
 * Normalize a text node's `marks` (§4.3.1 item 3): canonicalize each mark, then sort by
 * JCS serialization and deduplicate. In that order, because both compare the mark's bytes.
 */
function normalizeMarks(marks: unknown[], pass: TransformPass): unknown[] {
  return sortDedupMarks(marks.map((m) => canonMark(m, pass)));
}

/**
 * Canonicalize one mark of a text node: resolve a `link` href, and transform each
 * block-content array the mark carries (§4.3.1 item 4). Every other field of a mark is left
 * as authored, a `crdt` on the mark itself included.
 */
function canonMark(mark: unknown, pass: TransformPass): unknown {
  if (!isPlainObject(mark)) return mark;
  const known = pass.seenMarks?.get(mark);
  if (known !== undefined) return known;
  const out = { ...mark };
  if (out.type === 'link' && typeof out.href === 'string') out.href = pass.resolveAsset(out.href, false);
  for (const key of Object.keys(out)) {
    if (isMarkContent(out, key)) out[key] = canon(out[key], pass, key);
  }
  pass.seenMarks?.set(mark, out);
  return out;
}

/** True iff `mark[key]` is a block-content array, which `canonMark` transforms. */
function isMarkContent(mark: Record<string, unknown>, key: string): boolean {
  return isBlockContentKey(key) && Array.isArray(mark[key]);
}

/**
 * Where a walk stands relative to a TEXT node's `marks`, so that a raw walk re-enters
 * canon's transforms exactly where `canonMark` does. `array` is the marks array, `mark` one
 * of its elements, `inert` anything beneath a mark that canon leaves as authored; `null` is
 * everywhere else, a mark's block content included.
 */
type MarkPosition = 'array' | 'mark' | 'inert' | null;

function elementMarkPosition(at: MarkPosition): MarkPosition {
  return at === null ? null : at === 'array' ? 'mark' : 'inert';
}

function memberMarkPosition(node: Record<string, unknown>, key: string, at: MarkPosition): MarkPosition {
  if (at === null) return key === 'marks' && node.type === 'text' ? 'array' : null;
  return at === 'mark' && isMarkContent(node, key) ? null : 'inert';
}

/**
 * Sort marks by JCS serialization (UTF-16 code-unit order) and remove marks with
 * identical serializations (§4.3.1 item 3). Shared by the marks pipeline and by
 * the post-alpha-rename re-sort (item 5).
 */
function sortDedupMarks(marks: unknown[]): unknown[] {
  const keyed = marks.map((m) => ({ mark: m, jcs: jcsOf(m) }));
  keyed.sort((a, b) => (a.jcs < b.jcs ? -1 : a.jcs > b.jcs ? 1 : 0));

  const out: unknown[] = [];
  let lastJcs: string | undefined;
  for (const { mark, jcs } of keyed) {
    if (jcs === lastJcs) continue; // dedup identical serializations
    out.push(mark);
    lastJcs = jcs;
  }
  return out;
}

/**
 * Merge adjacent sibling text nodes with identical canonical mark-sets (§4.3.1
 * item 4). Only a "plain" text node — keys ⊆ {type, value, marks} after the
 * step-1 stripping — is merge-eligible; one carrying an `id`, `attributes`, or
 * any other field is preserved unchanged and acts as a boundary. A non-text
 * node also breaks the run.
 */
function mergeAdjacentText(arr: unknown[]): unknown[] {
  const out: unknown[] = [];
  for (const node of arr) {
    const prev = out.length ? out[out.length - 1] : undefined;
    if (isMergeableTextNode(node) && isMergeableTextNode(prev) && marksEqual(prev, node)) {
      prev.value = (prev.value ?? '') + (node.value ?? '');
    } else {
      out.push(node);
    }
  }
  return out;
}

interface PlainTextNode {
  type: 'text';
  value?: string;
  marks?: unknown[];
  [k: string]: unknown;
}

function isMergeableTextNode(n: unknown): n is PlainTextNode {
  if (!isPlainObject(n) || n.type !== 'text' || typeof n.value !== 'string') return false;
  for (const key of Object.keys(n)) {
    if (key !== 'type' && key !== 'value' && key !== 'marks') return false;
  }
  return true;
}

/** Both are already normalized when present, and absent marks ≡ []. */
function marksEqual({ marks: a = [] }: PlainTextNode, { marks: b = [] }: PlainTextNode): boolean {
  return jcsOf(a) === jcsOf(b);
}

// ---------------------------------------------------------------------------
// Alpha-renaming of block/anchor ids (§4.3.1 item 5 "Canonicalize identifiers")
// ---------------------------------------------------------------------------

export interface CollectedIds {
  /** Every in-namespace id, UNIQUE and in first-occurrence traversal order. A
   *  repeat occurrence lands in `duplicates`, never here — so the index of an id
   *  in this array is its canonical relabel position. */
  ids: string[];
  /** Each id defined more than once, in the order the repeats were reached;
   *  `duplicates[0]` is therefore the first collision the traversal met. */
  duplicates: string[];
  /**
   * The subset of `ids` carried by a block whose `type` is in
   * `PRESERVED_ID_BLOCK_TYPES` — left as authored rather than relabeled
   * (§4.3.1 item 5).
   *
   * These remain MEMBERS of `ids`: they occupy the shared uniqueness namespace and
   * a Content Anchor URI resolves against them exactly as it did before. Only the
   * relabeling skips them. A consumer resolving references or reporting collisions
   * wants `ids`; only `alphaRenameIds` wants this.
   */
  preserved: Set<string>;
  /**
   * The subset of `preserved` held back by TYPE (`PRESERVED_ID_BLOCK_TYPES`) rather than by
   * position. Only these carry item 5's canonical-name prohibition: an id under `attributes` is
   * third-party vocabulary data the author does not choose — `b1`, `b2` is the CrossRef/JATS
   * reference convention — and rejecting it would fail the documents this scoping protects,
   * while the identical data in an `entries` array is accepted.
   */
  preservedByType: Set<string>;
  /**
   * Whatever `CollectOptions.classify` returned for each id, keyed by id. Empty when no
   * classifier was supplied.
   *
   * Collected on the SAME walk and under the SAME first-occurrence rule as `ids`, so its
   * key set equals `ids` BY CONSTRUCTION. That is the point: a separate walk to classify
   * ids can silently disagree about which ids exist — and did, until a review caught a
   * second walk here that omitted `rawInput` and so admitted ids from inside `crdt`,
   * letting a decoy shadow a real block. One walk removes the failure mode rather than
   * disciplining it, and no future option can separate the two views.
   *
   * The classifier is INJECTED rather than implemented here because what an id names is
   * an Anchors-and-References concept (§2.2/§3), not a hashing one; this module has no
   * business knowing about text-bearing blocks. Same discipline structural-constraints.ts
   * states for `walkBlocks`, whose block vocabulary is a parameter for the same reason.
   */
  classified: Map<string, unknown>;
}

/** Options for `collectDefinedIds`. */
export interface CollectOptions {
  /**
   * Optional per-id classifier, invoked on the node that DEFINES each id, at the moment
   * the id enters `ids`. Its return value lands in `CollectedIds.classified` under that id.
   *
   * Injected rather than implemented here so this module needs no vocabulary of its own:
   * the only current classifier answers an Anchors-and-References question, which is not a
   * hashing concern. `alphaRenameIds` passes no options, so it pays nothing for this.
   */
  classify?: (node: Record<string, unknown>, ctx: WalkContext) => unknown;
  /**
   * Set when walking RAW stored content rather than the output of `canon`. A consumer
   * that resolves references against raw content must reproduce every `canon` transform
   * that changes which ids exist, or it will disagree with `computeDocumentId` — in
   * either direction: reporting a collision on a document the canonicalizer accepts, or
   * missing a reference the canonicalizer resolves. These transforms qualify:
   *   - ADJACENT TEXT MERGING (§4.3.1 item 4): consecutive merge-eligible text nodes
   *     with equal canonical mark sets collapse into one, so the absorbed node's marks
   *     — and any `anchor` id they carry — cease to exist;
   *   - MARK DEDUP (§4.3.1 item 3): marks with an identical canonical serialization
   *     collapse WITHIN one text node's `marks` array, unless it is beneath `attributes`;
   *   - DERIVED-FIELD DELETION (§4.3.1 item 1; §4.1a): `crdt` on any typed node,
   *     `measurement` `display`, `codeBlock` `tokens`, so an id inside an opaque `crdt`
   *     payload is not in the namespace. It does not apply to a mark's own fields:
   *     a derived field carried on a text node's mark SURVIVES and its ids ARE relabelled.
   *     Nor does it apply beneath `attributes`.
   * All three reach a mark's block-content arrays, as `canonMark` does.
   * The remaining `canon` transforms — asset-reference resolution on `link` hrefs and on
   * `image`/`svg`/`signature` sources — cannot affect the namespace directly: none of those
   * nodes defines an id, and `resolveAssetRef` returns a `#`-prefixed value verbatim. They
   * do affect it INDIRECTLY, through the merge and the mark dedup above, which is what
   * `assetMap` supplies.
   * Left off (the default) this is a pure traversal, so `alphaRenameIds` is unaffected.
   */
  rawInput?: boolean;
  /**
   * The document's resolved asset map (`buildAssetMap`), used ONLY under `rawInput` and
   * ONLY to compare marks.
   *
   * `normalizeMarks` resolves asset references to HASHES before marks are compared, so
   * whether two marks dedup, or two adjacent text nodes merge, depends on the asset index:
   * references naming different paths that carry the SAME bytes compare equal, while
   * references naming different bytes do not. Supplying the map makes the raw walk agree
   * with the canonicalizer in both directions.
   *
   * Supply only a COMPLETE map where a duplicate id is reported: two unregistered paths are
   * taken as different assets, which is false of a path whose index did not load.
   *
   * Omitted, every packaged-asset href keys as one placeholder — the conservative fallback
   * for a caller that cannot resolve assets (a missing or malformed index). That OVER-merges:
   * it risks missing a real id collision, rather than manufacturing a false one, which would
   * be an INTEGRITY-ERROR on a document `computeDocumentId` accepts.
   */
  assetMap?: ReadonlyMap<string, string>;
  /**
   * Whether the `type` of a block, or of a mark when `inMarks`, is a namespaced one the reader
   * does not recognize. Asked only where a block or mark can sit. Sets
   * `WalkContext.unrecognized`; it changes neither what is visited nor which ids exist.
   */
  isUnrecognized?: (node: Record<string, unknown>, inMarks: boolean) => boolean;
}

/**
 * Collect the shared identifier namespace of §4.3.1 item 5 — the exhaustive set
 * `definedId` defines — by a value-independent traversal (arrays in index order;
 * object keys in sorted order; a node's own id before its descendants), so
 * alpha-equivalent inputs yield identical results regardless of the original labels.
 *
 * The single definition of namespace membership, shared by `alphaRenameIds` (which
 * relabels the NON-PRESERVED members of `ids` to `b0`, `b1`, … in order — the index is
 * the position in that subsequence, not in `ids` — and rejects any duplicate) and by the
 * conformance reference resolver (which resolves Content Anchors against `ids` and reports a
 * duplicate as an id collision, Anchors & References §7.2). Collecting rather than
 * throwing lets the resolver report every collision; `alphaRenameIds` still rejects
 * the first, unchanged.
 */
export function collectDefinedIds(content: unknown, options: CollectOptions = {}): CollectedIds {
  const seen = new Set<string>();
  const ids: string[] = [];
  const duplicates: string[] = [];
  const preserved = new Set<string>();
  const preservedByType = new Set<string>();
  const classified = new Map<string, unknown>();

  walkContentNodes(
    content,
    (node, ctx) => {
      const id = definedId(node, ctx.inMarks, ctx.inArray, ctx.parentKey, ctx.blocked);
      if (id === undefined) return;
      if (seen.has(id)) duplicates.push(id);
      else {
        seen.add(id);
        ids.push(id);
        // Recorded on the FIRST occurrence only, alongside `ids` — a repeat is a
        // duplicate and throws before any of this is consumed.
        const byType = !ctx.blocked && !ctx.inMarks && typeof node.type === 'string' && PRESERVED_ID_BLOCK_TYPES.has(node.type);
        if (ctx.blocked || byType) preserved.add(id);
        if (byType) preservedByType.add(id);
        // Classified on the SAME first-occurrence branch as `ids`, so the two cannot
        // disagree about which ids exist or about which node defines one.
        if (options.classify !== undefined) classified.set(id, options.classify(node, ctx));
      }
    },
    options,
  );

  return { ids, duplicates, preserved, preservedByType, classified };
}

/** Where a visited node sits, which is what decides namespace membership (`definedId`). */
export interface WalkContext {
  /** The node was reached through a `marks` array. */
  inMarks: boolean;
  /** The node is an array item. */
  inArray: boolean;
  /** The field name the node was reached through. */
  parentKey: string | undefined;
  /**
   * The node is a TEXT node's mark, or beneath one outside its block-content arrays:
   * material `canon` carries as authored. False again inside those arrays. A consumer
   * mirroring a transform `canon` applies during recursion (asset-reference resolution on
   * an `image`/`svg`/`signature` source, derived-field deletion) must not apply it here, or
   * it models a rewrite the canonicalizer never performs.
   */
  inTextMarks: boolean;
  /**
   * The node sits at or below `attributes` (CONTENT_BARRIER_KEY) — a closed set of authored
   * values (Content Blocks §3.1) whose members are data. An id there is content, not a label:
   * it stays in the uniqueness namespace but is never relabeled, exactly as a
   * PRESERVED_ID_BLOCK_TYPES id is. Removing it from the namespace instead relabels it via
   * `rewriteIds`, which maps it onto a generated name. `canon` changes nothing here.
   */
  blocked: boolean;
  /**
   * The node is, or sits within, a block or mark of a namespaced type the reader does not
   * recognize (`CollectOptions.isUnrecognized`). State Machine §5.4.3 says what a reader leaves
   * unreported there; `canon` treats it like any other content.
   */
  unrecognized: boolean;
}

/**
 * Visit every object node of a content tree in the canonical, value-independent order of
 * §4.3.1 item 5 — arrays in index order, object keys sorted, a node before its descendants
 * — calling `visit` with the positional context `definedId` keys off.
 *
 * The single traversal shared by `collectDefinedIds` and the conformance reference
 * resolver, so the id namespace and the references resolved against it can never be
 * gathered by two subtly different walks. See `CollectOptions.rawInput` for the two
 * erasures a raw-content walk must apply.
 */
export function walkContentNodes(
  content: unknown,
  visit: (node: Record<string, unknown>, ctx: WalkContext) => void,
  options: CollectOptions = {},
): void {
  const raw = options.rawInput === true;
  const comparison = comparisonPass(options.assetMap);

  const walk = (value: unknown, inMarks: boolean, inArray: boolean, parentKey: string | undefined, at: MarkPosition, blocked: boolean, within: boolean): void => {
    if (Array.isArray(value)) {
      // Scoped exactly as `canon`'s merge is: this walk reproduces canon's view of the tree,
      // so a position where canon no longer merges must not drop a node here. Getting it wrong
      // inverts a verdict rather than losing one — the walks disagree about which ids exist,
      // and a document canon rejects for a duplicate id loads clean.
      const mergesHere = isBlockContentPosition(parentKey, at, blocked);
      const items = raw && mergesHere ? dropAbsorbedTextNodes(value, comparison) : value;
      for (const el of items) walk(el, inMarks, true, parentKey, elementMarkPosition(at), blocked, within); // items inherit the array's field name
      return;
    }
    if (!isPlainObject(value)) return;
    const typed = !blocked && (inMarks || isBlockPosition(parentKey, inArray, at));
    const unrecognized = within || (typed && options.isUnrecognized?.(value, inMarks) === true);
    visit(value, { inMarks, inArray, parentKey, inTextMarks: at !== null, blocked, unrecognized });
    for (const key of Object.keys(value).sort()) {
      if (raw && isDeletedField(value, key, at, blocked)) continue; // canon deletes it before relabeling
      const childAt = memberMarkPosition(value, key, at);
      if (childAt === 'array' && !blocked && !Array.isArray(value[key])) continue; // §4.3.1 item 3: no mark, and no identifier
      const childBlocked = blocked || key === CONTENT_BARRIER_KEY;
      // `Array.isArray` matches rewriteIds' own dispatch: a `marks` value that is not an
      // array is not a mark collection to the canonicalizer, so treating its members as
      // marks here would resolve references the canonicalizer never rewrites.
      const isMarks = key === 'marks' && Array.isArray(value[key]);
      const dedups = raw && isMarks && childAt === 'array' && !blocked;
      const child = dedups ? dedupMarks(value[key] as unknown[], comparison) : value[key];
      walk(child, isMarks, false, key, childAt, childBlocked, unrecognized);
    }
  };
  walk(content, false, false, undefined, null, false, false);
}

/** Stands in for a packaged-asset reference no asset map could resolve. */
const UNRESOLVED_ASSET_REF = '\u0000unresolved-asset';

/**
 * A `link` href that `resolveAssetRef` would rewrite to an asset hash — a packaged-asset
 * path, i.e. neither an internal `#` reference nor a scheme-bearing URL.
 *
 * Exported as the shared definition of "this reference addresses a packaged asset", so the
 * conformance resolver's dangling-asset-reference row (07 §5.4.2) tests the same predicate
 * `resolveAssetRef` throws on rather than re-deriving it. It does NOT model the `external`
 * carve-out: that flag lives on the referencing NODE, not in the reference string, so the
 * caller applies it exactly as `canon` does at the `image`/`svg`/`signature` call sites.
 */
export function isPackagedAssetRef(value: unknown): boolean {
  if (typeof value !== 'string') return false;
  if (value.startsWith('#')) return false; // an internal reference, returned verbatim
  if (/^[A-Za-z][A-Za-z0-9+.-]*:/.test(value)) return false; // carries a URL scheme
  // Only an `assets/`-rooted path can hit the asset map — every key `buildAssetMap`
  // registers is `assets/<category>/…`, and `resolveAssetRef` returns anything else
  // verbatim. Masking a wider set would collapse hrefs canon keeps DISTINCT, merging
  // nodes it does not and destroying a genuine id collision.
  return value.startsWith('assets/') || normalizePath(value).startsWith('assets/');
}

/**
 * Model one array element as `mergeAdjacentText` sees it, IN CANON'S ORDER: `canon`
 * recurses into a child (stripping its derived fields, normalizing a text node's marks)
 * and only then merges the array. Testing the raw node instead gets both halves wrong —
 * a `crdt`-bearing text node is non-mergeable raw but mergeable to the canonicalizer, and
 * an unsorted mark array keys differently from the normalized one.
 *
 * Returns null when the node is not merge-eligible (so it breaks the run), otherwise the
 * key `marksEqual` compares.
 *
 * ASSET ALIASING: `normalizeMarks` resolves a `link` href to its asset hash BEFORE the
 * comparison, so two hrefs naming distinct paths that carry the same bytes compare EQUAL
 * and their nodes merge, while two naming DIFFERENT bytes stay distinct. `assetMap`
 * reproduces both directions.
 *
 * The lookup is deliberately NOT `resolveAssetRef`, which THROWS on a miss: see
 * `comparisonPass`.
 */
function mergeKeyOf(node: unknown, comparison: TransformPass): string | null {
  if (!isPlainObject(node) || node.type !== 'text' || typeof node.value !== 'string') return null;
  const stripped = Object.keys(node).filter((k) => !isDerivedField(node, k));
  if (!stripped.every((k) => k === 'type' || k === 'value' || k === 'marks')) return null;
  const { marks = [] } = node;
  if (!Array.isArray(marks)) return null;
  // The whole normalization is guarded, not just the final serialization: `sortDedupMarks`
  // calls `jcsOf` per mark, so an unserializable mark throws THERE. That throw is a
  // CanonicalizationError, and on the raw-walk path nothing between here and the conformance
  // resolver's catch-all would stop it discarding every finding of that pass — the id
  // collision included. A node whose marks cannot be serialized simply cannot be PROVEN equal
  // to its neighbour, so it never merges, which is what returning null means.
  try {
    return jcsOf(normalizeMarks(marks, comparison)); // never blocked: nothing merges there
  } catch {
    return null;
  }
}

/**
 * The transform for comparing raw marks as `canon` would, for the length of one walk. It
 * resolves references as `resolveAssetRef` does, except that a miss yields a placeholder
 * instead of a throw. The placeholder names the path when there is a map to have missed.
 *
 * The map is consulted before the `assets/` test because an index entry's `path` can escape
 * its category directory.
 */
function comparisonPass(assetMap?: ReadonlyMap<string, string>): TransformPass {
  return {
    resolveAsset: (ref, external) => {
      if (external || ref.startsWith('#') || /^[A-Za-z][A-Za-z0-9+.-]*:/.test(ref)) return ref;
      const path = normalizePath(ref);
      const hash = assetMap?.get(path);
      if (hash !== undefined) return hash;
      if (!isPackagedAssetRef(ref)) return ref;
      return assetMap === undefined ? UNRESOLVED_ASSET_REF : `${UNRESOLVED_ASSET_REF}:${path}`;
    },
    comparing: true,
    seenMarks: new WeakMap(),
  };
}

/**
 * Drop each text node `mergeAdjacentText` would absorb into its predecessor (§4.3.1
 * item 4), so a raw walk sees the same nodes — and therefore the same `anchor` ids — as
 * the canonical form. An absorbed node contributes only its `value`, concatenated onto
 * the previous node; its marks are discarded as equal to the survivor's, so two adjacent
 * text nodes carrying the SAME `anchor` id are ONE id after canonicalization, not a
 * collision. An id-bearing text node has a key outside {type, value, marks} and is never
 * absorbed.
 */
function dropAbsorbedTextNodes(arr: unknown[], comparison: TransformPass): unknown[] {
  const out: unknown[] = [];
  let prevKey: string | null = null; // merge key of the last kept node, if mergeable
  for (const node of arr) {
    const key = mergeKeyOf(node, comparison);
    if (key !== null && prevKey !== null && key === prevKey) continue; // absorbed
    prevKey = key; // null for a non-mergeable element, which breaks the run as canon's does
    out.push(node);
  }
  return out;
}

/** True for a field `canon` strips from this node (§4.3.1 item 1; §4.1a). */
export function isDerivedField(node: Record<string, unknown>, key: string): boolean {
  if (typeof node.type !== 'string') return false; // canon only strips under a typed node
  if (key === 'crdt') return true;
  if (key === 'display') return node.type === 'measurement';
  if (key === 'tokens') return node.type === 'codeBlock';
  return false;
}

/** `isDerivedField`, at a position where `canon` applies it. */
function isDeletedField(node: Record<string, unknown>, key: string, at: MarkPosition, blocked: boolean): boolean {
  return at === null && !blocked && isDerivedField(node, key);
}

/**
 * Drop each mark whose CANONICAL form repeats an earlier one's, as `normalizeMarks` does
 * (§4.3.1 item 3). The stored forms can differ, in a `crdt` inside a footnote body say, so
 * comparing those would keep an id canon drops. A mark that cannot be serialized is kept,
 * since it cannot be proven a duplicate.
 */
function dedupMarks(marks: unknown[], comparison: TransformPass): unknown[] {
  const out: unknown[] = [];
  const seen = new Set<string>();
  for (const mark of marks) {
    let key: string;
    try {
      key = jcsOf(canonMark(mark, comparison));
    } catch {
      out.push(mark);
      continue;
    }
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(mark);
  }
  return out;
}

/**
 * Relabel author-chosen identifiers to position-based canonical names so that two
 * documents differing ONLY in their id *labels* canonicalize identically
 * (block-id purity). Runs as the final transform, on the already strip/resolve/
 * marks/merge-canonicalized content; a pure function of that structure.
 *
 * `definedId` decides which ids are in the namespace (§4.3.1 item 5).
 *
 * References rewritten: Content Anchor URIs (`#id[/offset]`) in an enumerated set
 * of reference fields. Identifiers that address OTHER namespaces — footnote /
 * glossary / citation / entity / index / legal marks, and the
 * `academic:algorithm-ref` `line` label — are NOT relabeled, and a `#`-reference
 * resolving to none of the relabeled ids (e.g. a cross-document anchor) is left
 * verbatim. A duplicate id within the namespace is rejected.
 *
 * A `PRESERVED_ID_BLOCK_TYPES` block's id is left as authored, and the `b<i>`
 * sequence COMPACTS over it — the preserved occurrence consumes no index, so the
 * next relabeled block takes the name the preserved one would have had. The
 * alternative (reserving an index) is equally implementable and would produce a
 * different document ID for the same content, so §4.3.1 item 5 states which.
 */
function alphaRenameIds(content: unknown): unknown {
  // Canonical content: `canon` has already stripped derived fields and deduped each
  // text node's marks, so the default (non-raw) collection is exactly pass 1 of the
  // original in-place traversal.
  const { ids, duplicates, preserved, preservedByType } = collectDefinedIds(content);
  if (duplicates.length > 0) {
    throw new CanonicalizationError(`duplicate id "${duplicates[0]}" in the shared identifier namespace`, 'CDX-E-ID-COLLISION');
  }

  // A preserved id is left as authored, so it MUST NOT spell a generated canonical
  // name: `collectDefinedIds` compares AUTHORED ids, so an authored `b0` here does
  // not collide with the `b0` the sequence below generates for some other block, and
  // both would reach the canonical output carrying the same id — with a `#b0`
  // reference silently binding to whichever the reader met first.
  for (const id of preservedByType) {
    if (CANONICAL_NAME.test(id)) {
      throw new CanonicalizationError(
        `id "${id}" uses the reserved canonical-name form: the id of a block whose type is left as authored ` +
          `(${[...PRESERVED_ID_BLOCK_TYPES].sort().join(', ')}) must not spell "b<number>"`,
        'CDX-E-DOCUMENT-ID-UNCOMPUTABLE',
      );
    }
  }

  // A text node's id is outside the namespace, so the loop above never sees it — but it reaches
  // the canonical output as authored, where an authored `b0` is byte-identical to a generated one.
  // Barriered like every other rule: beneath `attributes` a text-shaped object is data, its `id`
  // names nothing, and no generated name can collide with it.
  const forbidCanonicalTextIds = (value: unknown, key: string | null, at: MarkPosition, blocked: boolean): void => {
    if (Array.isArray(value)) {
      // Only a member of a block-content array is a text NODE. A text-shaped object anywhere
      // else is data — a CSL `entries` member, an extension's own payload — and item 5 leaves
      // its id as authored, so no generated name can collide with it.
      const inContent = isBlockContentPosition(key, at, blocked);
      for (const el of value) {
        if (inContent && isPlainObject(el) && el.type === 'text' && typeof el.id === 'string' && CANONICAL_NAME.test(el.id)) {
          throw new CanonicalizationError(
            `id "${el.id}" uses the reserved canonical-name form: a text node's id is preserved as authored ` +
              `and must not spell "b<number>"`,
            'CDX-E-DOCUMENT-ID-UNCOMPUTABLE',
          );
        }
        forbidCanonicalTextIds(el, key, elementMarkPosition(at), blocked);
      }
      return;
    }
    if (!isPlainObject(value)) return;
    for (const k of Object.keys(value)) {
      forbidCanonicalTextIds(value[k], k, memberMarkPosition(value, k, at), blocked || k === CONTENT_BARRIER_KEY);
    }
  };
  forbidCanonicalTextIds(content, null, null, false);

  // NO early return, on an empty rename map OR an empty namespace. `rewriteIds` is
  // not only the renamer: it also enforces the `#b<digits>` prohibition on
  // references that name no relabeled id. Skipping it whenever there is nothing to
  // rename let a dangling `#b0` through in a document with no ids at all — accepted,
  // while the identical reference beside one real id was rejected. Both documents
  // this PR makes common (only preserved ids, or none) take that path.
  const map = new Map(ids.filter((id) => !preserved.has(id)).map((id, i) => [id, `b${i}`]));
  return rewriteIds(content, map, false, false, undefined, null, false);
}

/** Arrays whose items carry a sub-block id though they have no block `type` (§4.3.1 item 5). */
export const SUB_BLOCK_ID_ARRAYS: ReadonlySet<string> = new Set(['lines', 'subfigures']);

/**
 * Arrays whose typed items have an id in the shared namespace (§4.3.1 item 5).
 * Checked by scripts/check-block-content-positions.ts.
 */
export const ID_ARRAYS: ReadonlySet<string> = new Set([...BLOCK_CONTENT_KEYS, 'exercises', ...SUB_BLOCK_ID_ARRAYS]);

/**
 * Arrays whose typed items stay outside the namespace beneath `attributes` too: a CSL entry's
 * id is a citation key (§4.3.1 item 5).
 */
const DATA_PAYLOAD_ID_ARRAYS: ReadonlySet<string> = new Set(['entries']);

/**
 * Fields holding one block rather than an array of them (Forms Extension §7).
 * Checked by scripts/check-block-content-positions.ts.
 */
export const SINGLE_BLOCK_KEYS: ReadonlySet<string> = new Set(['fallback']);

/**
 * True iff an object here is a block, given that it is not beneath `attributes`. Its `type`
 * cannot say so: the content root, a CSL entry and extension data may each carry one.
 */
function isBlockPosition(key: string | undefined, inArray: boolean, at: MarkPosition): boolean {
  if (key === undefined || at !== null) return false;
  return inArray ? ID_ARRAYS.has(key) && !SUB_BLOCK_ID_ARRAYS.has(key) : SINGLE_BLOCK_KEYS.has(key);
}

/**
 * Block types whose `id` is IN the shared identifier namespace but is left as
 * AUTHORED rather than relabeled (§4.3.1 item 5).
 *
 * These two blocks are the defining side of a reference that addresses a separate
 * namespace and is itself never relabeled: a `glossary` mark's `ref` and a
 * `semantic:term` `see` resolve against a `semantic:term` block's `id` (Semantic
 * Extension §8.3 rule 2), and a `footnote` mark resolves against a
 * `semantic:footnote` block (§4.5.2). Relabeling the defining side while leaving
 * the referring side as authored made those rules unsatisfiable on the canonical
 * form — the block became `b0` while the `ref` still said `term-algorithm`.
 * Preserving the definition is what makes them true there.
 *
 * Membership is UNCHANGED: a preserved id still occupies the shared uniqueness
 * namespace, a duplicate is still a canonicalization error, and a Content Anchor
 * URI still resolves against it. Only the rename skips it — which is why
 * `definedId` (the single membership test) does not consult this set, and why the
 * `b<digits>` prohibition in `alphaRenameIds` is load-bearing: duplicate detection
 * compares AUTHORED ids, so an authored `b0` here would not collide with a
 * GENERATED `b0` and both would reach the canonical output.
 *
 * Keyed on TYPE, which departs from item 5's "membership is keyed on WHERE an id
 * sits" principle — by necessity, since a term block's id sits directly on the
 * block rather than in a data array. See DD-022.
 */
export const PRESERVED_ID_BLOCK_TYPES: ReadonlySet<string> = new Set(['semantic:term', 'semantic:footnote']);

/**
 * The in-namespace id this node defines, if any (§4.3.1 item 5). Keyed on the field the node
 * was reached through: a CSL entry carries a `type`, so shape alone cannot tell it from a block.
 */
export function definedId(
  obj: Record<string, unknown>,
  inMarks: boolean,
  inArray: boolean,
  parentKey: string | undefined,
  blocked: boolean,
): string | undefined {
  if (inMarks) {
    return obj.type === 'anchor' && typeof obj.id === 'string' ? obj.id : undefined;
  }
  if (typeof obj.id !== 'string') return undefined;
  // A text node is a block type but its `id` is outside the relabeled namespace: it addresses no
  // relabeled namespace and is preserved verbatim (§4.3.1 item 4 — "a text node
  // that also carries an `id` … is preserved unchanged"; item 5's namespace is
  // exhaustively blocks, `anchor` marks, and equation-line/subfigure sub-blocks).
  // Because it is preserved, a text-node id is content-significant, not a
  // normalized label — two documents differing only in one do not share an id.
  if (obj.type === 'text') return undefined;
  const namedArrayItem = inArray && parentKey !== undefined;
  if (typeof obj.type === 'string') {
    if (!namedArrayItem) return obj.id;
    // Beneath `attributes` an id is never relabeled, so membership there costs no document ID
    // and keeps a duplicate visible.
    const member = blocked ? !DATA_PAYLOAD_ID_ARRAYS.has(parentKey) : ID_ARRAYS.has(parentKey);
    return member ? obj.id : undefined;
  }
  // An untyped id-bearing object is in the namespace only as a `lines`/`subfigures`
  // sub-block array item; any other untyped array item addresses a separate namespace.
  return namedArrayItem && SUB_BLOCK_ID_ARRAYS.has(parentKey) ? obj.id : undefined;
}

/** Academic inline reference marks whose `target` is a Content Anchor URI. */
function isAnchorRefMark(type: unknown): boolean {
  return type === 'academic:theorem-ref' || type === 'academic:equation-ref' || type === 'academic:algorithm-ref';
}

/**
 * Rewrite id-defining fields and the enumerated Content Anchor URI references
 * using the relabel map. References handled: `link` mark `href`; academic
 * `academic:theorem-ref`/`academic:equation-ref`/`academic:algorithm-ref` mark
 * `target`; `academic:theorem` `uses[]`; `academic:proof` `of`; `semantic:ref`
 * and `presentation:reference` block `target`.
 *
 * ADDING A FIELD HERE MEANS ADDING IT TO reference-resolver.ts TOO, in
 * MARK_REFERENCE_FIELDS or BLOCK_REFERENCE_FIELDS. That module resolves exactly
 * this enumeration, and nothing checks this direction — its own table catches a
 * field DROPPED there, but a field added here alone is silently unresolved. The
 * cost is no longer just a missed dangling report: those tables now decide which
 * State Machine §5.4.2 row an out-of-range POSITION defect takes, so a field
 * known here and unknown there has no row at all.
 */
function rewriteIds(
  value: unknown,
  map: Map<string, string>,
  inMarks: boolean,
  inArray: boolean,
  parentKey: string | undefined,
  at: MarkPosition,
  blocked: boolean,
): unknown {
  if (Array.isArray(value)) {
    return value.map((v) => rewriteIds(v, map, inMarks, true, parentKey, elementMarkPosition(at), blocked));
  }
  if (!isPlainObject(value)) return value;

  const obj: Record<string, unknown> = { ...value };
  const type = obj.type;

  // Recurse first: rewriting a mark changes the bytes item 3 orders by, so the arrays `canon`
  // normalized are sorted and deduplicated again (§4.3.1 item 5), and no others.
  for (const key of Object.keys(obj)) {
    const childAt = memberMarkPosition(obj, key, at);
    if (key === 'marks' && Array.isArray(obj[key])) {
      const rewritten = (obj[key] as unknown[]).map((m) => rewriteIds(m, map, true, true, 'marks', elementMarkPosition(childAt), blocked));
      obj[key] = childAt === 'array' && !blocked ? sortDedupMarks(rewritten) : rewritten;
    } else {
      obj[key] = rewriteIds(obj[key], map, false, false, key, childAt, blocked || key === CONTENT_BARRIER_KEY);
    }
  }

  // Rewrite this node's own id and any reference fields it carries.
  if (inMarks) {
    if (obj.type === 'anchor' && typeof obj.id === 'string') {
      obj.id = renameId(obj.id, map);
    } else if (obj.type === 'link' && typeof obj.href === 'string') {
      obj.href = rewriteContentAnchor(obj.href, map);
    } else if (isAnchorRefMark(obj.type) && typeof obj.target === 'string') {
      obj.target = rewriteContentAnchor(obj.target, map);
    }
  } else {
    // Gate the id rewrite by the SAME namespace test used to build the map, so a
    // data-payload id (a bibliography entry key) that happens to equal a relabeled
    // block's original id is left as authored rather than rewritten to that block's
    // canonical name.
    const defined = definedId(obj, false, inArray, parentKey, blocked);
    if (defined !== undefined) {
      obj.id = renameId(defined, map);
    }
    if (type === 'academic:proof' && typeof obj.of === 'string') {
      obj.of = rewriteContentAnchor(obj.of, map);
    } else if (type === 'academic:theorem' && Array.isArray(obj.uses)) {
      obj.uses = (obj.uses as unknown[]).map((u) => (typeof u === 'string' ? rewriteContentAnchor(u, map) : u));
    } else if ((type === 'semantic:ref' || type === 'presentation:reference') && typeof obj.target === 'string') {
      obj.target = rewriteContentAnchor(obj.target, map);
    }
  }
  return obj;
}

/**
 * Map a defined id to its canonical name.
 *
 * The `?? id` fallback is NOT defensive: a preserved id (`PRESERVED_ID_BLOCK_TYPES`) is
 * deliberately absent from the map, and this fallback is what leaves it as authored.
 * Narrowing this to `map.get(id)!` would assign `undefined`, which JCS serialization then
 * DROPS — so every `semantic:term` and `semantic:footnote` block would silently lose its
 * `id` from the canonical form altogether, leaving the identifier namespace rather than
 * carrying a wrong name.
 */
function renameId(id: string, map: Map<string, string>): string {
  return map.get(id) ?? id;
}

/** Shape of a generated canonical id name: `b` followed by decimal digits. */
const CANONICAL_NAME = /^b\d+$/;

/**
 * Rewrite the id component of a Content Anchor URI (`#id[/offset[-end]]`, Anchors
 * & References §2.1) via the relabel map, preserving any `/offset` suffix. A
 * non-`#` value (e.g. an external URL) or a `#`-reference whose id is not in the RELABEL
 * MAP is returned verbatim — which is not the same as "not in the namespace": a
 * cross-document anchor is in neither, while a preserved id (`PRESERVED_ID_BLOCK_TYPES`)
 * is in the namespace but not the map, and returning it verbatim is exactly how a
 * `#term-x` reference keeps resolving. EXCEPT that a reference left verbatim must not spell a
 * generated canonical name (`#b0`, `#b1`, …): left verbatim it would be
 * byte-identical to a reference that genuinely resolved to that block, collapsing
 * two distinct documents onto one id. Such a reference is rejected instead.
 */
function rewriteContentAnchor(value: string, map: Map<string, string>): string {
  if (!value.startsWith('#')) return value;
  const slash = value.indexOf('/');
  const id = slash === -1 ? value.slice(1) : value.slice(1, slash);
  const suffix = slash === -1 ? '' : value.slice(slash);
  const mapped = map.get(id);
  if (mapped !== undefined) return `#${mapped}${suffix}`;
  if (CANONICAL_NAME.test(id)) {
    throw new CanonicalizationError(
      `reference "${value}" uses the reserved canonical-name form: a "#b<number>" reference must resolve to a block or anchor id`,
      'CDX-E-DOCUMENT-ID-UNCOMPUTABLE',
    );
  }
  return value;
}

// ---------------------------------------------------------------------------
// Stored-byte invariant validation (§4.3.2) — validate, never normalize
// ---------------------------------------------------------------------------

/**
 * The reason a single number is non-representable per §4.3.2 — non-finite, or an
 * integer whose magnitude exceeds 2^53 - 1 (so the IEEE-754 double the canonicalizer
 * hashes differs from the value the author wrote) — or null if it is representable.
 * The single definition of the number rule, shared by validateStoredByteInvariants
 * (which throws on it during canonicalization) and firstNonRepresentableNumber (the
 * part loader's pre-canonicalization scan), so the boundary and messages cannot drift.
 */
export function nonRepresentableNumberReason(value: number): string | null {
  if (!Number.isFinite(value)) return `non-finite number ${value} cannot be canonicalized`;
  if (Number.isInteger(value) && !Number.isSafeInteger(value)) {
    return `integer ${value} exceeds the safe-integer range (magnitude > 2^53-1)`;
  }
  return null;
}

/**
 * The detail of the first non-representable number in `value`, or null. An ITERATIVE walk
 * (explicit stack) so a deeply nested part cannot overflow the native stack.
 *
 * With `hashedOnly`, `value` is a stored content part and the fields `canon` deletes are
 * skipped: §4.3.2 binds hashed numbers.
 */
export function firstNonRepresentableNumber(value: unknown, hashedOnly: boolean): string | null {
  interface Frame { v: unknown; at: MarkPosition; blocked: boolean }
  const stack: Frame[] = [{ v: value, at: null, blocked: false }];
  while (stack.length > 0) {
    const { v, at, blocked } = stack.pop()!;
    if (typeof v === 'number') {
      const reason = nonRepresentableNumberReason(v);
      if (reason) return reason;
    } else if (Array.isArray(v)) {
      for (const item of v) stack.push({ v: item, at: elementMarkPosition(at), blocked });
    } else if (isPlainObject(v)) {
      for (const key of Object.keys(v)) {
        if (hashedOnly && isDeletedField(v, key, at, blocked)) continue;
        stack.push({ v: v[key], at: memberMarkPosition(v, key, at), blocked: blocked || key === CONTENT_BARRIER_KEY });
      }
    }
  }
  return null;
}

export function validateStoredByteInvariants(value: unknown, key: string | null = null, blocked = false, at: MarkPosition = null): void {
  if (typeof value === 'string') {
    checkString(value);
  } else if (typeof value === 'number') {
    const reason = nonRepresentableNumberReason(value);
    if (reason) throw new CanonicalizationError(reason, 'CDX-E-PART-NUMBER-NON-REPRESENTABLE');
  } else if (Array.isArray(value)) {
    // Block-level NFC (§4.3.2 item 2): NFC applies to the *concatenated* text
    // content of a block, not merely to each text-node value — an NFC-combining
    // sequence MUST NOT be split across text-node boundaries. Consecutive text
    // nodes at this point differ in marks or carry an id (mergeAdjacentText already
    // merged same-mark runs), so a per-string check misses a combining mark that
    // begins one node and completes a base at the end of the previous. Check the
    // concatenation of each run of two-or-more consecutive text nodes (a single
    // node is already covered by its own checkString). A valid text-bearing block
    // has text-node-only children (Content Blocks §4.13–4.14), so a maximal run
    // equals the block's full text content; resetting the run on any non-text
    // element is a defensive path (a break or a nested block severs adjacency).
    //
    // Same key test as `canon`'s merge: a run reported at a position canon does not treat as
    // block content would REJECT a conformant document. Every string is still checked individually; only the run is withheld.
    const inContent = isBlockContentPosition(key, at, blocked);
    let run = '';
    let runNodes = 0;
    for (const v of value) {
      if (inContent && isPlainObject(v) && v.type === 'text' && typeof v.value === 'string') {
        run += v.value;
        runNodes++;
      } else {
        if (runNodes >= 2) checkConcatenatedNfc(run);
        run = '';
        runNodes = 0;
      }
      validateStoredByteInvariants(v, key, blocked, elementMarkPosition(at));
    }
    if (runNodes >= 2) checkConcatenatedNfc(run);
  } else if (isPlainObject(value)) {
    for (const key of Object.keys(value)) {
      checkString(key);
      validateStoredByteInvariants(value[key], key, blocked || key === CONTENT_BARRIER_KEY, memberMarkPosition(value, key, at));
    }
  }
}

/** Defect codes for the §4.3.2 stored-byte TEXT invariants (registered in errors.json). */
export const STORED_TEXT_CODE = {
  NOT_NFC: 'CDX-E-PART-STRING-NOT-NFC',
  ILL_FORMED: 'CDX-E-PART-STRING-ILL-FORMED',
} as const;

/**
 * The reason a single string violates §4.3.2 item 2 — an unpaired surrogate (not
 * well-formed Unicode), or not in Normalization Form C — or null if it is conformant.
 *
 * The single definition of the text rule, shared by `checkString` (which throws on it
 * during canonicalization) and `collectStoredTextViolations` (the part loader's
 * pre-canonicalization scan), exactly as `nonRepresentableNumberReason` is shared by the
 * number arm. One predicate, two drivers: the boundary and the codes cannot drift.
 *
 * Order matters, though not for the reason it first appears. `normalize('NFC')` leaves a
 * lone surrogate unchanged, so a string whose ONLY defect is an unpaired surrogate is
 * reported as ill-formed under either order. The order decides the string that carries
 * BOTH defects — decomposed text alongside a lone surrogate — where an NFC-first test
 * reports the non-NFC arm and masks the ill-formed one. Well-formedness is the stronger
 * finding of the two (it is the arm under which two conformant readers disagree on the
 * bytes at all), so it is tested first. Pinned by reject-content-text-ill-formed-and-non-nfc.
 */
export function storedTextViolation(s: string): { code: string; detail: string } | null {
  if (!isWellFormedUnicode(s)) {
    return {
      code: STORED_TEXT_CODE.ILL_FORMED,
      detail: `string contains an unpaired surrogate (not well-formed Unicode): ${JSON.stringify(s)}`,
    };
  }
  if (s.normalize('NFC') !== s) {
    return {
      code: STORED_TEXT_CODE.NOT_NFC,
      detail: `string is not in Normalization Form C (NFC): ${JSON.stringify(s)}`,
    };
  }
  return null;
}

function checkString(s: string): void {
  const v = storedTextViolation(s);
  if (v) throw new CanonicalizationError(v.detail, v.code);
}

/** Reject a run of concatenated text-node values whose NFC form differs (§4.3.2 item 2). */
function checkConcatenatedNfc(run: string): void {
  if (run.normalize('NFC') !== run) {
    throw new CanonicalizationError(
      `concatenated block text is not in NFC — a combining sequence is split across text-node boundaries: ${JSON.stringify(run)}`,
      STORED_TEXT_CODE.NOT_NFC,
    );
  }
}

/**
 * The first §4.3.2 item-2 text violation in the HASHED material of `value`, or null. An
 * ITERATIVE walk (explicit stack) so a deeply nested part cannot overflow the native stack,
 * mirroring `firstNonRepresentableNumber` — and used for the same reason: to enforce a
 * state-invariant stored-byte rule (§5.4.3) on a hashed part at LOAD time, independent of
 * document-ID computation.
 *
 * SCOPE IS WHAT CANONICALIZATION HASHES, not the whole stored part. §5.4.2's rows and both
 * codes' summaries say "a HASHED object key or string value", and a field `canon` deletes
 * — `crdt`, `measurement.display`, `codeBlock.tokens` — is not hashed: two readers cannot
 * derive different canonical bytes from a field both delete, so the split-view harm that
 * justifies the REJECT cannot reach it. `isDerivedField` is term-for-term canon's own
 * deletion set, so this neither over- nor under-approximates. A mark's own fields and
 * anything beneath `attributes` are not suppressed, since canon carries them; a mark's
 * block-content arrays are, as `canonMark` transforms them.
 *
 * The relationship to canonicalization is therefore two one-sided properties, NOT an
 * equivalence — stating it as "reports iff canon throws" would be false and the repair for
 * the failing case would be to suppress a genuine defect:
 *   (a) COMPLETENESS — this reports everything `canon` would throw on. That is what stops a
 *       silent arm, and it is the direction that matters.
 *   (b) PRECISION — the only excess is a field canon REWRITES rather than deletes: an asset
 *       path resolved to a content hash (§4.3.1 item 2) is replaced before validation runs,
 *       so canon never sees the stored path. Reporting it is correct, since §4.3.2 binds the
 *       stored bytes; it simply cannot be observed through canon.
 *
 * Object KEYS are checked as well as values (§4.3.2 binds "all object keys and string
 * values"), and each run of two or more adjacent text nodes is checked as a CONCATENATION,
 * since §4.3.2 applies NFC to the whole of each such run. Merging never changes a
 * concatenation, so measuring the run over raw nodes matches the canonical form.
 */
export function collectStoredTextViolations(value: unknown): { code: string; detail: string } | null {
  interface Frame { v: unknown; inDerived: boolean; at: MarkPosition; key: string | null; blocked: boolean }
  const stack: Frame[] = [{ v: value, inDerived: false, at: null, key: null, blocked: false }];
  const runViolation = (run: string): { code: string; detail: string } | null =>
    run.normalize('NFC') === run
      ? null
      : { code: STORED_TEXT_CODE.NOT_NFC, detail: `concatenated block text is not in NFC — a combining sequence is split across text-node boundaries: ${JSON.stringify(run)}` };

  while (stack.length > 0) {
    const { v, inDerived, at, key, blocked } = stack.pop()!;
    if (typeof v === 'string') {
      if (inDerived) continue;
      const violation = storedTextViolation(v);
      if (violation) return violation;
    } else if (Array.isArray(v)) {
      // Same key test as `canon`, over the RAW part rather than the transformed one, so a scope
      // differing by one position shows up as a document canon rejects loading clean.
      const inContent = isBlockContentPosition(key, at, blocked);
      let run = '';
      let runNodes = 0;
      for (const el of v) {
        if (inContent && isPlainObject(el) && el.type === 'text' && typeof el.value === 'string') {
          run += el.value;
          runNodes++;
        } else {
          if (!inDerived && runNodes >= 2) {
            const violation = runViolation(run);
            if (violation) return violation;
          }
          run = '';
          runNodes = 0;
        }
        stack.push({ v: el, inDerived, at: elementMarkPosition(at), key, blocked });
      }
      if (!inDerived && runNodes >= 2) {
        const violation = runViolation(run);
        if (violation) return violation;
      }
    } else if (isPlainObject(v)) {
      for (const key of Object.keys(v)) {
        if (!inDerived) {
          const violation = storedTextViolation(key);
          if (violation) return violation;
        }
        stack.push({
          v: v[key],
          // A derived field carried on a TEXT node's mark SURVIVES canonicalization and canon
          // does throw on it. Without the position term a gate keyed on the field NAME alone
          // goes silent on a document canon rejects.
          inDerived: inDerived || isDeletedField(v, key, at, blocked),
          at: memberMarkPosition(v, key, at),
          key,
          blocked: blocked || key === CONTENT_BARRIER_KEY,
        });
      }
    }
  }
  return null;
}

function isWellFormedUnicode(s: string): boolean {
  // Prefer the native check (Node 20+); fall back to a manual surrogate scan.
  const native = (s as unknown as { isWellFormed?: () => boolean }).isWellFormed;
  if (typeof native === 'function') return native.call(s);
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = s.charCodeAt(i + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) return false; // high surrogate not followed by low
      i++;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return false; // lone low surrogate
    }
  }
  return true;
}

export function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

export function isValidPathSegment(seg: string): boolean {
  return seg.length > 0 && seg !== '.' && seg !== '..' && !seg.includes('/');
}

/**
 * Resolve `.`/`..`/empty segments (case-sensitive); join with '/'.
 *
 * Exported because asset-reference resolution outside this module must decide
 * "is this an `assets/`-rooted path?" the way `resolveAssetRef` decides it — which is
 * AFTER normalization, so `./assets/images/x.png` is a packaged-asset reference. A
 * consumer testing only the raw prefix would under-report a dangling asset reference.
 */
export function normalizePath(p: string): string {
  const out: string[] = [];
  for (const seg of p.split('/')) {
    if (seg === '' || seg === '.') continue;
    if (seg === '..') {
      if (out.length && out[out.length - 1] !== '..') out.pop();
      else out.push('..');
      continue;
    }
    out.push(seg);
  }
  return out.join('/');
}

/** JCS-serialize a value, throwing rather than returning `undefined`. */
export function jcsOf(value: unknown): string {
  let s: unknown;
  try {
    s = canonicalize(value);
  } catch (err) {
    // Marks are serialized before the stored-byte invariants run, so a non-finite number
    // can reach the serializer, which refuses it with an untyped error.
    const detail = firstNonRepresentableNumber(value, false);
    if (detail === null) throw err;
    throw new CanonicalizationError(detail, 'CDX-E-PART-NUMBER-NON-REPRESENTABLE');
  }
  if (typeof s !== 'string') {
    throw new CanonicalizationError(`value could not be JCS-serialized: ${JSON.stringify(value)}`);
  }
  return s;
}
