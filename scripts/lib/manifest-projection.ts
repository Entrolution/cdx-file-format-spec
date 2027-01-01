/**
 * Reference projector for the CDX signed **manifest projection**.
 *
 * A signature today binds only the document ID (the content hash), so the
 * manifest itself — its lifecycle state, the content/presentation part hashes,
 * the required-extension set, and the lineage — is unauthenticated: an attacker
 * can alter any of it without breaking a signature. The manifest projection is
 * the canonical, signable representation of those security-relevant manifest
 * declarations; a scoped signature covers it via `scope.manifest`
 * (spec/extensions/security/README.md §9.7).
 *
 * Like ./canonicalize.ts (the document-ID canonicalizer) this is a *shared
 * library*: the example/KAT checks and any signing/verifying tooling resolve the
 * projection through this one module, so they cannot drift. It deliberately
 * reuses canonicalize.ts's primitives — strict parsing (duplicate-key
 * rejection), the pinned RFC 8785 (JCS) serializer, and the stored-byte
 * invariants — so the projection's bytes obey the exact same rules as the
 * document ID's.
 *
 * The projection is an explicit *transform* of `manifest.json`; the stored file
 * is never modified. It is **envelope-agnostic**: the bytes `serializeProjection`
 * produces are the payload a future signature envelope (the increment that
 * fixes the trust-anchor model) signs, independent of how that envelope is
 * shaped.
 *
 * What the projection BINDS: `cdx` (spec version), `state`, the content part
 * `{path, hash}`, the `presentation[]` declaration (`{type, path, hash}` plus the
 * default-selection flag), the `extensions[]` set (`{id, version, required}`,
 * plus `config` for a required extension), `lineage` verbatim, the
 * `signaturePolicy` required-signer set (§3.12) — the credentials that bind the
 * signature SET against stripping/downgrade — and `configFiles`: the `{path, hash}`
 * references an extension config slot declares (academic numbering, semantic
 * bibliography/glossary), so their content is attested even though it is outside
 * the document hash — and `assets`: the `{path, hash}` of each declared asset
 * category's index file. An index enumerates every asset's (and image variant's)
 * hash, so hash-pinning the index transitively attests assets that sit outside the
 * document ID — notably fonts (referenced by presentation family name) and image
 * variants (selected by display size) — closing the swap-a-variant / remap-a-font
 * substitution that a valid signature would otherwise miss.
 *
 * What it does NOT bind (negative coverage, by design — see the spec §9.8):
 *  - The document ID / content semantics — carried separately by
 *    `scope.documentId` (the projection never repeats it).
 *  - The raw asset *files* directly, or an asset category the manifest does not
 *    declare in `assets`: assets are attested only transitively, through the
 *    hash-pinned index of a declared category (`assets`, above), and only while a
 *    manifest-covering signature is present.
 *  - The *bytes* of path-only parts (metadata, provenance, phantoms,
 *    annotations) and of the path-only `security` references (signatures,
 *    encryption). An auxiliary file is bound only when declared as a `{path, hash}`
 *    reference — an extension config file, an asset-category index, or the
 *    `security.accessControl` policy; a path-only declaration (e.g. collaboration
 *    comments/changes, or the signatures/encryption paths) is not.
 *  - Signatures OUTSIDE the declared required set: the `signaturePolicy` binds
 *    only the *declared required* signers, so stripping an optional signature,
 *    signing order, and late-joiners are not detected (§3.12, §9.8). A document
 *    that declares no `signaturePolicy` has no set integrity at all.
 *  - Administrative fields with no integrity meaning: `created`, `modified`,
 *    `hashAlgorithm` (redundant with the document-ID prefix).
 */

import {
  parseStrictJson,
  jcsOf,
  validateStoredByteInvariants,
  assertBoundedDepth,
  MAX_CANONICALIZATION_DEPTH,
  isPlainObject,
  isValidContentHash,
  CanonicalizationError,
} from './canonicalize.js';
import { CONFIG_SLOTS } from './config-slots.js';
import type { RequiredSigner } from './signature-set.js';

/** Semantic-version pattern for `cdx` and extension/presentation versions. */
const VERSION_PATTERN = /^\d+\.\d+$/;
/** The presentation types (Presentation Layers §13.3; mirrors manifest.schema presentationReference.type). */
export const PRESENTATION_TYPES: ReadonlySet<string> = new Set(['paginated', 'continuous', 'responsive', 'precise']);
/** Zip-Slip-safe archive-relative path (mirrors anchor.schema relativePath). */
const RELATIVE_PATH = /^(?!\.\.?(?:\/|$))(?!.*\/\.\.?(?:\/|$))[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)*$/;

/** Whether `path` has the archive-relative form of anchor.schema.json `relativePath`. */
export function isArchiveRelativePath(path: string): boolean {
  return RELATIVE_PATH.test(path);
}

/** Per-kind required-signer value patterns (mirror anchor.schema requiredSigner). */
const REQUIRED_SIGNER_PATTERNS: Record<string, RegExp> = {
  did: /^did:(key|jwk|web):[A-Za-z0-9._:%-]+$/,
  x5tS256: /^[A-Za-z0-9_-]{4,}$/,
  jkt: /^[A-Za-z0-9_-]{4,}$/,
};

/**
 * The manifest lifecycle states (mirrors manifest.schema.json). The projector
 * validates `state` against this set so a bogus state fails closed here rather
 * than being bound into a signature — the reference library does not assume the
 * manifest was schema-validated upstream.
 */
const MANIFEST_STATES = new Set(['draft', 'review', 'frozen', 'published']);

/** Order two already-projected array elements by their JCS serialization. */
function byJcs(a: unknown, b: unknown): number {
  const ja = jcsOf(a);
  const jb = jcsOf(b);
  return ja < jb ? -1 : ja > jb ? 1 : 0;
}

/**
 * The authenticated-identity kinds a required-signer entry may carry (§3.12),
 * each mapping to exactly one credential path: `did` → the keyId path's `kid`;
 * `x5tS256` → the X.509 path's leaf-certificate thumbprint; `jkt` → the
 * WebAuthn path's RFC 7638 public-key thumbprint.
 */
const REQUIRED_SIGNER_KINDS = ['did', 'x5tS256', 'jkt'] as const;

/** Validate and project one required-signer entry (Security Extension §3.12). */
function projectRequiredSigner(entry: unknown): Record<string, unknown> {
  const members = isPlainObject(entry) ? Object.entries(entry) : [];
  const kind = REQUIRED_SIGNER_KINDS.find((k) => k === members[0]?.[0]);
  if (kind === undefined || members.length !== 1) {
    throw new CanonicalizationError(`each requiredSigners entry must be an object with exactly one of: ${REQUIRED_SIGNER_KINDS.join(', ')}`, 'CDX-E-MANIFEST-REQUIRED-SIGNER-KIND-AMBIGUOUS');
  }
  const [[, value]] = members;
  if (typeof value !== 'string' || !REQUIRED_SIGNER_PATTERNS[kind].test(value)) {
    throw new CanonicalizationError(`requiredSigners ${kind} is malformed for its identity kind`, 'CDX-E-MANIFEST-REQUIRED-SIGNER-ID-MALFORMED');
  }
  return { [kind]: value };
}

/** The projected form of a declared `manifest.signaturePolicy` (Security Extension section 9.7). */
export function projectSignaturePolicy(policy: unknown): { requiredSigners: RequiredSigner[] } {
  const required = memberOf(policy, 'requiredSigners');
  if (!Array.isArray(required) || required.length === 0 || Object.keys(policy as object).length !== 1) {
    throw new CanonicalizationError('manifest.signaturePolicy must have exactly the member requiredSigners, a non-empty array', 'CDX-E-MANIFEST-REQUIRED-SIGNER-SET-INVALID');
  }
  const items = required.map((entry) => projectRequiredSigner(entry));
  items.sort(byJcs);
  for (let i = 1; i < items.length; i++) {
    if (jcsOf(items[i]) === jcsOf(items[i - 1])) {
      throw new CanonicalizationError('duplicate manifest.signaturePolicy.requiredSigners entry', 'CDX-E-MANIFEST-REQUIRED-SIGNER-DUPLICATE');
    }
  }
  return { requiredSigners: items as RequiredSigner[] };
}

/**
 * True iff `v` is EXACTLY a `{path, hash}` file reference with a well-formed
 * content hash — no extra members. The strict key set matches the config-schema
 * `fileReference` def (additionalProperties:false), so the projector binds the
 * same shape the schema admits and an advisory object that merely happens to carry
 * a `path`+`hash` pair (plus other fields) is not silently pulled in.
 */
export function isFileReference(v: unknown): v is { path: string; hash: string } {
  return (
    isPlainObject(v) &&
    Object.keys(v).length === 2 &&
    typeof v.path === 'string' &&
    isValidContentHash(v.hash)
  );
}

const memberOf = (v: unknown, key: string): unknown => (isPlainObject(v) ? v[key] : undefined);

/** What the manifest gives for each path of `manifestPaths`, of whatever type. */
function pathValues(manifest: Record<string, unknown>): unknown[] {
  const presentation = Array.isArray(manifest.presentation) ? manifest.presentation : [];
  return [
    memberOf(manifest.metadata, 'dublinCore'),
    memberOf(manifest.metadata, 'jsonld'),
    manifest.provenance,
    memberOf(manifest.collaboration, 'comments'),
    memberOf(manifest.collaboration, 'changes'),
    memberOf(manifest.phantoms, 'clusters'),
    // `null` counts as absent (Manifest §4.9).
    memberOf(manifest.security, 'signatures') ?? undefined,
    memberOf(manifest.security, 'encryption') ?? undefined,
    memberOf(memberOf(manifest.security, 'accessControl'), 'path'),
    memberOf(memberOf(manifest.semantic, 'bibliography'), 'path'),
    memberOf(memberOf(manifest.semantic, 'glossary'), 'path'),
    memberOf(memberOf(manifest.academic, 'numbering'), 'path'),
    ...presentation.map((entry) => memberOf(entry, 'path')),
  ];
}

/**
 * The manifest paths State Machine §5.4.2's unsafe-path row names, except `content` and the
 * config-slot references, which `validateManifestCore` and `scanConfigFileReferences` check.
 * `check-enumeration-coverage.ts` pins the list to the schemas.
 */
export function manifestPaths(manifest: Record<string, unknown>): string[] {
  return pathValues(manifest).filter((ref) => typeof ref === 'string');
}

/** The first of these sections of the manifest that is not an object (State Machine §5.4.2). */
function malformedSection(manifest: Record<string, unknown>, sections: readonly string[]): string | undefined {
  return sections.find((name) => {
    const section = name === 'security' ? manifest.security ?? undefined : manifest[name]; // Manifest §4.9 allows `null`.
    return section !== undefined && !isPlainObject(section);
  });
}

/** A kind of reference with a `hash`: the member that holds its path, and the other strings that it must have. */
interface ReferenceKind { path: string; strings?: readonly string[] }
const FILE: ReferenceKind = { path: 'path' };
const LAYOUT: ReferenceKind = { path: 'path', strings: ['type'] };
const ASSET_CATEGORY: ReferenceKind = { path: 'index' };

export interface ReferenceDefect { code: string; detail: string }

/** The defect of the reference `ref`, which the manifest has at `at` (State Machine §5.4.2). */
function referenceDefect(at: string, ref: unknown, kind: ReferenceKind): ReferenceDefect | undefined {
  const malformed = (detail: string): ReferenceDefect => ({ code: 'CDX-E-MANIFEST-REFERENCE-MALFORMED', detail });
  if (!isPlainObject(ref)) return malformed(`${at} is not an object`);
  const missing = [kind.path, ...(kind.strings ?? [])].find((member) => typeof ref[member] !== 'string');
  if (missing !== undefined) return malformed(`${at}.${missing} is not a string`);
  if (isValidContentHash(ref.hash)) return undefined;
  const value = typeof ref.hash === 'string' ? `"${ref.hash}" ` : '';
  return { code: 'CDX-E-MANIFEST-HASH-MALFORMED', detail: `${at}.hash ${value}is not a well-formed hash` };
}
export const assetCategoryDefect = (at: string, category: unknown): ReferenceDefect | undefined => referenceDefect(at, category, ASSET_CATEGORY);

/** The path and hash of a reference that the projection binds. An unsafe path is reported before a bad hash. */
function boundReference(at: string, ref: unknown, kind: ReferenceKind): { path: string; hash: string } {
  const path = memberOf(ref, kind.path);
  if (typeof path === 'string' && !isArchiveRelativePath(path)) {
    throw new CanonicalizationError(`${at}.${kind.path} "${path}" is not a valid archive-relative path`, 'CDX-E-MANIFEST-PATH-TRAVERSAL');
  }
  const defect = referenceDefect(at, ref, kind);
  if (defect !== undefined) throw new CanonicalizationError(defect.detail, defect.code);
  return { path: path as string, hash: memberOf(ref, 'hash') as string };
}

const listOf = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
const hasRepeat = (values: string[]): boolean => new Set(values).size < values.length;

/**
 * The defects of the members that State Machine §5.4.2 rejects for their type, except `content`, `assets`, `extensions` and
 * `signaturePolicy`.
 */
export function malformedReferences(manifest: Record<string, unknown>): string[] {
  const { presentation } = manifest;
  const accessControl = memberOf(manifest.security, 'accessControl') ?? undefined;
  const defects = listOf(presentation).map((entry, i) => referenceDefect(`manifest.presentation[${i}]`, entry, LAYOUT));
  if (presentation !== undefined && !Array.isArray(presentation)) {
    defects.push({ code: 'CDX-E-MANIFEST-REFERENCE-MALFORMED', detail: 'manifest.presentation is not an array' });
  }
  if (accessControl !== undefined) defects.push(referenceDefect('manifest.security.accessControl', accessControl, FILE));
  const custom = memberOf(manifest.metadata, 'custom');
  const objects = [custom, memberOf(manifest.semantic, 'bibliography'), memberOf(manifest.semantic, 'glossary'), memberOf(manifest.academic, 'numbering')];
  const paths = [...pathValues(manifest), ...(isPlainObject(custom) ? Object.values(custom) : [])];
  if (
    malformedSection(manifest, [...Object.keys(CONFIG_SLOTS), 'security', 'phantoms']) !== undefined ||
    objects.some((value) => value !== undefined && !isPlainObject(value)) ||
    paths.some((path) => path !== undefined && typeof path !== 'string')
  ) {
    defects.push({ code: 'CDX-E-MANIFEST-REFERENCE-MALFORMED', detail: 'a member is not an object, or a path is not a string' });
  }
  return defects.flatMap((defect) => (defect === undefined ? [] : [defect.code]));
}

interface ExtensionDeclaration { id: string; version: string; required: boolean; config?: Record<string, unknown> }
const isExtensionDeclaration = (v: unknown): v is ExtensionDeclaration =>
  isPlainObject(v) && typeof v.id === 'string' && typeof v.version === 'string' && typeof v.required === 'boolean' &&
  (v.config === undefined || isPlainObject(v.config));
const layoutKey = (entry: unknown): string => JSON.stringify(['type', 'path', 'hash'].map((member) => memberOf(entry, member)));

/** The defects of `extensions`, and those of `presentation` that `malformedReferences` leaves out (State Machine §5.4.2). */
export function declarationDefects(manifest: Record<string, unknown>): string[] {
  const { extensions = [], presentation } = manifest;
  const ids = listOf(extensions).map((entry) => memberOf(entry, 'id')).filter((id) => typeof id === 'string');
  const layouts = listOf(presentation);
  const wellFormed = layouts.filter((entry) => referenceDefect('', entry, LAYOUT) === undefined);
  const found: Array<[boolean, string]> = [
    [!Array.isArray(extensions) || !extensions.every(isExtensionDeclaration), 'CDX-E-MANIFEST-EXTENSION-MALFORMED'],
    [hasRepeat(ids), 'CDX-E-MANIFEST-EXTENSION-DUPLICATE'],
    [hasRepeat(wellFormed.map(layoutKey)), 'CDX-E-MANIFEST-PRESENTATION-DUPLICATE'],
    [layouts.some((entry) => hasUnknownType(entry)), 'CDX-E-MANIFEST-PRESENTATION-TYPE-UNKNOWN'],
    [layouts.filter((entry) => memberOf(entry, 'default') === true).length > 1, 'CDX-E-MANIFEST-PRESENTATION-DEFAULT-AMBIGUOUS'],
  ];
  return found.flatMap(([present, code]) => (present ? [code] : []));
}

function hasUnknownType(entry: unknown): boolean {
  const type = memberOf(entry, 'type');
  return typeof type === 'string' && !PRESENTATION_TYPES.has(type);
}

/** Whether the manifest declares one path with two different hashes, given the config-slot references in it (State Machine §5.4.2). */
export function hasHashConflict(manifest: Record<string, unknown>, config: ConfigReferenceScan['byPath']): boolean {
  const assets = isPlainObject(manifest.assets) ? Object.values(manifest.assets) : [];
  const references = [
    ...[manifest.content, ...listOf(manifest.presentation), memberOf(manifest.security, 'accessControl')].map((ref) => [memberOf(ref, FILE.path), ref]),
    ...assets.map((category) => [memberOf(category, ASSET_CATEGORY.path), category]),
  ];
  const declared = new Map([...config].map(([path, hashes]) => [path, new Set(hashes)]));
  for (const [path, ref] of references) {
    const hash = memberOf(ref, 'hash');
    if (typeof path !== 'string' || !isArchiveRelativePath(path) || !isValidContentHash(hash)) continue;
    declared.set(path, (declared.get(path) ?? new Set()).add(hash));
  }
  return [...declared.values()].some((hashes) => hashes.size > 1);
}

/** The extension data files the manifest names, each with the extension it belongs to. */
export function extensionDataFiles(manifest: Record<string, unknown>): Array<{ extension: string; path: string }> {
  const { security, semantic, academic, collaboration, phantoms } = manifest;
  const files: Array<[string, unknown]> = [
    ['cdx.security', memberOf(security, 'signatures')],
    ['cdx.security', memberOf(security, 'encryption')],
    ['cdx.security', memberOf(memberOf(security, 'accessControl'), 'path')],
    ['cdx.semantic', memberOf(memberOf(semantic, 'bibliography'), 'path')],
    ['cdx.semantic', memberOf(memberOf(semantic, 'glossary'), 'path')],
    ['cdx.academic', memberOf(memberOf(academic, 'numbering'), 'path')],
    ['cdx.collaboration', memberOf(collaboration, 'comments')],
    ['cdx.collaboration', memberOf(collaboration, 'changes')],
    ['cdx.phantoms', memberOf(phantoms, 'clusters')],
  ];
  return files.flatMap(([extension, path]) => (typeof path === 'string' ? [{ extension, path }] : []));
}

/** A config-slot declaration that yields no usable hash binding. */
export type ConfigReferenceDefect = {
  /** The slot member holding the declaration, such as `semantic.glossary`. */
  at: string;
} & (
  /** Carries a `hash` but is not a `{path, hash}` reference, so nothing is bound. */
  | { kind: 'unbound' }
  /** A `{path, hash}` reference whose path is not a valid archive-relative path. */
  | { kind: 'invalid-path'; path: string }
);

export interface ConfigReferenceScan {
  /** Each validly declared path, with the distinct hashes declared for it. */
  byPath: ReadonlyMap<string, readonly string[]>;
  defects: readonly ConfigReferenceDefect[];
}

/**
 * Walk the extension config slots for `{path, hash}` file references, returning defects
 * rather than throwing, so that one defective declaration does not hide its siblings.
 *
 * `unbound` is keyed on `hash`, never on `path`: an advisory member may name a file.
 */
export function scanConfigFileReferences(manifest: Record<string, unknown>): ConfigReferenceScan {
  const byPath = new Map<string, Set<string>>();
  const defects: ConfigReferenceDefect[] = [];
  // An explicit stack: recursion overflows on a deeply nested slot.
  const stack = Object.keys(CONFIG_SLOTS).map((slot) => ({ at: slot, v: manifest[slot], top: true })).reverse();
  for (let node = stack.pop(); node !== undefined; node = stack.pop()) {
    const { at, v, top } = node;
    const push = (key: string, child: unknown): void => {
      stack.push({ at: top ? `${at}.${key}` : at, v: child, top: false });
    };
    if (isFileReference(v)) {
      if (!isArchiveRelativePath(v.path)) {
        defects.push({ at, kind: 'invalid-path', path: v.path });
        continue;
      }
      byPath.set(v.path, (byPath.get(v.path) ?? new Set()).add(v.hash));
      continue; // a file reference's members are scalars; nothing to descend into
    }
    if (Array.isArray(v)) {
      for (let i = v.length - 1; i >= 0; i--) push(String(i), v[i]);
    } else if (isPlainObject(v)) {
      if ('hash' in v && !isFileReference(v.hash)) defects.push({ at, kind: 'unbound' });
      for (const key of Object.keys(v).reverse()) push(key, v[key]);
    }
  }
  return { byPath: new Map([...byPath].map(([path, hashes]) => [path, [...hashes]])), defects };
}

/**
 * Collect every `{path, hash}` file reference declared anywhere in the extension
 * config slots, projected as `{path, hash}` and sorted by JCS. A path declared
 * twice with conflicting hashes is rejected — the binding would be ambiguous.
 *
 * An `unbound` declaration is skipped, not rejected (Security Extension §9.7).
 */
export function collectConfigFileReferences(manifest: Record<string, unknown>): Array<{ path: string; hash: string }> {
  const { byPath, defects } = scanConfigFileReferences(manifest);
  for (const defect of defects) {
    if (defect.kind === 'invalid-path') {
      throw new CanonicalizationError(`config file path "${defect.path}" is not a valid archive-relative path`, 'CDX-E-MANIFEST-PATH-TRAVERSAL');
    }
  }
  const items = [...byPath.entries()].map(([path, [hash, ...others]]) => {
    if (others.length > 0) {
      throw new CanonicalizationError(`config file "${path}" is declared with conflicting hashes`, 'CDX-E-MANIFEST-REFERENCE-HASH-CONFLICT');
    }
    return { path, hash };
  });
  items.sort(byJcs);
  return items;
}

/**
 * Collect the `{path, hash}` index reference of every asset category declared in
 * `manifest.assets`, projected as `{path: <index>, hash}` and sorted by JCS. Each
 * `assetCategory` (mirrors manifest.schema.json) declares `{count, totalSize,
 * index, hash}`; only the index reference is bound, because the index enumerates
 * every asset's and image variant's own hash — so hash-pinning the one index hash
 * transitively attests the whole category (fonts, image variants included). The
 * advisory `count`/`totalSize` are subordinate to the index and are not bound.
 *
 * Fails closed: a category missing a well-formed index path and hash throws rather
 * than letting that category escape the binding. Two categories declaring the same
 * index path with conflicting hashes is ambiguous and rejected.
 */
function collectAssetIndexReferences(manifest: Record<string, unknown>): Array<{ path: string; hash: string }> {
  const assets = isPlainObject(manifest.assets) ? manifest.assets : {};
  const byPath = new Map<string, string>();
  for (const category of Object.keys(assets)) {
    const { path, hash } = boundReference(`manifest.assets["${category}"]`, assets[category], ASSET_CATEGORY);
    const existing = byPath.get(path);
    if (existing !== undefined && existing !== hash) {
      throw new CanonicalizationError(`asset index "${path}" is declared with conflicting hashes`, 'CDX-E-MANIFEST-REFERENCE-HASH-CONFLICT');
    }
    byPath.set(path, hash);
  }
  const items = [...byPath.entries()].map(([path, hash]) => ({ path, hash }));
  items.sort(byJcs);
  return items;
}

/** The always-present manifest fields, validated and extracted. */
export interface ManifestCore {
  cdx: string;
  state: string;
  content: { path: string; hash: string };
}

/**
 * Validate and extract the manifest fields that are required in EVERY state — the
 * `cdx` version string, the lifecycle `state`, and the `content` reference — each
 * pattern-checked (not merely typed) and throwing the typed §5.4.2 defect code its
 * violation maps to. Shared by projectManifest (which calls it after its pending-id
 * gate, since a projection is only defined once the id is fixed) and the document
 * mapper (document-verdict.ts), which validates these on every document, INCLUDING
 * a pending-id draft — the draft/review REJECTs for a malformed required field or
 * an off-enum state apply before and independently of any projection.
 */
export function validateManifestCore(manifest: Record<string, unknown>): ManifestCore {
  // A signer skipping manifest-schema validation must not bind a malformed version
  // into the signed projection, so this is a pattern check, not merely a type check.
  if (typeof manifest.cdx !== 'string' || !VERSION_PATTERN.test(manifest.cdx)) {
    throw new CanonicalizationError('manifest.cdx must be a "<major>.<minor>" version string', 'CDX-E-MANIFEST-VERSION-MALFORMED');
  }
  if (typeof manifest.state !== 'string' || !MANIFEST_STATES.has(manifest.state)) {
    throw new CanonicalizationError(`manifest.state must be one of: ${[...MANIFEST_STATES].join(', ')}`, 'CDX-E-MANIFEST-STATE-UNKNOWN');
  }
  return { cdx: manifest.cdx, state: manifest.state, content: boundReference('manifest.content', manifest.content, FILE) };
}

/**
 * Build the canonical manifest projection from the raw text of `manifest.json`.
 * Returns a plain object; serialize it with `serializeProjection` to obtain the
 * signable bytes.
 *
 * Throws `CanonicalizationError` when the manifest cannot yield a projection —
 * notably when `id` is `"pending"` (a draft has no fixed document identity, so a
 * projection over it would be meaningless and is forbidden).
 */
export function projectManifest(manifestText: string): Record<string, unknown> {
  const manifest = parseStrictJson(manifestText);
  if (!isPlainObject(manifest)) {
    throw new CanonicalizationError('manifest is not a JSON object', 'CDX-E-MANIFEST-UNPARSEABLE');
  }

  // A projection is only defined once the document identity is fixed. A draft
  // carries `id: "pending"` (07 §5.3) and is never signed; forbid it explicitly
  // rather than project an unstable manifest.
  if (manifest.id === 'pending') {
    throw new CanonicalizationError('manifest id is "pending"; a manifest projection is undefined until the document id is assigned', 'CDX-E-MANIFEST-ID-PENDING');
  }

  // Bound nesting depth before the recursive walks (config-ref collection, byte-invariant
  // validation, JCS) so a deeply nested lineage/config slot fails with a typed error
  // rather than overflowing the native stack (Container Format §5.3).
  assertBoundedDepth(manifest, MAX_CANONICALIZATION_DEPTH);

  const projection: Record<string, unknown> = {};

  // --- cdx, state, content — the always-present required fields ---------------
  // Validated + extracted by the shared core validator (also used by the document
  // mapper, which applies these same REJECTs to a pending-id draft).
  const core = validateManifestCore(manifest);
  // A section of another type could hide what the projection binds.
  const section = malformedSection(manifest, ['assets', ...Object.keys(CONFIG_SLOTS), 'security']);
  if (section !== undefined) {
    throw new CanonicalizationError(`manifest.${section} is not an object`, 'CDX-E-MANIFEST-REFERENCE-MALFORMED');
  }
  projection.cdx = core.cdx;
  projection.state = core.state;
  projection.content = core.content;

  // --- presentation[] (optional) — the presentation *declaration* -------------
  // Binds each presentation part's {type, path, hash} plus which one is the
  // default. For a reactive type (paginated/continuous/responsive) this
  // authenticates the manifest's selection of presentation parts, not the
  // interpreted rendering; for a `precise` layout the bound file hash IS the exact
  // coordinates, so a declared precise layout's appearance is attested here (the
  // optional `scope.layouts` mechanism remains available for finer per-layout
  // attestation). The array is author-ordered, so it is sorted by JCS to a
  // canonical order; the default-selection is bound as a flag present only on an
  // entry marked as the default (no default-value materialization).
  const { presentation = [] } = manifest;
  if (!Array.isArray(presentation)) {
    throw new CanonicalizationError('manifest.presentation must be an array', 'CDX-E-MANIFEST-REFERENCE-MALFORMED');
  }
  if (presentation.length > 0) {
    const items = presentation.map((entry, i) => {
      const type = memberOf(entry, 'type');
      if (hasUnknownType(entry)) {
        throw new CanonicalizationError(`manifest.presentation[${i}].type "${String(type)}" is not one of: ${[...PRESENTATION_TYPES].join(', ')}`, 'CDX-E-MANIFEST-PRESENTATION-TYPE-UNKNOWN');
      }
      const projected: Record<string, unknown> = { type, ...boundReference(`manifest.presentation[${i}]`, entry, LAYOUT) };
      if (memberOf(entry, 'default') === true) projected.default = true;
      return projected;
    });
    if (hasRepeat(items.map(layoutKey))) {
      throw new CanonicalizationError('duplicate manifest.presentation[] entry', 'CDX-E-MANIFEST-PRESENTATION-DUPLICATE');
    }
    projection.presentation = items.sort(byJcs);
  }

  // --- extensions[] (optional) — the required-extension set -------------------
  // Binds {id, version, required}. `config` is bound only for a *required*
  // extension: a required extension's configuration can change how the document
  // is interpreted, so it is part of what a signature must attest; a
  // non-required extension's config is advisory and left out.
  const { extensions = [] } = manifest;
  if (!Array.isArray(extensions)) {
    throw new CanonicalizationError('manifest.extensions must be an array', 'CDX-E-MANIFEST-EXTENSION-MALFORMED');
  }
  if (extensions.length > 0) {
    const seen = new Set<string>();
    const items = extensions.map((entry: unknown) => {
      if (!isExtensionDeclaration(entry)) {
        throw new CanonicalizationError('each manifest.extensions[] entry must have a string id, string version and boolean required, and its config, if it has one, must be an object', 'CDX-E-MANIFEST-EXTENSION-MALFORMED');
      }
      if (seen.has(entry.id)) {
        throw new CanonicalizationError(`duplicate extension id "${entry.id}"`, 'CDX-E-MANIFEST-EXTENSION-DUPLICATE');
      }
      seen.add(entry.id);
      const projected: Record<string, unknown> = { id: entry.id, version: entry.version, required: entry.required };
      if (entry.required === true && entry.config !== undefined) {
        projected.config = entry.config; // semantics-affecting config of a required extension
      }
      return projected;
    });
    items.sort(byJcs);
    projection.extensions = items;
  }

  // --- lineage (optional) — bound verbatim -----------------------------------
  // The whole lineage object (parent, ancestors, version, depth, branch,
  // mergedFrom, note) is security-relevant provenance, so it is bound as
  // authored. Explicit `null` (e.g. `parent: null`) is preserved; an absent
  // lineage is omitted (absent ≠ a present lineage with null fields).
  if (manifest.lineage !== undefined && manifest.lineage !== null) {
    if (!isPlainObject(manifest.lineage)) {
      throw new CanonicalizationError('manifest.lineage must be an object', 'CDX-E-MANIFEST-LINEAGE-MALFORMED');
    }
    // An empty lineage object is omitted like any absent optional field (§9.7);
    // otherwise a `lineage: {}` would bind different signed bytes than an absent one.
    if (Object.keys(manifest.lineage).length > 0) {
      projection.lineage = manifest.lineage;
    }
  }

  // --- signaturePolicy (optional) — the required-signer set (§3.12) -----------
  // Binds the signature SET against stripping/downgrade: the declared required
  // signers ride in the signed projection, so any manifest-covering signature
  // attests them, and removing a required signer is detectable while any
  // signature survives. Each entry names a credential in AUTHENTICATED terms
  // (one of a keyId `did`, an X.509 `x5tS256` thumbprint, or a WebAuthn `jkt`
  // thumbprint) — never an advisory signer field. An empty required-signer set
  // is forbidden, so "absent policy" and "empty policy" are not both
  // expressible; an absent policy is omitted (a document with no policy has no
  // set integrity — surfaced as a verifier-side warning, §3.12, not bound here).
  if (manifest.signaturePolicy !== undefined) {
    projection.signaturePolicy = projectSignaturePolicy(manifest.signaturePolicy);
  }

  // --- extension config file references (optional) — bind their hashes ---------
  // An extension config slot (manifest.academic, manifest.semantic, …) MAY declare
  // auxiliary files — academic numbering, semantic bibliography/glossary — that are
  // NOT in the document hash yet drive rendered numbers, citations, and definitions.
  // Bind every `{path, hash}` reference found in those slots so a manifest-covering
  // signature attests each file's content; a repackager can no longer silently
  // renumber or re-cite a frozen document while a signature still verifies. The bind
  // is generic — keyed on the `{path, hash}` SHAPE, not on the field name — so a new
  // hashed config file is covered without changing this projector. The references are
  // sorted by JCS to a canonical order; absent → the field is omitted.
  const configFiles = collectConfigFileReferences(manifest);
  if (configFiles.length > 0) projection.configFiles = configFiles;

  // --- asset-index references (optional) — hash-pin each category's index -------
  // A category's assets — fonts (referenced by presentation family name) and image
  // variants (selected by display size) — are NOT resolved into the document ID, so
  // a repackager can swap a variant file or a glyph-remapping font while a content
  // signature still verifies. Bind each declared category's index file `{path, hash}`:
  // the index lists every asset's and variant's own hash, so pinning the index hash
  // transitively attests the whole category. A tampered asset then either fails its
  // load-time hash check (05 §4.3, §8.1) or forces an index edit that breaks this
  // binding. Sorted by JCS; absent → the field is omitted.
  const assetIndexes = collectAssetIndexReferences(manifest);
  if (assetIndexes.length > 0) projection.assets = assetIndexes;

  // --- access-control policy reference (optional) — bind its hash ---------------
  // manifest.security.accessControl is the ONE security-block reference carried as a
  // {path, hash} rather than a bare path, precisely so a manifest-covering signature
  // attests the access-control policy's content: a repackager cannot swap the policy
  // (e.g. widen permissions) while a signature still verifies. Only {path, hash} is
  // bound — any advisory storage hints (compression, merkleRoot) are dropped like
  // other non-integrity fields. The path-only security references (signatures,
  // encryption) remain unbound by design: signatures cannot self-sign and the
  // encryption block is not a signed-content claim. Absent → the field is omitted.
  const security = manifest.security;
  if (isPlainObject(security) && security.accessControl !== undefined && security.accessControl !== null) {
    projection.accessControl = boundReference('manifest.security.accessControl', security.accessControl, FILE);
  }

  // The projected bytes obey the same stored-byte invariants as the document ID
  // (NFC, well-formed Unicode, safe integers) — validate, never normalize.
  validateStoredByteInvariants(projection);

  return projection;
}

/** Serialize a projection to its canonical RFC 8785 (JCS) bytes — the signable form. */
export function serializeProjection(projection: unknown): string {
  return jcsOf(projection);
}

/**
 * Convenience: project `manifest.json` text straight to its canonical JCS bytes.
 */
export function projectManifestToJcs(manifestText: string): string {
  return serializeProjection(projectManifest(manifestText));
}
