/**
 * Conformance fixtures for malformed and contradictory members of the manifest, the access-control and encryption
 * files, a layout file of the wrong type, a malformed entry of an asset index, and a file that is not UTF-8.
 *
 * An expected verdict is transcribed from the section that its case cites, not read back from the
 * reader.
 */

import { hashBytes } from './canonicalize.js';
import type { Disposition } from './disposition.js';
import type { AuthoredCase } from './fixture-corpus.js';
import type { ZipEntryRecipe } from './zip-writer.js';

type Json = Record<string, unknown>;

const CONTENT = '{"version":"0.1","blocks":[]}';
const DUBLIN_CORE = '{"version":"1.1","terms":{"title":"Signed Document","creator":"A. Author"}}';
/** The document ID of `CONTENT` with `DUBLIN_CORE`, computed by document_oracle.py. */
const DOCUMENT_ID = 'sha256:c4e1d4fa08b3157bfcb5732b50c5e216d60251ec944a539a59fb26e3551f0702';
/** The document ID that content with U+FFFD in the place of the invalid octet would have, computed by document_oracle.py. */
const REPLACED_DOCUMENT_ID = 'sha256:3d60e851c13a591455915929b77a72f587625a3276c01955e1f4749cee77d90d';
const LOGO = '<svg xmlns="http://www.w3.org/2000/svg" width="8" height="8"/>';

const hashOf = (file: string | Buffer): string => hashBytes('sha256', Buffer.from(file as string));

/** `text` in UTF-8, with the octet FF in the place of each `%`. */
const withInvalidOctet = (text: string): Buffer => Buffer.from(Buffer.from(text).map((octet) => (octet === 0x25 ? 0xff : octet)));

interface Archive {
  manifest?: Json;
  /** Files by name, added to the usual ones or in place of one. */
  files?: Record<string, string | Buffer>;
}

const partsOf = ({ files = {} }: Archive): Record<string, string | Buffer> =>
  ({ 'content/document.json': CONTENT, 'metadata/dublin-core.json': DUBLIN_CORE, ...files });

const manifestText = (archive: Archive): string => JSON.stringify({
  cdx: '0.1',
  id: 'pending',
  state: 'draft',
  created: '2025-01-10T08:00:00Z',
  modified: '2025-01-10T08:00:00Z',
  content: { path: 'content/document.json', hash: hashOf(partsOf(archive)['content/document.json']) },
  metadata: { dublinCore: 'metadata/dublin-core.json' },
  ...archive.manifest,
});

/** An otherwise clean document, a draft unless `manifest` says otherwise. */
const documentOf = (archive: Archive): ZipEntryRecipe[] =>
  Object.entries<string | Buffer>({ 'manifest.json': manifestText(archive), ...partsOf(archive) })
    .map(([name, file]) => (typeof file === 'string' ? { name, text: file } : { name, base64: file.toString('base64') }));

const malformed = (disposition: Disposition, code: string, ...capabilities: string[]) =>
  (name: string, description: string, clause: string, archive: Archive): AuthoredCase => ({
    name, description, layer: 'document', requires: ['container', 'document', ...capabilities], clause,
    recipe: { entries: documentOf(archive) },
    expect: { documentDisposition: { atLeast: disposition, atMost: disposition }, findings: [{ code, atLeast: disposition, atMost: disposition }] },
  });
const clean = (name: string, description: string, clause: string, archive: Archive): AuthoredCase => ({
  name, description, layer: 'document', requires: ['container', 'document'], clause,
  recipe: { entries: documentOf(archive) },
  expect: { documentDisposition: { atLeast: 'IGNORE', atMost: 'IGNORE' }, findings: [] },
});

const missing = malformed('REJECT', 'CDX-E-MANIFEST-FIELD-MISSING');
const badId = malformed('REJECT', 'CDX-E-MANIFEST-ID-MALFORMED');
const badHash = malformed('REJECT', 'CDX-E-MANIFEST-HASH-MALFORMED');
const badReference = malformed('REJECT', 'CDX-E-MANIFEST-REFERENCE-MALFORMED');

/** A draft with one image, whose entry in the asset index is the usual one with `entry` applied. */
function image(entry: Json, files: Record<string, string>): Archive {
  const asset = { id: 'logo', path: 'logo.svg', type: 'image/svg+xml', size: LOGO.length, hash: hashOf(LOGO), ...entry };
  return indexed(JSON.stringify({ version: '0.1', assets: [asset] }), files);
}
const indexed = (index: string | Buffer, files: Record<string, string>): Archive => ({
  manifest: { assets: { images: { count: 1, totalSize: LOGO.length, index: 'assets/images/index.json', hash: hashOf(index) } } },
  files: { 'assets/images/index.json': index, ...files },
});
const unsafe = (name: string, description: string, entry: Json, files: Record<string, string>): AuthoredCase =>
  malformed('REJECT', 'CDX-E-ASSET-PATH-TRAVERSAL')(
    `reject-asset-${name}`, description, 'Asset Embedding section 3.2; State Machine sections 5.4.2, 5.4.3', image(entry, files));

const unusable = (name: string, description: string, entry: Json): AuthoredCase =>
  malformed('WARNING', 'CDX-E-ASSET-INDEX-UNUSABLE')(
    `warn-asset-${name}`, description, 'Asset Embedding section 3.2; State Machine section 5.4.2', image(entry, { 'assets/images/logo.svg': LOGO }));

const BROCHURE = '{"version":"0.1","type":"brochure","defaults":{},"styles":{}}';
const PRESENTATION = '{"version":"0.1","type":"paginated","defaults":{},"styles":{},"pages":[{"number":1,"elements":[]}]}';
/** A draft with one presentation file, whose entry in the manifest is the usual one with `entry` applied. */
const layout = (entry: Json): Archive => ({
  manifest: { presentation: [{ type: 'paginated', path: 'presentation/paginated.json', hash: hashOf(PRESENTATION), ...entry }] },
  files: { 'presentation/paginated.json': PRESENTATION },
});
const CONTINUOUS = '{"version":"0.1","type":"continuous","defaults":{},"styles":{},"sections":[]}';
const RESPONSIVE = '{"version":"0.1","type":"responsive","defaults":{},"styles":{},"breakpoints":[]}';
const PRECISE = JSON.stringify({
  version: '0.1', presentationType: 'precise', targetFormat: 'letter', pageSize: { width: '8.5in', height: '11in' },
  contentHash: DOCUMENT_ID, generatedAt: '2025-01-10T08:00:00Z', pages: [{ number: 1, elements: [] }],
});
/** A draft that declares `file` as a layout of the given type, with the hash of that file. */
const layoutFile = (type: string, file: string): Archive => {
  const path = `presentation/${type}.json`;
  return { manifest: { presentation: [{ type, path, hash: hashOf(file) }] }, files: { [path]: file } };
};
/** `file` with other members. One that is `undefined` is left out. */
const changed = (file: string, members: Json): string => JSON.stringify({ ...JSON.parse(file), ...members });
const wrongKind = (name: string, description: string, type: string, file: string): AuthoredCase =>
  malformed('WARNING', 'CDX-E-PRESENTATION-TYPE-MISMATCH')(
    `warn-presentation-${name}`, description, 'Presentation Layers section 13.3; State Machine section 5.4.2', layoutFile(type, file));
/** A draft with two presentation files, where the `hash` of the second one is `hash`. */
const secondLayout = (hash: string): Archive => {
  const first = layout({});
  return {
    manifest: { presentation: [...(first.manifest?.presentation as Json[]), { type: 'continuous', path: 'presentation/continuous.json', hash }] },
    files: { ...first.files, 'presentation/continuous.json': CONTINUOUS },
  };
};
const twoDefaults = (): Archive => {
  const both = secondLayout(hashOf(CONTINUOUS));
  return { ...both, manifest: { presentation: (both.manifest?.presentation as Json[]).map((entry) => ({ ...entry, default: true })) } };
};
/** A draft that declares one presentation file twice, where each entry is the usual one with its own change applied. */
const layoutTwice = (first: Json, second: Json): Archive => {
  const once = layout({});
  const [declared] = once.manifest?.presentation as Json[];
  return { ...once, manifest: { presentation: [{ ...declared, ...first }, { ...declared, ...second }] } };
};
/** A draft that declares one layout twice, with another layout between the two entries. */
const layoutTwiceApart = (): Archive => {
  const both = secondLayout(hashOf(CONTINUOUS));
  const [paginated, continuous] = both.manifest?.presentation as Json[];
  return { ...both, manifest: { presentation: [paginated, continuous, paginated] } };
};
const declaring = (...extensions: unknown[]): Archive => ({ manifest: { extensions } });
const SEMANTIC_EXTENSION = { id: 'cdx.semantic', version: '0.1', required: false };
const EXTENSION_CLAUSE = 'Manifest section 4.10; State Machine section 5.4.2';
const SKEW_CLAUSE = 'Extensions overview, "Reader behavior on version skew"; State Machine section 5.4.2';
const badExtension = malformed('REJECT', 'CDX-E-MANIFEST-EXTENSION-MALFORMED');
const extensionTwice = malformed('REJECT', 'CDX-E-MANIFEST-EXTENSION-DUPLICATE');

/** `authored`, with one more finding. */
const alsoFinding = (code: string, disposition: Disposition, authored: AuthoredCase): AuthoredCase =>
  ({ ...authored, expect: { ...authored.expect, findings: [...authored.expect.findings, { code, atLeast: disposition, atMost: disposition }] } });
const hashConflict = malformed('REJECT', 'CDX-E-MANIFEST-REFERENCE-HASH-CONFLICT');
/** A draft that gives one file two hashes, and the file does not have the one that `mismatch` is about. */
const twoHashes = (mismatch: string) => (...args: Parameters<typeof hashConflict>): AuthoredCase => alsoFinding(mismatch, 'WARNING', hashConflict(...args));

const SIGNER = { did: 'did:web:example.com' };
const signerPolicy = (signaturePolicy: unknown): Archive =>
  ({ manifest: { signaturePolicy, extensions: [{ id: 'cdx.security', version: '0.1', required: true }] } });
const badSigners = (defect: string, name: string, description: string, signaturePolicy: unknown): AuthoredCase =>
  malformed('REJECT', `CDX-E-MANIFEST-REQUIRED-SIGNER-${defect}`, 'ext:security')(
    `reject-signer-policy-${name}`, description, 'Security Extension section 3.12; State Machine section 5.4.2', signerPolicy(signaturePolicy));

const NOTES_PATH = 'semantic/notes.json';
const NOTES = '{"notes":[]}';
/** A draft with a file that the semantic extension's configuration names in `references`. */
const configured = (references: Json): Archive => ({ manifest: { semantic: references }, files: { [NOTES_PATH]: NOTES } });
const notes = (hash: string): Json => ({ path: NOTES_PATH, hash });
const unboundHash = (name: string, description: string, reference: Json): AuthoredCase =>
  malformed('WARNING', 'CDX-E-CONFIG-REFERENCE-UNBOUND')(
    `warn-config-reference-${name}`, description, 'Security Extension section 9.7; State Machine section 5.4.2', configured({ notes: reference }));

const EMPTY_INDEX = '{"version":"0.1","assets":[]}';
/** A draft that declares the asset categories in `categories`, each with an index that lists nothing. */
const emptyIndexes = (categories: Record<string, Json>): Archive => ({
  manifest: {
    assets: Object.fromEntries(Object.entries(categories).map(([category, entry]) =>
      [category, { count: 0, totalSize: 0, index: `assets/${category}/index.json`, hash: hashOf(EMPTY_INDEX), ...entry }])),
  },
  files: Object.fromEntries(Object.keys(categories).map((category) => [`assets/${category}/index.json`, EMPTY_INDEX])),
});
const badSize = (name: string, description: string, entry: Json, files: Record<string, string> = {}): AuthoredCase =>
  malformed('WARNING', 'CDX-E-ASSET-SIZE-MISMATCH')(
    `warn-asset-${name}`, description, 'Asset Embedding sections 3.2, 4.3, 11.1; State Machine section 5.4.2', image(entry, { 'assets/images/logo.svg': LOGO, ...files }));
/** A draft that names its one asset index as `index`. */
const indexPath = (name: string, description: string, index: string): AuthoredCase =>
  malformed('REJECT', 'CDX-E-ASSET-INDEX-PATH-DIVERGENT')(`reject-asset-index-path-${name}`, description, ASSET_INDEX_CLAUSE, emptyIndexes({ images: { index } }));
/** For a manifest whose only defects are ones that a reader need not check. */
const UNCHECKED: AuthoredCase['expect'] = { documentDisposition: { atLeast: 'IGNORE', atMost: 'WARNING' }, findings: [] };
const badSection = (name: string, section: number, description: string, manifest: Json, files?: Record<string, string>): AuthoredCase =>
  badReference(`reject-manifest-${name}`, description, `Manifest section 4.${section}; State Machine section 5.4.2`, { manifest, files });
const oneDigitShort = (file: string): string => hashOf(file).slice(0, -1);
const ASSET_INDEX_CLAUSE = 'Asset Embedding section 3.1; State Machine section 5.4.2';
const LAYOUT_CLAUSE = 'Manifest section 4.7; State Machine section 5.4.2';

const ACCESS_CONTROL = '{"version":"0.1","accessControl":{"default":{"view":true,"print":false}}}';
const ACCESS_CONTROL_PATH = 'security/access-control.json';
const policy = (accessControl: unknown, file: string | undefined): Archive =>
  ({ manifest: { security: { accessControl } }, files: file === undefined ? {} : { [ACCESS_CONTROL_PATH]: file } });
/** A draft that declares `ACCESS_CONTROL`, and has `file` in its place. */
const policyFile = (file: string | undefined): Archive => policy({ path: ACCESS_CONTROL_PATH, hash: hashOf(ACCESS_CONTROL) }, file);
const DUPLICATE_PRINT = ACCESS_CONTROL.replace('"print":false', '"print":false,"print":true');
const POLICY_CLAUSE = 'Security Extension section 9.9; State Machine section 5.4.2';

const ENCRYPTION_PATH = 'security/encryption.json';
const ENCRYPTION = JSON.stringify({
  version: '0.1', algorithm: 'A256GCM', keyManagement: 'RSA-OAEP-256',
  recipients: [{ id: 'recipient-1', encryptedKey: Buffer.alloc(256, 1).toString('base64') }],
  encryptedContent: [{ iv: Buffer.alloc(12, 2).toString('base64'), tag: Buffer.alloc(16, 3).toString('base64'), path: 'extras/notes.txt.enc' }],
});
const PARENT = `sha256:${'a'.repeat(64)}`;
const badLineage = (name: string, description: string, lineage: unknown): AuthoredCase =>
  malformed('WARNING', 'CDX-E-MANIFEST-LINEAGE-MALFORMED')(
    `warn-lineage-${name}`, description, 'Manifest section 4.13; State Machine section 5.4.2', { manifest: { lineage } });

const NOT_UTF8 = 'Document Hashing section 4.3.2; State Machine section 5.4.2';

export const MALFORMED_FIXTURES: AuthoredCase[] = [
  // --- required manifest fields -------------------------------------------------------
  missing('reject-manifest-id-missing', 'The manifest has no `id`.', 'Manifest section 4.2; State Machine section 5.4.2', { manifest: { id: undefined } }),
  missing('reject-manifest-created-missing', 'The manifest has no `created`.', 'Manifest section 4.4; State Machine section 5.4.2', { manifest: { created: undefined } }),
  missing('reject-manifest-modified-missing', 'The manifest has no `modified`.', 'Manifest section 4.5; State Machine section 5.4.2', { manifest: { modified: undefined } }),
  malformed('REJECT', 'CDX-E-MANIFEST-TIMESTAMP-MALFORMED')('reject-manifest-created-mistyped',
    'The `created` of the manifest is a number.', 'Manifest section 4.4; State Machine section 5.4.2', { manifest: { created: 1736496000 } }),
  malformed('REJECT', 'CDX-E-MANIFEST-TIMESTAMP-MALFORMED')('reject-manifest-modified-mistyped',
    'The `modified` of the manifest is `null`.', 'Manifest section 4.5; State Machine section 5.4.2', { manifest: { modified: null } }),
  badId('reject-manifest-id-malformed', 'The `id` of a draft is `garbage`, which is neither `pending` nor a hash.',
    'Manifest section 4.2; State Machine section 5.4.2', { manifest: { id: 'garbage' } }),
  badId('reject-manifest-id-uppercase', 'The `id` of a review document is its document ID with the digest in capital letters.',
    'Manifest section 4.2; Document Hashing section 3.1; State Machine section 5.4.2',
    { manifest: { state: 'review', id: DOCUMENT_ID.replace(/:.*/, (digest) => digest.toUpperCase()) } }),
  badId('reject-manifest-id-short', 'The `id` of a review document is its document ID without the last digit of the digest.',
    'Manifest section 4.2; Document Hashing section 3.2; State Machine section 5.4.2', { manifest: { state: 'review', id: DOCUMENT_ID.slice(0, -1) } }),
  badId('reject-manifest-id-algorithm-unlisted', 'The `id` of a draft that declares version 0.2 uses `sha3-384`, which is not in the list of hash algorithms.',
    'Manifest section 4.2; Document Hashing section 3.2; State Machine section 5.4.2', { manifest: { cdx: '0.2', id: `sha3-384:${'a'.repeat(96)}` } }),

  // --- sections of the manifest, and its paths without a hash -------------------------
  badSection('assets-null', 8, 'The `assets` in the manifest of a draft is `null`.', { assets: null }),
  badSection('security-not-an-object', 9, 'The `security` in the manifest of a draft is a path, not an object.', { security: 'security/access-control.json' }),
  badSection('phantoms-not-an-object', 12, 'The `phantoms` in the manifest of a draft is a path, not an object.', { phantoms: 'phantoms/clusters.json' }),
  badSection('phantoms-null', 12, 'The `phantoms` in the manifest of a draft is `null`.', { phantoms: null }),
  badSection('academic-null', 17, 'The `academic` in the manifest of a draft is `null`.', { academic: null }),
  badSection('semantic-not-an-object', 17, 'The `semantic` in the manifest of a draft is an array of references, not an object.', { semantic: [notes(hashOf(NOTES))] }, { [NOTES_PATH]: NOTES }),
  badSection('semantic-null', 17, 'The `semantic` in the manifest of a draft is `null`.', { semantic: null }),
  badSection('legal-not-an-object', 17, 'The `legal` in the manifest of a draft is `true`.', { legal: true }),
  badSection('legal-null', 17, 'The `legal` in the manifest of a draft is `null`.', { legal: null }),
  badSection('collaboration-not-an-object', 17, 'The `collaboration` in the manifest of a draft is a path, not an object.', { collaboration: 'collaboration/comments.json' }),
  badSection('collaboration-null', 17, 'The `collaboration` in the manifest of a draft is `null`.', { collaboration: null }),
  badSection('custom-null', 11, 'The `metadata.custom` in the manifest of a draft is `null`.', { metadata: { dublinCore: 'metadata/dublin-core.json', custom: null } }),
  badSection('custom-not-an-object', 11, 'The `metadata.custom` in the manifest of a draft is an array of paths, not an object.',
    { metadata: { dublinCore: 'metadata/dublin-core.json', custom: ['metadata/notes.json'] } }),
  badSection('custom-path-mistyped', 11, 'One of the two custom metadata files in the manifest of a draft is an object, not a path.',
    { metadata: { dublinCore: 'metadata/dublin-core.json', custom: { summary: 'metadata/dublin-core.json', notes: { path: 'metadata/notes.json' } } } }),
  badSection('custom-path-null', 11, 'One of the two custom metadata files in the manifest of a draft is `null`.',
    { metadata: { dublinCore: 'metadata/dublin-core.json', custom: { summary: 'metadata/dublin-core.json', notes: null } } }),
  badSection('jsonld-path-mistyped', 11, 'The `metadata.jsonld` in the manifest of a draft is an object, not a path.',
    { metadata: { dublinCore: 'metadata/dublin-core.json', jsonld: { path: 'metadata/jsonld.json' } } }),
  badSection('provenance-path-mistyped', 15, 'The `provenance` in the manifest of a draft is an object, not a path.', { provenance: { path: 'provenance/record.json' } }),
  badSection('provenance-path-null', 15, 'The `provenance` in the manifest of a draft is `null`.', { provenance: null }),
  missing('reject-manifest-phantoms-clusters-missing', 'The `phantoms` in the manifest of a draft is an empty object.', 'Manifest section 4.12; State Machine section 5.4.2', { manifest: { phantoms: {} } }),
  badSection('clusters-path-null', 12, 'The `phantoms.clusters` in the manifest of a draft is `null`.', { phantoms: { clusters: null } }),
  badSection('comments-path-mistyped', 17, 'The `collaboration.comments` in the manifest of a draft is an array of paths.', { collaboration: { comments: ['collaboration/comments.json'] } }),
  badSection('changes-path-null', 17, 'The `collaboration.changes` in the manifest of a draft is `null`.', { collaboration: { changes: null } }),
  badSection('signatures-path-mistyped', 9, 'The `security.signatures` in the manifest of a draft is an object, not a path.', { security: { signatures: { path: 'security/signatures.json' } } }),
  badSection('encryption-path-mistyped', 9, 'The `security.encryption` in the manifest of a draft is `false`.', { security: { encryption: false } }),
  badSection('bibliography-not-an-object', 17, 'The `semantic.bibliography` in the manifest of a draft is the path of a file in the archive, not an object.',
    { semantic: { bibliography: NOTES_PATH } }, { [NOTES_PATH]: NOTES }),
  badSection('glossary-null', 17, 'The `semantic.glossary` in the manifest of a draft is `null`.', { semantic: { glossary: null } }),
  badSection('numbering-not-an-object', 17, 'The `academic.numbering` in the manifest of a draft is an array of references, not an object.', { academic: { numbering: [notes(hashOf(NOTES))] } },
    { [NOTES_PATH]: NOTES }),
  badSection('numbering-path-mistyped', 17, 'The `path` of the `academic.numbering` in the manifest of a draft is a number.', { academic: { numbering: { path: 7 } } }),
  badSection('bibliography-path-null', 17, 'The `path` of the `semantic.bibliography` in the manifest of a draft is `null`.', { semantic: { bibliography: { path: null } } }),
  badSection('glossary-path-mistyped', 17, 'The `path` of the `semantic.glossary` in the manifest of a draft is an array.', { semantic: { glossary: { path: ['semantic/glossary.json'] } } }),
  clean('positive-manifest-security-null', 'The `security` in the manifest of a draft is `null`.', 'Manifest section 4.9', { manifest: { security: null } }),
  clean('positive-manifest-security-members-null', 'The `signatures`, the `encryption` and the `accessControl` in the `security` of a draft are `null`.',
    'Manifest section 4.9; State Machine section 5.4.2', { manifest: { security: { signatures: null, encryption: null, accessControl: null } } }),
  {
    ...clean('positive-manifest-unchecked-members',
      'The manifest of a draft declares two layouts, each with the string `yes` as its `default` and numbers as its `contentHash` and `generated`, and an asset category with a wrong `count` and a string as its `totalSize`.',
      'Manifest sections 4.7, 4.8, 5.1', {
        manifest: {
          presentation: (twoDefaults().manifest?.presentation as Json[]).map((entry) => ({ ...entry, default: 'yes', contentHash: 7, generated: 7 })),
          ...emptyIndexes({ images: { count: 3, totalSize: '0' } }).manifest,
        },
        files: { ...twoDefaults().files, ...emptyIndexes({ images: {} }).files },
      }),
    expect: UNCHECKED,
  },
  {
    ...clean('positive-manifest-unchecked-advisory-members',
      'In the manifest of a draft, `hashAlgorithm` and `profile` are numbers, and so are the `compression`, `merkleRoot` and `construction` of `content` and the `branch` and `note` of `lineage`. The `blockCount` of `content` and the `version` and `depth` of `lineage` are strings.',
      'Manifest section 5.1', {
        manifest: {
          hashAlgorithm: 7, profile: 7, content: { path: 'content/document.json', hash: hashOf(CONTENT), compression: 7, merkleRoot: 7, construction: 7, blockCount: 'one' },
          lineage: { parent: PARENT, version: 'two', depth: 'two', branch: 7, note: 7 },
        },
      }),
    expect: UNCHECKED,
  },

  // --- references with a hash, and the files that they name ---------------------------
  badHash('reject-content-hash-missing', 'The `content` in the manifest of a draft has no `hash`.', 'Manifest section 4.6; State Machine section 5.4.2',
    { manifest: { content: { path: 'content/document.json' } } }),
  badHash('reject-content-hash-truncated', 'The `hash` of the `content` in the manifest of a draft is one digit short.', 'Manifest section 4.6; State Machine section 5.4.2',
    { manifest: { content: { path: 'content/document.json', hash: oneDigitShort(CONTENT) } } }),
  badReference('reject-asset-index-path-missing', 'The manifest of a draft declares an asset category without its `index`, and the archive has the index of that category.',
    ASSET_INDEX_CLAUSE, emptyIndexes({ images: { index: undefined } })),
  indexPath('current-segment', 'The manifest of a draft gives the path of an asset index as `./assets/images/index.json`, and the archive has the index of that category.', './assets/images/index.json'),
  indexPath('empty-segment', 'The manifest of a draft gives the path of an asset index as `assets//images/index.json`, and the archive has the index of that category.', 'assets//images/index.json'),
  indexPath('parent-segment', 'The manifest of a draft gives the path of an asset index as `assets/fonts/../images/index.json`, and the archive has the index of that category.',
    'assets/fonts/../images/index.json'),
  indexPath('case', 'The manifest of a draft gives the path of an asset index as `assets/Images/index.json`, and the archive has the index of that category in `assets/images/`.', 'assets/Images/index.json'),
  badHash('reject-asset-index-hash-missing', 'The manifest of a draft declares an asset index without its `hash`, and the archive has that index.', ASSET_INDEX_CLAUSE,
    emptyIndexes({ images: { hash: undefined } })),
  badHash('reject-asset-index-hash-truncated', 'The `hash` of an asset index in the manifest of a draft is one digit short.', ASSET_INDEX_CLAUSE,
    emptyIndexes({ images: { hash: oneDigitShort(EMPTY_INDEX) } })),
  badHash('reject-asset-index-second-hash-malformed',
    'The manifest of a draft declares two asset categories. The `hash` of the first one is right, and that of the second one is `garbage`.', ASSET_INDEX_CLAUSE,
    emptyIndexes({ images: {}, fonts: { hash: 'garbage' } })),
  badHash('reject-asset-index-hash-malformed-part-missing',
    'The `hash` of an asset index in the manifest of a draft is `garbage`, and the archive does not have that index.', ASSET_INDEX_CLAUSE,
    { manifest: { assets: { images: { count: 0, totalSize: 0, index: 'assets/images/index.json', hash: 'garbage' } } } }),
  badHash('reject-presentation-hash-malformed', 'The `hash` of a layout in the manifest of a draft is `garbage`.', LAYOUT_CLAUSE, layout({ hash: 'garbage' })),
  badHash('reject-presentation-hash-missing', 'A layout in the manifest of a draft has no `hash`.', LAYOUT_CLAUSE, layout({ hash: undefined })),
  badHash('reject-presentation-hash-uppercase', 'The digits of the `hash` of a layout in the manifest of a draft are in upper case.', LAYOUT_CLAUSE,
    layout({ hash: `sha256:${hashOf(PRESENTATION).slice('sha256:'.length).toUpperCase()}` })),
  badHash('reject-presentation-second-hash-malformed',
    'The manifest of a draft declares two layouts. The `hash` of the first one is right, and that of the second one is `garbage`.', LAYOUT_CLAUSE, secondLayout('garbage')),
  badReference('reject-presentation-path-missing', 'A layout in the manifest of a draft has no `path`.', LAYOUT_CLAUSE,
    { ...layout({ path: undefined }), files: {} }),
  badReference('reject-presentation-type-missing', 'A layout in the manifest of a draft has no `type`.', LAYOUT_CLAUSE, layout({ type: undefined })),
  badReference('reject-presentation-not-an-array', 'The `presentation` in the manifest of a draft is one layout, not an array.', LAYOUT_CLAUSE,
    { ...layout({}), manifest: { presentation: (layout({}).manifest?.presentation as Json[])[0] } }),
  badReference('reject-presentation-null', 'The `presentation` in the manifest of a draft is `null`.', LAYOUT_CLAUSE, { manifest: { presentation: null } }),
  malformed('REJECT', 'CDX-E-MANIFEST-PRESENTATION-DUPLICATE')('reject-presentation-duplicate', 'The manifest of a draft declares one layout twice.', LAYOUT_CLAUSE, layoutTwice({}, {})),
  malformed('REJECT', 'CDX-E-MANIFEST-PRESENTATION-DUPLICATE')('reject-presentation-duplicate-default',
    'The manifest of a draft declares one layout twice. Only the second entry is the default.', LAYOUT_CLAUSE, layoutTwice({}, { default: true })),
  malformed('REJECT', 'CDX-E-MANIFEST-PRESENTATION-DUPLICATE')('reject-presentation-duplicate-apart',
    'The manifest of a draft declares three layouts, and the third one is the first one again.', LAYOUT_CLAUSE, layoutTwiceApart()),
  twoHashes('CDX-E-PRESENTATION-HASH-MISMATCH')('reject-presentation-hash-conflict',
    'The manifest of a draft declares one layout twice, with the hashes of two other files.', 'State Machine section 5.4.2',
    layoutTwice({ hash: hashOf(CONTINUOUS) }, { hash: hashOf(BROCHURE) })),
  twoHashes('CDX-E-CONFIG-FILE-HASH-MISMATCH')('reject-config-hash-conflict',
    'Two references in the configuration of the semantic extension name one file, with the hashes of two other files.',
    'Security Extension section 9.7; State Machine section 5.4.2', configured({ notes: notes(hashOf(PRESENTATION)), remarks: notes(hashOf(CONTINUOUS)) })),
  twoHashes('CDX-E-CONFIG-FILE-HASH-MISMATCH')('reject-hash-conflict-presentation-config',
    'The manifest of a draft declares a layout with its hash. The configuration of the semantic extension names the same file with the hash of another one.', 'State Machine section 5.4.2',
    { ...layout({}), manifest: { ...layout({}).manifest, semantic: { notes: { path: 'presentation/paginated.json', hash: hashOf(CONTINUOUS) } } } }),
  twoHashes('CDX-E-CONFIG-FILE-HASH-MISMATCH')('reject-hash-conflict-content-config',
    'The configuration of the semantic extension names the content file of a draft with the hash of another file.', 'State Machine section 5.4.2',
    { manifest: { semantic: { notes: { path: 'content/document.json', hash: hashOf(NOTES) } } } }),
  twoHashes('CDX-E-CONFIG-FILE-HASH-MISMATCH')('reject-hash-conflict-access-control-config',
    'The manifest of a draft declares the access-control file with its hash. The configuration of the semantic extension names the same file with the hash of another one.', 'State Machine section 5.4.2',
    { ...policyFile(ACCESS_CONTROL), manifest: { ...policyFile(ACCESS_CONTROL).manifest, semantic: { notes: { path: ACCESS_CONTROL_PATH, hash: hashOf(NOTES) } } } }),
  twoHashes('CDX-E-CONFIG-FILE-HASH-MISMATCH')('reject-hash-conflict-asset-index-config',
    'The manifest of a draft declares an asset index with its hash. The configuration of the semantic extension names the same file with the hash of another one.', 'State Machine section 5.4.2',
    { ...image({}, { 'assets/images/logo.svg': LOGO }), manifest: { ...image({}, {}).manifest, semantic: { notes: { path: 'assets/images/index.json', hash: hashOf(NOTES) } } } }),
  malformed('REJECT', 'CDX-E-MANIFEST-REFERENCE-HASH-CONFLICT', 'hash:sha-512')('reject-hash-conflict-two-algorithms',
    'Two references in the configuration of the semantic extension name one file, one with its SHA-256 hash and the other with its SHA-512 hash.', 'State Machine section 5.4.2',
    configured({ notes: notes(hashOf(NOTES)), remarks: notes(hashBytes('sha512', Buffer.from(NOTES))) })),
  malformed('WARNING', 'CDX-E-MANIFEST-PRESENTATION-TYPE-UNKNOWN')('warn-presentation-type-unknown',
    'The `type` of a layout in the manifest of a draft is `brochure`, and so is the one in its file.', 'Manifest section 4.7; Presentation Layers section 13.3; State Machine section 5.4.2',
    { manifest: layout({ type: 'brochure', hash: hashOf(BROCHURE) }).manifest, files: { 'presentation/paginated.json': BROCHURE } }),
  malformed('WARNING', 'CDX-E-MANIFEST-PRESENTATION-DEFAULT-AMBIGUOUS')('warn-presentation-default-twice',
    'The manifest of a draft declares two layouts, and both are the default.', LAYOUT_CLAUSE, twoDefaults()),
  clean('positive-presentation-every-type', 'The manifest of a draft declares a layout of each type, and each file has the structure of its type. The `sections` and the `breakpoints` are empty.',
    'Presentation Layers section 13.3', {
      manifest: { presentation: [['paginated', PRESENTATION], ['continuous', CONTINUOUS], ['responsive', RESPONSIVE], ['precise', PRECISE]]
        .flatMap(([type, file]) => layoutFile(type, file).manifest?.presentation as Json[]) },
      files: { 'presentation/paginated.json': PRESENTATION, 'presentation/continuous.json': CONTINUOUS, 'presentation/responsive.json': RESPONSIVE, 'presentation/precise.json': PRECISE },
    }),
  clean('positive-presentation-pages-empty', 'The file of a paginated layout of a draft has an empty `pages`.', 'Presentation Layers section 13.3',
    layoutFile('paginated', changed(PRESENTATION, { pages: [] }))),
  clean('positive-presentation-stale', 'The `contentHash` of a precise layout of a draft is the ID of another document.', 'Presentation Layers section 12.7; State Machine section 5.4.2', (() => {
    const { manifest, files } = layoutFile('precise', changed(PRECISE, { contentHash: PARENT }));
    return { manifest: { ...manifest, id: DOCUMENT_ID }, files };
  })()),
  malformed('WARNING', 'CDX-E-PRESENTATION-TYPE-MISMATCH')('warn-presentation-type-differs-in-second-entry',
    'The manifest of a draft declares a paginated layout, which is the default, and then a continuous one. The file of the second is a paginated layout.',
    'Presentation Layers section 13.3; State Machine section 5.4.2', {
      manifest: { presentation: [...layout({ default: true }).manifest?.presentation as Json[], ...layoutFile('continuous', PRESENTATION).manifest?.presentation as Json[]] },
      files: { ...layout({}).files, ...layoutFile('continuous', PRESENTATION).files },
    }),
  wrongKind('type-differs', 'The manifest of a draft declares a continuous layout, and the file is a paginated one.', 'continuous', PRESENTATION),
  wrongKind('type-missing', 'The file of a continuous layout of a draft has no `type`.', 'continuous', changed(CONTINUOUS, { type: undefined })),
  wrongKind('precise-without-presentation-type', 'The file of a precise layout of a draft has the `type` `precise` and no `presentationType`.', 'precise',
    changed(PRECISE, { presentationType: undefined, type: 'precise' })),
  wrongKind('precise-as-paginated', 'The manifest of a draft declares a paginated layout, and the file is a precise one.', 'paginated', PRECISE),
  wrongKind('paginated-as-precise', 'The manifest of a draft declares a precise layout, and the file is a paginated one.', 'precise', PRESENTATION),
  wrongKind('pages-missing', 'The file of a paginated layout of a draft has no `pages`.', 'paginated', changed(PRESENTATION, { pages: undefined })),
  wrongKind('sections-missing', 'The file of a continuous layout of a draft has no `sections`.', 'continuous', changed(CONTINUOUS, { sections: undefined })),
  wrongKind('breakpoints-not-an-array', 'The `breakpoints` in the file of a responsive layout of a draft is an object, not an array.', 'responsive', changed(RESPONSIVE, { breakpoints: {} })),
  wrongKind('precise-pages-missing', 'The file of a precise layout of a draft has no `pages`.', 'precise', changed(PRECISE, { pages: undefined })),
  wrongKind('precise-pages-empty', 'The `pages` in the file of a precise layout of a draft is an empty array.', 'precise', changed(PRECISE, { pages: [] })),
  wrongKind('array-of-another-type', 'The file of a continuous layout of a draft has `pages` beside its `sections`.', 'continuous', changed(CONTINUOUS, { pages: [] })),
  wrongKind('not-an-object', 'The file of a paginated layout of a draft is an array of pages, not an object.', 'paginated', '[{"number":1,"elements":[]}]'),
  alsoFinding('CDX-E-PRESENTATION-HASH-MISMATCH', 'WARNING', malformed('WARNING', 'CDX-E-PRESENTATION-TYPE-MISMATCH')('warn-presentation-type-and-hash-differ',
    'The manifest of a draft declares a continuous layout with its hash, and the file is a paginated one.', 'Presentation Layers sections 12, 13.3; State Machine section 5.4.2',
    { ...layoutFile('continuous', CONTINUOUS), files: { 'presentation/continuous.json': PRESENTATION } })),
  clean('positive-config-file-named-twice', 'Two references in the configuration of the semantic extension name one file, both with its hash.', 'Security Extension section 9.7',
    configured({ notes: notes(hashOf(NOTES)), remarks: notes(hashOf(NOTES)) })),
  unboundHash('path-missing', 'The configuration of the semantic extension has the hash of a file without its `path`.', { hash: hashOf(NOTES) }),
  unboundHash('hash-malformed', 'The configuration of the semantic extension names a file with a `hash` that is one digit short.', { path: NOTES_PATH, hash: oneDigitShort(NOTES) }),
  unboundHash('extra-member', 'The configuration of the semantic extension names a file with its hash and a `compression`.', { path: NOTES_PATH, hash: hashOf(NOTES), compression: 'none' }),

  // --- extensions and the signer policy -----------------------------------------------
  badExtension('reject-extensions-not-an-array', 'The `extensions` in the manifest of a draft is one entry, not an array.', EXTENSION_CLAUSE, { manifest: { extensions: SEMANTIC_EXTENSION } }),
  badExtension('reject-extensions-null', 'The `extensions` in the manifest of a draft is `null`.', EXTENSION_CLAUSE, { manifest: { extensions: null } }),
  badExtension('reject-extension-not-an-object', 'An entry of `extensions` in the manifest of a draft is the string `cdx.semantic`.', EXTENSION_CLAUSE, declaring('cdx.semantic')),
  badExtension('reject-extension-id-missing', 'An extension in the manifest of a draft has no `id`.', EXTENSION_CLAUSE, declaring({ ...SEMANTIC_EXTENSION, id: undefined })),
  badExtension('reject-extension-version-missing', 'An extension in the manifest of a draft has no `version`.', EXTENSION_CLAUSE, declaring({ ...SEMANTIC_EXTENSION, version: undefined })),
  badExtension('reject-extension-required-missing', 'An extension in the manifest of a draft has no `required`.', EXTENSION_CLAUSE, declaring({ ...SEMANTIC_EXTENSION, required: undefined })),
  badExtension('reject-extension-required-mistyped', 'The `required` of an extension in the manifest of a draft is the string `false`.', EXTENSION_CLAUSE,
    declaring({ ...SEMANTIC_EXTENSION, required: 'false' })),
  badExtension('reject-extension-config-not-an-object', 'The `config` of an optional extension in the manifest of a draft is a path, not an object.', EXTENSION_CLAUSE,
    declaring({ ...SEMANTIC_EXTENSION, config: NOTES_PATH })),
  badExtension('reject-extension-config-null', 'The `config` of an optional extension in the manifest of a draft is `null`.', EXTENSION_CLAUSE, declaring({ ...SEMANTIC_EXTENSION, config: null })),
  badExtension('reject-extension-config-array-required', 'The `config` of a required extension in the manifest of a draft is an array.', EXTENSION_CLAUSE,
    declaring({ ...SEMANTIC_EXTENSION, required: true, config: [] })),
  extensionTwice('reject-extension-duplicate', 'The manifest of a draft declares one extension twice, as optional and as required.', EXTENSION_CLAUSE,
    declaring(SEMANTIC_EXTENSION, { ...SEMANTIC_EXTENSION, required: true })),
  extensionTwice('reject-extension-duplicate-equal', 'The manifest of a draft declares one extension twice, in two equal entries.', EXTENSION_CLAUSE,
    declaring(SEMANTIC_EXTENSION, SEMANTIC_EXTENSION)),
  extensionTwice('reject-extension-duplicate-apart', 'The manifest of a draft declares three extensions, and the third one is the first one again.', EXTENSION_CLAUSE,
    declaring(SEMANTIC_EXTENSION, { ...SEMANTIC_EXTENSION, id: 'cdx.academic' }, SEMANTIC_EXTENSION)),
  malformed('REJECT', 'CDX-E-EXTENSION-REQUIRED-UNSUPPORTED')('reject-extension-version-without-major', 'The `version` of a required extension in the manifest of a draft is `next`.',
    SKEW_CLAUSE, declaring({ ...SEMANTIC_EXTENSION, version: 'next', required: true })),
  alsoFinding('CDX-E-BLOCK-TYPE-UNKNOWN-NAMESPACED', 'IGNORE', malformed('IGNORE', 'CDX-E-EXTENSION-OPTIONAL-UNSUPPORTED')('ignore-extension-version-without-major',
    'The `version` of an optional extension in the manifest of a draft is `next`, so a reader does not check the block of that extension, which has no `definition`.', SKEW_CLAUSE,
    { ...declaring({ ...SEMANTIC_EXTENSION, version: 'next' }), files: { 'content/document.json': '{"version":"0.1","blocks":[{"type":"semantic:term","term":"Reader"}]}' } })),
  clean('positive-manifest-empty-arrays', 'The `presentation` and the `extensions` in the manifest of a draft are empty arrays.', 'Manifest sections 4.7, 4.10',
    { manifest: { presentation: [], extensions: [] } }),
  badSigners('SET-INVALID', 'not-an-object', 'The `signaturePolicy` of a draft is an array of signers, not an object that has one.', [SIGNER]),
  badSigners('SET-INVALID', 'null', 'The `signaturePolicy` of a draft is `null`.', null),
  badSigners('SET-INVALID', 'threshold', 'The `signaturePolicy` of a draft has a `threshold` beside its `requiredSigners`.', { requiredSigners: [SIGNER], threshold: 1 }),
  badSigners('SET-INVALID', 'signers-missing', 'The `signaturePolicy` of a draft has no `requiredSigners`.', {}),
  badSigners('SET-INVALID', 'empty', 'The `signaturePolicy` of a draft requires no signer.', { requiredSigners: [] }),
  badSigners('KIND-AMBIGUOUS', 'kind-missing', 'A required signer of a draft has no member.', { requiredSigners: [SIGNER, {}] }),
  badSigners('KIND-AMBIGUOUS', 'kind-unknown', 'The one member of a required signer of a draft is `name`, which is no kind of identity.', { requiredSigners: [{ name: 'Alice' }] }),
  badSigners('KIND-AMBIGUOUS', 'two-kinds', 'A required signer of a draft has two kinds of identity.', { requiredSigners: [{ ...SIGNER, jkt: 'A'.repeat(43) }] }),
  badSigners('KIND-AMBIGUOUS', 'extra-member', 'A required signer of a draft has a `name` beside its identity.', { requiredSigners: [{ ...SIGNER, name: 'Alice' }] }),
  badSigners('ID-MALFORMED', 'identity-malformed', 'The `did` of a required signer of a draft has a fragment.', { requiredSigners: [{ did: `${SIGNER.did}#key-1` }] }),
  badSigners('ID-MALFORMED', 'thumbprint-malformed', 'The `x5tS256` of a required signer of a draft has a `=` at its end.', { requiredSigners: [{ x5tS256: `${'A'.repeat(43)}=` }] }),
  badSigners('DUPLICATE', 'duplicate', 'A draft requires one signer twice.', { requiredSigners: [SIGNER, SIGNER] }),

  badHash('reject-access-control-hash-malformed', 'The `hash` of the access-control file in the manifest of a draft is `garbage`.', POLICY_CLAUSE,
    policy({ path: ACCESS_CONTROL_PATH, hash: 'garbage' }, ACCESS_CONTROL)),
  badHash('reject-access-control-hash-truncated', 'The `hash` of the access-control file in the manifest of a draft is one digit short.', POLICY_CLAUSE,
    policy({ path: ACCESS_CONTROL_PATH, hash: oneDigitShort(ACCESS_CONTROL) }, ACCESS_CONTROL)),
  badHash('reject-access-control-hash-missing', 'The manifest of a draft names an access-control file without its `hash`.', POLICY_CLAUSE,
    policy({ path: ACCESS_CONTROL_PATH }, ACCESS_CONTROL)),
  badReference('reject-access-control-path-missing', 'The manifest of a draft has the hash of an access-control file without its `path`.', POLICY_CLAUSE,
    policy({ hash: hashOf(ACCESS_CONTROL) }, ACCESS_CONTROL)),
  badReference('reject-access-control-not-object', 'The `accessControl` in the manifest of a draft is a path, not an object with a `path` and a `hash`.', POLICY_CLAUSE,
    policy(ACCESS_CONTROL_PATH, ACCESS_CONTROL)),
  malformed('REJECT', 'CDX-E-PART-DUPLICATE-KEYS')('reject-access-control-duplicate-keys',
    'The access-control file of a draft has two `print` members in one object, the first one `false` and the second one `true`. It has the hash that the manifest declares.',
    'Document Hashing section 4.3.2; State Machine sections 5.4.2, 5.4.3', policy({ path: ACCESS_CONTROL_PATH, hash: hashOf(DUPLICATE_PRINT) }, DUPLICATE_PRINT)),
  clean('positive-access-control-file',
    'The manifest of a draft names an access-control file, and the archive has that file, with the hash that the manifest declares.', POLICY_CLAUSE, policyFile(ACCESS_CONTROL)),
  clean('positive-access-control-storage-hint',
    'The reference to the access-control file in the manifest of a draft has a `compression` beside its `path` and `hash`.', 'Security Extension section 9.9',
    policy({ path: ACCESS_CONTROL_PATH, hash: hashOf(ACCESS_CONTROL), compression: 'none' }, ACCESS_CONTROL)),
  malformed('WARNING', 'CDX-E-PART-MISSING-BOUND')('warn-access-control-part-missing',
    'The manifest of a draft names an access-control file that is not in the archive.', POLICY_CLAUSE, policyFile(undefined)),
  malformed('WARNING', 'CDX-E-PART-MISSING-BOUND')('warn-access-control-unparseable',
    'The access-control file of a draft is not JSON. It has the hash that the manifest declares.', POLICY_CLAUSE,
    policy({ path: ACCESS_CONTROL_PATH, hash: hashOf(ACCESS_CONTROL.slice(0, -2)) }, ACCESS_CONTROL.slice(0, -2))),
  malformed('WARNING', 'CDX-E-ACCESS-CONTROL-HASH-MISMATCH')('warn-access-control-hash-mismatch',
    'The access-control file of a draft allows printing. The manifest declares the hash of a file that forbids it.',
    'Document Hashing section 6.3; Security Extension section 9.9; State Machine section 5.4.2', policyFile(ACCESS_CONTROL.replace('"print":false', '"print":true'))),
  malformed('WARNING', 'CDX-E-ACCESS-CONTROL-HASH-MISMATCH', 'hash:sha-512')('warn-access-control-hash-mismatch-sha512',
    'The access-control file of a draft allows printing. The manifest declares the SHA-512 hash of a file that forbids it.',
    'Document Hashing sections 3.2, 6.3; Security Extension section 9.9; State Machine section 5.4.2',
    policy({ path: ACCESS_CONTROL_PATH, hash: hashBytes('sha512', Buffer.from(ACCESS_CONTROL)) }, ACCESS_CONTROL.replace('"print":false', '"print":true'))),

  clean('positive-encryption-file', 'The manifest of a draft names an encryption metadata file, and the archive has that file. It encrypts one file, which the manifest does not name.',
    'Security Extension section 9.8; State Machine section 5.4.2', { manifest: { security: { encryption: ENCRYPTION_PATH } }, files: { [ENCRYPTION_PATH]: ENCRYPTION, 'extras/notes.txt.enc': Buffer.alloc(32, 4) } }),
  malformed('REJECT', 'CDX-E-MANIFEST-PATH-TRAVERSAL')('reject-encryption-path-traversal',
    'The `security.encryption` in the manifest of a draft is `../encryption.json`, which escapes the archive root.', 'State Machine sections 5.4.2, 5.4.3',
    { manifest: { security: { encryption: '../encryption.json' } } }),
  malformed('WARNING', 'CDX-E-PART-MISSING-UNBOUND')('warn-encryption-part-missing',
    'The manifest of a draft names an encryption metadata file that is not in the archive.', 'Security Extension section 9.8; State Machine section 5.4.2',
    { manifest: { security: { encryption: ENCRYPTION_PATH } } }),
  malformed('WARNING', 'CDX-E-EXTENSION-DATA-PART-UNPARSEABLE')('warn-encryption-unparseable',
    'The encryption metadata file of a draft is not JSON.', 'Security Extension section 9.8; State Machine section 5.4.2',
    { manifest: { security: { encryption: ENCRYPTION_PATH } }, files: { [ENCRYPTION_PATH]: '{"version":"0.1","algorithm":' } }),

  malformed('WARNING', 'CDX-E-EXTENSION-DATA-PART-UNPARSEABLE')('warn-encryption-unparseable-named-twice',
    'The manifest of a draft names one file as its encryption metadata and as its signatures, and that file is not JSON. A reader without the security extension still checks it as the encryption metadata.',
    'Security Extension section 9.8; State Machine section 5.4.2',
    { manifest: { security: { encryption: ENCRYPTION_PATH, signatures: ENCRYPTION_PATH } }, files: { [ENCRYPTION_PATH]: '{"version":"0.1","algorithm":' } }),

  // --- lineage ------------------------------------------------------------------------
  clean('positive-lineage-merged', 'The lineage of a draft has a parent, two ancestors and a second merge parent, each a well-formed hash.', 'Manifest section 4.13',
    { manifest: { lineage: { parent: PARENT, ancestors: [PARENT, `sha256:${'c'.repeat(64)}`], version: 3, depth: 2, mergedFrom: [`sha256:${'d'.repeat(64)}`] } } }),
  clean('positive-lineage-null', 'The `lineage` of a draft is `null`.', 'Manifest section 4.13', { manifest: { lineage: null } }),
  badLineage('not-an-object', 'The `lineage` of a draft is the ID of its parent, not an object.', PARENT),
  badLineage('ancestors-not-an-array', 'The `ancestors` in the lineage of a draft is one ID, not an array.', { parent: PARENT, ancestors: PARENT }),
  badLineage('parent-truncated', 'The `parent` in the lineage of a draft is one digit short.', { parent: PARENT.slice(0, -1) }),
  badLineage('parent-malformed', 'The `parent` in the lineage of a draft is `garbage`.', { parent: 'garbage' }),
  badLineage('parent-pending', 'The `parent` in the lineage of a draft is `pending`.', { parent: 'pending' }),
  badLineage('ancestor-malformed', 'The second entry of `ancestors` in the lineage of a draft is `garbage`.', { parent: PARENT, ancestors: [PARENT, 'garbage'] }),
  badLineage('merge-parent-malformed', 'The one entry of `mergedFrom` in the lineage of a draft is a hash without its algorithm.',
    { parent: PARENT, mergedFrom: ['b'.repeat(64)] }),

  // --- paths in an asset index --------------------------------------------------------
  unsafe('path-parent-segment', 'An asset index gives the path `../../logo.svg`. The archive has a file `logo.svg` at its root, with the hash that the index declares.',
    { path: '../../logo.svg' }, { 'logo.svg': LOGO }),
  unsafe('path-other-category', 'The index of the category `images` gives the path `../embeds/logo.svg`, and the archive has that file, with the hash that the index declares.',
    { path: '../embeds/logo.svg' }, { 'assets/embeds/logo.svg': LOGO }),
  unsafe('path-outside-archive', 'An asset index gives the path `../../../logo.svg`, which is outside the archive.', { path: '../../../logo.svg' }, {}),
  unsafe('path-inner-parent-segment', 'An asset index gives the path `small/../logo.svg`, which stays in the directory of its category.',
    { path: 'small/../logo.svg' }, { 'assets/images/logo.svg': LOGO }),
  unsafe('path-current-segment', 'An asset index gives the path `./logo.svg`.', { path: './logo.svg' }, { 'assets/images/logo.svg': LOGO }),
  unsafe('path-absolute', 'An asset index gives the path `/logo.svg`. The archive has a file `logo.svg` in the directory of the category.',
    { path: '/logo.svg' }, { 'assets/images/logo.svg': LOGO }),
  unsafe('path-empty-segment', 'An asset index gives the path `small//logo.svg`. The archive has a file `small/logo.svg` in the directory of the category.',
    { path: 'small//logo.svg' }, { 'assets/images/small/logo.svg': LOGO }),
  unsafe('path-backslash-separator', 'An asset index gives the path `small\\logo.svg`. The archive has a file `small/logo.svg` in the directory of the category.',
    { path: 'small\\logo.svg' }, { 'assets/images/small/logo.svg': LOGO }),
  unsafe('path-backslash', 'An asset index gives the path `..\\logo.svg`.', { path: '..\\logo.svg' }, {}),
  unsafe('variant-path-parent-segment', 'An asset index gives a safe path for an image and the path `../../logo.svg` for its variant. The archive has both files, with the hashes that the index declares.',
    { variants: [{ path: '../../logo.svg', width: 8, size: LOGO.length, hash: hashOf(LOGO) }] }, { 'assets/images/logo.svg': LOGO, 'logo.svg': LOGO }),

  {
    name: 'positive-asset-path-with-dots',
    description: 'An asset index gives the path `small..er/logo..svg`, in which no segment is `..`. The archive has that file, with the hash that the index declares.',
    layer: 'document', requires: ['container', 'document'], clause: 'Asset Embedding section 3.2; State Machine section 5.4.2',
    recipe: { entries: documentOf(image({ path: 'small..er/logo..svg' }, { 'assets/images/small..er/logo..svg': LOGO })) },
    expect: { documentDisposition: { atLeast: 'IGNORE', atMost: 'IGNORE' }, findings: [] },
  },

  // --- index entries that do not lead to a file ---------------------------------------
  unusable('path-missing', 'An asset in the index of a draft has no `path`.', { path: undefined }),
  unusable('hash-missing', 'An asset in the index of a draft has no `hash`.', { hash: undefined }),
  unusable('variant-path-mistyped', 'The `path` of an image variant in the index of a draft is a number.',
    { variants: [{ path: 5, width: 8, size: LOGO.length, hash: hashOf(LOGO) }] }),
  unusable('variant-hash-malformed', 'The `hash` of an image variant in the index of a draft is `garbage`.',
    { variants: [{ path: 'logo.svg', width: 8, size: LOGO.length, hash: 'garbage' }] }),
  unusable('variants-not-an-array', 'The `variants` of an image in the index of a draft is one variant, not an array.',
    { variants: { path: 'logo.svg', width: 8, size: LOGO.length, hash: hashOf(LOGO) } }),
  unusable('variants-null', 'The `variants` of an image in the index of a draft is `null`.', { variants: null }),

  // --- sizes in an asset index --------------------------------------------------------
  badSize('size-missing', 'An image in the index of a draft has no `size`.', { size: undefined }),
  badSize('size-mistyped', 'The `size` of an image in the index of a draft is a string with the right number.', { size: String(LOGO.length) }),
  badSize('variant-size-missing', 'A variant of an image in the index of a draft has no `size`.',
    { variants: [{ path: 'logo-4.svg', width: 4, hash: hashOf(LOGO) }] }, { 'assets/images/logo-4.svg': LOGO }),

  // --- text that is not UTF-8 ---------------------------------------------------------
  malformed('REJECT', 'CDX-E-MANIFEST-UNPARSEABLE')('reject-manifest-not-utf8',
    'The `modified` of the manifest has the octet FF, which is not UTF-8.', NOT_UTF8,
    { files: { 'manifest.json': withInvalidOctet(manifestText({ manifest: { modified: '%' } })) } }),
  malformed('REJECT', 'CDX-E-CONTENT-PART-UNPARSEABLE')('reject-content-not-utf8',
    'The text of a paragraph in a review document is the octet FF, which is not UTF-8. The `id` is the one that the document would have with U+FFFD in its place.',
    'Document Hashing section 4.3.2; State Machine section 5.4.1',
    {
      manifest: { id: REPLACED_DOCUMENT_ID, state: 'review' },
      files: { 'content/document.json': withInvalidOctet('{"version":"0.1","blocks":[{"type":"paragraph","children":[{"type":"text","value":"%"}]}]}') },
    }),
  malformed('WARNING', 'CDX-E-METADATA-PART-UNPARSEABLE')('warn-metadata-part-not-utf8',
    'The title in the Dublin Core part of a draft has the octet FF, which is not UTF-8.', NOT_UTF8,
    { files: { 'metadata/dublin-core.json': withInvalidOctet(DUBLIN_CORE.replace('Signed', '%')) } }),
  malformed('WARNING', 'CDX-E-ASSET-INDEX-UNUSABLE')('warn-asset-index-not-utf8',
    'The `metadata` of an asset in the index of a draft has the octet FF, which is not UTF-8. The index has the hash that the manifest declares.', NOT_UTF8,
    indexed(withInvalidOctet(JSON.stringify({
      version: '0.1',
      assets: [{ id: 'logo', path: 'logo.svg', type: 'image/svg+xml', size: LOGO.length, hash: hashOf(LOGO), metadata: { title: '%' } }],
    })), { 'assets/images/logo.svg': LOGO })),
  malformed('WARNING', 'CDX-E-PRESENTATION-UNDECLARED')('warn-presentation-undeclared-unparseable',
    'The archive of a draft has a file `presentation/layouts/letter.json` that is not JSON, and the manifest does not declare it.',
    'Presentation Layers section 12; State Machine section 5.4.2',
    { files: { 'presentation/layouts/letter.json': '{"version":"0.1","presentationType":"precise",' } }),
  malformed('WARNING', 'CDX-E-EXTENSION-DATA-PART-UNPARSEABLE')('warn-annotations-not-utf8',
    'The text of an annotation has the octet FF, which is not UTF-8.', NOT_UTF8,
    { files: { 'security/annotations.json': withInvalidOctet('{"version":"0.1","annotations":[{"id":"a1","type":"comment","anchor":{"blockId":"p1"},"author":"A","created":"2025-01-10T08:00:00Z","content":"%"}]}'),
      'content/document.json': '{"version":"0.1","blocks":[{"type":"paragraph","id":"p1","children":[{"type":"text","value":"x"}]}]}' } }),
];
