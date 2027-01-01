/**
 * Conformance fixtures for malformed members of the manifest, the access-control and encryption
 * files, an entry of an asset index that a reader refuses, and a file that is not UTF-8.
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

const PRESENTATION = '{"version":"0.1","type":"paginated","defaults":{},"styles":{},"pages":[{"number":1,"elements":[]}]}';
/** A draft with one presentation file, whose entry in the manifest is the usual one with `entry` applied. */
const layout = (entry: Json): Archive => ({
  manifest: { presentation: [{ type: 'paginated', path: 'presentation/paginated.json', hash: hashOf(PRESENTATION), ...entry }] },
  files: { 'presentation/paginated.json': PRESENTATION },
});
const CONTINUOUS = '{"version":"0.1","type":"continuous","defaults":{},"styles":{}}';
/** A draft with two presentation files, where the `hash` of the second one is `hash`. */
const secondLayout = (hash: string): Archive => {
  const first = layout({});
  return {
    manifest: { presentation: [...(first.manifest?.presentation as Json[]), { type: 'continuous', path: 'presentation/continuous.json', hash }] },
    files: { ...first.files, 'presentation/continuous.json': CONTINUOUS },
  };
};
const EMPTY_INDEX = '{"version":"0.1","assets":[]}';
/** A draft that declares the asset categories in `categories`, each with an index that lists nothing. */
const emptyIndexes = (categories: Record<string, Json>): Archive => ({
  manifest: {
    assets: Object.fromEntries(Object.entries(categories).map(([category, entry]) =>
      [category, { count: 0, totalSize: 0, index: `assets/${category}/index.json`, hash: hashOf(EMPTY_INDEX), ...entry }])),
  },
  files: Object.fromEntries(Object.keys(categories).map((category) => [`assets/${category}/index.json`, EMPTY_INDEX])),
});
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

  // --- references with a hash, and the files that they name ---------------------------
  badHash('reject-content-hash-missing', 'The `content` in the manifest of a draft has no `hash`.', 'Manifest section 4.6; State Machine section 5.4.2',
    { manifest: { content: { path: 'content/document.json' } } }),
  badHash('reject-content-hash-truncated', 'The `hash` of the `content` in the manifest of a draft is one digit short.', 'Manifest section 4.6; State Machine section 5.4.2',
    { manifest: { content: { path: 'content/document.json', hash: oneDigitShort(CONTENT) } } }),
  badReference('reject-asset-index-path-missing', 'The manifest of a draft declares an asset category without its `index`, and the archive has the index of that category.',
    ASSET_INDEX_CLAUSE, emptyIndexes({ images: { index: undefined } })),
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

  // --- lineage ------------------------------------------------------------------------
  clean('positive-lineage-merged', 'The lineage of a draft has a parent, two ancestors and a second merge parent, each a well-formed hash.', 'Manifest section 4.13',
    { manifest: { lineage: { parent: PARENT, ancestors: [PARENT, `sha256:${'c'.repeat(64)}`], version: 3, depth: 2, mergedFrom: [`sha256:${'d'.repeat(64)}`] } } }),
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
