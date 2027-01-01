/**
 * Conformance fixtures for a malformed required manifest field, an entry of an asset index that a
 * reader refuses, and a file that is not UTF-8.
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

const malformed = (disposition: Disposition, code: string) => (name: string, description: string, clause: string, archive: Archive): AuthoredCase => ({
  name, description, layer: 'document', requires: ['container', 'document'], clause,
  recipe: { entries: documentOf(archive) },
  expect: { documentDisposition: { atLeast: disposition, atMost: disposition }, findings: [{ code, atLeast: disposition, atMost: disposition }] },
});

const missing = malformed('REJECT', 'CDX-E-MANIFEST-FIELD-MISSING');
const badId = malformed('REJECT', 'CDX-E-MANIFEST-ID-MALFORMED');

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
