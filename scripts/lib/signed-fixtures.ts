/**
 * The conformance fixtures that carry signatures, or that a signature rule applies to.
 *
 * An expected verdict is transcribed from the section that its case cites, not read back from the
 * reader.
 */

import { hashBytes, jcsOf } from './canonicalize.js';
import type { Disposition } from './disposition.js';
import type { AuthoredCase, AuthoredVerdict } from './fixture-corpus.js';
import { jwkThumbprint } from './keyid-resolution.js';
import { projectManifest } from './manifest-projection.js';
import { TEST_SIGNERS, derSignature, type TestSigner } from './test-keys.js';
import type { ZipEntryRecipe, ZipRecipe } from './zip-writer.js';

type Json = Record<string, unknown>;

const { alice, bob, edith, mallory } = TEST_SIGNERS;

const hashOf = (text: string): string => hashBytes('sha256', Buffer.from(text, 'utf8'));

const SIGNATURES_PATH = 'security/signatures.json';
const CONTENT = '{"version":"0.1","blocks":[]}';
const OTHER_CONTENT = '{"version":"0.1","blocks":[{"type":"paragraph","children":[{"type":"text","value":"Added later."}]}]}';
const DUBLIN_CORE = '{"version":"1.1","terms":{"title":"Signed Document","creator":"A. Author"}}';
/** The document ID of `CONTENT` with `DUBLIN_CORE`, computed by document_oracle.py. */
const DOCUMENT_ID = 'sha256:c4e1d4fa08b3157bfcb5732b50c5e216d60251ec944a539a59fb26e3551f0702';
/** The document ID of the fixture `positive-review-minimal`. */
const OTHER_DOCUMENT_ID = 'sha256:34d8f862fc561be2e9ca4fe379103ab525dd83e97191fed53ff05be3a3355793';

const SECURITY_EXTENSION = { id: 'cdx.security', version: '0.1', required: true };
const NEWER_SECURITY_EXTENSION = { id: 'cdx.security', version: '1.0', required: false };
const requiring = (...signers: Json[]): Json => ({ signaturePolicy: { requiredSigners: signers } });
const NO_POLICY: Json = { signaturePolicy: undefined };

/** A frozen document that requires a signature by alice, with `overrides` applied. */
const frozen = (overrides: Json = {}): Json => ({
  cdx: '0.1',
  id: DOCUMENT_ID,
  state: 'frozen',
  created: '2025-01-10T08:00:00Z',
  modified: '2025-01-15T10:00:00Z',
  content: { path: 'content/document.json', hash: hashOf(CONTENT) },
  metadata: { dublinCore: 'metadata/dublin-core.json' },
  security: { signatures: SIGNATURES_PATH },
  extensions: [SECURITY_EXTENSION],
  ...requiring({ did: alice.did }),
  ...overrides,
});

interface Signature {
  signer: TestSigner;
  /** What the signature covers, given a scope with the whole manifest projection. */
  scope?: (scope: Json) => Json;
  /** The protected header, given the usual one. Its members are stored in the order they have here. */
  header?: (header: Json) => Json;
  /** The text of the protected header. */
  headerText?: (header: Json) => string;
  /** The stored entry, given the one that was signed. */
  stored?: (entry: Json) => Json;
}

const withMember = (added: Json) => (value: Json): Json => ({ ...value, ...added });
const without = (...members: string[]) => (value: Json): Json =>
  Object.fromEntries(Object.entries(value).filter(([member]) => !members.includes(member)));
const contentOnly = without('manifest');
const reencoded = (encode: (signature: Buffer) => Buffer) => (entry: Json): Json => ({
  ...entry,
  signature: encode(Buffer.from(entry.signature as string, 'base64url')).toString('base64url'),
});
const reversed = (value: Json): Json => Object.fromEntries(Object.entries(value).reverse());
const altered = reencoded((signature) => Buffer.concat([Buffer.from([signature[0] ^ 1]), signature.subarray(1)]));

function signatureEntry(signature: Signature, id: string, signedManifest: Json): Json {
  const { signer, scope = (s) => s, header = (h) => h, headerText = (h) => JSON.stringify(h), stored = (e) => e } = signature;
  const projection = JSON.parse(jcsOf(projectManifest(JSON.stringify(signedManifest)))) as Json;
  const signedScope = scope({ documentId: signedManifest.id, manifest: projection });
  const protectedHeader = Buffer.from(
    headerText(header({ alg: 'ES256', b64: false, crit: ['b64'], kid: signer.did, sigT: '2025-01-15T10:00:00Z' })),
    'utf8',
  ).toString('base64url');
  return stored({
    id,
    protected: protectedHeader,
    signature: signer.sign(`${protectedHeader}.${jcsOf(signedScope)}`).toString('base64url'),
    scope: signedScope,
  });
}

const signaturesFile = (entries: Json[], version = '0.1'): string =>
  JSON.stringify({ version, documentId: DOCUMENT_ID, signatures: entries });

interface SignedArchive {
  /** The manifest that the signatures cover. */
  signed?: Json;
  /** The manifest in the archive, where it is not the one that was signed. */
  stored?: Json;
  signatures?: Signature[];
  content?: string;
  dublinCore?: string;
  extraParts?: ZipEntryRecipe[];
  /** The text of the signatures file, or null for an archive without one. */
  file?: string | null;
  fileVersion?: string;
}

function signedArchive(archive: SignedArchive): ZipRecipe {
  const { signed = frozen(), signatures = [{ signer: alice }], content = CONTENT, dublinCore = DUBLIN_CORE, extraParts = [], fileVersion } = archive;
  const { stored = signed } = archive;
  const file = archive.file !== undefined
    ? archive.file
    : signaturesFile(signatures.map((signature, i) => signatureEntry(signature, `sig-${i + 1}`, signed)), fileVersion);
  return {
    entries: [
      { name: 'manifest.json', text: JSON.stringify(stored) },
      { name: 'content/document.json', text: content },
      { name: 'metadata/dublin-core.json', text: dublinCore },
      ...extraParts,
      ...(file === null ? [] : [{ name: SIGNATURES_PATH, text: file }]),
    ],
  };
}

// --- Verdicts -----------------------------------------------------------------

const between = (atLeast: Disposition, atMost: Disposition, ...codes: string[]): AuthoredVerdict => ({
  documentDisposition: { atLeast, atMost },
  findings: codes.map((code) => ({ code, atLeast, atMost })),
});
const exactly = (disposition: Disposition, ...codes: string[]): AuthoredVerdict => between(disposition, disposition, ...codes);

const CLEAN = exactly('IGNORE');
/** The specification names no failure, and a reader has something to report about a signature. */
const CLEAN_OR_WARNING = between('IGNORE', 'WARNING');
const NONE_VALID = exactly('INTEGRITY-ERROR', 'CDX-E-SIGNATURE-NONE-VALID');
/** The specification requires a failure and does not choose between these two. */
const INTEGRITY_ERROR_OR_REJECT = between('INTEGRITY-ERROR', 'REJECT');
const SIGNER_UNSATISFIED = exactly('REJECT', 'CDX-E-REQUIRED-SIGNER-UNSATISFIED');
const SIGNER_PENDING = exactly('WARNING', 'CDX-E-REQUIRED-SIGNER-PENDING');
const POLICY_ABSENT = exactly('WARNING', 'CDX-E-SIGNATURE-POLICY-ABSENT');
const PROJECTION_MISSING = exactly('REJECT', 'CDX-E-SIGNATURE-PROJECTION-MISSING');

// --- Cases --------------------------------------------------------------------

/** What a case needs where any reader has the same result. */
const ANY_READER = ['container', 'document'];
/** What a case needs where no signature has to be checked. */
const READER = [...ANY_READER, 'ext:security'];
/** What a case needs where a signature by a test signer has to be checked. */
const VERIFIER = [...READER, 'did:key', 'trust:pins'];

const signedCase = (
  name: string, description: string, clause: string, archive: SignedArchive, expect: AuthoredVerdict, requires = VERIFIER,
): AuthoredCase => ({ name, description, layer: 'document', requires, clause, recipe: signedArchive(archive), expect });

// The parts of a document that exercises the manifest projection (Security Extension section 9.7).
const PRESENTATION = '{"version":"0.1","type":"paginated","pages":[{"number":1,"elements":[]}]}';
const LAYOUT_PATH = 'presentation/layouts/letter.json';
const LAYOUT = JSON.stringify({
  version: '0.1', presentationType: 'precise', targetFormat: 'letter', pageSize: { width: '8.5in', height: '11in' },
  contentHash: hashOf(CONTENT), generatedAt: '2025-01-14T09:00:00Z', pages: [{ number: 1, elements: [] }],
});
const FIGURE = '<svg xmlns="http://www.w3.org/2000/svg" width="8" height="8"/>';
const IMAGES = JSON.stringify({
  version: '0.1', assets: [{ id: 'fig1', path: 'fig1.svg', type: 'image/svg+xml', size: FIGURE.length, hash: hashOf(FIGURE) }],
});
const FILES = JSON.stringify({
  version: '0.1', assets: [{ id: 'fig2', path: 'fig2.svg', type: 'image/svg+xml', size: FIGURE.length, hash: hashOf(FIGURE) }],
});
const BIBLIOGRAPHY = '{"version":"0.1","entries":[{"id":"smith2020","type":"book","title":"A Book"}]}';
const GLOSSARY = '{"version":"0.1","terms":[{"id":"entropy","term":"Entropy","definition":"A measure."}]}';
const ACCESS_CONTROL = '{"version":"0.1","accessControl":{"default":{"view":true}}}';
const RICH_PARTS: ZipEntryRecipe[] = [
  { name: 'presentation/paginated.json', text: PRESENTATION },
  { name: LAYOUT_PATH, text: LAYOUT },
  { name: 'assets/images/index.json', text: IMAGES },
  { name: 'assets/images/fig1.svg', text: FIGURE },
  { name: 'assets/embeds/index.json', text: FILES },
  { name: 'assets/embeds/fig2.svg', text: FIGURE },
  { name: 'semantic/bibliography.json', text: BIBLIOGRAPHY },
  { name: 'semantic/glossary.json', text: GLOSSARY },
  { name: 'security/access-control.json', text: ACCESS_CONTROL },
];
const RICH = frozen({
  presentation: [
    { type: 'precise', path: LAYOUT_PATH, hash: hashOf(LAYOUT), default: false },
    { type: 'paginated', path: 'presentation/paginated.json', hash: hashOf(PRESENTATION), default: true },
  ],
  assets: {
    images: { count: 1, totalSize: FIGURE.length, index: 'assets/images/index.json', hash: hashOf(IMAGES) },
    embeds: { count: 1, totalSize: FIGURE.length, index: 'assets/embeds/index.json', hash: hashOf(FILES) },
  },
  semantic: {
    glossary: { path: 'semantic/glossary.json', hash: hashOf(GLOSSARY) },
    bibliography: { path: 'semantic/bibliography.json', hash: hashOf(BIBLIOGRAPHY) },
  },
  security: {
    signatures: SIGNATURES_PATH,
    accessControl: { path: 'security/access-control.json', hash: hashOf(ACCESS_CONTROL) },
  },
  extensions: [
    { id: 'cdx.semantic', version: '0.1', required: false, config: { style: 'apa' } },
    { ...SECURITY_EXTENSION, config: { purpose: 'approval', tolerance: 1e-7 } },
  ],
  lineage: { parent: null, ancestors: [], version: 1, depth: 1, note: 'Erste geprüfte Fassung' },
  ...requiring({ did: bob.did }, { did: alice.did }),
});
/** `RICH` after changes to members that no projection carries. */
const RICH_EDITED: Json = {
  ...RICH,
  modified: '2025-02-01T12:00:00Z',
  hashAlgorithm: 'sha256',
  content: { ...(RICH.content as Json), compression: 'none' },
  extensions: [
    { id: 'cdx.semantic', version: '0.1', required: false, config: { style: 'chicago' } },
    { ...SECURITY_EXTENSION, config: { purpose: 'approval', tolerance: 1e-7 } },
  ],
};
const BOTH: Signature[] = [{ signer: alice }, { signer: bob }];

const REVIEW = frozen({ state: 'review' });
const requiringBoth = requiring({ did: alice.did }, { did: bob.did });

const NONE_VALID_CLAUSE = 'Security Extension sections 3.7, 3.8; State Machine sections 5.4.2, 6.2';
const HEADER_CLAUSE = 'Security Extension sections 3.4, 3.7; State Machine section 5.4.2';
const SET_CLAUSE = 'Security Extension sections 3.7, 3.12; State Machine section 5.4.2';

const HEADER_CASES = ([
  ['alg-none', 'The protected header names the algorithm `none`.', withMember({ alg: 'none' })],
  ['b64-true', 'The `b64` member of the protected header is `true`.', withMember({ b64: true })],
  ['b64-omitted', 'The protected header has no `b64` and no `crit`.', without('b64', 'crit')],
  ['crit-extra', 'The `crit` member of the protected header names `sigT` beside `b64`.', withMember({ crit: ['b64', 'sigT'] })],
  ['signing-time-missing', 'The protected header has no `sigT`.', without('sigT')],
  ['signing-time-offset', 'The `sigT` of the protected header ends in the offset `+02:00`, not in `Z`.',
    withMember({ sigT: '2025-01-15T12:00:00+02:00' })],
  ['signing-time-impossible', 'The `sigT` of the protected header is on 30 February.', withMember({ sigT: '2025-02-30T10:00:00Z' })],
  ['thumbprint-beside-did-key', 'The protected header carries a `jkt` beside a `did:key` identifier.',
    withMember({ jkt: jwkThumbprint(alice.jwk) })],
  ['two-credentials', 'The protected header carries a certificate chain beside a `did:key` identifier.',
    withMember({ x5c: ['MIIB'], 'x5t#S256': 'A'.repeat(43) })],
] as const).map(([name, defect, header]) => signedCase(
  `integrity-error-signature-header-${name}`,
  `${defect} The signature verifies over that header, under a trusted key, and the document has no other.`,
  HEADER_CLAUSE, { signed: frozen(NO_POLICY), signatures: [{ signer: alice, header }] }, NONE_VALID,
));

export const SIGNED_FIXTURES: AuthoredCase[] = [
  // --- signatures that hold ---------------------------------------------------
  signedCase('positive-frozen-signed',
    'A frozen document with the one signature that its signer policy requires. The signature covers the manifest, and its key is trusted.',
    'State Machine section 6.2; Security Extension sections 3.7, 3.12', {}, CLEAN),
  signedCase('positive-published-signed',
    'A published document whose signer policy requires two signers, each with a signature.',
    'State Machine section 6.2; Security Extension sections 3.7, 3.12',
    { signed: frozen({ state: 'published', ...requiringBoth }), signatures: BOTH }, CLEAN),
  signedCase('positive-review-signed',
    'A review document with the signature that its signer policy requires.',
    'State Machine section 6.2; Security Extension sections 3.7, 3.12', { signed: REVIEW }, CLEAN),
  signedCase('positive-frozen-manifest-projection',
    'A frozen document whose manifest declares presentations, assets, extension data files, an access-control policy, extension configuration, a lineage with a null parent and two required signers, with its lists not in canonical order.',
    'Security Extension section 9.7', { signed: RICH, signatures: BOTH, extraParts: RICH_PARTS }, CLEAN),
  signedCase('positive-frozen-unbound-fields-edited',
    'The document of `positive-frozen-manifest-projection` after changes to `modified`, `hashAlgorithm`, `content.compression` and the `config` of an optional extension. No projection carries these, so the signatures still hold.',
    'Security Extension sections 9.7, 9.8', { signed: RICH, stored: RICH_EDITED, signatures: BOTH, extraParts: RICH_PARTS }, CLEAN),
  signedCase('positive-frozen-header-member-order',
    'The members of the protected header are stored in reverse order, with a space after each colon and comma. The signature covers the stored string, so a reader that writes the decoded header out again finds a signature that does not verify.',
    'Security Extension section 3.4',
    { signatures: [{ signer: alice, header: reversed, headerText: (header) => JSON.stringify(header, null, 1).replaceAll('\n', '') }] }, CLEAN),
  signedCase('positive-frozen-scope-member-order',
    'The members of the stored `scope` are not in sorted order. The signature covers the canonical form of the scope, not its stored text.',
    'Security Extension section 3.4',
    {
      signatures: [{
        signer: alice,
        stored: (entry) => ({
          ...entry,
          scope: reversed({ ...(entry.scope as Json), manifest: reversed((entry.scope as Json).manifest as Json) }),
        }),
      }],
    }, CLEAN),
  signedCase('positive-frozen-layout-attested',
    'The scope of the signature also names a precise layout, with the hash of the file.',
    'Security Extension sections 9.3, 9.5',
    {
      signed: frozen({ presentation: [{ type: 'precise', path: LAYOUT_PATH, hash: hashOf(LAYOUT) }] }),
      signatures: [{ signer: alice, scope: withMember({ layouts: { [LAYOUT_PATH]: hashOf(LAYOUT) } }) }],
      extraParts: [{ name: LAYOUT_PATH, text: LAYOUT }],
    }, CLEAN),

  // --- signatures that a reader reports and that are no failure -----------------
  signedCase('positive-frozen-timestamp-unverifiable',
    'The signature carries a timestamp whose token is not a timestamp token. The timestamp is unverified, and the signature is unaffected.',
    'Security Extension section 3.6; State Machine section 5.4.2',
    { signatures: [{ signer: alice, stored: withMember({ timestamp: { token: 'AAAA' } }) }] }, CLEAN_OR_WARNING),
  signedCase('positive-frozen-second-signature-not-valid',
    'A frozen document with a valid signature by its required signer, and a second signature that was altered.',
    'State Machine section 5.4.2, note 2', { signatures: [{ signer: alice }, { signer: bob, stored: altered }] }, CLEAN_OR_WARNING),
  signedCase('positive-review-signature-not-valid',
    'A review document that requires no signer, with a signature that was altered.',
    'State Machine sections 5.4.2, 6.2',
    { signed: frozen({ state: 'review', ...NO_POLICY }), signatures: [{ signer: alice, stored: altered }] }, CLEAN_OR_WARNING),
  signedCase('positive-review-signature-without-manifest',
    'A review document with a signature that covers the document ID alone. That is allowed below `frozen`, and a reader has to surface that the signature does not attest the manifest.',
    'Security Extension section 9.8; State Machine section 5.4.2',
    { signed: frozen({ state: 'review', ...NO_POLICY }), signatures: [{ signer: alice, scope: contentOnly }] }, CLEAN_OR_WARNING),

  // --- warnings ---------------------------------------------------------------
  signedCase('warn-frozen-signer-policy-absent',
    'A frozen document with a valid signature and no signer policy, so nothing protects its set of signatures.',
    SET_CLAUSE, { signed: frozen(NO_POLICY) }, POLICY_ABSENT),
  signedCase('warn-published-signer-policy-absent',
    'A published document with a valid signature and no signer policy.',
    SET_CLAUSE, { signed: frozen({ state: 'published', ...NO_POLICY }) }, POLICY_ABSENT),
  signedCase('warn-review-required-signer-unsatisfied',
    'A review document that requires two signers and has a signature by one of them.',
    SET_CLAUSE, { signed: frozen({ state: 'review', ...requiringBoth }) }, SIGNER_PENDING),
  signedCase('warn-draft-required-signer-unsigned',
    'A draft that names a required signer and has no signatures.',
    SET_CLAUSE, { signed: frozen({ state: 'draft', id: 'pending', security: undefined }), file: null }, SIGNER_PENDING, READER),
  signedCase('warn-review-signatures-file-missing',
    'A review document whose manifest names a signatures file that is not in the archive.',
    'State Machine section 5.4.2', { signed: frozen({ state: 'review', ...NO_POLICY }), file: null },
    exactly('WARNING', 'CDX-E-PART-MISSING-UNBOUND'), READER),
  signedCase('warn-review-signatures-file-unparseable',
    'A review document whose signatures file is not JSON.',
    'State Machine section 5.4.2', { signed: frozen({ state: 'review', ...NO_POLICY }), file: '{"version":"0.1","signatures":[' },
    exactly('WARNING', 'CDX-E-EXTENSION-DATA-PART-UNPARSEABLE'), READER),

  // --- a frozen or published document with no signature ---------------------------
  signedCase('integrity-error-frozen-unsigned',
    'A frozen document that names no signatures file and has none.',
    NONE_VALID_CLAUSE, { signed: frozen({ security: undefined, ...NO_POLICY }), file: null }, NONE_VALID, READER),
  signedCase('integrity-error-published-unsigned',
    'A published document that names no signatures file and has none.',
    NONE_VALID_CLAUSE, { signed: frozen({ state: 'published', security: undefined, ...NO_POLICY }), file: null }, NONE_VALID, READER),
  signedCase('integrity-error-frozen-signatures-empty',
    'A frozen document whose signatures file lists no signature.',
    NONE_VALID_CLAUSE, { signed: frozen(NO_POLICY), signatures: [] }, NONE_VALID, READER),
  signedCase('integrity-error-frozen-signatures-file-missing',
    'A frozen document whose manifest names a signatures file that is not in the archive.',
    NONE_VALID_CLAUSE, { signed: frozen(NO_POLICY), file: null }, NONE_VALID, READER),
  signedCase('integrity-error-frozen-signatures-file-unparseable',
    'A frozen document whose signatures file is not JSON.',
    NONE_VALID_CLAUSE, { signed: frozen(NO_POLICY), file: '{"version":"0.1","signatures":[' }, NONE_VALID, READER),
  signedCase('integrity-error-frozen-signatures-version-newer-major',
    'A frozen document whose signatures file is of a major version later than any that this suite describes. A reader does not use such a file, so the document has no signature.',
    'Extensions overview, "Reader behavior on version skew"; State Machine section 5.4.2',
    { signed: frozen(NO_POLICY), fileVersion: '1.0' }, NONE_VALID),

  signedCase('integrity-error-frozen-security-version-newer-major-unsigned',
    'A frozen document names no signatures file, and declares the security extension as optional, at a later major version than any that this suite describes. A reader that does not support the extension at that version still reports that the document has no signature.',
    'State Machine section 5.4.2, note 1',
    { signed: frozen({ ...NO_POLICY, security: undefined, extensions: [NEWER_SECURITY_EXTENSION] }), file: null }, NONE_VALID, ANY_READER),
  signedCase('integrity-error-published-security-version-newer-major-signatures-file-missing',
    'A published document names a signatures file that is not in the archive, and declares the security extension as optional, at a later major version than any that this suite describes.',
    'State Machine section 5.4.2, note 1',
    { signed: frozen({ ...NO_POLICY, state: 'published', extensions: [NEWER_SECURITY_EXTENSION] }), file: null }, NONE_VALID, ANY_READER),

  // --- a frozen document whose only signature is not valid -------------------------
  signedCase('integrity-error-signature-altered',
    'One bit of the signature was changed.',
    NONE_VALID_CLAUSE, { signed: frozen(NO_POLICY), signatures: [{ signer: alice, stored: altered }] }, NONE_VALID),
  signedCase('integrity-error-signature-for-another-document',
    'The signature covers the ID of another document. It verifies over its own scope.',
    NONE_VALID_CLAUSE,
    { signed: frozen(NO_POLICY), signatures: [{ signer: alice, scope: withMember({ documentId: OTHER_DOCUMENT_ID }) }] }, NONE_VALID),
  signedCase('integrity-error-content-edited-after-signing',
    'The content was changed after signing, and the manifest declares the hash of the new file. The document ID is still the signed one, and the content no longer has it.',
    NONE_VALID_CLAUSE,
    {
      signed: frozen(NO_POLICY), content: OTHER_CONTENT,
      stored: frozen({ ...NO_POLICY, content: { path: 'content/document.json', hash: hashOf(OTHER_CONTENT) } }),
    }, NONE_VALID),
  signedCase('integrity-error-metadata-edited-after-signing',
    'The title was changed after signing. The manifest declares no hash for the metadata file, so only the document ID shows the change.',
    'Security Extension section 3.7; Document Hashing section 4.3.1; State Machine section 5.4.2',
    { signed: frozen(NO_POLICY), dublinCore: DUBLIN_CORE.replace('Signed Document', 'Another Document') }, NONE_VALID),
  signedCase('integrity-error-manifest-edited-after-signing',
    'A lineage was added to the manifest after signing, so the manifest no longer has the projection that the signature covers.',
    'Security Extension sections 3.7, 9.5, 9.7; State Machine section 5.4.2',
    { signed: frozen(NO_POLICY), stored: frozen({ ...NO_POLICY, lineage: { parent: OTHER_DOCUMENT_ID, version: 2 } }) }, NONE_VALID),
  signedCase('integrity-error-state-edited-after-signing',
    'A document that was signed as `frozen` is labelled `published`, without a new signature.',
    'State Machine section 4.1; Security Extension sections 3.7, 9.5, 9.7',
    { signed: frozen(NO_POLICY), stored: frozen({ ...NO_POLICY, state: 'published' }) }, NONE_VALID),
  signedCase('integrity-error-signer-not-trusted',
    'The signature verifies, and its key is not one that the suite trusts.',
    'Security Extension sections 3.8, 3.9, 3.11; State Machine section 5.4.2',
    { signed: frozen(NO_POLICY), signatures: [{ signer: mallory }] }, NONE_VALID),
  ...HEADER_CASES,
  signedCase('integrity-error-signature-key-type',
    'The protected header names the algorithm `ES256` and a trusted Ed25519 key, and the signature is an Ed25519 signature that verifies under that key.',
    'Security Extension sections 3.7, 3.11; State Machine section 5.4.2',
    { signed: frozen(NO_POLICY), signatures: [{ signer: edith }] }, NONE_VALID),
  signedCase('integrity-error-signature-der-encoded',
    'The signature is the ASN.1 DER form of one that would verify.',
    'Security Extension sections 3.4, 3.7; State Machine section 5.4.2',
    { signed: frozen(NO_POLICY), signatures: [{ signer: alice, stored: reencoded(derSignature) }] }, NONE_VALID),
  signedCase('integrity-error-signature-all-zero',
    'The signature is 64 zero octets, the length of an ES256 signature.',
    NONE_VALID_CLAUSE,
    { signed: frozen(NO_POLICY), signatures: [{ signer: alice, stored: reencoded(() => Buffer.alloc(64)) }] }, NONE_VALID),
  signedCase('integrity-error-signature-layout-missing',
    'The scope of the signature names a layout that is not in the archive.',
    'Security Extension sections 3.7, 9.5; State Machine section 5.4.2',
    {
      signed: frozen(NO_POLICY),
      signatures: [{ signer: alice, scope: withMember({ layouts: { [LAYOUT_PATH]: hashOf(LAYOUT) } }) }],
    }, NONE_VALID),
  signedCase('integrity-error-signature-layout-hash-mismatch',
    'The scope of the signature names a precise layout with a hash that the file does not have.',
    'Security Extension sections 3.7, 9.5; State Machine section 5.4.2',
    {
      signed: frozen({ ...NO_POLICY, presentation: [{ type: 'precise', path: LAYOUT_PATH, hash: hashOf(LAYOUT) }] }),
      signatures: [{ signer: alice, scope: withMember({ layouts: { [LAYOUT_PATH]: hashOf(CONTENT) } }) }],
      extraParts: [{ name: LAYOUT_PATH, text: LAYOUT }],
    }, NONE_VALID),

  // --- failures whose severity the specification does not choose --------------------
  signedCase('integrity-error-signature-scope-unknown-member',
    'The scope of the signature has a member that the specification does not define. A reader has to reject the scope.',
    'Security Extension section 9.4',
    { signed: frozen(NO_POLICY), signatures: [{ signer: alice, scope: withMember({ note: 'approved' }) }] }, INTEGRITY_ERROR_OR_REJECT),
  signedCase('integrity-error-signer-policy-empty',
    'The signer policy requires no signer. Such a manifest has no projection, so no signature covers it.',
    'Security Extension section 9.7',
    {
      signed: frozen(NO_POLICY), stored: frozen(requiring()),
      signatures: [{ signer: alice, scope: (scope) => ({ ...scope, manifest: { ...(scope.manifest as Json), ...requiring() } }) }],
    }, INTEGRITY_ERROR_OR_REJECT),

  // --- rejections ---------------------------------------------------------------
  signedCase('reject-frozen-signature-without-manifest',
    'The one signature of a frozen document covers the document ID alone.',
    'Security Extension section 9.8; State Machine section 5.4.2',
    { signatures: [{ signer: alice, scope: contentOnly }] }, PROJECTION_MISSING),
  signedCase('reject-published-signature-without-manifest',
    'The one signature of a published document covers the document ID alone.',
    'Security Extension section 9.8; State Machine section 5.4.2',
    { signed: frozen({ state: 'published' }), signatures: [{ signer: alice, scope: contentOnly }] }, PROJECTION_MISSING),
  signedCase('reject-frozen-second-signature-without-manifest',
    'A frozen document has a signature that covers the manifest, and a second one that covers the document ID alone.',
    'Security Extension section 9.8; State Machine section 5.4.2',
    { signatures: [{ signer: alice }, { signer: bob, scope: contentOnly }] }, PROJECTION_MISSING),
  signedCase('reject-frozen-required-signer-missing',
    'A frozen document requires two signers and has a signature by one of them, which covers the policy.',
    SET_CLAUSE, { signed: frozen(requiringBoth) }, SIGNER_UNSATISFIED),
  signedCase('reject-published-required-signer-missing',
    'A published document requires two signers and has a signature by one of them, which covers the policy.',
    SET_CLAUSE, { signed: frozen({ state: 'published', ...requiringBoth }) }, SIGNER_UNSATISFIED),
  signedCase('reject-frozen-required-signer-not-valid',
    'A frozen document requires two signers, and the signature by one of them was altered.',
    SET_CLAUSE, { signed: frozen(requiringBoth), signatures: [{ signer: alice }, { signer: bob, stored: altered }] }, SIGNER_UNSATISFIED),
  signedCase('reject-frozen-required-signer-not-trusted',
    'A frozen document requires a signer whose key the suite does not trust, beside one whose key it does. Both signatures verify.',
    SET_CLAUSE,
    { signed: frozen(requiring({ did: alice.did }, { did: mallory.did })), signatures: [{ signer: alice }, { signer: mallory }] },
    SIGNER_UNSATISFIED),
  signedCase('reject-frozen-required-signer-certificate',
    'A frozen document requires a certificate, and has a valid signature by a key.',
    SET_CLAUSE, { signed: frozen(requiring({ did: alice.did }, { x5tS256: jwkThumbprint(alice.jwk) })) }, SIGNER_UNSATISFIED),
  signedCase('reject-frozen-required-signer-webauthn',
    'A frozen document requires a WebAuthn credential whose thumbprint is that of the key which signed it. Only a WebAuthn signature can satisfy that entry.',
    SET_CLAUSE, { signed: frozen(requiring({ did: alice.did }, { jkt: jwkThumbprint(alice.jwk) })) }, SIGNER_UNSATISFIED),
  signedCase('reject-frozen-signatures-stripped',
    'A frozen document names a required signer, and its signatures file is gone.',
    'State Machine section 5.4.2, note 2; Security Extension section 3.12',
    { signed: frozen({ security: undefined }), file: null }, SIGNER_UNSATISFIED, READER),
  signedCase('reject-signatures-file-duplicate-keys',
    'An entry of the signatures file of a review document has two `id` members.',
    'State Machine section 5.4.3',
    {
      signed: frozen({ state: 'review', ...NO_POLICY }),
      file: signaturesFile([{ id: 'sig-1' }]).replace('{"id":"sig-1"}', '{"id":"sig-1","id":"sig-2"}'),
    },
    exactly('REJECT', 'CDX-E-PART-DUPLICATE-KEYS'), READER),
];
