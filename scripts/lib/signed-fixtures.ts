/**
 * The conformance fixtures that carry signatures, or that a signature rule applies to.
 *
 * An expected verdict is transcribed from the section that its case cites, not read back from the
 * reader.
 */

import { createHash } from 'crypto';
import { computeDocumentId, hashBytes, jcsOf } from './canonicalize.js';
import type { Disposition } from './disposition.js';
import type { AuthoredCase, AuthoredVerdict } from './fixture-corpus.js';
import { jwkThumbprint } from './keyid-resolution.js';
import { projectManifest } from './manifest-projection.js';
import type { SignatureState } from './signature-state.js';
import { TEST_SIGNERS, derSignature, didJwk, type TestSigner } from './test-keys.js';
import type { ZipEntryRecipe, ZipRecipe } from './zip-writer.js';

export type Json = Record<string, unknown>;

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

/** The BLAKE3 digest of the canonical form of `CONTENT` with `DUBLIN_CORE`, computed by document_oracle.py. */
const BLAKE3_DOCUMENT_ID = 'blake3:d9ddec027c4b3fe7a6a60aaa484198451065a7c86d029351215363c8edac025c';

const SECURITY_EXTENSION = { id: 'cdx.security', version: '0.1', required: true };
const NEWER_SECURITY_EXTENSION = { id: 'cdx.security', version: '1.0', required: false };
export const requiring = (...signers: Json[]): Json => ({ signaturePolicy: { requiredSigners: signers } });
export const NO_POLICY: Json = { signaturePolicy: undefined };

/** A frozen document that requires a signature by alice, with `overrides` applied. */
export const frozen = (overrides: Json = {}): Json => ({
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

export interface Signature {
  signer: TestSigner;
  /** The `x5c` of the signature, from the signing certificate on. Without it, the signature names its key. */
  certificates?: readonly Buffer[];
  /** What the signature covers, given a scope with the whole manifest projection. */
  scope?: (scope: Json) => Json;
  /** The protected header, given the usual one. Its members are stored in the order they have here. */
  header?: (header: Json) => Json;
  /** The text of the protected header, or its octets. */
  headerText?: (header: Json) => string | Buffer;
  /** The stored entry, given the one that was signed. */
  stored?: (entry: Json) => Json;
}

export const withMember = (added: Json) => (value: Json): Json => ({ ...value, ...added });
export const without = (...members: string[]) => (value: Json): Json =>
  Object.fromEntries(Object.entries(value).filter(([member]) => !members.includes(member)));
const contentOnly = without('manifest');
const reencoded = (encode: (signature: Buffer) => Buffer) => (entry: Json): Json => ({
  ...entry,
  signature: encode(Buffer.from(entry.signature as string, 'base64url')).toString('base64url'),
});
const reversed = (value: Json): Json => Object.fromEntries(Object.entries(value).reverse());
export const altered = reencoded((signature) => Buffer.concat([Buffer.from([signature[0] ^ 1]), signature.subarray(1)]));

/** The `x5t#S256` of a certificate (Security Extension section 3.10). */
export const fingerprint = (certificate: Buffer): string => createHash('sha256').update(certificate).digest('base64url');

function signatureEntry(signature: Signature, id: string, signedManifest: Json): Json {
  const { signer, certificates, scope = (s) => s, header = (h) => h, headerText = (h) => JSON.stringify(h), stored = (e) => e } = signature;
  const projection = JSON.parse(jcsOf(projectManifest(JSON.stringify(signedManifest)))) as Json;
  const signedScope = scope({ documentId: signedManifest.id, manifest: projection });
  const credential = certificates === undefined
    ? { kid: signer.did }
    : { x5c: certificates.map((c) => c.toString('base64')), 'x5t#S256': fingerprint(certificates[0]) };
  const protectedHeader = Buffer.from(
    headerText(header({ alg: 'ES256', b64: false, crit: ['b64'], ...credential, sigT: '2025-01-15T10:00:00Z' })) as string,
  ).toString('base64url');
  return stored({
    id,
    protected: protectedHeader,
    signature: signer.sign(`${protectedHeader}.${jcsOf(signedScope)}`).toString('base64url'),
    scope: signedScope,
  });
}

const signaturesFile = (entries: Json[], version = '0.1', documentId: unknown = DOCUMENT_ID): string =>
  JSON.stringify({ version, documentId, signatures: entries });

export interface SignedArchive {
  /** The manifest that the signatures cover. */
  signed?: Json;
  /** The manifest in the archive, where it is not the one that was signed. */
  stored?: Json;
  signatures?: Signature[];
  /** The `id` of each signature, where it is not the usual one. */
  ids?: string[];
  content?: string;
  /** The text of the metadata file, or null for an archive without one. */
  dublinCore?: string | null;
  extraParts?: ZipEntryRecipe[];
  /** The text of the signatures file, or null for an archive without one. */
  file?: string | null;
  fileVersion?: string;
  /** The top-level `documentId` of the signatures file, where it is not the signed one. */
  fileDocumentId?: string;
  /** The state of each signature that a reader uses, or a list of the states that it may give. `expectedSignatures` has the default. */
  states?: Array<SignatureState | SignatureState[]>;
}

const DEFAULT_SIGNATURES: Signature[] = [{ signer: alice }];
const idOf = ({ ids }: SignedArchive, i: number): string => ids?.[i] ?? `sig-${i + 1}`;

function signedArchive(archive: SignedArchive): ZipRecipe {
  const { signed = frozen(), signatures = DEFAULT_SIGNATURES, content = CONTENT, dublinCore = DUBLIN_CORE, extraParts = [], fileVersion } = archive;
  const { stored = signed, fileDocumentId = signed.id } = archive;
  const file = archive.file !== undefined
    ? archive.file
    : signaturesFile(signatures.map((signature, i) => signatureEntry(signature, idOf(archive, i), signed)), fileVersion, fileDocumentId);
  return {
    entries: [
      { name: 'manifest.json', text: JSON.stringify(stored) },
      { name: 'content/document.json', text: content },
      ...(dublinCore === null ? [] : [{ name: 'metadata/dublin-core.json', text: dublinCore }]),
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

export const CLEAN = exactly('IGNORE');
/** The specification names no failure, and a reader has something to report about a signature. */
export const CLEAN_OR_WARNING = between('IGNORE', 'WARNING');
/** An integrity error, which a reader may escalate to a refusal (State Machine section 5.4.1). */
const integrityError = (...codes: string[]): AuthoredVerdict => between('INTEGRITY-ERROR', 'REJECT', ...codes);
export const NONE_VALID = integrityError('CDX-E-SIGNATURE-NONE-VALID');
export const SIGNER_UNSATISFIED = exactly('REJECT', 'CDX-E-REQUIRED-SIGNER-UNSATISFIED');
const SIGNER_PENDING = exactly('WARNING', 'CDX-E-REQUIRED-SIGNER-PENDING');
export const POLICY_ABSENT = exactly('WARNING', 'CDX-E-SIGNATURE-POLICY-ABSENT');
const PROJECTION_MISSING = exactly('REJECT', 'CDX-E-SIGNATURE-PROJECTION-MISSING');

// --- Cases --------------------------------------------------------------------

/** What a case needs where any reader has the same result. */
const ANY_READER = ['container', 'document'];
/** What a case needs where no signature has to be checked. */
export const READER = [...ANY_READER, 'ext:security'];
/** What a case needs where a signature by a test signer has to be checked. */
const VERIFIER = [...READER, 'did:key', 'trust:pins'];
/** `VERIFIER`, for a key that is named by a `did:jwk` alone. */
const JWK_VERIFIER = [...READER, 'did:jwk', 'trust:pins'];

/** The states that a case expects, or undefined where it checks none. A case that a reader refuses checks only the states that it names. */
function expectedSignatures(archive: SignedArchive, expect: AuthoredVerdict, requires: string[]): AuthoredVerdict['signatures'] {
  const { signatures = DEFAULT_SIGNATURES } = archive;
  if (!['trust:pins', 'trust:stores'].some((capability) => requires.includes(capability)) || (archive.states === undefined && expect.documentDisposition.atLeast === 'REJECT')) return undefined;
  const usual = expect.findings.some((f) => f.code === 'CDX-E-SIGNATURE-NONE-VALID') ? 'invalid' : 'valid';
  return (archive.states ?? signatures.map(() => usual)).map((state, i) =>
    ({ id: idOf(archive, i), ...(Array.isArray(state) ? { anyOf: state } : { state: state as SignatureState }) }));
}

export const signedCase = (
  name: string, description: string, clause: string, archive: SignedArchive, expect: AuthoredVerdict, requires = VERIFIER,
): AuthoredCase => {
  const signatures = expectedSignatures(archive, expect, requires);
  return {
    name, description, layer: 'document', requires, clause, recipe: signedArchive(archive),
    expect: signatures === undefined ? expect : { ...expect, signatures },
  };
};

// The parts of a document that exercises the manifest projection (Security Extension section 9.7).
const presentation = (elements: Json[]): string =>
  JSON.stringify({ version: '0.1', type: 'paginated', defaults: {}, styles: {}, pages: [{ number: 1, elements }] });
const PRESENTATION = presentation([]);
const LAYOUT_PATH = 'presentation/layouts/letter.json';
const LAYOUT = JSON.stringify({
  version: '0.1', presentationType: 'precise', targetFormat: 'letter', pageSize: { width: '8.5in', height: '11in' },
  contentHash: DOCUMENT_ID, generatedAt: '2025-01-14T09:00:00Z', pages: [{ number: 1, elements: [] }],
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

const JWK_DID = didJwk(alice.jwk);
/** The `did:jwk` of the same key as `JWK_DID`, with the members of the JWK in another order. */
const OTHER_JWK_DID = didJwk(Object.fromEntries(Object.entries(alice.jwk).reverse()));
const withKid = (kid: string) => withMember({ kid });
const signerKid = (kid: string): Signature => ({ signer: alice, header: withKid(kid) });
/** Alice's `did:key` with a character that base58btc does not have. */
const UNDECODABLE_DID = `${alice.did.slice(0, -1)}0`;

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

// --- Defects outside the signatures ----------------------------------------------

const documentIdOf = (content: string, dublinCore: string): string =>
  computeDocumentId({ manifest: '{}', content, dublinCore }, 'sha256');
/** A document whose content is `blocks`, and that is otherwise `frozen`. */
function withBlocks(blocks: Json[], overrides: Json = {}): Pick<SignedArchive, 'signed' | 'content'> {
  const content = JSON.stringify({ version: '0.1', blocks });
  return { signed: frozen({ id: documentIdOf(content, DUBLIN_CORE), content: { path: 'content/document.json', hash: hashOf(content) }, ...overrides }), content };
}
/** `withBlocks`, for content that has no document ID. */
function withoutId(blocks: Json[], overrides: Json = {}): Pick<SignedArchive, 'signed' | 'content'> {
  const content = JSON.stringify({ version: '0.1', blocks });
  return { signed: frozen({ ...NO_POLICY, content: { path: 'content/document.json', hash: hashOf(content) }, ...overrides }), content };
}
const paragraph = (value: string, ...marks: unknown[]): Json =>
  ({ type: 'paragraph', children: [{ type: 'text', value, ...(marks.length === 0 ? {} : { marks }) }] });
const P1: Json = { type: 'paragraph', id: 'p1', children: [{ type: 'text', value: 'Hello, world!' }] };
const using = (...ids: string[]): Json =>
  ({ extensions: [SECURITY_EXTENSION, ...ids.map((id) => ({ id, version: '0.1', required: false }))] });

const withImages = (index: string, path = 'assets/images/index.json'): Json =>
  ({ assets: { images: { count: 1, totalSize: FIGURE.length, index: path, hash: hashOf(index) } } });
const imageParts = (index: string): ZipEntryRecipe[] =>
  [{ name: 'assets/images/index.json', text: index }, { name: 'assets/images/fig1.svg', text: FIGURE }];
const listing = (fields: Json): string => {
  const { version, assets } = JSON.parse(IMAGES) as { version: string; assets: Json[] };
  return JSON.stringify({ version, assets: assets.map((asset) => ({ ...asset, ...fields })) });
};
/** A document whose content has the image of `index`, and that is otherwise `frozen`. */
function withImageInContent(index: string, ...extraParts: ZipEntryRecipe[]): SignedArchive {
  const content = JSON.stringify({ version: '0.1', blocks: [{ type: 'image', src: 'assets/images/fig1.svg', alt: 'Figure' }] });
  const id = computeDocumentId({ manifest: JSON.stringify(withImages(index)), content, dublinCore: DUBLIN_CORE, assetIndexes: { images: index } }, 'sha256');
  return {
    signed: frozen({ id, content: { path: 'content/document.json', hash: hashOf(content) }, ...withImages(index) }),
    content, extraParts: [...imageParts(index), ...extraParts],
  };
}
const LONGER_FIGURE = listing({ size: FIGURE.length + 1 });
const FIGURE_AS_PNG = listing({ type: 'image/png' });
const UNSAFE_INDEX = listing({ path: '../../logo.svg' });
const FIGURE_WITH_VARIANT = listing({ variants: [{ path: 'fig1-4.svg', width: 4, size: FIGURE.length, hash: hashOf(FIGURE) }] });
const VARIANT_WITHOUT_HASH = listing({ variants: [{ path: 'fig1-4.svg', width: 4, size: FIGURE.length }] });
const VARIANTS_AS_OBJECT = listing({ variants: { path: 'fig1-4.svg', width: 4, size: FIGURE.length, hash: hashOf(FIGURE) } });
const FIGURE_WITHOUT_SIZE = listing({ size: undefined });
const VARIANT_WITHOUT_SIZE = listing({ variants: [{ path: 'fig1-4.svg', width: 4, hash: hashOf(FIGURE) }] });
const LAYOUT_TYPE_CLAUSE = 'Presentation Layers section 13.3; State Machine section 5.4.2';
const CATEGORY_CLAUSE = 'Asset Embedding section 3.1; State Machine section 5.4.2';

const PAGINATED = { type: 'paginated', path: 'presentation/paginated.json', hash: hashOf(PRESENTATION) };
const ACCESS_CONTROL_PATH = 'security/access-control.json';
/** `frozen`, with a reference to an access-control file. */
const withPolicy = (reference: Json, overrides: Json = {}): Json =>
  frozen({ security: { signatures: SIGNATURES_PATH, accessControl: { path: ACCESS_CONTROL_PATH, ...reference } }, ...overrides });
const BROCHURE = '{"version":"0.1","type":"brochure","defaults":{},"styles":{}}';
const CONTINUOUS = '{"version":"0.1","type":"continuous","defaults":{},"styles":{},"sections":[]}';
/** A document whose manifest declares `file` as a continuous layout, with the hash of that file. */
const declaredContinuous = (file: string, members: Json = {}): SignedArchive => ({
  signed: frozen({ ...members, presentation: [{ type: 'continuous', path: 'presentation/continuous.json', hash: hashOf(file) }] }),
  extraParts: [{ name: 'presentation/continuous.json', text: file }],
});
const STALE_CLAUSE = 'Presentation Layers sections 3.4, 12.6; State Machine section 5.4.2';
/** A document that declares a precise layout with these members in its file, and members of its own in the manifest. */
const declaredPrecise = (layoutMembers: Json, members: Json = {}, entryMembers: Json = {}): SignedArchive => {
  const text = JSON.stringify({ ...JSON.parse(LAYOUT), ...layoutMembers });
  return {
    signed: frozen({ ...members, presentation: [{ type: 'precise', path: LAYOUT_PATH, hash: hashOf(text), ...entryMembers }] }),
    extraParts: [{ name: LAYOUT_PATH, text }],
  };
};
const STALE: Json = { contentHash: OTHER_DOCUMENT_ID };
const A4_PATH = 'presentation/layouts/a4.json';
const STALE_A4 = JSON.stringify({ ...JSON.parse(LAYOUT), ...STALE, targetFormat: 'a4', pageSize: { width: '210mm', height: '297mm' } });
const TWO_DEFAULTS: Json[] = [
  { ...PAGINATED, default: true }, { type: 'continuous', path: 'presentation/continuous.json', hash: hashOf(CONTINUOUS), default: true },
];
/** A frozen document without a signer policy, whose manifest got `later` after it was signed. */
const signedBefore = (later: Json): Pick<SignedArchive, 'signed' | 'stored'> =>
  ({ signed: frozen(NO_POLICY), stored: frozen({ ...NO_POLICY, ...later }) });
/** A scope over the projection that a reader computes if it does not refuse `member`. */
const projecting = (member: Json) => (scope: Json): Json => ({ ...scope, manifest: { ...(scope.manifest as Json), ...member } });
const BROCHURE_LAYOUT: Json = { type: 'brochure', path: 'presentation/brochure.json', hash: hashOf(BROCHURE) };
const PRESENTATION_DANGLING = presentation([{ blockId: 'gone', position: { x: '1in', y: '1in', width: '6in', height: 'auto' } }]);
const semanticFiles: Json = {
  semantic: {
    glossary: { path: 'semantic/glossary.json', hash: hashOf(GLOSSARY) },
    bibliography: { path: 'semantic/bibliography.json', hash: hashOf(BIBLIOGRAPHY) },
  },
};
const annotationAt = (anchor: Json): ZipEntryRecipe => ({
  name: 'security/annotations.json',
  text: JSON.stringify({
    version: '0.1',
    annotations: [{ id: 'a1', type: 'comment', anchor, author: 'A', created: '2025-01-10T08:00:00Z', content: 'ok' }],
  }),
});
const WITHOUT_CREATOR = '{"version":"1.1","terms":{"title":"Signed Document"}}';
const PUBLISHED: Json = { state: 'published' };
const OPTIONAL_SECURITY: Json = { extensions: [{ ...SECURITY_EXTENSION, required: false }] };
/** `CONTENT`, for a parser that keeps the last of two members with the same name. */
const DUPLICATE_BLOCKS = CONTENT.replace('"blocks"', '"blocks":[{"type":"paragraph","children":[]}],"blocks"');
const DANGLING_LINK = [paragraph('see', { type: 'link', href: '#gone' })];
const DANGLING_REFERENCE: Json[] = [{ type: 'semantic:ref', target: '#gone' }];
const WRONG_CONTENT_HASH: Json = { content: { path: 'content/document.json', hash: hashOf(OTHER_CONTENT) } };

/** [name, description, clause, archive, codes, extensions that the case needs] */
type DefectCase = [string, string, string, SignedArchive, string[], string[]?];

/** Each of these is an integrity error, and in a draft or review document a warning (State Machine section 5.4.2). */
const ESCALATING: DefectCase[] = [
  ['frozen-presentation-type-unknown',
    'The `type` of a layout in the manifest of a frozen document is `brochure`. A manifest with such a layout has no projection, so no signature covers it.',
    'Manifest section 4.7; Security Extension section 9.7; State Machine section 5.4.2',
    {
      ...signedBefore({ presentation: [BROCHURE_LAYOUT] }), signatures: [{ signer: alice, scope: projecting({ presentation: [BROCHURE_LAYOUT] }) }],
      extraParts: [{ name: 'presentation/brochure.json', text: BROCHURE }],
    }, ['CDX-E-MANIFEST-PRESENTATION-TYPE-UNKNOWN', 'CDX-E-SIGNATURE-NONE-VALID']],
  ['frozen-metadata-part-missing',
    'The manifest of a frozen document names a Dublin Core file that is not in the archive. The document ID covers the metadata, so no signature is valid without it.',
    'Metadata section 3.3; Security Extension section 3.7; State Machine section 5.4.2',
    { signed: frozen(NO_POLICY), dublinCore: null }, ['CDX-E-METADATA-PART-MISSING', 'CDX-E-SIGNATURE-NONE-VALID']],
  ['frozen-metadata-part-unparseable',
    'The Dublin Core file of a frozen document is not JSON. The document ID covers the metadata, so no signature is valid without it.',
    'Metadata section 3; Security Extension section 3.7; State Machine section 5.4.2',
    { signed: frozen(NO_POLICY), dublinCore: DUBLIN_CORE.slice(0, -2) }, ['CDX-E-METADATA-PART-UNPARSEABLE', 'CDX-E-SIGNATURE-NONE-VALID']],
  ['frozen-metadata-term-missing', 'The metadata of a frozen document has no `creator`.',
    'Metadata section 3.3.2; State Machine section 5.4.2', { signed: frozen({ id: documentIdOf(CONTENT, WITHOUT_CREATOR) }), dublinCore: WITHOUT_CREATOR }, ['CDX-E-METADATA-TERM-MISSING']],
  ['frozen-content-hash-mismatch', 'The manifest of a frozen document declares a hash that the content file does not have. The document ID is right.',
    'Document Hashing sections 5.1, 6.3; State Machine section 5.4.2', { signed: frozen(WRONG_CONTENT_HASH) }, ['CDX-E-FILE-HASH-MISMATCH']],
  ['published-content-hash-mismatch',
    'The manifest of a published document declares a hash that the content file does not have. The document ID is right.',
    'Document Hashing sections 5.1, 6.3; State Machine section 5.4.2',
    { signed: frozen({ ...PUBLISHED, ...WRONG_CONTENT_HASH }) }, ['CDX-E-FILE-HASH-MISMATCH']],
  ['frozen-document-id-mismatch',
    'The document ID in the manifest of a frozen document is that of another document. The signature covers that ID, so it is not valid either.',
    'Document Hashing sections 4.4, 6.3; Security Extension section 3.7; State Machine section 5.4.2',
    { signed: frozen({ ...NO_POLICY, id: OTHER_DOCUMENT_ID }) }, ['CDX-E-DOCUMENT-ID-MISMATCH', 'CDX-E-SIGNATURE-NONE-VALID']],
  ['frozen-id-pending', 'The document ID of a frozen document was set back to `pending` after signing.',
    'Document Hashing section 7.2; State Machine section 5.4.2',
    { signed: frozen(NO_POLICY), stored: frozen({ ...NO_POLICY, id: 'pending' }) }, ['CDX-E-DOCUMENT-ID-MISMATCH', 'CDX-E-SIGNATURE-NONE-VALID']],
  ['published-id-pending', 'The document ID of a published document was set back to `pending` after signing.',
    'Document Hashing section 7.2; State Machine section 5.4.2',
    { signed: frozen({ ...PUBLISHED, ...NO_POLICY }), stored: frozen({ ...PUBLISHED, ...NO_POLICY, id: 'pending' }) },
    ['CDX-E-DOCUMENT-ID-MISMATCH', 'CDX-E-SIGNATURE-NONE-VALID']],
  ['frozen-document-id-uncomputable',
    'A `semantic:term` block in a frozen document has the id `b0`, which is reserved for a canonical name. The content has no document ID, so no signature is valid.',
    'Document Hashing section 4.3.1 item 5; Security Extension section 3.7; State Machine section 5.4.2',
    withoutId([{ type: 'semantic:term', id: 'b0', term: 't', definition: 'd' }]),
    ['CDX-E-DOCUMENT-ID-UNCOMPUTABLE', 'CDX-E-SIGNATURE-NONE-VALID']],
  ['frozen-text-marks-not-an-array',
    'The `marks` of a text node in a frozen document is one mark, not an array of marks. The content has no document ID, so no signature is valid.',
    'Document Hashing section 4.3.1 item 3; Security Extension section 3.7; State Machine section 5.4.2',
    withoutId([{ type: 'paragraph', children: [{ type: 'text', value: 'x', marks: { type: 'anchor', id: 'spot' } }] }]),
    ['CDX-E-BLOCK-MALFORMED', 'CDX-E-DOCUMENT-ID-UNCOMPUTABLE', 'CDX-E-SIGNATURE-NONE-VALID']],

  ['frozen-block-child-not-allowed', 'A paragraph in the content of a frozen document holds another paragraph.',
    'Content Blocks section 7.2 item 1; State Machine section 5.4.2',
    withBlocks([{ type: 'paragraph', children: [paragraph('Inner')] }]), ['CDX-E-BLOCK-MALFORMED']],
  ['frozen-extension-block-field-missing', 'A theorem in a frozen document has no `variant`.',
    'Content Blocks sections 5 and 7.1; Academic Extension section 4.1; State Machine section 5.4.2',
    withBlocks([{ type: 'academic:theorem', children: [paragraph('Statement')] }], using('cdx.academic')),
    ['CDX-E-EXTENSION-BLOCK-MALFORMED'], ['ext:academic']],
  ['frozen-mark-anchor-no-id', 'An `anchor` mark in a frozen document has no `id`.',
    'Content Blocks section 5.1; State Machine section 5.4.2',
    withBlocks([paragraph('x', { type: 'anchor' })]), ['CDX-E-MARK-MALFORMED']],
  ['frozen-extension-mark-field-missing', 'A `presentation:index` mark in a frozen document has no `term`.',
    'Content Blocks sections 5 and 5.1; Presentation Extension section 9.1; State Machine section 5.4.2',
    withBlocks([paragraph('sorting', { type: 'presentation:index', subterm: 'sorting' })], using('cdx.presentation')),
    ['CDX-E-EXTENSION-MARK-MALFORMED'], ['ext:presentation']],
  ['frozen-anchor-dangling', 'A link in a frozen document points to an id that nothing in the document has.',
    'Anchors and References sections 2.1, 7.2; State Machine section 5.4.2',
    withBlocks(DANGLING_LINK), ['CDX-E-ANCHOR-DANGLING']],
  ['published-anchor-dangling', 'A link in a published document points to an id that nothing in the document has.',
    'Anchors and References sections 2.1, 7.2; State Machine section 5.4.2',
    withBlocks(DANGLING_LINK, PUBLISHED), ['CDX-E-ANCHOR-DANGLING']],
  ['frozen-anchor-position-out-of-range', 'A link in a frozen document points to a position past the end of its target\'s text.',
    'Anchors and References sections 3, 7.2, 7.3; State Machine section 5.4.2',
    withBlocks([P1, paragraph('see', { type: 'link', href: '#p1/20-25' })]), ['CDX-E-ANCHOR-POSITION-OUT-OF-RANGE']],
  ['frozen-anchor-position-invalid', 'A link in a frozen document points to `#p1/4-2`, a range that ends before it starts.',
    'Anchors and References sections 2.1, 7.2, 7.3; State Machine section 5.4.2',
    withBlocks([P1, paragraph('see', { type: 'link', href: '#p1/4-2' })]), ['CDX-E-ANCHOR-POSITION-INVALID']],
  ['published-anchor-position-invalid', 'A link in a published document points to `#p1/abc`, which is neither an offset nor a range.',
    'Anchors and References sections 2.1, 7.2, 7.3; State Machine section 5.4.2',
    withBlocks([P1, paragraph('see', { type: 'link', href: '#p1/abc' })], PUBLISHED), ['CDX-E-ANCHOR-POSITION-INVALID']],

  ['frozen-asset-index-missing', 'The manifest of a frozen document declares images, and their index is not in the archive.',
    CATEGORY_CLAUSE, { signed: frozen(withImages(IMAGES)), extraParts: imageParts(IMAGES).slice(1) }, ['CDX-E-PART-MISSING-BOUND']],
  ['frozen-asset-index-unparseable', 'The index of the images of a frozen document is not JSON. The manifest declares the hash of that file.',
    CATEGORY_CLAUSE, { signed: frozen(withImages(IMAGES.slice(0, -2))), extraParts: imageParts(IMAGES.slice(0, -2)) }, ['CDX-E-ASSET-INDEX-UNUSABLE']],
  ['frozen-asset-variant-hash-missing',
    'The content of a frozen document has an image. The entry of that image in the asset index has a `path` and a `hash`, and a variant of the image has no `hash`. The image still counts in the document ID, so the signature is valid.',
    'Asset Embedding sections 3.2, 4.3; Document Hashing section 4.3.1 item 2; State Machine section 5.4.2',
    withImageInContent(VARIANT_WITHOUT_HASH, { name: 'assets/images/fig1-4.svg', text: FIGURE }),
    ['CDX-E-ASSET-INDEX-UNUSABLE']],
  ['frozen-asset-variants-not-an-array',
    'The content of a frozen document has an image, and the `variants` of that image in the asset index is one variant, not an array. The image still counts in the document ID, so the signature is valid.',
    'Asset Embedding section 3.2; Document Hashing section 4.3.1 item 2; State Machine section 5.4.2',
    withImageInContent(VARIANTS_AS_OBJECT, { name: 'assets/images/fig1-4.svg', text: FIGURE }),
    ['CDX-E-ASSET-INDEX-UNUSABLE']],
  ['frozen-asset-index-hash-mismatch', 'The index of the images of a frozen document does not have the hash that the manifest declares.',
    'Asset Embedding sections 3.1, 8.1; State Machine section 5.4.2',
    { signed: frozen(withImages(IMAGES)), extraParts: imageParts(listing({ id: 'figure-1' })) }, ['CDX-E-ASSET-INDEX-HASH-MISMATCH']],
  ['frozen-asset-missing', 'An image that the index of a frozen document lists is not in the archive.',
    'Asset Embedding sections 3.2, 11.1; State Machine section 5.4.2',
    { signed: frozen(withImages(IMAGES)), extraParts: imageParts(IMAGES).slice(0, 1) }, ['CDX-E-PART-MISSING-BOUND']],
  ['frozen-asset-hash-mismatch', 'An image of a frozen document does not have the hash that the index declares. It has the declared size and type.',
    'Asset Embedding section 8.1; State Machine section 5.4.2',
    {
      signed: frozen(withImages(IMAGES)),
      extraParts: [...imageParts(IMAGES).slice(0, 1), { name: 'assets/images/fig1.svg', text: FIGURE.replace('width="8"', 'width="9"') }],
    }, ['CDX-E-ASSET-HASH-MISMATCH']],
  ['frozen-asset-reference-dangling',
    'An image block in a frozen document names a file that the index does not list. The content has no document ID, so no signature is valid.',
    'Document Hashing section 4.3.1 item 2; Asset Embedding section 3.2; Security Extension section 3.7; State Machine section 5.4.2',
    { ...withoutId([{ type: 'image', src: 'assets/images/gone.svg', alt: 'Figure' }], withImages(IMAGES)), extraParts: imageParts(IMAGES) },
    ['CDX-E-ASSET-REFERENCE-DANGLING', 'CDX-E-SIGNATURE-NONE-VALID']],

  ['frozen-presentation-part-missing', 'The manifest of a frozen document declares a presentation file that is not in the archive.',
    'Presentation Layers section 12; State Machine section 5.4.2',
    { signed: frozen({ presentation: [PAGINATED] }) }, ['CDX-E-PART-MISSING-BOUND']],
  ['frozen-presentation-hash-mismatch', 'A presentation file of a frozen document does not have the hash that the manifest declares.',
    'Document Hashing section 6.3; Presentation Layers section 12; State Machine section 5.4.2',
    {
      signed: frozen({ presentation: [PAGINATED] }),
      extraParts: [{ name: 'presentation/paginated.json', text: PRESENTATION.replace('"number":1', '"number":2') }],
    }, ['CDX-E-PRESENTATION-HASH-MISMATCH']],
  ['frozen-presentation-type-differs', 'The manifest of a frozen document declares a continuous layout, and the file is a paginated one. The signature covers that manifest, with the hash of the file.',
    LAYOUT_TYPE_CLAUSE, declaredContinuous(PRESENTATION), ['CDX-E-PRESENTATION-TYPE-MISMATCH']],
  ['published-presentation-type-differs', 'The manifest of a published document declares a continuous layout, and the file is a paginated one. The signature covers that manifest, with the hash of the file.',
    LAYOUT_TYPE_CLAUSE, declaredContinuous(PRESENTATION, PUBLISHED), ['CDX-E-PRESENTATION-TYPE-MISMATCH']],
  ['frozen-presentation-type-differs-in-second-entry',
    'The manifest of a frozen document declares a paginated layout, which is the default, and then a continuous one. The file of the second is a paginated layout.',
    LAYOUT_TYPE_CLAUSE, {
      signed: frozen({ presentation: [{ ...PAGINATED, default: true }, { type: 'continuous', path: 'presentation/continuous.json', hash: hashOf(PRESENTATION) }] }),
      extraParts: [{ name: PAGINATED.path, text: PRESENTATION }, { name: 'presentation/continuous.json', text: PRESENTATION }],
    }, ['CDX-E-PRESENTATION-TYPE-MISMATCH']],
  ['frozen-presentation-sections-missing', 'The file of a continuous layout of a frozen document has no `sections`.',
    LAYOUT_TYPE_CLAUSE, declaredContinuous(CONTINUOUS.replace(',"sections":[]', '')), ['CDX-E-PRESENTATION-TYPE-MISMATCH']],
  ['frozen-presentation-stale', 'The `contentHash` of a precise layout of a frozen document is the ID of another document. The signature covers the hash of the file.',
    STALE_CLAUSE, declaredPrecise(STALE), ['CDX-E-PRESENTATION-STALE']],
  ['published-presentation-stale', 'The `contentHash` of a precise layout of a published document is the ID of another document. The signature covers the hash of the file.',
    STALE_CLAUSE, declaredPrecise(STALE, PUBLISHED), ['CDX-E-PRESENTATION-STALE']],
  ['frozen-presentation-stale-content-file-hash', 'The `contentHash` of a precise layout of a frozen document is the hash of the content file, not the document ID.',
    STALE_CLAUSE, declaredPrecise({ contentHash: hashOf(CONTENT) }), ['CDX-E-PRESENTATION-STALE']],
  ['frozen-presentation-stale-content-hash-missing', 'A precise layout of a frozen document has no `contentHash`.',
    STALE_CLAUSE, declaredPrecise({ contentHash: undefined }), ['CDX-E-PRESENTATION-STALE']],
  ['frozen-presentation-stale-content-hash-pending', 'The `contentHash` of a precise layout of a frozen document is `pending`.',
    STALE_CLAUSE, declaredPrecise({ contentHash: 'pending' }), ['CDX-E-PRESENTATION-STALE']],
  ['frozen-presentation-stale-content-hash-mistyped', 'The `contentHash` of a precise layout of a frozen document is the number 5.',
    STALE_CLAUSE, declaredPrecise({ contentHash: 5 }), ['CDX-E-PRESENTATION-STALE']],
  ['frozen-presentation-stale-id-pending',
    'The document ID of a frozen document was set back to `pending` after signing, and the `contentHash` of its precise layout is `pending` too.',
    'Document Hashing section 7.2; Presentation Layers section 12.6; State Machine section 5.4.2',
    (({ signed, ...archive }) => ({ ...archive, signed, stored: { ...signed, id: 'pending' } }))(declaredPrecise({ contentHash: 'pending' }, NO_POLICY)),
    ['CDX-E-DOCUMENT-ID-MISMATCH', 'CDX-E-PRESENTATION-STALE', 'CDX-E-SIGNATURE-NONE-VALID']],
  ['frozen-presentation-stale-entry-current',
    'The `contentHash` of a precise layout of a frozen document is the ID of another document. The entry of the layout in the manifest has the right document ID as its `contentHash`.',
    STALE_CLAUSE, declaredPrecise(STALE, {}, { contentHash: DOCUMENT_ID }), ['CDX-E-PRESENTATION-STALE']],
  ['frozen-presentation-stale-in-second-entry',
    'A frozen document declares two precise layouts. The first, which is the default, was generated for this document, and the `contentHash` of the second is the ID of another document.',
    STALE_CLAUSE, {
      signed: frozen({ presentation: [{ type: 'precise', path: LAYOUT_PATH, hash: hashOf(LAYOUT), default: true }, { type: 'precise', path: A4_PATH, hash: hashOf(STALE_A4) }] }),
      extraParts: [{ name: LAYOUT_PATH, text: LAYOUT }, { name: A4_PATH, text: STALE_A4 }],
    }, ['CDX-E-PRESENTATION-STALE']],
  ['frozen-presentation-undeclared', 'The archive of a frozen document has a layout file that the manifest does not declare.',
    'Presentation Layers sections 12, 12.1; State Machine section 5.4.2',
    { extraParts: [{ name: LAYOUT_PATH, text: LAYOUT }] }, ['CDX-E-PRESENTATION-UNDECLARED']],
  ['frozen-presentation-undeclared-not-utf8',
    'The archive of a frozen document has a layout file that the manifest does not declare. Its `targetFormat` is the octet FF, which is not UTF-8.',
    'Presentation Layers section 12; Document Hashing section 4.3.2; State Machine section 5.4.2',
    { extraParts: [{ name: LAYOUT_PATH, base64: Buffer.from(JSON.stringify({ ...JSON.parse(LAYOUT), targetFormat: '\xff' }), 'latin1').toString('base64') }] },
    ['CDX-E-PRESENTATION-UNDECLARED']],
  ['frozen-access-control-part-missing', 'The manifest of a frozen document names an access-control file that is not in the archive.',
    'Security Extension section 9.9; State Machine section 5.4.2',
    { signed: withPolicy({ hash: hashOf(ACCESS_CONTROL) }) }, ['CDX-E-PART-MISSING-BOUND']],
  ['frozen-access-control-unparseable', 'The access-control file of a frozen document is not JSON. It has the hash that the manifest declares.',
    'Security Extension section 9.9; State Machine section 5.4.2',
    { signed: withPolicy({ hash: hashOf(ACCESS_CONTROL.slice(0, -2)) }), extraParts: [{ name: ACCESS_CONTROL_PATH, text: ACCESS_CONTROL.slice(0, -2) }] },
    ['CDX-E-PART-MISSING-BOUND']],
  ['frozen-access-control-hash-mismatch', 'The access-control file of a frozen document was changed after signing. The signature covers the hash of the old file, and it is valid.',
    'Document Hashing section 6.3; Security Extension section 9.9; State Machine section 5.4.2',
    { signed: withPolicy({ hash: hashOf(ACCESS_CONTROL) }), extraParts: [{ name: ACCESS_CONTROL_PATH, text: ACCESS_CONTROL.replace('"view":true', '"view":true,"edit":true') }] },
    ['CDX-E-ACCESS-CONTROL-HASH-MISMATCH']],
  ['frozen-config-part-missing', 'The manifest of a frozen document declares a glossary file with a hash, and the file is not in the archive.',
    'Security Extension section 9.7; State Machine section 5.4.2',
    { signed: frozen(semanticFiles), extraParts: [{ name: 'semantic/bibliography.json', text: BIBLIOGRAPHY }] }, ['CDX-E-CONFIG-PART-MISSING']],
  ['frozen-config-file-hash-mismatch', 'The bibliography file of a frozen document does not have the hash that the manifest declares.',
    'Document Hashing section 6.3; Security Extension section 9.7; State Machine section 5.4.2',
    {
      signed: frozen(semanticFiles),
      extraParts: [
        { name: 'semantic/bibliography.json', text: BIBLIOGRAPHY.replace('A Book', 'Another Book') },
        { name: 'semantic/glossary.json', text: GLOSSARY },
      ],
    }, ['CDX-E-CONFIG-FILE-HASH-MISMATCH']],
];

/** Each of these is a warning in every state (State Machine section 5.4.2). */
const WARNING_IN_EVERY_STATE: DefectCase[] = [
  ['frozen-annotation-anchor-dangling', 'An annotation on a frozen document points to a block that the document does not have.',
    'Anchors and References section 7.2; State Machine section 5.4.2',
    { extraParts: [annotationAt({ blockId: 'gone' })] }, ['CDX-E-ANNOTATION-ANCHOR-DANGLING']],
  ['published-annotation-anchor-dangling', 'An annotation on a published document points to a block that the document does not have.',
    'Anchors and References section 7.2; State Machine section 5.4.2',
    { signed: frozen(PUBLISHED), extraParts: [annotationAt({ blockId: 'gone' })] }, ['CDX-E-ANNOTATION-ANCHOR-DANGLING']],
  ['frozen-annotation-anchor-position-malformed', 'The anchor of an annotation on a frozen document has an `offset` beside a range.',
    'Anchors and References section 2.2; State Machine section 5.4.2',
    { ...withBlocks([P1]), extraParts: [annotationAt({ blockId: 'p1', offset: 0, start: 0, end: 1 })] },
    ['CDX-E-ANNOTATION-ANCHOR-POSITION-INVALID']],
  ['frozen-comments-unparseable', 'The comments file of a frozen document is not JSON.',
    'Extensions overview (Integrity Status of Extension Data); State Machine section 5.4.2',
    { extraParts: [{ name: 'collaboration/comments.json', text: '{"version":"0.1","comments":[{"id":"c1"' }] },
    ['CDX-E-EXTENSION-DATA-PART-UNPARSEABLE']],
  ['frozen-form-data-unparseable', 'The form data of a frozen document is not JSON.',
    'Extensions overview (Integrity Status of Extension Data); State Machine section 5.4.2',
    { extraParts: [{ name: 'forms/data.json', text: '{"version":"0.1","values":{' }] }, ['CDX-E-EXTENSION-DATA-PART-UNPARSEABLE']],
  ['frozen-phantoms-part-missing', 'The manifest of a frozen document names a phantom clusters file that is not in the archive.',
    'Security Extension section 9.8; State Machine section 5.4.2',
    { signed: frozen({ phantoms: { clusters: 'phantoms/clusters.json' } }) }, ['CDX-E-PART-MISSING-UNBOUND']],
  ['frozen-encryption-part-missing', 'The manifest of a frozen document names an encryption metadata file that is not in the archive.',
    'Security Extension section 9.8; State Machine section 5.4.2',
    { signed: frozen({ security: { signatures: SIGNATURES_PATH, encryption: 'security/encryption.json' } }) }, ['CDX-E-PART-MISSING-UNBOUND']],
  ['frozen-presentation-default-twice', 'The manifest of a frozen document declares two layouts, and both are the default. The signature covers that manifest.',
    'Manifest section 4.7; Security Extension section 9.7; State Machine section 5.4.2',
    {
      signed: frozen({ presentation: TWO_DEFAULTS }),
      extraParts: [{ name: 'presentation/paginated.json', text: PRESENTATION }, { name: 'presentation/continuous.json', text: CONTINUOUS }],
    }, ['CDX-E-MANIFEST-PRESENTATION-DEFAULT-AMBIGUOUS']],
  ['frozen-config-reference-unbound', 'The configuration of the semantic extension in a frozen document names a glossary with its hash and a `compression`, so no signature covers that hash.',
    'Security Extension section 9.7; State Machine section 5.4.2',
    {
      signed: frozen({ semantic: { glossary: { path: 'semantic/glossary.json', hash: hashOf(GLOSSARY), compression: 'none' } } }),
      extraParts: [{ name: 'semantic/glossary.json', text: GLOSSARY }],
    }, ['CDX-E-CONFIG-REFERENCE-UNBOUND']],
  ['frozen-lineage-parent-malformed', 'The `parent` in the lineage of a frozen document is `garbage`. The signature covers that lineage.',
    'Manifest section 4.13; State Machine section 5.4.2', { signed: frozen({ lineage: { parent: 'garbage' } }) }, ['CDX-E-MANIFEST-LINEAGE-MALFORMED']],
  ['frozen-custom-metadata-part-missing', 'The manifest of a frozen document names a custom metadata file that is not in the archive.',
    'Manifest section 4.11; Security Extension section 9.8; State Machine section 5.4.2',
    { signed: frozen({ metadata: { dublinCore: 'metadata/dublin-core.json', custom: { notes: 'metadata/notes.json' } } }) },
    ['CDX-E-PART-MISSING-UNBOUND']],
  ['frozen-minor-version-newer', 'A frozen document is of a later minor version of the format than this suite describes.',
    'Manifest section 4.1; State Machine section 5.4.2', { signed: frozen({ cdx: '0.2' }) }, ['CDX-E-VERSION-MINOR-UNSUPPORTED']],
  ['frozen-extension-data-version-older', 'The manifest of a frozen document declares version 0.2 of the semantic extension, and the glossary is of version 0.1.',
    'Extensions overview, "Reader behavior on version skew"; State Machine section 5.4.2',
    {
      signed: frozen({
        extensions: [SECURITY_EXTENSION, { id: 'cdx.semantic', version: '0.2', required: false }],
        semantic: { glossary: { path: 'semantic/glossary.json', hash: hashOf(GLOSSARY) } },
      }),
      extraParts: [{ name: 'semantic/glossary.json', text: GLOSSARY }],
    }, ['CDX-E-EXTENSION-DATA-VERSION-MISMATCH'], ['ext:semantic']],

  ['frozen-block-reference-dangling', 'A `semantic:ref` block in a frozen document points to an id that nothing in the document has.',
    'Anchors and References sections 7.2, 11; State Machine section 5.4.2',
    withBlocks(DANGLING_REFERENCE, using('cdx.semantic')), ['CDX-E-BLOCK-REFERENCE-DANGLING'], ['ext:semantic']],
  ['published-block-reference-dangling', 'A `semantic:ref` block in a published document points to an id that nothing in the document has.',
    'Anchors and References sections 7.2, 11; State Machine section 5.4.2',
    withBlocks(DANGLING_REFERENCE, { ...PUBLISHED, ...using('cdx.semantic') }), ['CDX-E-BLOCK-REFERENCE-DANGLING'], ['ext:semantic']],
  ['frozen-block-reference-position-out-of-range',
    'A `semantic:ref` block in a frozen document points to a position past the end of its target\'s text.',
    'Anchors and References sections 3, 7.2, 7.3, 11; State Machine section 5.4.2',
    withBlocks([P1, { type: 'semantic:ref', target: '#p1/20-25' }], using('cdx.semantic')),
    ['CDX-E-BLOCK-REFERENCE-POSITION-OUT-OF-RANGE'], ['ext:semantic']],
  ['frozen-block-reference-position-invalid',
    'A `semantic:ref` block in a frozen document points to `#p1/4-2`, a range that ends before it starts.',
    'Anchors and References sections 2.1, 7.2, 7.3, 11; State Machine section 5.4.2',
    withBlocks([P1, { type: 'semantic:ref', target: '#p1/4-2' }], using('cdx.semantic')),
    ['CDX-E-BLOCK-REFERENCE-POSITION-INVALID'], ['ext:semantic']],
  ['frozen-cross-reference-dangling', 'An equation reference in a frozen document points to an id that nothing in the document has.',
    'Anchors and References section 11; State Machine section 5.4.2',
    withBlocks([paragraph('see', { type: 'academic:equation-ref', target: '#gone' })], using('cdx.academic')),
    ['CDX-E-CROSS-REFERENCE-DANGLING'], ['ext:academic']],
  ['frozen-cross-reference-position-out-of-range',
    'A theorem reference in a frozen document points to a position past the end of its target\'s text.',
    'Anchors and References sections 3, 7.3, 11; State Machine section 5.4.2',
    withBlocks([P1, paragraph('see', { type: 'academic:theorem-ref', target: '#p1/20-25' })], using('cdx.academic')),
    ['CDX-E-CROSS-REFERENCE-POSITION-OUT-OF-RANGE'], ['ext:academic']],
  ['frozen-cross-reference-position-invalid',
    'A theorem reference in a frozen document points to `#p1/abc`, which is neither an offset nor a range.',
    'Anchors and References sections 2.1, 7.2, 7.3, 11; State Machine section 5.4.2',
    withBlocks([P1, paragraph('see', { type: 'academic:theorem-ref', target: '#p1/abc' })], using('cdx.academic')),
    ['CDX-E-CROSS-REFERENCE-POSITION-INVALID'], ['ext:academic']],
  ['frozen-citation-and-glossary-dangling',
    'A citation in a frozen document names an entry that the bibliography does not have, and a glossary mark names a term that the glossary does not have.',
    'Document Hashing section 4.3.1 item 5; State Machine section 5.4.2',
    {
      ...withBlocks([paragraph('a', { type: 'citation', refs: ['gone'] }), paragraph('b', { type: 'glossary', ref: 'gone' })],
        { ...using('cdx.semantic'), ...semanticFiles }),
      extraParts: [{ name: 'semantic/bibliography.json', text: BIBLIOGRAPHY }, { name: 'semantic/glossary.json', text: GLOSSARY }],
    }, ['CDX-E-CITATION-REFERENCE-DANGLING', 'CDX-E-GLOSSARY-REFERENCE-DANGLING'], ['ext:semantic']],
  ['frozen-footnote-reference-dangling', 'A footnote mark in a frozen document has the number of no footnote.',
    'Semantic Extension section 4.5.2; State Machine section 5.4.2',
    withBlocks([paragraph('a', { type: 'footnote', number: 9 }), { type: 'semantic:footnote', number: 1, content: 'note' }], using('cdx.semantic')),
    ['CDX-E-FOOTNOTE-REFERENCE-DANGLING'], ['ext:semantic']],
  ['frozen-footnote-number-repeated', 'Two footnotes without an `id` in a frozen document have the number 1, and no footnote mark has that number.',
    'Semantic Extension section 4.5.2; State Machine section 5.4.2',
    withBlocks([paragraph('a'), ...['one', 'two'].map((content) => ({ type: 'semantic:footnote', number: 1, content }))], using('cdx.semantic')),
    ['CDX-E-FOOTNOTE-KEY-DUPLICATE'], ['ext:semantic']],
  ['frozen-legal-category-unlisted', 'A legal citation in a frozen document is in a category that its Table of Authorities does not list.',
    'Legal Extension section 5; State Machine section 5.4.2',
    withBlocks([
      { type: 'legal:tableOfAuthorities', categories: [{ name: 'Cases', key: 'cases' }] },
      paragraph('Section 1983', { type: 'legal:cite', category: 'statutes', form: 'code', title: '42', code: 'U.S.C.', section: '1983' }),
    ], using('cdx.legal')), ['CDX-E-LEGAL-CATEGORY-UNLISTED'], ['ext:legal']],
  ['frozen-presentation-reference-dangling', 'A presentation file of a frozen document places a block that the document does not have.',
    'Presentation Layers section 13.4; State Machine section 5.4.2',
    {
      signed: frozen({ presentation: [{ ...PAGINATED, hash: hashOf(PRESENTATION_DANGLING) }] }),
      extraParts: [{ name: 'presentation/paginated.json', text: PRESENTATION_DANGLING }],
    }, ['CDX-E-PRESENTATION-REFERENCE-DANGLING']],

  ['frozen-asset-size-mismatch', 'An image of a frozen document is one byte smaller than the index declares. It has the declared hash.',
    'Asset Embedding section 11.1; State Machine section 5.4.2',
    { signed: frozen(withImages(LONGER_FIGURE)), extraParts: imageParts(LONGER_FIGURE) }, ['CDX-E-ASSET-SIZE-MISMATCH']],
  ['frozen-asset-size-missing', 'An image in the index of a frozen document has no `size`.',
    'Asset Embedding sections 3.2, 11.1; State Machine section 5.4.2',
    { signed: frozen(withImages(FIGURE_WITHOUT_SIZE)), extraParts: imageParts(FIGURE_WITHOUT_SIZE) }, ['CDX-E-ASSET-SIZE-MISMATCH']],
  ['frozen-asset-variant-size-missing', 'A variant of an image in the index of a frozen document has no `size`.',
    'Asset Embedding sections 4.3, 11.1; State Machine section 5.4.2',
    { signed: frozen(withImages(VARIANT_WITHOUT_SIZE)), extraParts: [...imageParts(VARIANT_WITHOUT_SIZE), { name: 'assets/images/fig1-4.svg', text: FIGURE }] },
    ['CDX-E-ASSET-SIZE-MISMATCH']],
  ['frozen-asset-type-mismatch', 'The index of a frozen document declares an SVG image as a PNG image.',
    'Asset Embedding section 11.3; State Machine section 5.4.2',
    { signed: frozen(withImages(FIGURE_AS_PNG)), extraParts: imageParts(FIGURE_AS_PNG) }, ['CDX-E-ASSET-TYPE-MISMATCH']],
  ['frozen-asset-variant-missing', 'The index of a frozen document lists a smaller version of an image, and that file is not in the archive.',
    'Asset Embedding section 4.3; State Machine section 5.4.2',
    { signed: frozen(withImages(FIGURE_WITH_VARIANT)), extraParts: imageParts(FIGURE_WITH_VARIANT) }, ['CDX-E-ASSET-VARIANT-MISSING']],
];

const defectCases = (prefix: string, cases: DefectCase[], expect: (...codes: string[]) => AuthoredVerdict): AuthoredCase[] =>
  cases.map(([name, description, clause, archive, codes, extensions = []]) =>
    signedCase(`${prefix}-${name}`, description, clause, archive, expect(...codes), [...VERIFIER, ...extensions]));

const DEFECT_CASES = [
  ...defectCases('integrity-error', ESCALATING, integrityError),
  ...defectCases('warn', WARNING_IN_EVERY_STATE, (...codes) => exactly('WARNING', ...codes)),
];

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
  signedCase('positive-frozen-presentation-entry-unchecked',
    'The entry of a precise layout in the manifest of a frozen document has the ID of another document as its `contentHash`. The `contentHash` in the file is the right document ID.',
    'Manifest section 4.7; Presentation Layers section 12.6', declaredPrecise({}, {}, STALE), CLEAN_OR_WARNING),
  signedCase('positive-frozen-presentation-document-id-blake3',
    'The document ID of a frozen document uses BLAKE3, and a precise layout has that ID as its `contentHash`. A reader without BLAKE3 can still compare the two.',
    'Document Hashing section 3.2; Presentation Layers section 12.6',
    { ...declaredPrecise({ contentHash: BLAKE3_DOCUMENT_ID }, { id: BLAKE3_DOCUMENT_ID, hashAlgorithm: 'blake3' }), states: [['valid', 'unknown']] }, CLEAN_OR_WARNING),
  signedCase('positive-review-presentation-stale',
    'The `contentHash` of a precise layout of a review document is the ID of another document. A reader may warn about it.',
    'Presentation Layers sections 12.6, 12.7; State Machine section 5.4.2', declaredPrecise(STALE, { state: 'review' }), CLEAN_OR_WARNING),
  signedCase('positive-frozen-manifest-projection',
    'A frozen document whose manifest declares presentations, assets, extension data files, an access-control policy, extension configuration, a lineage with a null parent and two required signers, with its lists not in canonical order.',
    'Security Extension section 9.7', { signed: RICH, signatures: BOTH, extraParts: RICH_PARTS }, CLEAN),
  signedCase('positive-frozen-unbound-fields-edited',
    'The document of `positive-frozen-manifest-projection` after changes to `modified`, `hashAlgorithm`, `content.compression` and the `config` of an optional extension. No projection carries these, so the signatures still hold.',
    'Security Extension sections 9.7, 9.8', { signed: RICH, stored: RICH_EDITED, signatures: BOTH, extraParts: RICH_PARTS }, CLEAN),
  signedCase('positive-frozen-access-control-storage-hint',
    'The reference to the access-control file of a frozen document has a `compression` beside its `path` and `hash`. The manifest projection does not carry it.',
    'Security Extension sections 9.7, 9.9',
    { signed: withPolicy({ hash: hashOf(ACCESS_CONTROL), compression: 'none' }), extraParts: [{ name: ACCESS_CONTROL_PATH, text: ACCESS_CONTROL }] }, CLEAN),
  signedCase('positive-frozen-document-id-blake3',
    'The document ID of a frozen document uses BLAKE3, which is optional. A reader without it cannot check the ID or a signature that covers it, and reports neither as a failure.',
    'Document Hashing section 3.2; Security Extension section 3.7; State Machine section 5.4.1',
    { signed: frozen({ id: BLAKE3_DOCUMENT_ID, hashAlgorithm: 'blake3' }), states: [['valid', 'unknown']] }, CLEAN_OR_WARNING),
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

  signedCase('positive-frozen-signer-did-jwk',
    'The signer policy and the signature name a trusted key by its `did:jwk` identifier.',
    'Security Extension sections 3.11, 3.12', { signed: frozen(requiring({ did: JWK_DID })), signatures: [signerKid(JWK_DID)] }, CLEAN, JWK_VERIFIER),
  signedCase('positive-frozen-signer-did-key-fragment',
    'The `kid` of the signature is a `did:key` with a fragment that names its key. The list of trusted keys and the signer policy have it without one.',
    'Security Extension sections 3.11, 3.12',
    { signatures: [signerKid(`${alice.did}#${alice.did.slice('did:key:'.length)}`)] }, CLEAN),
  signedCase('positive-frozen-signer-did-jwk-fragment',
    'The `kid` of the signature is a `did:jwk` with the fragment `#0`, which names its key. The list of trusted keys and the signer policy have it without one.',
    'Security Extension sections 3.11, 3.12',
    { signed: frozen(requiring({ did: JWK_DID })), signatures: [signerKid(`${JWK_DID}#0`)] }, CLEAN, JWK_VERIFIER),

  // --- signatures that a reader reports and that are no failure -----------------
  signedCase('positive-frozen-signature-states',
    'A frozen document with a valid signature by its required signer and three others: one whose key is not trusted, one that was altered, and one whose `kid` cannot be decoded into a key.',
    'Security Extension sections 3.7, 3.8, 3.11; State Machine section 5.4.2, note 2',
    {
      signatures: [{ signer: mallory }, { signer: alice }, { signer: bob, stored: altered }, signerKid(UNDECODABLE_DID)],
      states: ['untrusted', 'valid', 'invalid', 'unknown'],
    }, CLEAN_OR_WARNING),
  signedCase('positive-frozen-signature-rule-order',
    'A frozen document with a valid signature by its required signer and three that are invalid. One is by a key that is not trusted, and was altered. The `kid` of the other two cannot be decoded into a key: one covers the ID of another document, and the header of the other has `b64` as `true`. A signature that fails a check is invalid, whatever a reader knows about its key.',
    'Security Extension sections 3.7, 3.8; State Machine section 5.4.2, note 2',
    {
      signatures: [
        { signer: alice },
        { signer: mallory, stored: altered },
        { ...signerKid(UNDECODABLE_DID), scope: withMember({ documentId: OTHER_DOCUMENT_ID }) },
        { signer: alice, header: withMember({ kid: UNDECODABLE_DID, b64: true }) },
      ],
      states: ['valid', 'invalid', 'invalid', 'invalid'],
    }, CLEAN_OR_WARNING),
  signedCase('positive-frozen-timestamp-unverifiable',
    'The signature carries a timestamp whose token is not a timestamp token. The timestamp is unverified, and the signature is unaffected.',
    'Security Extension section 3.6; State Machine section 5.4.2',
    { signatures: [{ signer: alice, stored: withMember({ timestamp: { token: 'AAAA' } }) }] }, CLEAN_OR_WARNING),
  signedCase('positive-frozen-signing-time-future',
    'The `sigT` of the protected header is in the year 2200. The value of `sigT` does not decide the state of a signature.',
    'Security Extension sections 3.7, 3.8',
    { signatures: [{ signer: alice, header: withMember({ sigT: '2200-01-01T00:00:00Z' }) }] }, CLEAN_OR_WARNING),
  signedCase('positive-frozen-signing-time-past',
    'The `sigT` of the protected header is in the year 1970, long before the document was created. The value of `sigT` does not decide the state of a signature.',
    'Security Extension sections 3.7, 3.8',
    { signatures: [{ signer: alice, header: withMember({ sigT: '1970-01-01T00:00:00Z' }) }] }, CLEAN_OR_WARNING),
  signedCase('positive-frozen-signing-time-after-timestamp-time',
    'The `sigT` of the protected header is a day later than the `time` member of a timestamp whose token is not a timestamp token. That member is for display only and decides nothing.',
    'Security Extension sections 3.6, 3.8; State Machine section 5.4.2',
    { signatures: [{ signer: alice, stored: withMember({ timestamp: { token: 'AAAA', time: '2025-01-14T10:00:00Z' } }) }] }, CLEAN_OR_WARNING),
  signedCase('positive-frozen-second-signature-not-valid',
    'A frozen document with a valid signature by its required signer, and a second signature that was altered.',
    'State Machine section 5.4.2, note 2',
    { signatures: [{ signer: alice }, { signer: bob, stored: altered }], states: ['valid', 'invalid'] }, CLEAN_OR_WARNING),
  signedCase('positive-review-signature-not-valid',
    'A review document that requires no signer, with a signature that was altered.',
    'State Machine sections 5.4.2, 6.2',
    { signed: frozen({ state: 'review', ...NO_POLICY }), signatures: [{ signer: alice, stored: altered }], states: ['invalid'] }, CLEAN_OR_WARNING),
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
  signedCase('warn-draft-required-signer-signed-pending-id',
    'The document ID of a draft is `pending`, and the required signer signed the word `pending` as the document ID. That signature identifies no content, so it is not valid.',
    'Security Extension sections 3.7, 9.4; State Machine section 5.4.2',
    {
      signed: frozen({ state: 'draft' }), stored: frozen({ state: 'draft', id: 'pending' }), fileDocumentId: 'pending',
      signatures: [{ signer: alice, scope: () => ({ documentId: 'pending' }) }], states: ['invalid'],
    }, SIGNER_PENDING),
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
  signedCase('integrity-error-frozen-signatures-file-unnamed',
    'The archive of a frozen document has a file at `security/signatures.json` with a signature that covers the manifest, and the manifest does not name it. A reader does not use that file, so the document has no signature.',
    'Security Extension section 3.3; State Machine section 5.4.2',
    { signed: frozen({ security: undefined, ...NO_POLICY }), states: [] }, NONE_VALID),
  signedCase('integrity-error-frozen-signatures-file-not-the-named-one',
    'The manifest of a frozen document names a file that lists no signature. The archive also has a file at `security/signatures.json` with a signature that covers the manifest. A reader uses only the file that the manifest names, so the document has no signature.',
    'Security Extension section 3.3; State Machine section 5.4.2',
    {
      signed: frozen({ security: { signatures: 'security/other.json' }, ...NO_POLICY }),
      extraParts: [{ name: 'security/other.json', text: signaturesFile([]) }],
      states: [],
    }, NONE_VALID),
  signedCase('integrity-error-frozen-signatures-file-unparseable',
    'A frozen document whose signatures file is not JSON.',
    NONE_VALID_CLAUSE, { signed: frozen(NO_POLICY), file: '{"version":"0.1","signatures":[' }, NONE_VALID, READER),
  signedCase('integrity-error-frozen-signatures-file-not-utf8',
    'The `signer` of the one signature of a frozen document has the octet FF, which is not UTF-8. The signature does not cover that member. A reader does not use a file that it cannot parse, so the document has no signature.',
    `${NONE_VALID_CLAUSE}; Document Hashing section 4.3.2`,
    {
      signed: frozen(NO_POLICY), file: null, states: [],
      extraParts: [{ name: SIGNATURES_PATH, base64: Buffer.from(signaturesFile([
        signatureEntry({ signer: alice, stored: (entry) => ({ ...entry, signer: { name: '\xff' } }) }, 'sig-1', frozen(NO_POLICY)),
      ]), 'latin1').toString('base64') }],
    }, NONE_VALID),
  signedCase('integrity-error-frozen-signatures-version-newer-major',
    'A frozen document whose signatures file is of a major version later than any that this suite describes. A reader does not use such a file, so the document has no signature.',
    'Extensions overview, "Reader behavior on version skew"; State Machine section 5.4.2',
    { signed: frozen(NO_POLICY), fileVersion: '1.0', states: [] }, NONE_VALID),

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
  signedCase('integrity-error-frozen-lineage-not-an-object',
    'An empty array was added to the manifest of a frozen document as its `lineage`, after signing. A manifest with such a lineage has no projection, so the signature is not valid.',
    'Manifest section 4.13; Security Extension sections 3.7, 9.7; State Machine section 5.4.2',
    { signed: frozen(NO_POLICY), stored: frozen({ ...NO_POLICY, lineage: [] }) },
    { ...NONE_VALID, findings: [...NONE_VALID.findings, { code: 'CDX-E-MANIFEST-LINEAGE-MALFORMED', atLeast: 'WARNING', atMost: 'WARNING' }] }),
  signedCase('integrity-error-state-edited-after-signing',
    'A document that was signed as `frozen` is labelled `published`, without a new signature.',
    'State Machine section 4.1; Security Extension sections 3.7, 9.5, 9.7',
    { signed: frozen(NO_POLICY), stored: frozen({ ...NO_POLICY, state: 'published' }) }, NONE_VALID),
  signedCase('integrity-error-signer-not-trusted',
    'The signature verifies, and its key is not one that the suite trusts.',
    'Security Extension sections 3.8, 3.9, 3.11; State Machine section 5.4.2',
    { signed: frozen(NO_POLICY), signatures: [{ signer: mallory }], states: ['untrusted'] }, NONE_VALID),
  signedCase('integrity-error-signer-did-jwk-not-trusted',
    'The signature verifies under the key that its `did:jwk` encodes, and that key is not one that the suite trusts.',
    'Security Extension sections 3.8, 3.9, 3.11; State Machine section 5.4.2',
    { signed: frozen(NO_POLICY), signatures: [{ signer: mallory, header: withKid(didJwk(mallory.jwk)) }], states: ['untrusted'] }, NONE_VALID, JWK_VERIFIER),
  signedCase('integrity-error-signer-did-jwk-other-member-order',
    'The `did:jwk` of the signature encodes a trusted key with the members of the JWK in another order. A reader trusts an identifier and not a key, and this identifier is not in the list.',
    'Security Extension section 3.11; State Machine section 5.4.2',
    { signed: frozen(NO_POLICY), signatures: [signerKid(OTHER_JWK_DID)], states: ['untrusted'] }, NONE_VALID, JWK_VERIFIER),
  signedCase('integrity-error-signature-did-jwk-altered',
    'The signature names a trusted key by its `did:jwk` identifier, and one bit of the signature was changed.',
    NONE_VALID_CLAUSE, { signed: frozen(NO_POLICY), signatures: [{ ...signerKid(JWK_DID), stored: altered }] }, NONE_VALID, JWK_VERIFIER),
  signedCase('integrity-error-signature-did-jwk-key-type',
    'The protected header names the algorithm `ES256` and the `did:jwk` of a trusted Ed25519 key, and the signature is an Ed25519 signature that verifies under that key.',
    'Security Extension sections 3.7, 3.11; State Machine section 5.4.2',
    { signed: frozen(NO_POLICY), signatures: [{ signer: edith, header: withKid(didJwk(edith.jwk)) }], states: [['invalid', 'unknown']] }, NONE_VALID, JWK_VERIFIER),
  signedCase('integrity-error-signer-did-key-undecodable',
    'The `kid` of the signature is a `did:key` with a character that its encoding does not have, so no key can be decoded from it.',
    'Security Extension sections 3.7, 3.11; State Machine section 5.4.2',
    { signed: frozen(NO_POLICY), signatures: [signerKid(UNDECODABLE_DID)], states: ['unknown'] }, NONE_VALID),
  signedCase('integrity-error-signer-did-jwk-undecodable',
    'The `did:jwk` of the signature encodes a JWK without a `y` coordinate, so no key can be decoded from it.',
    'Security Extension sections 3.7, 3.11; State Machine section 5.4.2',
    { signed: frozen(NO_POLICY), signatures: [signerKid(didJwk(without('y')(alice.jwk) as Record<string, string>))], states: ['unknown'] }, NONE_VALID, JWK_VERIFIER),
  ...HEADER_CASES,
  signedCase('integrity-error-signature-header-not-utf8',
    'The protected header has a member whose value is the octet FF, which is not UTF-8. The signature verifies over that header, under a trusted key, and the document has no other.',
    HEADER_CLAUSE,
    { signed: frozen(NO_POLICY), signatures: [{ signer: alice, headerText: (header) => Buffer.from(JSON.stringify({ ...header, note: '\xff' }), 'latin1') }] }, NONE_VALID),
  signedCase('integrity-error-signature-key-type',
    'The protected header names the algorithm `ES256` and a trusted Ed25519 key, and the signature is an Ed25519 signature that verifies under that key.',
    'Security Extension sections 3.7, 3.11; State Machine section 5.4.2',
    { signed: frozen(NO_POLICY), signatures: [{ signer: edith }], states: [['invalid', 'unknown']] }, NONE_VALID),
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

  // --- failures that have no defect code of their own --------------------------------
  signedCase('integrity-error-signature-scope-unknown-member',
    'The scope of the signature has a member that the specification does not define. A reader has to reject the scope.',
    'Security Extension section 9.4',
    { signed: frozen(NO_POLICY), signatures: [{ signer: alice, scope: withMember({ note: 'approved' }) }], states: ['invalid'] }, integrityError()),
  signedCase('integrity-error-signature-scope-unknown-member-version-newer',
    'The manifest and the signatures file name a minor version of the security extension that is later than any that this suite describes, and the scope of the signature has a member that the specification does not define. A reader has to reject the scope all the same.',
    'Security Extension section 9.4; Extensions overview, "Reader behavior on version skew"',
    {
      signed: frozen({ ...NO_POLICY, extensions: [{ id: 'cdx.security', version: '0.9', required: true }] }), fileVersion: '0.9',
      signatures: [{ signer: alice, scope: withMember({ note: 'approved' }) }], states: ['invalid'],
    }, integrityError()),

  // --- the document ID in a review document, and in the signatures file -----------------
  signedCase('warn-review-id-pending',
    'The document ID of a review document is still `pending`.',
    'Document Hashing section 7.2; State Machine section 5.4.2',
    { signed: frozen({ state: 'review', id: 'pending', security: undefined, ...NO_POLICY }), file: null },
    exactly('WARNING', 'CDX-E-DOCUMENT-ID-MISMATCH'), READER),
  signedCase('warn-frozen-signatures-document-id-differs',
    'The top-level `documentId` in the signatures file of a frozen document is not the document ID. The signature covers the right one.',
    'Security Extension section 9.4; State Machine section 5.4.2',
    { fileDocumentId: OTHER_DOCUMENT_ID }, exactly('WARNING', 'CDX-E-SIGNATURES-DOCUMENT-ID-MISMATCH')),
  signedCase('warn-review-signatures-document-id-differs',
    'The top-level `documentId` in the signatures file of a review document is not the document ID. The signature covers the right one, and it is by the required signer.',
    'Security Extension section 9.4; State Machine section 5.4.2',
    { signed: REVIEW, fileDocumentId: OTHER_DOCUMENT_ID }, exactly('WARNING', 'CDX-E-SIGNATURES-DOCUMENT-ID-MISMATCH')),

  signedCase('warn-frozen-signature-id-duplicate',
    'The two signatures of a frozen document have the same `id`. The first is by the required signer, and the second by a key that the suite does not trust.',
    'Security Extension section 3.4; State Machine section 5.4.2',
    { signatures: [{ signer: alice }, { signer: mallory }], ids: ['sig-1', 'sig-1'], states: ['valid', 'untrusted'] },
    exactly('WARNING', 'CDX-E-SIGNATURE-ID-DUPLICATE')),
  signedCase('warn-review-signature-id-duplicate',
    'The two signatures of a review document have the same `id`, and both verify under trusted keys.',
    'Security Extension section 3.4; State Machine section 5.4.2',
    { signed: REVIEW, signatures: [{ signer: alice }, { signer: bob }], ids: ['sig-1', 'sig-1'] }, exactly('WARNING', 'CDX-E-SIGNATURE-ID-DUPLICATE')),

  // --- defects outside the signatures -----------------------------------------------
  signedCase('reject-frozen-manifest-id-malformed',
    'The `id` of a frozen document is `garbage`, and its signature covers that `id`.',
    'Manifest section 4.2; State Machine section 5.4.2',
    { signed: frozen({ id: 'garbage', ...NO_POLICY }) }, exactly('REJECT', 'CDX-E-MANIFEST-ID-MALFORMED'), READER),
  signedCase('reject-frozen-access-control-hash-malformed',
    'The `hash` of the access-control file in the manifest of a frozen document is `garbage`.',
    'Security Extension section 9.9; State Machine section 5.4.2',
    {
      signed: withPolicy({ hash: hashOf(ACCESS_CONTROL) }, NO_POLICY), stored: withPolicy({ hash: 'garbage' }, NO_POLICY),
      extraParts: [{ name: ACCESS_CONTROL_PATH, text: ACCESS_CONTROL }],
    }, exactly('REJECT', 'CDX-E-MANIFEST-HASH-MALFORMED'), READER),
  signedCase('reject-frozen-presentation-hash-malformed',
    'The `hash` of a layout in the manifest of a frozen document is `garbage`.',
    'Manifest section 4.7; State Machine section 5.4.2',
    {
      signed: frozen({ ...NO_POLICY, presentation: [PAGINATED] }), stored: frozen({ ...NO_POLICY, presentation: [{ ...PAGINATED, hash: 'garbage' }] }),
      extraParts: [{ name: 'presentation/paginated.json', text: PRESENTATION }],
    }, exactly('REJECT', 'CDX-E-MANIFEST-HASH-MALFORMED'), READER),
  signedCase('reject-frozen-extension-duplicate',
    'The manifest of a frozen document got a second entry for the security extension after it was signed.',
    'Manifest section 4.10; State Machine section 5.4.2', signedBefore({ extensions: [SECURITY_EXTENSION, { ...SECURITY_EXTENSION, required: false }] }),
    exactly('REJECT', 'CDX-E-MANIFEST-EXTENSION-DUPLICATE'), READER),
  ...([
    ['semantic-null', 'The `semantic` in the manifest of a frozen document was changed to `null` after it was signed.', 'Manifest section 4.17', { semantic: null }, 'CDX-E-MANIFEST-REFERENCE-MALFORMED'],
    ['provenance-path-mistyped', 'The manifest of a frozen document got a number as its `provenance` after it was signed. No signature covers that member.',
      'Manifest section 4.15; Security Extension section 9.7', { provenance: 7 }, 'CDX-E-MANIFEST-REFERENCE-MALFORMED'],
    ['extension-config-not-an-object', 'The security extension in the manifest of a frozen document got a string as its `config` after the document was signed.',
      'Manifest section 4.10', { extensions: [{ ...SECURITY_EXTENSION, config: 'strict' }] }, 'CDX-E-MANIFEST-EXTENSION-MALFORMED'],
  ] as Array<[string, string, string, Json, string]>).map(([name, description, clause, members, code]) =>
    signedCase(`reject-frozen-${name}`, description, `${clause}; State Machine section 5.4.2`, signedBefore(members), exactly('REJECT', code), READER)),
  signedCase('reject-frozen-asset-index-path-current-segment',
    'The manifest of a frozen document gives the path of its asset index as `./assets/images/index.json`, and was signed with the path `assets/images/index.json`.',
    CATEGORY_CLAUSE, {
      signed: frozen({ ...NO_POLICY, ...withImages(IMAGES) }), stored: frozen({ ...NO_POLICY, ...withImages(IMAGES, './assets/images/index.json') }),
      extraParts: imageParts(IMAGES),
    }, exactly('REJECT', 'CDX-E-ASSET-INDEX-PATH-DIVERGENT'), READER),
  signedCase('reject-frozen-signer-policy-empty',
    'The signer policy of a frozen document requires no signer. Such a manifest has no projection, so no signature covers it.',
    'Security Extension sections 3.12, 9.7; State Machine section 5.4.2',
    {
      signed: frozen(NO_POLICY), stored: frozen(requiring()),
      signatures: [{ signer: alice, scope: projecting(requiring()) }],
    }, exactly('REJECT', 'CDX-E-MANIFEST-REQUIRED-SIGNER-SET-INVALID'), READER),
  signedCase('reject-frozen-asset-path-parent-segment',
    'The asset index of a frozen document gives the path `../../logo.svg`. The archive has that file, with the hash that the index declares, and the signature covers the index.',
    'Asset Embedding section 3.2; State Machine sections 5.4.2, 5.4.3',
    {
      signed: frozen(withImages(UNSAFE_INDEX)),
      extraParts: [{ name: 'assets/images/index.json', text: UNSAFE_INDEX }, { name: 'logo.svg', text: FIGURE }], states: ['valid'],
    }, exactly('REJECT', 'CDX-E-ASSET-PATH-TRAVERSAL')),
  ...DEFECT_CASES,
  signedCase('integrity-error-frozen-security-optional-anchor-dangling',
    'A link in a frozen document points to an id that nothing in the document has. The security extension is optional, so a reader without it loads the document too.',
    'Anchors and References sections 2.1, 7.2; Manifest section 4.10; State Machine section 5.4.2',
    withBlocks(DANGLING_LINK, OPTIONAL_SECURITY), integrityError('CDX-E-ANCHOR-DANGLING'), ANY_READER),
  signedCase('integrity-error-published-security-optional-content-hash-mismatch',
    'The manifest of a published document declares a hash that the content file does not have. The security extension is optional, so a reader without it loads the document too.',
    'Document Hashing sections 5.1, 6.3; Manifest section 4.10; State Machine section 5.4.2',
    { signed: frozen({ ...PUBLISHED, ...OPTIONAL_SECURITY, ...WRONG_CONTENT_HASH }) }, integrityError('CDX-E-FILE-HASH-MISMATCH'), ANY_READER),
  signedCase('integrity-error-frozen-id-collision',
    'Two paragraphs in a frozen document have the same id, which is an error in every state. The content has no document ID, so no signature is valid.',
    'Anchors and References sections 4, 7.2; Document Hashing section 4.3.1 item 5; Security Extension section 3.7',
    withoutId([P1, P1]), integrityError('CDX-E-ID-COLLISION', 'CDX-E-SIGNATURE-NONE-VALID')),
  signedCase('warn-frozen-footnote-reference-ambiguous',
    'A footnote mark in a frozen document has the number of two footnotes, which is a warning in every state.',
    'Semantic Extension section 4.5.2',
    withBlocks([paragraph('a', { type: 'footnote', number: 1 }), ...['one', 'two'].map((content) => ({ type: 'semantic:footnote', number: 1, content }))],
      using('cdx.semantic')),
    exactly('WARNING', 'CDX-E-FOOTNOTE-REFERENCE-AMBIGUOUS', 'CDX-E-FOOTNOTE-KEY-DUPLICATE'), [...VERIFIER, 'ext:semantic']),
  signedCase('ignore-frozen-file-unrecognized',
    'The archive of a frozen document has a file that no part of the specification names.',
    'State Machine section 5.4.2', { extraParts: [{ name: 'extras/notes.txt', text: 'Not part of the document.' }] }, CLEAN),
  signedCase('ignore-frozen-extension-unknown',
    'A frozen document declares an extension that no reader is expected to support, as optional. Its content has a block and a mark whose types are namespaced and unknown.',
    'Manifest section 4.10; Content Blocks sections 5, 5.1; State Machine section 5.4.2',
    withBlocks([{ type: 'myorg:widget', data: { size: 3 } }, paragraph('flag', { type: 'myorg:flag' })], using('org.example.widgets')),
    exactly('IGNORE', 'CDX-E-EXTENSION-OPTIONAL-UNSUPPORTED', 'CDX-E-BLOCK-TYPE-UNKNOWN-NAMESPACED', 'CDX-E-MARK-TYPE-UNKNOWN-NAMESPACED')),

  // --- rejections ---------------------------------------------------------------
  signedCase('reject-frozen-block-type-unknown-bare',
    'The content of a frozen document has a block of an unknown type without a namespace, which is refused in every state.',
    'Content Blocks section 5.1; State Machine section 5.4.2',
    withBlocks([{ type: 'mystery' }]), exactly('REJECT', 'CDX-E-BLOCK-TYPE-UNKNOWN-BARE')),
  signedCase('reject-frozen-duplicate-key',
    'The root object of the content of a frozen document has two `blocks` members. The document ID and the signature are those of the content with the last one.',
    'Document Hashing section 4.3.2; State Machine section 5.4.2',
    { signed: frozen({ content: { path: 'content/document.json', hash: hashOf(DUPLICATE_BLOCKS) } }), content: DUPLICATE_BLOCKS },
    exactly('REJECT', 'CDX-E-PART-DUPLICATE-KEYS')),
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
    SET_CLAUSE, { signed: frozen(requiringBoth), states: ['valid'] }, SIGNER_UNSATISFIED),
  signedCase('reject-published-required-signer-missing',
    'A published document requires two signers and has a signature by one of them, which covers the policy.',
    SET_CLAUSE, { signed: frozen({ state: 'published', ...requiringBoth }), states: ['valid'] }, SIGNER_UNSATISFIED),
  signedCase('reject-frozen-required-signer-not-valid',
    'A frozen document requires two signers, and the signature by one of them was altered.',
    SET_CLAUSE,
    { signed: frozen(requiringBoth), signatures: [{ signer: alice }, { signer: bob, stored: altered }], states: ['valid', 'invalid'] },
    SIGNER_UNSATISFIED),
  signedCase('reject-frozen-required-signer-not-trusted',
    'A frozen document requires a signer whose key the suite does not trust, beside one whose key it does. Both signatures verify.',
    SET_CLAUSE,
    {
      signed: frozen(requiring({ did: alice.did }, { did: mallory.did })),
      signatures: [{ signer: alice }, { signer: mallory }], states: ['valid', 'untrusted'],
    }, SIGNER_UNSATISFIED),
  signedCase('reject-frozen-required-signer-certificate',
    'A frozen document requires a certificate, and has a valid signature by a key.',
    SET_CLAUSE, { signed: frozen(requiring({ did: alice.did }, { x5tS256: jwkThumbprint(alice.jwk) })), states: ['valid'] }, SIGNER_UNSATISFIED),
  signedCase('reject-frozen-required-signer-webauthn',
    'A frozen document requires a WebAuthn credential whose thumbprint is that of the key which signed it. Only a WebAuthn signature can satisfy that entry.',
    SET_CLAUSE, { signed: frozen(requiring({ did: alice.did }, { jkt: jwkThumbprint(alice.jwk) })), states: ['valid'] }, SIGNER_UNSATISFIED),
  signedCase('reject-frozen-required-signer-other-identifier',
    'A frozen document requires a signer by a `did:key`, and the signature names the same key by its `did:jwk`. The two identifiers are compared as text, so the signer is missing.',
    'Security Extension section 3.12; State Machine section 5.4.2', { signatures: [signerKid(JWK_DID)], states: ['valid'] }, SIGNER_UNSATISFIED, JWK_VERIFIER),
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
