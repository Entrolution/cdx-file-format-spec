/**
 * The test certificates of the conformance fixtures, with the same bytes on every build.
 *
 * Every private key here is derived from a public label (./test-keys.ts), so anyone can issue and sign
 * with them. Never trust one outside the suite (conformance/trust/README.md).
 */

import * as crypto from 'crypto';
import { TAG, contextTag } from './der.js';
import { derSignature, ed25519Signer, es256Signer, type TestSigner } from './test-keys.js';

// --- writing DER -----------------------------------------------------------------

function element(tag: number, ...parts: Buffer[]): Buffer {
  const content = Buffer.concat(parts);
  if (content.length < 0x80) return Buffer.concat([Buffer.from([tag, content.length]), content]);
  const length = Buffer.from(content.length.toString(16).replace(/^(.(..)*)$/, '0$1'), 'hex');
  return Buffer.concat([Buffer.from([tag, 0x80 | length.length]), length, content]);
}

const sequence = (...parts: Buffer[]): Buffer => element(TAG.SEQUENCE, ...parts);
const set = (...parts: Buffer[]): Buffer => element(TAG.SET, ...parts);
const octetString = (content: Buffer): Buffer => element(TAG.OCTET_STRING, content);
const bitString = (content: Buffer, unused = 0): Buffer => element(TAG.BIT_STRING, Buffer.from([unused]), content);
const boolean = (value: boolean): Buffer => element(TAG.BOOLEAN, Buffer.from([value ? 0xff : 0]));
/** An INTEGER from 0 to 127. */
const integer = (value: number): Buffer => element(TAG.INTEGER, Buffer.from([value]));
const utf8String = (text: string): Buffer => element(0x0c, Buffer.from(text, 'utf8'));

function oid(dotted: string): Buffer {
  const [first, second, ...rest] = dotted.split('.').map(Number);
  const octets = [first * 40 + second, ...rest].flatMap((arc) => {
    const digits = [arc & 0x7f];
    for (let n = arc >>> 7; n > 0; n >>>= 7) digits.unshift(0x80 | (n & 0x7f));
    return digits;
  });
  return element(TAG.OID, Buffer.from(octets));
}

/** A UTCTime (RFC 5280 section 4.1.2.5.1) of an ISO 8601 time from 1950 to 2049. */
const utcTime = (iso: string): Buffer => element(TAG.UTC_TIME, Buffer.from(iso.slice(2).replace(/[-:T]/g, ''), 'latin1'));

// --- certificates ----------------------------------------------------------------

const ECDSA_WITH_SHA256 = sequence(oid('1.2.840.10045.4.3.2'));
const NAME_CONSTRAINTS = '2.5.29.30';
const DOCUMENT_SIGNING = '1.3.6.1.5.5.7.3.36';
/** Under the number that RFC 5612 reserves for examples, so no reader knows it. */
const UNKNOWN_EXTENSION = '1.3.6.1.4.1.32473.1';

/** Values of the key usage extension (RFC 5280 section 4.2.1.3). */
const USES = {
  SIGNATURES: bitString(Buffer.from([0x80]), 7),
  CERTIFICATES_AND_LISTS: bitString(Buffer.from([0x06]), 1),
  LISTS: bitString(Buffer.from([0x02]), 1),
};

const name = (commonName: string): Buffer => sequence(set(sequence(oid('2.5.4.3'), utf8String(commonName))));

/** The `SubjectPublicKeyInfo` of a test signer. */
const publicKeyInfo = (key: TestSigner): Buffer =>
  crypto.createPublicKey({ key: key.jwk as crypto.JsonWebKey, format: 'jwk' }).export({ format: 'der', type: 'spki' });

/** The octets of the public key itself, which RFC 5280 section 4.2.1.2 identifies by their SHA-1. */
const keyIdentifier = (key: TestSigner): Buffer => {
  const { x, y } = key.jwk;
  const octets = y === undefined ? Buffer.from(x, 'base64url') : Buffer.concat([Buffer.from([4]), Buffer.from(x, 'base64url'), Buffer.from(y, 'base64url')]);
  return crypto.createHash('sha1').update(octets).digest();
};

const extension = (id: string, critical: boolean, value: Buffer): Buffer =>
  sequence(oid(id), ...(critical ? [boolean(true)] : []), octetString(value));

/** A `SEQUENCE { content, algorithm, signature }` (RFC 5280 section 4.1.1). */
const signedBy = (issuer: TestSigner, content: Buffer): Buffer =>
  sequence(content, ECDSA_WITH_SHA256, bitString(derSignature(issuer.sign(content))));

interface Subject {
  name: string;
  key: TestSigner;
}

interface Issuer extends Subject {
  /** The key that signs, where it is not the one of the issuer. */
  signer?: TestSigner;
}

interface Terms {
  serial: number;
  from: string;
  to: string;
  /** Present for an authority: the path length, or null without a limit. */
  pathLength?: number | null;
  /** The permitted subtree for the names below an authority: this common name alone. */
  allows?: string;
  /** What the key is for, where that is not what signers or authorities usually have. */
  uses?: Buffer;
  unknownCriticalExtension?: true;
  /** A version 1 certificate, which has no extensions. */
  version1?: true;
}

export function certificate(subject: Subject, issuer: Issuer, { serial, from, to, pathLength, allows, uses, unknownCriticalExtension, version1 }: Terms): Buffer {
  const authority = pathLength !== undefined;
  const constraints = sequence(...(authority ? [boolean(true)] : []), ...(typeof pathLength === 'number' ? [integer(pathLength)] : []));
  const extensions = [
    extension('2.5.29.19', true, constraints),
    extension('2.5.29.15', true, uses ?? (authority ? USES.CERTIFICATES_AND_LISTS : USES.SIGNATURES)),
    ...(allows === undefined ? [] : [extension(NAME_CONSTRAINTS, true, sequence(element(contextTag(0), sequence(element(contextTag(4), name(allows))))))]),
    ...(unknownCriticalExtension ? [extension(UNKNOWN_EXTENSION, true, octetString(Buffer.alloc(0)))] : []),
    ...(authority ? [] : [extension('2.5.29.37', false, sequence(oid(DOCUMENT_SIGNING)))]),
    extension('2.5.29.14', false, octetString(keyIdentifier(subject.key))),
    extension('2.5.29.35', false, sequence(element(0x80, keyIdentifier(issuer.key)))),
  ];
  return signedBy(issuer.signer ?? issuer.key, sequence(
    ...(version1 ? [] : [element(contextTag(0), integer(2))]),
    integer(serial),
    ECDSA_WITH_SHA256,
    name(issuer.name),
    sequence(utcTime(from), utcTime(to)),
    name(subject.name),
    publicKeyInfo(subject.key),
    ...(version1 ? [] : [element(contextTag(3), sequence(...extensions))]),
  ));
}

export const party = (label: string, commonName: string, key = es256Signer(label)): Subject => ({ name: `CDX Test ${commonName}: never trust`, key });

const ROOT = party('root', 'Root');
const INTERMEDIATE = party('intermediate', 'Intermediate');
const LIMITED = party('limited', 'Intermediate Below The Limit');
const FUTURE = party('future', 'Future Intermediate');
const LISTED_AUTHORITY = party('listed-authority', 'Listed Intermediate');
const LISTED_LIMITED = party('listed-limited', 'Listed Intermediate With A Limit');
const BELOW_LISTED = party('below-listed', 'Intermediate Below The Listed');
const LISTED_NAMES = party('listed-names', 'Listed Intermediate For One Name');
const LISTS_ONLY = party('lists-only', 'Intermediate For Lists');
const LISTED_FUTURE = party('listed-future', 'Listed Future Intermediate');
const LISTED_UNKNOWN = party('listed-unknown', 'Listed Intermediate With An Unknown Extension');
const LISTED_VERSION_1 = party('listed-version-1', 'Listed Version 1 Root');
const NO_AUTHORITY = party('no-authority', 'No Authority');
const UNKNOWN = party('unknown', 'Intermediate With An Unknown Extension');
const NOT_FROM_ROOT = party('not-from-root', 'Intermediate Not From The Root');
const OTHER_ROOT = party('other-root', 'Other Root');
const OTHER_INTERMEDIATE = party('other-intermediate', 'Other Intermediate');
const OTHER_FUTURE = party('other-future', 'Other Future Intermediate');
/** The name of `OTHER_ROOT` with another key. */
const OTHER_ROOT_RENEWED = { ...OTHER_ROOT, key: es256Signer('other-root-renewed') };

/** When certificates are valid: those of authorities, those of signers, and the ones of the future. */
export const LONG = { from: '2020-01-01T00:00:00Z', to: '2045-01-01T00:00:00Z' };
export const SHORT = { from: '2024-01-01T00:00:00Z', to: '2027-01-01T00:00:00Z' };
const FUTURE_LONG = { from: '2030-01-01T00:00:00Z', to: LONG.to };
const FUTURE_SHORT = { from: '2030-01-01T00:00:00Z', to: '2033-01-01T00:00:00Z' };

export interface CertifiedSigner {
  key: TestSigner;
  certificate: Buffer;
}

const certified = (subject: Subject, issuer: Issuer, terms: Terms): CertifiedSigner => ({ key: subject.key, certificate: certificate(subject, issuer, terms) });

const carol = party('carol', 'Carol');
const dave = party('dave', 'Dave');
const NOBODY = party('nobody', 'Nobody');

export const AUTHORITIES = {
  root: certificate(ROOT, ROOT, { serial: 1, ...LONG, pathLength: null }),
  intermediate: certificate(INTERMEDIATE, ROOT, { serial: 2, ...LONG, pathLength: 0 }),
  /** Issued by `intermediate`, whose path length does not allow it. */
  limited: certificate(LIMITED, INTERMEDIATE, { serial: 3, ...LONG, pathLength: null }),
  future: certificate(FUTURE, ROOT, { serial: 4, ...FUTURE_LONG, pathLength: null }),
  /** Its key may sign revocation lists and no certificates. */
  listsOnly: certificate(LISTS_ONLY, ROOT, { serial: 8, ...LONG, pathLength: null, uses: USES.LISTS }),
  /** Its key may sign certificates, and it is not one of an authority. */
  noAuthority: certificate(NO_AUTHORITY, ROOT, { serial: 5, ...LONG, uses: USES.CERTIFICATES_AND_LISTS }),
  unknownExtension: certificate(UNKNOWN, ROOT, { serial: 6, ...LONG, pathLength: null, unknownCriticalExtension: true }),
  /** Names `root` as its issuer, and `otherRoot` signed it. */
  notFromRoot: certificate(NOT_FROM_ROOT, { ...ROOT, signer: OTHER_ROOT.key }, { serial: 7, ...LONG, pathLength: null }),
  otherRoot: certificate(OTHER_ROOT, OTHER_ROOT, { serial: 1, ...LONG, pathLength: null }),
  otherIntermediate: certificate(OTHER_INTERMEDIATE, OTHER_ROOT, { serial: 2, ...LONG, pathLength: null }),
  otherFuture: certificate(OTHER_FUTURE, OTHER_ROOT, { serial: 11, ...FUTURE_LONG, pathLength: null }),
  /** Self-issued, and not self-signed: the old key of `otherRoot` signed the new one. */
  otherRootRenewed: certificate(OTHER_ROOT_RENEWED, OTHER_ROOT, { serial: 12, ...LONG, pathLength: null }),
  /** The name and the key of `intermediate`, issued by `otherRoot`. */
  crossSigned: certificate(INTERMEDIATE, OTHER_ROOT, { serial: 3, ...LONG, pathLength: 0 }),
  /** Trusted itself, below a root that is not. */
  listedAuthority: certificate(LISTED_AUTHORITY, OTHER_ROOT, { serial: 4, ...LONG, pathLength: null }),
  /** Trusted itself, with a path length of 0. */
  listedLimited: certificate(LISTED_LIMITED, OTHER_ROOT, { serial: 5, ...LONG, pathLength: 0 }),
  belowListed: certificate(BELOW_LISTED, LISTED_LIMITED, { serial: 6, ...LONG, pathLength: null }),
  /** Trusted itself. The names that it permits start with the one of `nobody`. */
  listedNames: certificate(LISTED_NAMES, OTHER_ROOT, { serial: 7, ...LONG, pathLength: null, allows: NOBODY.name }),
  /** Trusted itself. */
  listedFuture: certificate(LISTED_FUTURE, OTHER_ROOT, { serial: 9, ...FUTURE_LONG, pathLength: null }),
  /** Trusted itself. */
  listedUnknown: certificate(LISTED_UNKNOWN, OTHER_ROOT, { serial: 10, ...LONG, pathLength: null, unknownCriticalExtension: true }),
  /** Trusted itself. */
  listedVersion1: certificate(LISTED_VERSION_1, LISTED_VERSION_1, { serial: 1, ...LONG, version1: true }),
} as const;

/** The signers with a certificate. */
export const CERTIFIED_SIGNERS = {
  carol: certified(carol, INTERMEDIATE, { serial: 16, ...SHORT }),
  /** Trusted itself, below a root that is not. */
  dave: certified(dave, OTHER_ROOT, { serial: 17, ...SHORT }),
  /** Issued by `dave` with a key that may not issue. */
  underDave: certified(party('under-dave', 'Under Dave'), dave, { serial: 18, ...SHORT }),
  underCarol: certified(party('under-carol', 'Under Carol'), carol, { serial: 19, ...SHORT }),
  underLimited: certified(party('under-limited', 'Under The Limit'), LIMITED, { serial: 20, ...SHORT }),
  underFuture: certified(party('under-future', 'Under The Future'), FUTURE, { serial: 21, ...SHORT }),
  underListed: certified(party('under-listed', 'Under The Listed'), LISTED_AUTHORITY, { serial: 22, ...SHORT }),
  underOther: certified(party('under-other', 'Under The Other'), OTHER_INTERMEDIATE, { serial: 23, ...SHORT }),
  /** Names `intermediate` as its issuer, and `otherRoot` signed it. */
  forged: certified(party('forged', 'Forged'), { ...INTERMEDIATE, signer: OTHER_ROOT.key }, { serial: 24, ...SHORT }),
  /** Signed by its own key, and not trusted. */
  selfSigned: certified(party('self-signed', 'Self-Signed'), party('self-signed', 'Self-Signed'), { serial: 25, ...SHORT }),
  /** Trusted itself. */
  early: certified(party('early', 'Early'), OTHER_ROOT, { serial: 26, ...FUTURE_SHORT }),
  earlyOther: certified(party('early-other', 'Early Other'), OTHER_INTERMEDIATE, { serial: 28, ...FUTURE_SHORT }),
  underBelowListed: certified(party('under-below-listed', 'Under The Below Listed'), BELOW_LISTED, { serial: 29, ...SHORT }),
  underNames: certified(party('under-names', 'Under The Names'), LISTED_NAMES, { serial: 30, ...SHORT }),
  underListsOnly: certified(party('under-lists-only', 'Under The Lists'), LISTS_ONLY, { serial: 31, ...SHORT }),
  underListedFuture: certified(party('under-listed-future', 'Under The Listed Future'), LISTED_FUTURE, { serial: 32, ...SHORT }),
  underNoAuthority: certified(party('under-no-authority', 'Under No Authority'), NO_AUTHORITY, { serial: 33, ...SHORT }),
  underUnknown: certified(party('under-unknown', 'Under The Unknown Extension'), UNKNOWN, { serial: 34, ...SHORT }),
  underNotFromRoot: certified(party('under-not-from-root', 'Under The One Not From The Root'), NOT_FROM_ROOT, { serial: 35, ...SHORT }),
  underOtherFuture: certified(party('under-other-future', 'Under The Other Future'), OTHER_FUTURE, { serial: 36, ...SHORT }),
  underOtherRenewed: certified(party('under-other-renewed', 'Under The Other Renewed'), OTHER_ROOT_RENEWED, { serial: 37, ...SHORT }),
  underListedUnknown: certified(party('under-listed-unknown', 'Under The Listed Unknown Extension'), LISTED_UNKNOWN, { serial: 38, ...SHORT }),
  underVersion1: certified(party('under-version-1', 'Under Version 1'), LISTED_VERSION_1, { serial: 39, ...SHORT }),
  /** Has a name that `listedNames` permits. */
  nobody: certified(NOBODY, LISTED_NAMES, { serial: 40, ...SHORT }),
  /** Trusted itself, with a critical extension that no reader knows. */
  listedUnknownSigner: certified(party('listed-unknown-signer', 'Signer With An Unknown Extension'), OTHER_ROOT, { serial: 41, ...SHORT, unknownCriticalExtension: true }),
  /** The names and the serial number of the certificate of `dave`, for another key and by another signer. */
  copyOfDave: certified({ ...dave, key: es256Signer('copy-of-dave') }, { ...OTHER_ROOT, signer: es256Signer('copy-of-dave') }, { serial: 17, ...SHORT }),
  /** A key that no ES256 header may name. */
  edwards: certified(party('edwards', 'Edwards', ed25519Signer('edwards')), INTERMEDIATE, { serial: 27, ...SHORT }),
} as const;

/** The certificates that the suite's verifier trusts for signatures. */
const SIGNATURE_STORE: readonly Buffer[] = [
  AUTHORITIES.root, AUTHORITIES.listedAuthority, AUTHORITIES.listedLimited, AUTHORITIES.listedNames, AUTHORITIES.listedFuture,
  AUTHORITIES.listedUnknown, AUTHORITIES.listedVersion1,
  CERTIFIED_SIGNERS.dave.certificate, CERTIFIED_SIGNERS.early.certificate, CERTIFIED_SIGNERS.listedUnknownSigner.certificate,
];

/** The text of conformance/trust/stores.json. */
export const trustStoresJson = (): string => JSON.stringify({
  normative: false,
  $comment: 'NON-NORMATIVE. The certificates that the conformance suite trusts. Their private keys are public (README.md): never trust one of them outside this suite.',
  suite: 'cdx-conformance',
  version: '0.1',
  signatures: SIGNATURE_STORE.map((certificate) => certificate.toString('base64')),
}, null, 2) + '\n';
