/**
 * The signatures of one document: the state of each (Security Extension sections 3.7, 3.8 and 9.5),
 * and what they mean for the document (State Machine section 5.4.2).
 *
 * This reader verifies ES256 under a `did:key`, a `did:jwk` or a certificate. It does not evaluate any other credential.
 */

import * as crypto from 'crypto';
import { CanonicalizationError, isPlainObject, isValidContentHash, jcsOf, nestingExceeded } from './canonicalize.js';
import { findPaths, type Path } from './cert-path.js';
import { DerError } from './der.js';
import { isLocked } from './disposition.js';
import { JwsEnvelopeError, base64url, base64urlDecode, decodeProtectedHeader, jwsSigningInput, validateProtectedHeader } from './jws-envelope.js';
import { KeyResolutionError, jwkThumbprint, keyKind, selfCertifyingKey } from './keyid-resolution.js';
import { projectManifest, projectSignaturePolicy } from './manifest-projection.js';
import { evaluateRequiredSigners, type PresentSignerVerdict } from './signature-set.js';
import { evaluateSignatureState, type SignatureState, type SignatureStateInputs } from './signature-state.js';
import { certificateOctets, kindOf, readCertificate, type Certificate } from './x509.js';

export const SIGNATURE_CODE = {
  NONE_VALID: 'CDX-E-SIGNATURE-NONE-VALID',
  PROJECTION_MISSING: 'CDX-E-SIGNATURE-PROJECTION-MISSING',
  POLICY_ABSENT: 'CDX-E-SIGNATURE-POLICY-ABSENT',
  REQUIRED_SIGNER_UNSATISFIED: 'CDX-E-REQUIRED-SIGNER-UNSATISFIED',
  REQUIRED_SIGNER_PENDING: 'CDX-E-REQUIRED-SIGNER-PENDING',
  DOCUMENT_ID_COPY: 'CDX-E-SIGNATURES-DOCUMENT-ID-MISMATCH',
  ID_DUPLICATE: 'CDX-E-SIGNATURE-ID-DUPLICATE',
} as const;

/** `indeterminate`: the reader could not obtain what the check needs, which is no fault of the document. */
export type Check = 'match' | 'mismatch' | 'indeterminate';

export interface SignedDocument {
  manifest: Record<string, unknown>;
  manifestText: string;
  /** The parsed signatures file, or undefined where the document has none that the reader uses. */
  file: unknown;
  /** Whether the document has a signatures file that this reader cannot decompress. */
  fileUnobtained: boolean;
  /** The recomputed document ID against `manifest.id`. An ID that a defect makes uncomputable is a mismatch. */
  documentId: Check;
  /** The stored file at an archive path against a declared hash. */
  checkFile(path: string, hash: string): Check;
  trustedDids: ReadonlySet<string>;
  /** The reader's trust store for signatures (section 3.9), or undefined for a reader that evaluates no certificate. */
  trustedCertificates: readonly Certificate[] | undefined;
  /** The time of the verification, in milliseconds of Unix time. */
  time: number;
}

export interface SignatureReport {
  id: string | null;
  state: SignatureState;
}

export interface SignatureVerdict {
  codes: string[];
  signatures: SignatureReport[];
}

/** The `keyKind` that an algorithm of section 3.2 needs. */
const KEY_OF_ALGORITHM: ReadonlyMap<string, string> = new Map([['ES256', 'EC P-256'], ['ES384', 'EC P-384'], ['EdDSA', 'OKP Ed25519'], ['PS256', 'RSA']]);

/** The states of these inputs are the ones a pinned self-certifying key has (section 3.11). */
const VERIFIED: SignatureStateInputs = {
  headerConsistent: true,
  signatureVerifies: true,
  chainResult: 'anchored',
  revocationStatus: 'good',
  signingTimeWithinValidity: true,
  certNotYetValid: false,
  certCurrentlyExpired: false,
  referenceTimeTrusted: false,
};

const INVALID: SignatureStateInputs = { ...VERIFIED, signatureVerifies: false };
const UNEVALUATED: SignatureStateInputs = { ...VERIFIED, chainResult: 'unknown' };

/** Whether `signature` is the base64url of an `R || S` signature (section 3.4) of `signingInput`. */
export function es256Verifies(key: crypto.KeyObject, signingInput: string, signature: string): boolean {
  return crypto.verify('sha256', Buffer.from(signingInput, 'utf8'), { key, dsaEncoding: 'ieee-p1363' }, base64urlDecode(signature));
}

function certificateOf(octets: Buffer): Certificate | undefined {
  try {
    return readCertificate(octets);
  } catch (err) {
    if (err instanceof DerError) return undefined;
    throw err;
  }
}

/** The certificates that `list` has in base64, without those that this reader cannot read. */
const readableCertificates = (list: unknown): Certificate[] =>
  (Array.isArray(list) ? list : []).flatMap((text) => certificateOctets(text) ?? []).flatMap((octets) => certificateOf(octets) ?? []);

/** The validity and the revocation of a path (section 7.4), at the time of the verification. */
function pathInputs(path: Path, time: number): SignatureStateInputs {
  const ownAnchor = path.length === 1;
  const checked = ownAnchor ? path : path.slice(0, -1);
  return {
    ...VERIFIED,
    revocationStatus: ownAnchor ? 'good' : 'unknown',
    certNotYetValid: checked.some((certificate) => time < certificate.notBefore),
    certCurrentlyExpired: checked.some((certificate) => time > certificate.notAfter),
  };
}

/** The inputs of the state rules for a signature that verifies under `certificate`. `others` came with it, in any order. */
export function trustInputs(certificate: Certificate, others: readonly Certificate[], store: readonly Certificate[], time: number): SignatureStateInputs {
  const result = findPaths(certificate, store, others);
  if (result.chainResult !== 'anchored') return { ...pathInputs([certificate], time), chainResult: result.chainResult };
  const inputs = result.paths.map((path) => pathInputs(path, time));
  return inputs.find((of) => evaluateSignatureState(of) === 'valid') ?? inputs[0]; // section 3.9, "Several paths"
}

/** The inputs of the state rules for a signature with a certificate. `verifies` checks it under a public key. */
function certificateInputs(entry: Record<string, unknown>, header: Record<string, unknown>, doc: SignedDocument, verifies: (key: crypto.KeyObject) => boolean): SignatureStateInputs {
  if (doc.trustedCertificates === undefined) return UNEVALUATED;
  const [first, ...rest] = header.x5c as string[];
  const octets = certificateOctets(first);
  if (octets === undefined) return UNEVALUATED;
  if (base64url(crypto.createHash('sha256').update(octets).digest()) !== header['x5t#S256']) return INVALID;
  const certificate = certificateOf(octets);
  const kind = certificate && kindOf(certificate.publicKey);
  if (certificate === undefined || kind === undefined || ![...KEY_OF_ALGORITHM.values()].includes(kind)) return UNEVALUATED;
  if (KEY_OF_ALGORITHM.get(header.alg as string) !== kind) return INVALID;
  if (header.alg !== 'ES256') return UNEVALUATED;
  if (!verifies(certificate.publicKey)) return INVALID;

  const stapled = isPlainObject(entry.ltv) ? entry.ltv.certificates : undefined;
  return trustInputs(certificate, [...readableCertificates(rest), ...readableCertificates(stapled)], doc.trustedCertificates, doc.time);
}

/** Whether a scope attests this document (section 9.5). `projection` is null where none can be computed. */
function checkScope(scope: Record<string, unknown>, doc: SignedDocument, projection: () => string | null): Check {
  if (nestingExceeded(scope)) return 'mismatch';
  if (Object.keys(scope).some((member) => !['documentId', 'manifest', 'layouts'].includes(member))) return 'mismatch';
  if (scope.documentId !== doc.manifest.id || doc.documentId === 'mismatch') return 'mismatch';
  if (scope.manifest !== undefined && jcsOf(scope.manifest) !== projection()) return 'mismatch';
  let result: Check = doc.documentId;
  if (scope.layouts !== undefined) {
    if (!isPlainObject(scope.layouts)) return 'mismatch';
    for (const [path, hash] of Object.entries(scope.layouts)) {
      const check = isValidContentHash(hash) ? doc.checkFile(path, hash) : 'mismatch';
      if (check === 'mismatch') return check;
      if (check === 'indeterminate') result = check;
    }
  }
  return result;
}

/** The inputs of the state rules for the signature over a scope that attests this document, or may (section 3.7 step 3). */
function stateInputs(entry: Record<string, unknown>, scope: Record<string, unknown>, scopeCheck: Check, doc: SignedDocument): SignatureStateInputs {
  const jws = entry.protected !== undefined || entry.signature !== undefined;
  if (jws === (entry.webauthn !== undefined)) return INVALID; // exactly one shape (section 3.4)
  if (!jws) return UNEVALUATED;

  if (typeof entry.protected !== 'string' || typeof entry.signature !== 'string') return INVALID;
  const header = decodeProtectedHeader(entry.protected);
  validateProtectedHeader(header);
  const verifies = (key: crypto.KeyObject): boolean => es256Verifies(key, jwsSigningInput(entry.protected as string, scope), entry.signature as string);
  if (typeof header.kid !== 'string') {
    const inputs = certificateInputs(entry, header, doc, verifies);
    return scopeCheck === 'indeterminate' && evaluateSignatureState(inputs) === 'valid' ? UNEVALUATED : inputs; // State Machine section 5.4.2, note 1
  }
  if (header.kid.startsWith('did:web:')) return UNEVALUATED;

  const did = header.kid.split('#')[0];
  const jwk = selfCertifyingKey(did);
  if (KEY_OF_ALGORITHM.get(header.alg as string) !== keyKind(jwk)) return INVALID;
  if (header.alg !== 'ES256') return UNEVALUATED;

  if (!verifies(crypto.createPublicKey({ key: jwk as crypto.JsonWebKey, format: 'jwk' }))) return INVALID;
  if (!doc.trustedDids.has(did)) return { ...VERIFIED, chainResult: 'untrusted' };
  return scopeCheck === 'indeterminate' ? UNEVALUATED : VERIFIED; // State Machine section 5.4.2, note 1
}

interface Assessment {
  state: SignatureState;
  scopeCheck: Check;
}

function assess(entry: unknown, doc: SignedDocument, projection: () => string | null): Assessment {
  let scopeCheck: Check = 'mismatch';
  if (!isPlainObject(entry) || !isPlainObject(entry.scope)) return { state: 'invalid', scopeCheck };
  try {
    scopeCheck = checkScope(entry.scope, doc, projection);
    const inputs = scopeCheck === 'mismatch' ? INVALID : stateInputs(entry, entry.scope, scopeCheck, doc);
    return { state: evaluateSignatureState(inputs), scopeCheck };
  } catch (err) {
    if (err instanceof KeyResolutionError) return { state: evaluateSignatureState(UNEVALUATED), scopeCheck }; // section 3.11
    if (err instanceof JwsEnvelopeError || err instanceof CanonicalizationError) return { state: 'invalid', scopeCheck };
    throw err;
  }
}

/** The state of a signature as the rows of State Machine section 5.4.2 see it. */
const accepted = ({ state, scopeCheck }: Assessment): SignatureState =>
  state === 'unknown' && scopeCheck === 'indeterminate' ? 'valid' : state; // its note 1

function webauthnSigner(webauthn: unknown, state: SignatureState): PresentSignerVerdict[] {
  if (!isPlainObject(webauthn) || !isPlainObject(webauthn.publicKey)) return [];
  try {
    return [{ path: 'webauthn', identity: jwkThumbprint(webauthn.publicKey), state }];
  } catch (err) {
    if (err instanceof KeyResolutionError) return [];
    throw err;
  }
}

/** The credential an entry names, for matching against a required signer (section 3.12). */
function signerOf(entry: unknown, state: SignatureState): PresentSignerVerdict[] {
  if (state !== 'valid' && state !== 'unknown') return [];
  if (!isPlainObject(entry)) return [];
  if (typeof entry.protected !== 'string') return webauthnSigner(entry.webauthn, state);
  const header = decodeProtectedHeader(entry.protected);
  return typeof header.kid === 'string'
    ? [{ path: 'keyId', identity: header.kid.split('#')[0], state }]
    : [{ path: 'x509', identity: header['x5t#S256'] as string, state }];
}

export function signatureVerdict(doc: SignedDocument): SignatureVerdict {
  const codes = new Set<string>();
  const locked = isLocked(doc.manifest.state);

  const reported = <T>(compute: () => T): T | null => {
    try {
      return compute();
    } catch (err) {
      if (!(err instanceof CanonicalizationError)) throw err;
      if (err.code !== undefined) codes.add(err.code);
      return null;
    }
  };
  let projected: string | null | undefined;
  const projection = (): string | null => {
    if (projected === undefined) projected = reported(() => jcsOf(projectManifest(doc.manifestText)));
    return projected;
  };

  const entries = isPlainObject(doc.file) && Array.isArray(doc.file.signatures) ? doc.file.signatures : [];
  const assessments = entries.map((entry) => assess(entry, doc, projection));
  const signatures = entries.map((entry, i) => ({
    id: isPlainObject(entry) && typeof entry.id === 'string' ? entry.id : null,
    state: assessments[i].state,
  }));

  const covers = (entry: unknown): boolean => isPlainObject(entry) && isPlainObject(entry.scope) && entry.scope.manifest !== undefined;
  if (locked && !entries.every(covers)) codes.add(SIGNATURE_CODE.PROJECTION_MISSING);

  if (locked && !doc.fileUnobtained && !assessments.some((a) => accepted(a) === 'valid')) codes.add(SIGNATURE_CODE.NONE_VALID);

  const { id, signaturePolicy } = doc.manifest;
  if (isPlainObject(doc.file) && doc.file.documentId !== undefined && isValidContentHash(id) && doc.file.documentId !== id) {
    codes.add(SIGNATURE_CODE.DOCUMENT_ID_COPY);
  }
  const named = signatures.flatMap((signature) => signature.id ?? []);
  if (new Set(named).size < named.length) codes.add(SIGNATURE_CODE.ID_DUPLICATE);

  if (signaturePolicy === undefined) {
    if (locked) codes.add(SIGNATURE_CODE.POLICY_ABSENT);
  } else {
    const policy = reported(() => projectSignaturePolicy(signaturePolicy));
    const present = entries.flatMap((entry, i) => signerOf(entry, accepted(assessments[i])));
    if (policy !== null && !doc.fileUnobtained && !evaluateRequiredSigners(present, policy.requiredSigners).satisfied) {
      codes.add(locked ? SIGNATURE_CODE.REQUIRED_SIGNER_UNSATISFIED : SIGNATURE_CODE.REQUIRED_SIGNER_PENDING);
    }
  }
  return { codes: [...codes], signatures };
}
