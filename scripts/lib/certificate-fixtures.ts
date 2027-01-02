/**
 * The conformance fixtures whose signatures have a certificate (Security Extension section 3.9).
 *
 * An expected verdict is transcribed from the section that its case cites, not read back from the
 * reader.
 */

import type { AuthoredCase } from './fixture-corpus.js';
import {
  CLEAN, CLEAN_OR_WARNING, NONE_VALID, NO_POLICY, POLICY_ABSENT, READER, SIGNER_UNSATISFIED,
  altered, fingerprint, frozen, requiring, signedCase, withMember, type Json, type Signature, type SignedArchive,
} from './signed-fixtures.js';
import { AUTHORITIES, CERTIFIED_SIGNERS, type CertifiedSigner } from './test-pki.js';
import { TEST_SIGNERS } from './test-keys.js';

const {
  intermediate, limited, future, listsOnly, noAuthority, unknownExtension, notFromRoot,
  otherRoot, otherIntermediate, otherFuture, otherRootRenewed, crossSigned, belowListed,
} = AUTHORITIES;
const {
  carol, copyOfDave, dave, early, earlyOther, edwards, forged, listedUnknownSigner, nobody, selfSigned,
  underBelowListed, underCarol, underDave, underFuture, underLimited, underListed, underListedFuture, underListedUnknown, underListsOnly,
  underNames, underNoAuthority, underNotFromRoot, underOther, underOtherFuture, underOtherRenewed, underUnknown, underVersion1,
} = CERTIFIED_SIGNERS;

const VERIFIER = [...READER, 'cred:x509', 'trust:stores', 'clock:virtual'];

/** In `SHORT` and `LONG` of test-pki.ts, and before the certificates of the future. */
const TODAY = '2025-06-01T00:00:00Z';
/** After `SHORT`, in `LONG`, and before the certificates of the future. */
const LATER = '2028-06-01T00:00:00Z';
/** Within the validity of the certificates of the future. */
const MUCH_LATER = '2031-06-01T00:00:00Z';

/** A signature whose `x5c` has the signer's certificate and `issuers`. */
const by = ({ key, certificate }: CertifiedSigner, ...issuers: Buffer[]): Signature => ({ signer: key, certificates: [certificate, ...issuers] });
/** The same with more certificates in `ltv.certificates`. */
const withLtv = (signature: Signature, ...certificates: Buffer[]): Signature =>
  ({ ...signature, stored: withMember({ ltv: { certificates: certificates.map((c) => c.toString('base64')) } }) });

const certificateCase = (verificationTime: string, ...parameters: Parameters<typeof signedCase>): AuthoredCase => {
  const [name, description, clause, archive, expect, requires = VERIFIER] = parameters;
  return { ...signedCase(name, description, clause, archive, expect, requires), verificationTime };
};

/** A frozen document without a signer policy. */
const signedOnce = (signature: Signature, state: NonNullable<SignedArchive['states']>[number]): SignedArchive => ({
  signed: frozen(NO_POLICY), signatures: [signature], states: [state],
});
const requiringCertificate = (signer: CertifiedSigner): Json => frozen(requiring({ x5tS256: fingerprint(signer.certificate) }));

const TRUST = 'Security Extension sections 3.8, 3.9';

export const CERTIFICATE_FIXTURES: AuthoredCase[] = [
  // --- a certificate that is itself trusted --------------------------------------
  certificateCase(TODAY, 'positive-frozen-signer-certificate-trusted',
    'A frozen document signed with a certificate that is itself in the trust store. Its signer policy names the certificate by its fingerprint.',
    'Security Extension sections 3.9, 3.12, 7.4', { signed: requiringCertificate(dave), signatures: [by(dave)], states: ['valid'] }, CLEAN),
  certificateCase(LATER, 'reject-frozen-signer-certificate-trusted-expired',
    'The document of `positive-frozen-signer-certificate-trusted`, checked after the certificate expired.',
    'Security Extension sections 3.8, 3.12; State Machine section 5.4.2', { signed: requiringCertificate(dave), signatures: [by(dave)], states: ['expired'] }, SIGNER_UNSATISFIED),
  certificateCase(TODAY, 'warn-frozen-signer-certificate-trusted',
    'A frozen document without a signer policy, signed with a certificate that is itself in the trust store.',
    TRUST, signedOnce(by(dave), 'valid'), POLICY_ABSENT),
  certificateCase(LATER, 'integrity-error-signer-certificate-expired',
    'The document of `warn-frozen-signer-certificate-trusted`, checked after the certificate expired.',
    TRUST, signedOnce(by(dave), 'expired'), NONE_VALID),
  certificateCase(LATER, 'positive-review-signer-certificate-expired',
    'A review document whose only signature has a certificate that expired.',
    'Security Extension section 3.8; State Machine section 5.4.2', { ...signedOnce(by(dave), 'expired'), signed: frozen({ ...NO_POLICY, state: 'review' }) }, CLEAN_OR_WARNING),
  certificateCase(TODAY, 'positive-frozen-signer-certificate-trusted-below-untrusted-root',
    'The `x5c` also has the root that issued the trusted certificate, and that root is not in the trust store. The path ends at the trusted certificate.',
    'Security Extension section 3.9', { signed: requiringCertificate(dave), signatures: [by(dave, otherRoot)], states: ['valid'] }, CLEAN),
  certificateCase(TODAY, 'warn-frozen-signer-certificate-trusted-critical-extension',
    'A certificate in the trust store that has a critical extension that no reader knows. A path that consists of its anchor alone is valid.',
    'Security Extension section 3.9', signedOnce(by(listedUnknownSigner), 'valid'), POLICY_ABSENT),
  certificateCase(TODAY, 'integrity-error-signer-certificate-not-yet-valid',
    'A certificate in the trust store, checked before the start of its validity.',
    TRUST, signedOnce(by(early), 'invalid'), NONE_VALID),
  certificateCase(MUCH_LATER, 'warn-frozen-signer-certificate-valid-later',
    'The document of `integrity-error-signer-certificate-not-yet-valid`, checked within the validity of the certificate. Its `sigT` is earlier than that, and does not count.',
    'Security Extension sections 3.7, 3.8', signedOnce(by(early), 'valid'), POLICY_ABSENT),

  // --- signatures that do not hold -------------------------------------------------
  certificateCase(TODAY, 'integrity-error-signer-certificate-fingerprint',
    'The `x5t#S256` is the fingerprint of another certificate than `x5c[0]`.',
    'Security Extension sections 3.8, 3.10',
    signedOnce({ ...by(dave), header: withMember({ 'x5t#S256': fingerprint(carol.certificate) }) }, 'invalid'), NONE_VALID),
  certificateCase(TODAY, 'integrity-error-signature-certificate-altered',
    'A signature that does not verify under the key of its certificate, which is in the trust store.',
    'Security Extension sections 3.7, 3.8', signedOnce({ ...by(dave), stored: altered }, 'invalid'), NONE_VALID),
  certificateCase(TODAY, 'integrity-error-signature-certificate-key-type',
    'The `alg` is ES256, and the certificate has an Ed25519 key. A reader that does not support the key reports `unknown`.',
    'Security Extension sections 3.8, 3.9', signedOnce(by(edwards, intermediate), ['invalid', 'unknown']), NONE_VALID),

  // --- a complete path that fails ----------------------------------------------------
  certificateCase(TODAY, 'integrity-error-signer-certificate-self-signed',
    'A self-signed certificate that is not in the trust store.', TRUST, signedOnce(by(selfSigned), 'untrusted'), NONE_VALID),
  certificateCase(LATER, 'integrity-error-signer-certificate-self-signed-expired',
    'The document of `integrity-error-signer-certificate-self-signed`, checked after the certificate expired. The rule for an untrusted certificate comes first.',
    TRUST, signedOnce(by(selfSigned), 'untrusted'), NONE_VALID),
  certificateCase(TODAY, 'integrity-error-signer-certificate-untrusted-root',
    'The path of the certificate ends at a root that is not in the trust store.', TRUST, signedOnce(by(underOther, otherIntermediate, otherRoot), 'untrusted'), NONE_VALID),
  certificateCase(TODAY, 'integrity-error-signer-certificate-issuers-in-ltv',
    'As `integrity-error-signer-certificate-untrusted-root`, with the certificates of the issuers in `ltv.certificates` alone.',
    'Security Extension sections 3.9, 7.5',
    signedOnce(withLtv(by(underOther), otherIntermediate, otherRoot), 'untrusted'), NONE_VALID),
  certificateCase(TODAY, 'integrity-error-signer-certificate-issued-by-signer',
    'The issuer of the certificate is a signer whose certificate is in the trust store. That certificate is not one of an authority.',
    TRUST, signedOnce(by(underDave, dave.certificate), 'untrusted'), NONE_VALID),
  certificateCase(TODAY, 'integrity-error-signer-certificate-issued-by-signer-below-root',
    'The path ends at the trusted root, and one of its issuers is a signer, whose certificate is not one of an authority.',
    TRUST, signedOnce(by(underCarol, carol.certificate, intermediate), 'untrusted'), NONE_VALID),
  certificateCase(TODAY, 'integrity-error-signer-certificate-issuer-no-authority',
    'The path ends at the trusted root. An issuer in it has a key that may sign certificates, and is not an authority.',
    TRUST, signedOnce(by(underNoAuthority, noAuthority), 'untrusted'), NONE_VALID),
  certificateCase(TODAY, 'integrity-error-signer-certificate-issuer-key-usage',
    'The path ends at the trusted root. The key of an authority in it may sign revocation lists and no certificates.',
    TRUST, signedOnce(by(underListsOnly, listsOnly), 'untrusted'), NONE_VALID),
  certificateCase(TODAY, 'integrity-error-signer-certificate-signature-of-issuer',
    'The certificate names an authority below the trusted root as its issuer, and the key of that authority did not sign it.',
    TRUST, signedOnce(by(forged, intermediate), 'untrusted'), NONE_VALID),
  certificateCase(TODAY, 'integrity-error-signer-certificate-signature-of-root',
    'An authority between the signer and the trusted root has a certificate that names the root as its issuer, and the key of the root did not sign it.',
    TRUST, signedOnce(by(underNotFromRoot, notFromRoot), 'untrusted'), NONE_VALID),
  certificateCase(TODAY, 'integrity-error-signer-certificate-copy-of-trusted',
    'A certificate with the names and the serial number of one in the trust store, and with another key. Its issuer did not sign it.',
    TRUST, signedOnce(by(copyOfDave, otherRoot), 'untrusted'), NONE_VALID),
  certificateCase(TODAY, 'integrity-error-signer-certificate-self-issued',
    'The path ends at a certificate that an authority issued to itself for a new key, and that is not in the trust store. The old key signed it, so it is not self-signed.',
    TRUST, signedOnce(by(underOtherRenewed, otherRootRenewed), 'untrusted'), NONE_VALID),
  certificateCase(TODAY, 'integrity-error-signer-certificate-issuer-critical-extension',
    'The path ends at the trusted root. The certificate of an authority in it has a critical extension that no reader knows.',
    TRUST, signedOnce(by(underUnknown, unknownExtension), 'untrusted'), NONE_VALID),
  certificateCase(TODAY, 'integrity-error-signer-certificate-version-1-root',
    'The path ends at a root in the trust store whose certificate has version 1, which does not say that it is an authority.',
    TRUST, signedOnce(by(underVersion1), 'untrusted'), NONE_VALID),
  certificateCase(TODAY, 'integrity-error-signer-certificate-path-length',
    'The path ends at the trusted root. The path length of an authority in it is 0, and another authority follows it.',
    TRUST, signedOnce(by(underLimited, limited, intermediate), 'untrusted'), NONE_VALID),
  certificateCase(TODAY, 'integrity-error-signer-certificate-path-length-of-anchor',
    'The path ends at an authority in the trust store. Its path length is 0, and another authority follows it.',
    TRUST, signedOnce(by(underBelowListed, belowListed), 'untrusted'), NONE_VALID),
  certificateCase(TODAY, 'integrity-error-signer-certificate-names-of-anchor',
    'The path ends at an authority in the trust store that limits the names below it, and the signer has another name. A reader that cannot evaluate such a limit reports `unknown`.',
    TRUST, signedOnce(by(underNames), ['untrusted', 'unknown']), NONE_VALID),

  certificateCase(TODAY, 'integrity-error-signer-certificate-untrusted-issuer-not-yet-valid',
    'The path ends at a root that is not in the trust store, and an authority in it is not yet valid. The dates of an authority count only in a valid path.',
    'Security Extension sections 3.8, 7.4', signedOnce(by(underOtherFuture, otherFuture, otherRoot), 'untrusted'), NONE_VALID),

  // --- a path that says nothing about revocation ----------------------------------------
  certificateCase(TODAY, 'integrity-error-signer-certificate-revocation-unknown',
    'The path of the certificate ends at the trusted root, and nothing shows whether a certificate in it was revoked.',
    'Security Extension sections 3.8, 7.4', signedOnce(by(carol, intermediate), 'unknown'), NONE_VALID),
  certificateCase(LATER, 'integrity-error-signer-certificate-revocation-unknown-expired',
    'The document of `integrity-error-signer-certificate-revocation-unknown`, checked after the certificate of the signer expired. The rule for unknown revocation comes first.',
    'Security Extension sections 3.8, 7.4', signedOnce(by(carol, intermediate), 'unknown'), NONE_VALID),
  certificateCase(TODAY, 'integrity-error-signer-certificate-below-trusted-authority',
    'The path ends at an authority in the trust store that is not a root. The root above it, in `ltv.certificates`, is not in the trust store and does not count. Nothing shows whether the certificate of the signer was revoked.',
    'Security Extension sections 3.9, 7.4', signedOnce(withLtv(by(underListed), otherRoot), 'unknown'), NONE_VALID),
  certificateCase(TODAY, 'integrity-error-signer-certificate-issuer-not-yet-valid',
    'The certificate of an authority between the signer and the trusted root is not yet valid.',
    'Security Extension sections 3.8, 7.4', signedOnce(by(underFuture, future), 'invalid'), NONE_VALID),
  certificateCase(TODAY, 'integrity-error-signer-certificate-anchor-not-yet-valid',
    'The path ends at an authority in the trust store whose own certificate is not yet valid. Its dates do not count, because it is the anchor of the path and not the signer. Nothing shows whether the certificate of the signer was revoked.',
    'Security Extension sections 3.9, 7.4', signedOnce(by(underListedFuture), 'unknown'), NONE_VALID),
  certificateCase(TODAY, 'integrity-error-signer-certificate-anchor-critical-extension',
    'The path ends at an authority in the trust store whose certificate has a critical extension that no reader knows. Only the limits that section 3.9 lists count for an anchor, and nothing shows whether the certificate of the signer was revoked.',
    'Security Extension sections 3.9, 7.4', signedOnce(by(underListedUnknown), 'unknown'), NONE_VALID),
  certificateCase(TODAY, 'integrity-error-signer-certificate-allowed-name',
    'The path ends at an authority in the trust store that limits the names below it, and the signer has an allowed name. Nothing shows whether the certificate of the signer was revoked.',
    'Security Extension sections 3.9, 7.4', signedOnce(by(nobody), 'unknown'), NONE_VALID),
  certificateCase(TODAY, 'integrity-error-signer-certificate-issuer-missing',
    'The document does not have the certificate of the authority that issued the one of the signer.',
    TRUST, signedOnce(by(carol), 'unknown'), NONE_VALID),
  certificateCase(TODAY, 'integrity-error-signer-certificate-two-paths',
    'The authority that issued the certificate has two certificates: one in `x5c`, from a root that is not trusted, and one in `ltv.certificates`, from the trusted root.',
    TRUST, signedOnce(withLtv(by(carol, crossSigned, otherRoot), intermediate), 'unknown'), NONE_VALID),
  certificateCase(TODAY, 'integrity-error-signer-certificate-unreadable',
    'The octets of `x5c[0]` are not a certificate, and the `x5t#S256` is their fingerprint.',
    TRUST, signedOnce({ signer: dave.key, certificates: [Buffer.from('not a certificate', 'utf8')] }, 'unknown'), NONE_VALID),
  certificateCase(TODAY, 'integrity-error-signer-certificate-not-yet-valid-untrusted',
    'A certificate that is not yet valid and has an untrusted root. The rule for a certificate that is not yet valid comes first.',
    TRUST, signedOnce(by(earlyOther, otherIntermediate, otherRoot), 'invalid'), NONE_VALID),
  certificateCase(TODAY, 'integrity-error-signer-certificate-not-yet-valid-issuer-missing',
    'A certificate that is not yet valid, in a document without the certificate of its issuer. The rule for a certificate that is not yet valid comes first.',
    TRUST, signedOnce(by(earlyOther), 'invalid'), NONE_VALID),

  // --- the document ---------------------------------------------------------------------
  certificateCase(TODAY, 'positive-frozen-second-signature-certificate-unknown',
    'A frozen document with a valid signature by its required signer, and a second one whose certificate the reader cannot decide on.',
    'State Machine section 5.4.2', { signatures: [{ signer: TEST_SIGNERS.alice }, by(carol, intermediate)], states: ['valid', 'unknown'] }, CLEAN_OR_WARNING, [...VERIFIER, 'did:key', 'trust:pins']),
  certificateCase(TODAY, 'reject-frozen-required-signer-certificate-other',
    'The signer policy names a certificate, and the only signature is a valid one by another trusted certificate.',
    'Security Extension section 3.12; State Machine section 5.4.2', { signed: requiringCertificate(carol), signatures: [by(dave)], states: ['valid'] }, SIGNER_UNSATISFIED),
  certificateCase(TODAY, 'reject-frozen-required-signer-certificate-unknown',
    'The signer policy names a certificate, and nothing shows whether it was revoked.',
    'Security Extension sections 3.12, 7.4; State Machine section 5.4.2', { signed: requiringCertificate(carol), signatures: [by(carol, intermediate)], states: ['unknown'] }, SIGNER_UNSATISFIED),
];
