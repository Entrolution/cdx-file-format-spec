#!/usr/bin/env npx tsx

/**
 * Enforcing gate for the signature-state production rules (Security Extension
 * §3.8) — the 3.2a-ii trust core.
 *
 * Part 1 — Production-rule vectors: `evaluateSignatureState` reproduces each
 *   hand-derived state across every precedence rule and collision.
 *
 * Part 2 — Real-ES256 grounding: an ephemeral P-256 key signs a REAL JWS signing
 *   input (built by the 3.2a-i envelope helpers) and the signature verifies;
 *   tampering one byte makes it fail. This grounds the abstract `signatureVerifies`
 *   input in an actual ES256 operation — no committed key, no new dependency.
 *   (The chain/trust-store/revocation inputs stay abstract: a spec-repo gate
 *   cannot ship a trust anchor or run OCSP; those are normative verifier
 *   obligations, see §3.9/§7.4.)
 *
 *   The reader's own ES256 check then runs over the committed known answers, and the signer of the
 *   test fixtures over those of RFC 6979.
 *
 * Part 3 — Signature-timestamp imprint binding (§3.6): the bespoke binding
 *   H(protected || "." || signature) is reproduced bit-exactly against an
 *   independent oracle, and a different signature yields a different imprint (the
 *   "this record" rule — a token cannot be transplanted across records). Parsing
 *   the RFC 3161 token and validating the TSA chain stay verifier obligations
 *   (§8.5); the imprint is the one byte-exact thing two implementations must share.
 */

import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';
import { evaluateSignatureState, type SignatureStateInputs } from './lib/signature-state.js';
import { trustStateVectors } from './kat/trust-state-vectors.js';
import { encodeProtectedHeader, jwsSigningInput } from './lib/jws-envelope.js';
import { signatureTimestampImprint, TimestampError } from './lib/timestamp.js';
import { es256Verifies } from './lib/signature-verdict.js';
import { signEs256 } from './lib/test-keys.js';

let failures = 0;
const fail = (msg: string): void => {
  console.log(`  ✗ ${msg}`);
  failures++;
};

// --- Part 1: production-rule vectors --------------------------------------
console.log('Signature-state production-rule vectors:');
for (const vec of trustStateVectors) {
  const got = evaluateSignatureState(vec.inputs);
  if (got !== vec.expected) {
    fail(`${vec.name} — expected ${vec.expected}, got ${got}`);
    continue;
  }
  console.log(`  ✓ ${vec.name} → ${got}`);
}

// Defence-in-depth: every state in the vocabulary must be reachable (no vector
// table that silently stops exercising a state).
const REACHABLE = new Set(trustStateVectors.map((vec) => vec.expected));
for (const state of ['valid', 'invalid', 'expired', 'revoked', 'untrusted', 'unknown']) {
  if (!REACHABLE.has(state as never)) fail(`state "${state}" is never exercised by a vector`);
}

// --- Part 2: real-ES256 grounding -----------------------------------------
console.log('\nReal-ES256 grounding (ephemeral key, no committed material):');
const ground = (): void => {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const protectedHeader = encodeProtectedHeader({ alg: 'ES256', b64: false, crit: ['b64'] });
  const scope = { documentId: 'sha256:' + 'a'.repeat(64) };
  const signingInput = Buffer.from(jwsSigningInput(protectedHeader, scope), 'utf8');

  // ES256 = ECDSA P-256 + SHA-256 with the raw P-1363 (R||S) encoding JOSE uses.
  const signature = crypto.sign('sha256', signingInput, { key: privateKey, dsaEncoding: 'ieee-p1363' });
  const verifies = crypto.verify('sha256', signingInput, { key: publicKey, dsaEncoding: 'ieee-p1363' }, signature);

  const base: SignatureStateInputs = {
    headerConsistent: true,
    signatureVerifies: verifies,
    chainResult: 'anchored',
    revocationStatus: 'good',
    signingTimeWithinValidity: true,
    certNotYetValid: false,
    certCurrentlyExpired: false,
    referenceTimeTrusted: false,
  };
  if (!verifies) {
    fail('a freshly-signed ES256 JWS signing input did not verify');
  } else if (evaluateSignatureState(base) !== 'valid') {
    fail(`a real verifying signature with all-good inputs did not evaluate to valid`);
  } else {
    console.log('  ✓ real ES256 signature verifies → valid');
  }

  // Tamper one byte of the signing input — the same signature must NOT verify,
  // and the state must become invalid.
  const tampered = Buffer.from(signingInput);
  tampered[tampered.length - 1] ^= 0x01;
  const tamperVerifies = crypto.verify('sha256', tampered, { key: publicKey, dsaEncoding: 'ieee-p1363' }, signature);
  if (tamperVerifies) {
    fail('a tampered signing input still verified against the original signature');
  } else if (evaluateSignatureState({ ...base, signatureVerifies: false }) !== 'invalid') {
    fail('a non-verifying signature did not evaluate to invalid');
  } else {
    console.log('  ✓ tampered input fails verification → invalid');
  }
};
try {
  ground();
} catch (err) {
  fail(`real-ES256 grounding threw: ${err instanceof Error ? err.message : String(err)}`);
}

// --- ES256 against answers computed elsewhere -------------------------------
console.log('\nES256 known answers:');
interface KnownAnswer {
  name: string;
  publicKey: Record<string, string>;
  signingInput?: string;
  protected?: string;
  scope?: unknown;
  signature: string;
  verifies: boolean;
}
const answersPath = path.join(__dirname, '..', 'conformance', 'oracles', 'es256-known-answers.json');
const { answers } = JSON.parse(fs.readFileSync(answersPath, 'utf8')) as { answers: KnownAnswer[] };
for (const a of answers) {
  const input = a.signingInput ?? jwsSigningInput(a.protected as string, a.scope);
  const verdicts = [es256Verifies(a.publicKey, input, a.signature), es256Verifies(a.publicKey, input + '\n', a.signature)];
  if (verdicts[0] !== a.verifies || verdicts[1]) fail(`${a.name} — expected ${a.verifies}, and false for an altered input; got ${verdicts.join(', ')}`);
  else console.log(`  ✓ ${a.name} → ${a.verifies ? 'verifies' : 'does not verify'}`);
}
if (new Set(answers.map((a) => a.verifies)).size !== 2) fail('the known answers need a signature that verifies and one that does not');

// RFC 6979 appendix A.2.5, with SHA-256.
const RFC6979_KEY = 0xc9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721n;
const RFC6979_SIGNATURES = [
  ['sample', 'efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716', 'f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8'],
  ['test', 'f1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0b7d38367', '019f4113742a2b14bd25926b49c649155f267e60d3814b4c0cc84250e46f0083'],
];
for (const [message, r, s] of RFC6979_SIGNATURES) {
  const got = signEs256(RFC6979_KEY, Buffer.from(message, 'utf8')).toString('hex');
  if (got !== r + s) fail(`the fixture signer does not reproduce RFC 6979 A.2.5 for "${message}": ${got}`);
  else console.log(`  ✓ the fixture signer reproduces RFC 6979 A.2.5 for "${message}"`);
}

// --- Part 3: signature-timestamp imprint binding (§3.6) -------------------
console.log('\nSignature-timestamp imprint binding (§3.6):');
const P = 'eyJhbGciOiJFUzI1NiIsImNyaXQiOlsiYjY0Il19';
const S1 = 'c2lnLW9uZS12YWx1ZQ';
const S2 = 'c2lnLXR3by12YWx1ZQ';
// Expected digests computed by an independent oracle (Python hashlib over the
// ASCII bytes of `protected + "." + signature`).
const imprintVectors = [
  { name: 'sha256', alg: 'sha256', expected: '0d30b59debb82ec3e9ad449adba16a6452ce973f74c6b26162c49f91ca83b8bd' },
  { name: 'sha384', alg: 'sha384', expected: '05e052719bd13c0ab4ade8e977408e8622230d3088e7e59e5f48919be676aa429c2e0db82bf8fa41b29a1df6ba28e120' },
];
for (const vec of imprintVectors) {
  const got = signatureTimestampImprint(P, S1, vec.alg);
  if (got !== vec.expected) {
    fail(`imprint ${vec.name} — expected ${vec.expected}, got ${got}`);
  } else {
    console.log(`  ✓ imprint(${vec.name}) = H(protected || "." || signature)`);
  }
}
// "This record" binding: a different signature must change the imprint, so a
// valid token cannot be shopped onto another record (the anti-transplant rule).
if (signatureTimestampImprint(P, S1) === signatureTimestampImprint(P, S2)) {
  fail('imprint did not change when the signature changed — a token could be transplanted');
} else {
  console.log('  ✓ a different signature yields a different imprint (no cross-record transplant)');
}

// Imprint robustness: a prototype-polluting hashAlg and a non-base64url member
// (which would break the '.'-delimiter injectivity) both yield the typed
// TimestampError, never a raw TypeError or a forgeable collision.
try {
  signatureTimestampImprint(P, S1, '__proto__');
  fail('imprint hashAlg "__proto__" — accepted (should reject)');
} catch (err) {
  if (err instanceof TimestampError) console.log('  ✓ imprint hashAlg "__proto__" → TimestampError (not a raw TypeError)');
  else fail(`imprint hashAlg "__proto__" — wrong error type: ${err instanceof Error ? err.name : String(err)}`);
}
try {
  signatureTimestampImprint('AA.BB', 'CC'); // a '.' in a member defeats delimiter injectivity
  fail('non-base64url imprint member — accepted (should reject)');
} catch (err) {
  if (err instanceof TimestampError) console.log('  ✓ non-base64url imprint member → TimestampError (delimiter injectivity enforced)');
  else fail(`non-base64url imprint member — wrong error type: ${err instanceof Error ? err.name : String(err)}`);
}

if (failures > 0) {
  console.log(`\n${failures} failure(s). Trust-state check failed.`);
  process.exit(1);
}
console.log(`\nAll ${trustStateVectors.length} production-rule vectors verified; real-ES256 grounding + imprint binding passed.`);
