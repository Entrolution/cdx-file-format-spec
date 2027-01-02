#!/usr/bin/env npx tsx

/**
 * Gate for the certificates of the conformance suite (Security Extension section 3.9).
 *
 *   1. The reference reader gives each answer of pki-known-answers.json, whose certificates OpenSSL made.
 *   2. The certificates that certificate-fixtures.ts now makes for each fixture are the ones that OpenSSL
 *      was asked about: pki-openssl-checks.json records what it said of them, and a digest of what it was
 *      given. check-fixtures.ts compares the committed archives with the ones that are made now.
 *
 * With `--openssl` it asks OpenSSL again about both files, and records the digests if every answer is
 * as the files say. Run that after a change to a certificate. The gate itself needs no OpenSSL.
 */

import { spawnSync } from 'child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { jcsOf } from './lib/canonicalize.js';
import { CERTIFICATE_FIXTURES } from './lib/certificate-fixtures.js';
import { DerError } from './lib/der.js';
import { evaluateSignatureState } from './lib/signature-state.js';
import { trustInputs } from './lib/signature-verdict.js';
import { trustStoresJson } from './lib/test-pki.js';
import { readCertificate, type Certificate } from './lib/x509.js';

const ORACLES = path.join(__dirname, '..', 'conformance', 'oracles');
const CHECKS = path.join(ORACLES, 'pki-openssl-checks.json');

let failures = 0;
const fail = (message: string): void => { console.log(`  ✗ ${message}`); failures++; };
const ok = (message: string): void => console.log(`  ✓ ${message}`);

/** What a path check starts from. Each certificate is the base64 of its DER encoding. */
interface PathQuestion {
  certificate: string;
  others: string[];
  store: string[];
  time: string;
}

interface KnownAnswer extends PathQuestion {
  name: string;
  path: string;
  state: string;
  openssl: string;
}

interface OpensslCheck {
  fixture: string;
  openssl: string;
  note?: string;
  digest: string;
}

/** A certificate with `remove` octets at the position `at` replaced by the hexadecimal `insert`. */
interface DamagedCertificate {
  name: string;
  certificate: string;
  at: number;
  remove: number;
  insert: string;
}

const known = JSON.parse(fs.readFileSync(path.join(ORACLES, 'pki-known-answers.json'), 'utf8')) as {
  certificates: Record<string, string>;
  answers: KnownAnswer[];
  unreadable: DamagedCertificate[];
};
const named = (name: string): string => {
  const certificate = known.certificates[name];
  if (certificate === undefined) throw new Error(`pki-known-answers.json has no certificate ${name}`);
  return certificate;
};
const answers = known.answers.map((a) => ({ ...a, certificate: named(a.certificate), others: a.others.map(named), store: a.store.map(named) }));

const trusted = (JSON.parse(trustStoresJson()) as { signatures: string[] }).signatures;

/** What a reader has to decide about the one certificate signature of a fixture. */
function questionOf({ name, recipe, verificationTime }: (typeof CERTIFICATE_FIXTURES)[number]): PathQuestion {
  const file = JSON.parse(recipe.entries.find((e) => e.name === 'security/signatures.json')?.text ?? '{}') as { signatures: Array<{ protected: string; ltv?: { certificates?: string[] } }> };
  const found = file.signatures.flatMap((entry) => {
    const { x5c } = JSON.parse(Buffer.from(entry.protected, 'base64url').toString('utf8')) as { x5c?: string[] };
    return x5c === undefined ? [] : [{ certificate: x5c[0], others: [...x5c.slice(1), ...(entry.ltv?.certificates ?? [])], store: trusted, time: verificationTime as string }];
  });
  if (found.length !== 1) throw new Error(`${name} has ${found.length} signatures with a certificate`);
  return found[0];
}
const questions = new Map(CERTIFICATE_FIXTURES.map((c) => [c.name, questionOf(c)]));
const digestOf = (question: PathQuestion): string => `sha256:${crypto.createHash('sha256').update(jcsOf(question)).digest('hex')}`;

/** The first result of `openssl verify`, which does not look for proof of revocation. */
function askOpenssl({ certificate, others, store, time }: PathQuestion, options: string[]): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cdx-certificates-'));
  try {
    const written = (base64: string, i: number, kind: string): string => {
      const file = `${kind}-${i}.pem`;
      fs.writeFileSync(path.join(dir, file), `-----BEGIN CERTIFICATE-----\n${(base64.match(/.{1,64}/g) ?? []).join('\n')}\n-----END CERTIFICATE-----\n`);
      return file;
    };
    const args = [
      'verify', '-partial_chain', ...options, '-attime', String(Date.parse(time) / 1000),
      ...store.flatMap((c, i) => ['-trusted', written(c, i, 'store')]), ...others.flatMap((c, i) => ['-untrusted', written(c, i, 'other')]),
      written(certificate, 0, 'certificate'),
    ];
    const { error: failure, status, stdout, stderr } = spawnSync('openssl', args, { cwd: dir, encoding: 'utf8' });
    if (failure) throw failure;
    if (status === 0 && stdout === 'certificate-0.pem: OK\n') return 'OK';
    const error = /^error \d+ at \d+ depth lookup: (.*)$/m.exec(stderr);
    if (status !== 0 && error) return error[1];
    const unreadable = /^Could not \w+ .*certificate.* from certificate-0\.pem$/m.test(stderr);
    return status !== 0 && unreadable ? 'unreadable' : `exit status ${status}: ${stdout}${stderr}`;
  } finally {
    fs.rmSync(dir, { recursive: true });
  }
}

const checks = JSON.parse(fs.readFileSync(CHECKS, 'utf8')) as { checks: OpensslCheck[] };

console.log('Paths of certificates that OpenSSL made:');
const readable = (base64: string): Certificate => readCertificate(Buffer.from(base64, 'base64'));
for (const { name, path: found, state, certificate, others, store, time } of answers) {
  const inputs = trustInputs(readable(certificate), others.map(readable), store.map(readable), Date.parse(time));
  const got = `path ${inputs.chainResult}, state ${evaluateSignatureState(inputs)}`;
  const expected = `path ${found}, state ${state}`;
  if (got === expected) ok(`${name} → ${expected}`);
  else fail(`${name} — expected ${expected}, got ${got}`);
}
for (const { name, certificate, at, remove, insert } of known.unreadable) {
  const octets = Buffer.from(named(certificate), 'base64');
  try {
    readCertificate(Buffer.concat([octets.subarray(0, at), Buffer.from(insert, 'hex'), octets.subarray(at + remove)]));
    fail(`a certificate with ${name} is read`);
  } catch (err) {
    if (!(err instanceof DerError)) throw err;
  }
}
if (answers.length === 0 || known.unreadable.length === 0) fail('there are no known answers');
else ok(`${known.unreadable.length} certificates with an error are not read`);

console.log('\nCertificates of the fixtures:');
const listed = checks.checks.map((c) => c.fixture);
const unlisted = [...questions.keys()].filter((name) => !listed.includes(name));
const unknown = listed.filter((name, i) => !questions.has(name) || listed.indexOf(name) !== i);
if (unlisted.length > 0) fail(`pki-openssl-checks.json has no entry for: ${unlisted.join(', ')}`);
if (unknown.length > 0) fail(`pki-openssl-checks.json has an entry too many for: ${unknown.join(', ')}`);

if (process.argv.includes('--openssl')) {
  const asked = [
    ...answers.map((a) => ({ name: a.name, expected: a.openssl, question: a as PathQuestion, options: [] as string[] })),
    ...checks.checks.flatMap(({ fixture, openssl }) => {
      const question = questions.get(fixture);
      return question === undefined ? [] : [{ name: fixture, expected: openssl, question, options: ['-x509_strict'] }];
    }),
  ];
  for (const { name, expected, question, options } of asked) {
    const said = askOpenssl(question, options);
    if (said !== expected) fail(`${name} — OpenSSL says "${said}", not "${expected}"`);
  }
  if (failures === 0) {
    for (const check of checks.checks) check.digest = digestOf(questions.get(check.fixture) as PathQuestion);
    fs.writeFileSync(CHECKS, JSON.stringify(checks, null, 2) + '\n');
    ok(`OpenSSL gives all ${asked.length} answers, and the digests are recorded`);
  }
} else {
  const changed = checks.checks.filter(({ fixture, digest }) => questions.has(fixture) && digest !== digestOf(questions.get(fixture) as PathQuestion));
  if (changed.length > 0) fail(`not the certificates that OpenSSL was asked about — run check-certificates.ts --openssl: ${changed.map((c) => c.fixture).join(', ')}`);
  else ok(`${checks.checks.length} fixtures have the certificates that OpenSSL was asked about`);
}

if (failures > 0) {
  console.log(`\n${failures} failure(s). Certificate check failed.`);
  process.exit(1);
}
console.log('\nCertificates verified.');
