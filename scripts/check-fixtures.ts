#!/usr/bin/env npx tsx

/**
 * Gate for the committed fixture corpus, container and document layers alike.
 *
 * This gate proves the committed corpus is coherent and the reference reader is
 * capable; the end-to-end VERDICT evaluation (does the reader disposition each
 * case correctly?) is check:conformance, which runs the adapter over the same
 * fixtures. Here we assert:
 *
 *   1. Round-trip: every committed case.json and case.cdx byte-equals what the
 *      source of truth (fixture-corpus.ts) regenerates — a drifted or hand-edited
 *      fixture fails. Mirrors the vector byte round-trip gate.
 *   2. Schema: every committed case.json validates against fixtures.schema.json.
 *   3. No orphans: every committed case directory maps to a corpus case.
 *   4. Content-hash coherence: every document fixture's declared content.hash agrees
 *      with the bytes its recipe stores, and disagrees exactly where the case expects
 *      CDX-E-FILE-HASH-MISMATCH. check:conformance cannot assert this — see below.
 *   5. Reader codes: every code zip-reader.ts can emit is registered in errors.json.
 *   6. Deflate support: method 8 round-trips in-memory with a verified CRC (proving
 *      the mandatory algorithm works WITHOUT committing a non-deterministic archive).
 *   7. Independent archive oracle: archive_oracle.py confirms each container-layer
 *      malformation is actually present in the committed bytes.
 *   8. Independent document oracle: document_oracle.py does the same for the part layer,
 *      and its selftest proves its clean-case guards refuse what they check for.
 *   9. Trusted keys and certificates: trust/pins.json and trust/stores.json list what the suite
 *      means to trust.
 *  10. Capability scoping: a fixture whose expectation the reader misses without an extension,
 *      without the trusted keys or certificates, without support for certificates, or at another
 *      time requires that capability, so an adapter that does not declare it skips the case. The
 *      same holds for the kind of credential of each signature with an expected state.
 *
 * Plus one unnumbered check between 3 and 4: every authored disposition interval is
 * well-formed (atLeast <= atMost), which the case schema does not constrain.
 */

import * as fs from 'fs';
import * as path from 'path';
import { execFileSync } from 'child_process';
import { isValidContentHash, algorithmOf, hashBytes, jcsOf, CanonicalizationError } from './lib/canonicalize.js';
import { isFileReference, scanConfigFileReferences } from './lib/manifest-projection.js';
import { createAjv } from './lib/ajv-utils.js';
import { FIXTURE_CORPUS, caseJson } from './lib/fixture-corpus.js';
import { buildZip, entryBytes } from './lib/zip-writer.js';
import { readArchive, crcMatches, CODE } from './lib/zip-reader.js';
import { CODE as DOC_CODE, documentVerdict, type ReaderSupport } from './lib/document-verdict.js';
import { ASSET_CODE } from './lib/asset-index.js';
import { CLASSIFIER_CODE, deriveContentVocabulary } from './lib/content-classifier.js';
import { evaluate } from './lib/conformance-suite.js';
import { isRegisteredCode } from './lib/error-codes.js';
import { isWellFormedInterval } from './lib/disposition.js';
import { loadTrustedCertificates, loadTrustedDids, verificationTime } from './lib/fixtures.js';
import { SIGNATURE_CODE } from './lib/signature-verdict.js';
import { TEST_SIGNERS, didJwk } from './lib/test-keys.js';
import { LONG, trustStoresJson } from './lib/test-pki.js';

const CONF = path.join(__dirname, '..', 'conformance');
const fixturesRoot = path.join(CONF, 'fixtures');
const dirOf = (c: { layer: string; name: string }): string => path.join(fixturesRoot, c.layer, c.name);

let failures = 0;
const fail = (m: string): void => { console.log(`  ✗ ${m}`); failures++; };
const ok = (m: string): void => console.log(`  ✓ ${m}`);

// 1-3. Round-trip, schema, orphans.
console.log('Fixture corpus integrity:');
const schema = JSON.parse(fs.readFileSync(path.join(CONF, 'fixtures', 'fixtures.schema.json'), 'utf8'));
const validateCase = createAjv().compile(schema) as ((x: unknown) => boolean) & { errors?: unknown };

let rtOk = true;
let schemaOk = true;
for (const c of FIXTURE_CORPUS) {
  const dir = dirOf(c);
  const caseFile = path.join(dir, 'case.json');
  const cdxFile = path.join(dir, 'case.cdx');
  if (!fs.existsSync(caseFile) || !fs.existsSync(cdxFile)) {
    fail(`${c.name}: missing case.json or case.cdx — run \`npm run build:fixtures\``);
    rtOk = false;
    continue;
  }
  if (fs.readFileSync(caseFile, 'utf8') !== caseJson(c)) {
    fail(`${c.name}: committed case.json != regenerated — run \`npm run build:fixtures\``);
    rtOk = false;
  }
  if (Buffer.compare(fs.readFileSync(cdxFile), buildZip(c.recipe)) !== 0) {
    fail(`${c.name}: committed case.cdx != buildZip(recipe) — run \`npm run build:fixtures\``);
    rtOk = false;
  }
  if (!validateCase(JSON.parse(fs.readFileSync(caseFile, 'utf8')))) {
    fail(`${c.name}: case.json fails fixtures.schema.json: ${JSON.stringify(validateCase.errors)}`);
    schemaOk = false;
  }
}
if (rtOk) ok(`all ${FIXTURE_CORPUS.length} fixtures round-trip (committed == regenerated bytes)`);
if (schemaOk) ok(`all ${FIXTURE_CORPUS.length} case.json validate against fixtures.schema.json`);

// Orphan check per kind directory (== layer): a case directory on disk whose name
// is not in that kind's corpus is an orphan.
const namesByKind = new Map<string, Set<string>>();
for (const c of FIXTURE_CORPUS) {
  const s = namesByKind.get(c.layer) ?? new Set<string>();
  s.add(c.name);
  namesByKind.set(c.layer, s);
}
const orphans: string[] = [];
if (fs.existsSync(fixturesRoot)) {
  for (const kind of fs.readdirSync(fixturesRoot)) {
    const kindDir = path.join(fixturesRoot, kind);
    if (!fs.statSync(kindDir).isDirectory()) continue; // skip fixtures.schema.json
    const names = namesByKind.get(kind) ?? new Set<string>();
    for (const d of fs.readdirSync(kindDir)) {
      if (fs.statSync(path.join(kindDir, d)).isDirectory() && !names.has(d)) orphans.push(`${kind}/${d}`);
    }
  }
}
if (orphans.length === 0) ok('no orphan fixture directories');
else fail(`orphan fixture directories not in corpus: ${orphans.join(', ')}`);

// Interval sanity: an authored interval must have atLeast <= atMost. The schema
// checks each bound is a disposition but not their ordering, so an inverted
// interval would silently make a case unpassable (inInterval always false).
let intervalOk = true;
for (const c of FIXTURE_CORPUS) {
  const bad: string[] = [];
  if (!isWellFormedInterval(c.expect.documentDisposition)) bad.push('documentDisposition');
  for (const f of c.expect.findings) if (!isWellFormedInterval(f)) bad.push(f.code);
  if (bad.length > 0) {
    fail(`${c.name}: inverted disposition interval(s): ${bad.join(', ')}`);
    intervalOk = false;
  }
}
if (intervalOk) ok(`all ${FIXTURE_CORPUS.length} fixtures have well-formed disposition intervals`);

// Hash coherence: every hash a document fixture's manifest DECLARES must agree with the bytes
// its recipe stores — and must DISAGREE exactly where the case expects the mismatch code for
// that reference's class.
//
// This cannot be delegated to check:conformance, which is why it lives here. The fixture
// comparator is a SUBSET check over findings, so an unexpected hash-mismatch finding is
// tolerated outright; and on a case whose expected disposition is already WARNING or REJECT it
// cannot move the document disposition either, since a hash mismatch is a WARNING in draft and
// review. Measured on `reject-content-key-non-nfc`: flipping
// one hex digit of its content hash leaves every conformance check green while this gate
// names it. The exception is a case expecting exactly [IGNORE, IGNORE], where the extra
// WARNING does move the disposition and check:conformance catches it — so the hole this closes
// is the WARNING and REJECT population, not literally every non-clean fixture.
//
// Scope is every {path|index, hash} pair reachable in the MANIFEST. That deliberately stops at
// the manifest: the asset entries listed INSIDE an index file are a second level whose paths are
// resolved relative to the index's own location, and re-deriving that here would duplicate
// asset-index.ts's resolution — the kind of second implementation that drifts and then hides the
// defect it was added to catch. document_oracle.py's `check_case` covers those hashes.
// 4. Hash coherence.
console.log('\nFixture hash coherence:');
{
  const isObj = (v: unknown): v is Record<string, unknown> =>
    typeof v === 'object' && v !== null && !Array.isArray(v);

  // The mismatch code a reference's class carries, decided by the manifest key it hangs under.
  const codeForTopKey = (key: string): string =>
    key === 'content' ? DOC_CODE.FILE_HASH_MISMATCH
      : key === 'assets' ? ASSET_CODE.ASSET_INDEX_HASH_MISMATCH
        : key === 'presentation' ? DOC_CODE.PRESENTATION_HASH_MISMATCH
          : key === 'security' ? DOC_CODE.ACCESS_CONTROL_HASH_MISMATCH
            : DOC_CODE.CONFIG_FILE_HASH_MISMATCH;

  interface Ref { where: string; path: string; hash: unknown; code: string; bindable: boolean }
  /** The references that must have a `hash` (State Machine section 5.4.2). */
  const MUST_BIND = /^(content|presentation\[\d+\]|assets\..+|security\.accessControl)$/;
  const refsOf = (manifest: unknown): Ref[] => {
    const out: Ref[] = [];
    if (!isObj(manifest)) return out;
    const visit = (node: unknown, where: string, code: string): void => {
      if (Array.isArray(node)) { node.forEach((el, i) => visit(el, `${where}[${i}]`, code)); return; }
      if (!isObj(node)) return;
      // `index` is the asset category's path key; `path` is every other reference's. Any other
      // reference with no `hash` key binds no bytes, so it is not this check's business.
      const pathKey = typeof node.path === 'string' ? 'path' : typeof node.index === 'string' ? 'index' : null;
      if (pathKey !== null && ('hash' in node || MUST_BIND.test(where))) out.push({ where, path: node[pathKey] as string, hash: node.hash, code, bindable: isFileReference(node) });
      // A required reference without a path, or any with a `hash` beside a mistyped one. Recorded
      // with an empty path, so that it is counted as malformed rather than dropping out.
      else if (pathKey === null && (MUST_BIND.test(where) || ('hash' in node && ('path' in node || 'index' in node)))) out.push({ where, path: '', hash: node.hash, code, bindable: false });
      for (const k of Object.keys(node)) visit(node[k], `${where}.${k}`, code);
    };
    for (const k of Object.keys(manifest)) visit(manifest[k], k, codeForTopKey(k));
    return out;
  };

  const documentCases = FIXTURE_CORPUS.filter((c) => c.layer === 'document');
  let compared = 0;
  let malformed = 0;
  const declined: string[] = [];
  const noComparableRef: string[] = [];
  let coherent = true;

  for (const c of documentCases) {
    const manifestEntry = c.recipe.entries.find((e) => e.name === 'manifest.json');
    let manifest: unknown = undefined;
    if (manifestEntry?.text !== undefined) {
      try { manifest = JSON.parse(manifestEntry.text); } catch { manifest = undefined; }
    }
    const expected = new Set(c.expect.findings.map((f) => f.code));
    let comparableHere = 0;
    const disagreed = new Set<string>();
    // No digest is compared for a hash that binds nothing, so the case has to name the defect.
    for (const { at } of isObj(manifest) ? scanConfigFileReferences(manifest).defects.filter(({ kind }) => kind === 'unbound') : []) {
      if (!expected.has(DOC_CODE.CONFIG_REFERENCE_UNBOUND)) {
        fail(`${c.name}: the hash in ${at} binds nothing, but the case does not expect ${DOC_CODE.CONFIG_REFERENCE_UNBOUND}`);
        coherent = false;
      }
      malformed++;
      comparableHere++;
    }

    for (const ref of refsOf(manifest)) {
      if (ref.code === DOC_CODE.CONFIG_FILE_HASH_MISMATCH && !ref.bindable) continue;
      if (ref.path === '') {
        // Treated exactly as a mistyped `hash` is: without a path, the reference binds nothing.
        if (!expected.has(ASSET_CODE.MANIFEST_REFERENCE_MALFORMED) && !expected.has(ASSET_CODE.MANIFEST_HASH_MALFORMED)) {
          fail(`${c.name}: ${ref.where} has no path that is a string, but the case expects neither ${ASSET_CODE.MANIFEST_REFERENCE_MALFORMED} nor ${ASSET_CODE.MANIFEST_HASH_MALFORMED} — the hash binds nothing and nothing says so`);
          coherent = false;
        }
        malformed++;
        comparableHere++;
        continue;
      }
      const entry = c.recipe.entries.find((e) => e.name === ref.path);
      // An entry with no content is a real ZERO-BYTE part, so its declared hash is comparable.
      // Only a reference whose target the archive omits entirely is uncomparable.
      if (entry === undefined) { declined.push(`${c.name}:${ref.where} (target absent)`); continue; }
      // Forward-looking: no document fixture manipulates its stored bytes today (the three
      // recipes that do are container-layer, which this loop never reaches). Kept so that
      // adding one cannot silently start comparing a digest against bytes the recipe altered.
      if (entry.truncateStoredBytes !== undefined || entry.methodCodeOverride !== undefined) {
        declined.push(`${c.name}:${ref.where} (stored bytes manipulated)`);
        continue;
      }
      if (typeof ref.hash !== 'string') {
        // A present-but-mistyped `hash` is a malformed manifest reference, not a coherence
        // question. Asserted rather than skipped, so a mistyped one cannot hide here.
        if (!expected.has(ASSET_CODE.MANIFEST_HASH_MALFORMED) && !expected.has(ASSET_CODE.MANIFEST_REFERENCE_MALFORMED)) {
          fail(`${c.name}: ${ref.where} declares a non-string hash ${JSON.stringify(ref.hash)} but the case expects neither ${ASSET_CODE.MANIFEST_HASH_MALFORMED} nor ${ASSET_CODE.MANIFEST_REFERENCE_MALFORMED}`);
          coherent = false;
        }
        malformed++;
        comparableHere++;
        continue;
      }
      if (!isValidContentHash(ref.hash)) {
        if (!expected.has(ASSET_CODE.MANIFEST_HASH_MALFORMED)) {
          fail(`${c.name}: ${ref.where} declares ${JSON.stringify(ref.hash)}, not a well-formed algorithm:hexdigest, but the case does not expect ${ASSET_CODE.MANIFEST_HASH_MALFORMED}`);
          coherent = false;
        }
        malformed++;
        comparableHere++;
        continue;
      }
      let actual: string;
      try {
        // Algorithm from the value's own prefix, as every other hash comparison in the repo
        // does. This THROWS for an algorithm the runtime cannot compute — blake3 is permitted
        // by Container §3.2 and declared in capabilities.json, and document-verdict.ts:676
        // deliberately tolerates it rather than reporting. An uncomputable digest is a limit of
        // this runtime, not an incoherent fixture, so it is declined here too. Uncaught it
        // would abort the whole gate and take checks 5-8, including BOTH oracles, with it.
        actual = hashBytes(algorithmOf(ref.hash), entryBytes(entry));
      } catch (err) {
        // ONLY an uncomputable algorithm is declinable. Swallowing every throw would let a
        // future fault here be silently reclassified as one — the sibling call sites at
        // document-verdict.ts:538 and :545 rethrow for the same reason.
        if (!(err instanceof CanonicalizationError)) throw err;
        declined.push(`${c.name}:${ref.where} (${algorithmOf(ref.hash)} not computable here)`);
        continue;
      }
      compared++;
      comparableHere++;
      if (actual !== ref.hash) {
        disagreed.add(ref.code);
        if (!expected.has(ref.code)) {
          fail(`${c.name}: ${ref.where} declares ${ref.hash} but the stored bytes digest to ${actual}, and the case does not expect ${ref.code} — recompute it, or the case carries an unnamed extra hash defect`);
          coherent = false;
        }
      }
    }

    // The other direction: a case naming a hash-mismatch code must actually carry one of that
    // class. Without this a fixture can expect a mismatch it does not have and prove nothing.
    for (const code of [DOC_CODE.FILE_HASH_MISMATCH, ASSET_CODE.ASSET_INDEX_HASH_MISMATCH,
      DOC_CODE.PRESENTATION_HASH_MISMATCH, DOC_CODE.ACCESS_CONTROL_HASH_MISMATCH, DOC_CODE.CONFIG_FILE_HASH_MISMATCH]) {
      if (expected.has(code) && !disagreed.has(code)) {
        fail(`${c.name}: expects ${code}, but every ${code === DOC_CODE.FILE_HASH_MISMATCH ? 'content' : 'matching'} hash it declares AGREES with the stored bytes — the case cannot be testing what it names`);
        coherent = false;
      }
    }
    if (comparableHere === 0) noComparableRef.push(c.name);
  }

  // A COUNT IS NOT ENOUGH, and this is the failure this block was itself guilty of. Without a
  // floor the gate prints a tick having compared nothing: any refactor that moves every fixture
  // onto the uncomparable path leaves "0 fixtures ... agree" and exit 0, which is literally true
  // and completely empty. So the skip set is pinned by NAME, and every fixture must be accounted
  // for. Growing it is a deliberate edit, as it is for the orphan check above.
  const EXPECTED_NO_REF = [
    'reject-content-part-missing',      // manifest names a content part the archive omits
    'reject-content-path-traversal',    // content.path is ../secret.json; no entry matches
    'reject-content-reference-malformed', // content is a bare string, so no {path, hash} pair
    'reject-manifest-absent',           // no manifest.json at all
    'reject-manifest-not-object',       // manifest parses to an array
    'reject-manifest-not-utf8',         // manifest has an invalid octet
    'reject-manifest-unparseable',      // manifest is not valid JSON
  ];
  const unexpected = noComparableRef.filter((n) => !EXPECTED_NO_REF.includes(n));
  const absent = EXPECTED_NO_REF.filter((n) => !noComparableRef.includes(n));
  if (unexpected.length > 0) {
    fail(`fixtures newly carrying no comparable hash reference: ${unexpected.join(', ')} — if that is intended, add them to EXPECTED_NO_REF with the reason`);
    coherent = false;
  }
  if (absent.length > 0) {
    fail(`EXPECTED_NO_REF names fixtures that DO now carry a comparable hash reference: ${absent.join(', ')} — remove them`);
    coherent = false;
  }
  if (compared === 0) {
    fail('the hash-coherence pass compared nothing — it is vacuous, not clean');
    coherent = false;
  }
  // A DECLINED reference is a declared hash this pass did NOT verify. Counting its fixture among
  // those that "agree" is precisely the empty tick this block exists to remove, so declines are
  // pinned by name and reported separately rather than folded into the total. Every one today is
  // a reference whose target the archive deliberately omits — there are no bytes to hash.
  const EXPECTED_DECLINED = [
    'integrity-error-frozen-access-control-part-missing:security.accessControl (target absent)',
    'integrity-error-frozen-asset-index-missing:assets.images (target absent)',
    'integrity-error-frozen-config-part-missing:semantic.glossary (target absent)',
    'integrity-error-frozen-presentation-part-missing:presentation[0] (target absent)',
    'reject-access-control-path-traversal:security.accessControl (target absent)',
    'reject-asset-index-hash-malformed-part-missing:assets.images (target absent)',
    'reject-asset-index-path-case:assets.images (target absent)',
    'reject-asset-index-path-current-segment:assets.images (target absent)',
    'reject-asset-index-path-divergent:assets.images (target absent)',
    'reject-asset-index-path-empty-segment:assets.images (target absent)',
    'reject-asset-index-path-parent-segment:assets.images (target absent)',
    'reject-content-part-missing:content (target absent)',
    'reject-content-path-traversal:content (target absent)',
    'reject-config-path-traversal:semantic.glossary (target absent)', // declares ../glossary.json; no entry matches
    'reject-frozen-asset-index-path-current-segment:assets.images (target absent)',
    'reject-presentation-path-traversal:presentation[0] (target absent)',
    'warn-access-control-part-missing:security.accessControl (target absent)',
    'warn-asset-index-missing:assets.images (target absent)',
    'warn-asset-index-missing-marks-not-compared:assets.embeds (target absent)',
    'warn-config-part-missing:semantic.bibliography (target absent)',
    'warn-presentation-part-missing:presentation[0] (target absent)',
  ];
  const newDeclines = declined.filter((d) => !EXPECTED_DECLINED.includes(d)).sort();
  const goneDeclines = EXPECTED_DECLINED.filter((d) => !declined.includes(d));
  if (newDeclines.length > 0) {
    fail(`declared hashes newly going unverified: ${newDeclines.join(', ')} — if that is intended, add them to EXPECTED_DECLINED with the reason`);
    coherent = false;
  }
  if (goneDeclines.length > 0) {
    fail(`EXPECTED_DECLINED names references that ARE now verified: ${goneDeclines.join(', ')} — remove them`);
    coherent = false;
  }
  if (coherent) ok(`${compared} declared hash(es) across ${documentCases.length - noComparableRef.length} document fixtures agree with their stored bytes (${malformed} deliberately malformed, ${declined.length} declined and named, ${noComparableRef.length} fixtures carry no comparable reference)`);
}

// 5. Reader + document-mapper + content-classifier codes registered.
console.log('\nReader defect codes:');
const codes = [...Object.values(CODE), ...Object.values(DOC_CODE), ...Object.values(CLASSIFIER_CODE), ...Object.values(SIGNATURE_CODE)];
const unreg = codes.filter((c) => !isRegisteredCode(c));
if (unreg.length === 0) ok(`all ${codes.length} reader/document/classifier codes registered in errors.json`);
else fail(`reader/document/classifier codes not registered in errors.json: ${unreg.join(', ')}`);

// 6. Deflate support (in-memory; never committed, since deflate bytes are not
//    guaranteed stable across zlib builds).
console.log('\nCompression support:');
{
  // Name the sole entry manifest.json so the first-file check (Container 4.2) is satisfied.
  const bytes = buildZip({ entries: [{ name: 'manifest.json', text: 'x'.repeat(4000) + ' hello world', method: 'deflate' }] });
  const r = readArchive(bytes);
  if (r.findings.length === 0 && r.entries.length === 1 && crcMatches(bytes, r.entries[0])) {
    ok('Deflate (method 8) round-trips in memory with CRC verified');
  } else {
    fail(`Deflate support self-test failed: findings=${JSON.stringify(r.findings.map((f) => f.code))}`);
  }
}

// 7. Independent archive oracle: container-layer defect-presence in the bytes.
console.log('\nIndependent archive oracle (python3, defect-presence):');
try {
  const out = execFileSync('python3', [path.join(CONF, 'oracles', 'archive_oracle.py'), 'check'], { encoding: 'utf8' });
  process.stdout.write(out.replace(/^/gm, '  '));
} catch (err) {
  const e = err as { stdout?: string; stderr?: string; message?: string };
  if (e.stdout) process.stdout.write(e.stdout.replace(/^/gm, '  '));
  if (e.stderr) process.stdout.write(e.stderr.replace(/^/gm, '  '));
  fail(`archive_oracle.py check failed${e.message ? `: ${e.message}` : ''}`);
}

// 8. Independent document oracle: part-layer defect-presence in the bytes.
console.log('\nIndependent document oracle (python3, defect-presence):');
try {
  const out = execFileSync('python3', [path.join(CONF, 'oracles', 'document_oracle.py'), 'check'], { encoding: 'utf8' });
  process.stdout.write(out.replace(/^/gm, '  '));
} catch (err) {
  const e = err as { stdout?: string; stderr?: string; message?: string };
  if (e.stdout) process.stdout.write(e.stdout.replace(/^/gm, '  '));
  if (e.stderr) process.stdout.write(e.stderr.replace(/^/gm, '  '));
  fail(`document_oracle.py check failed${e.message ? `: ${e.message}` : ''}`);
}

// 9. The keys and certificates that the suite trusts.
console.log('\nTrusted test keys and certificates:');
{
  const pins = JSON.parse(fs.readFileSync(path.join(CONF, 'trust', 'pins.json'), 'utf8')) as { trustedDids: string[] };
  const validatePins = createAjv().compile(JSON.parse(fs.readFileSync(path.join(CONF, 'trust', 'pins.schema.json'), 'utf8')));
  const { alice, bob, edith } = TEST_SIGNERS;
  const expected = [alice, bob, edith].flatMap((s) => [s.did, didJwk(s.jwk)]);
  if (!validatePins(pins)) fail(`trust/pins.json fails pins.schema.json: ${JSON.stringify(validatePins.errors)}`);
  else if (jcsOf(pins.trustedDids) !== jcsOf(expected)) fail(`trust/pins.json must list exactly: ${expected.join(', ')}`);
  else ok(`trust/pins.json lists the ${expected.length} identifiers of the trusted test keys`);

  const stores = fs.readFileSync(path.join(CONF, 'trust', 'stores.json'), 'utf8');
  const validateStores = createAjv().compile(JSON.parse(fs.readFileSync(path.join(CONF, 'trust', 'stores.schema.json'), 'utf8')));
  if (!validateStores(JSON.parse(stores))) fail(`trust/stores.json fails stores.schema.json: ${JSON.stringify(validateStores.errors)}`);
  else if (stores !== trustStoresJson()) fail('trust/stores.json is not what test-pki.ts makes — run: npm run build:fixtures');
  else ok(`trust/stores.json lists the ${loadTrustedCertificates(CONF).length} trusted test certificates`);
}

// 10. Capability scoping.
console.log('\nCapability scoping:');
{
  const vocabulary = deriveContentVocabulary();
  const extensions = [...new Set(['cdx.security', ...[...vocabulary.extensionBlocks.values(), ...vocabulary.extensionMarks.values()].map((t) => t.extension)])].sort();
  const supporting = (supported: string[]): Pick<ReaderSupport, 'extensions'> => ({ extensions: new Map(supported.map((e) => [e, 0] as const)) });
  const everything = { major: 0, minor: 1, ...supporting(extensions), trustedDids: loadTrustedDids(CONF), trustedCertificates: loadTrustedCertificates(CONF) };
  const cases = FIXTURE_CORPUS.filter((c) => c.layer === 'document');
  const read = (c: (typeof cases)[number], changed: Partial<ReaderSupport>): ReturnType<typeof documentVerdict> => {
    const bytes = buildZip(c.recipe);
    return documentVerdict(bytes, readArchive(bytes), { ...everything, time: verificationTime(c), ...changed }, vocabulary);
  };
  /** Why a reader with everything but what is `changed` misses a fixture's expectation, or null. */
  const miss = (c: (typeof cases)[number], changed: Partial<ReaderSupport> = {}): string | null => {
    const values = read(c, changed) as unknown as Record<string, unknown>;
    const report = { capabilities: ['core'], results: [{ kind: c.layer, name: c.name, outcome: 'value', values }] };
    const [verdict] = evaluate([{ kind: c.layer, vectors: [{ name: c.name, expect: c.expect }] }] as never, report as never).cases;
    return verdict.status === 'pass' ? null : (verdict.detail ?? verdict.status);
  };
  const met = cases.filter((c) => {
    const why = miss(c);
    if (why !== null) fail(`${c.name} fails with every capability supported: ${why}`);
    return why === null;
  });
  // The comparator lets a reader leave findings out where a case expects a finding at REJECT.
  const incomplete = met.filter((c) => {
    const reported = new Set(read(c, {}).findings.map((f) => f.code));
    return c.expect.findings.some((f) => !reported.has(f.code));
  });
  const unread = FIXTURE_CORPUS.filter(({ layer, expect: { findings } }) =>
    layer !== 'document' && findings.some((f) => f.atLeast === 'REJECT') && findings.some((f) => f.atLeast !== 'REJECT'));
  if (incomplete.length > 0) fail(`the reference reader leaves out a finding of: ${incomplete.map((c) => c.name).join(', ')}`);
  else if (unread.length > 0) fail(`nothing here checks that the reference reader reports every finding of: ${unread.map((c) => c.name).join(', ')}`);
  else ok('the reference reader reports every finding that a case lists');
  const lacking: Array<[string, (c: (typeof cases)[number]) => string | null]> = [
    ...extensions.map((extension): (typeof lacking)[number] =>
      [`ext:${extension.slice('cdx.'.length)}`, (c) => miss(c, supporting(extensions.filter((e) => e !== extension)))]),
    ['trust:pins', (c) => miss(c, { trustedDids: new Set() })],
    ['trust:stores', (c) => miss(c, { trustedCertificates: [] })],
    ['cred:x509', (c) => miss(c, { trustedCertificates: undefined })],
    ['clock:virtual', (c) => miss(c, { time: Date.parse(LONG.from) - 1 }) ?? miss(c, { time: Date.parse(LONG.to) + 1 })],
  ];
  for (const [capability, missWithout] of lacking) {
    const missed = met.filter((c) => missWithout(c) !== null);
    const unscoped = missed.filter((c) => !(c.requires ?? []).includes(capability));
    if (missed.length === 0) fail(`no fixture depends on ${capability}, so nothing here was tested`);
    else if (unscoped.length > 0) fail(`must require ${capability}: ${unscoped.map((c) => c.name).join(', ')}`);
    else ok(`${missed.length} fixture(s) depend on ${capability}, each requiring it`);
  }

  /** Cases that check no state: a reader refuses the document for a defect that it can find before it checks a signature. */
  const refusedUnchecked = [
    'reject-frozen-block-type-unknown-bare', 'reject-frozen-duplicate-key', 'reject-frozen-signature-without-manifest',
    'reject-published-signature-without-manifest', 'reject-frozen-second-signature-without-manifest',
  ];
  for (const name of refusedUnchecked) if (!cases.some((c) => c.name === name)) fail(`no fixture is named ${name}`);
  // What a signature needs from a reader is in its header, which the support above does not cover.
  const signatureProblems = ({ name, recipe, requires = [], expect }: (typeof cases)[number]): string[] => {
    const problems: string[] = [];
    if ((requires.some((r) => r.startsWith('trust:')) && !refusedUnchecked.includes(name)) !== (expect.signatures !== undefined)) {
      problems.push('must expect a state for each signature exactly where it requires trusted keys or certificates and is not refused before that');
    }
    if (expect.signatures === undefined || expect.signatures.length === 0) return problems;
    const file = recipe.entries.find((e) => e.name === 'security/signatures.json')?.text ?? '{}';
    for (const entry of (JSON.parse(file) as { signatures: Array<{ protected: string }> }).signatures) {
      // A header that no reader accepts names its key all the same.
      const { kid } = JSON.parse(Buffer.from(entry.protected, 'base64url').toString('utf8')) as { kid?: unknown };
      const needed = kid === undefined ? ['cred:x509', 'trust:stores', 'clock:virtual'] : [String(kid).split(':', 2).join(':')];
      for (const capability of needed) if (!requires.includes(capability)) problems.push(`has a signature that needs ${capability} and does not require it`);
    }
    return problems;
  };
  for (const c of cases) for (const problem of signatureProblems(c)) fail(`${c.name} ${problem}`);
  const signed = cases.filter((c) => c.expect.signatures !== undefined && c.expect.signatures.length > 0);
  const accepted = signed.flatMap((c) => [
    { ...c, expect: { ...c.expect, signatures: undefined } },
    { ...c, requires: (c.requires ?? []).filter((r) => !r.startsWith('trust:')) },
    { ...c, requires: (c.requires ?? []).filter((r) => !r.startsWith('did:') && r !== 'cred:x509') },
    ...(c.verificationTime === undefined ? [] : [{ ...c, requires: (c.requires ?? []).filter((r) => r !== 'clock:virtual') }]),
  ]).filter((c) => signatureProblems(c).length === 0);
  if (signed.length > 0 && accepted.length === 0) ok(`${signed.length} fixture(s) expect a state for each signature, and require the kind of its credential`);
  else fail(`accepted without its states or its requirements: ${accepted.map((c) => c.name).join(', ') || 'no fixture was tested'}`);
}

if (failures > 0) {
  console.log(`\n${failures} failure(s). Fixture check failed.`);
  process.exit(1);
}
console.log('\nFixture corpus verified (container + document).');
