#!/usr/bin/env npx tsx

/**
 * Unit tests for the document/part mapper (scripts/lib/document-verdict.ts) — specifically
 * the properties the Level-1 fixture corpus CANNOT express.
 *
 * WHY THIS FILE EXISTS. The fixture comparator (conformance-suite.ts
 * `compareFixtureVerdict`) checks that every EXPECTED finding is reported: a SUBSET check,
 * deliberately, because a correct reader MAY report more. That makes "the reader must NOT
 * report X" unassertable there — a spurious extra finding passes every fixture whose
 * document-level disposition it does not raise. Yet several of the subtlest rules in
 * B1b-3b-2 are exactly of that shape:
 *
 *   - an INDETERMINATE asset category (its index absent, unparseable or malformed) must
 *     SUSPEND the document-ID recompute and its own asset references, not report them. The
 *     alternative fans one missing index out into a finding per reference, and manufactures
 *     an id mismatch by recomputing over a partial asset map — the same failure the
 *     `dcResolvable` gate exists to prevent for an unloadable Dublin Core part;
 *   - a DECLARED-but-unloadable bibliography or glossary leaves its namespace indeterminate,
 *     so no citation or glossary mark may be called dangling;
 *   - a dangling asset href must NOT suppress the id-collision finding. `resolveAssetRef`
 *     throws for an unresolvable `assets/`-rooted href, and if the raw-content merge key
 *     called it, that throw would propagate into document-verdict's catch-all and discard
 *     every finding of the reference pass — one bad href switching off an INTEGRITY-ERROR.
 *
 * Mutation testing proved the gap rather than assuming it: removing the `assetsResolvable`
 * gate left all 27 gates green. These tests kill that mutant.
 *
 * Run: `npm run test:document-verdict`.
 */

import assert from 'assert/strict';
import { createHash, createPublicKey, generateKeyPairSync, verify } from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { execFileSync } from 'child_process';
import { deflateRawSync } from 'zlib';
import { buildZip, type ZipEntryRecipe } from './lib/zip-writer.js';
import { readArchive } from './lib/zip-reader.js';
import { documentVerdict, type DocumentVerdict, type ReaderSupport } from './lib/document-verdict.js';
import { isOfDeclaredType } from './lib/asset-type.js';
import { loadSchema } from './lib/ajv-utils.js';
import { classifyContent, deriveContentVocabulary, supportedVocabulary } from './lib/content-classifier.js';
import { collectConfigFileReferences, projectManifest, scanConfigFileReferences } from './lib/manifest-projection.js';
import { encodeProtectedHeader, jwsSigningInput } from './lib/jws-envelope.js';
import { jwkThumbprint, selfCertifyingKey } from './lib/keyid-resolution.js';
import type { SignatureState } from './lib/signature-state.js';
import { signatureVerdict, trustInputs, type SignatureVerdict, type SignedDocument } from './lib/signature-verdict.js';
import { resolveVerdict } from './lib/verdict.js';
import { SIGNED_FIXTURES, fingerprint } from './lib/signed-fixtures.js';
import { AUTHORITIES, CERTIFIED_SIGNERS, LONG, SHORT, certificate, party } from './lib/test-pki.js';
import { TEST_SIGNERS, didJwk } from './lib/test-keys.js';
import { readCertificate } from './lib/x509.js';
import { loadTrustedCertificates, loadTrustedDids, verificationTime } from './lib/fixtures.js';
import { DerError, elements } from './lib/der.js';
import { canonicalContent, collectDefinedIds, hashBytes, collectStoredTextViolations, firstNonRepresentableNumber, MAX_CANONICALIZATION_DEPTH } from './lib/canonicalize.js';

let passed = 0;
let failed = 0;

function test(name: string, fn: () => void): void {
  try {
    fn();
    passed++;
  } catch (err) {
    failed++;
    console.error(`✗ ${name}`);
    console.error(`    ${err instanceof Error ? (err.stack ?? err.message) : String(err)}`);
  }
}

const VOCAB = deriveContentVocabulary();
const EXTENSIONS = ['cdx.semantic', 'cdx.academic', 'cdx.forms', 'cdx.legal', 'cdx.presentation'];
const TIME = (Date.parse(SHORT.from) + Date.parse(SHORT.to)) / 2;
const SUPPORT: ReaderSupport = { major: 0, minor: 1, extensions: new Map(EXTENSIONS.map((e) => [e, 0])), trustedDids: new Set(), trustedCertificates: [], time: TIME };
const PINNED = loadTrustedDids(path.join(__dirname, '..', 'conformance'));
const SIGNED_SUPPORT: ReaderSupport = { ...SUPPORT, extensions: new Map([...EXTENSIONS, 'cdx.security'].map((e) => [e, 0])), trustedDids: PINNED, trustedCertificates: loadTrustedCertificates(path.join(__dirname, '..', 'conformance')) };

/** Codes the document mapper reports for an archive assembled from these entries. */
function codesFor(entries: ZipEntryRecipe[], support = SUPPORT): Set<string> {
  const bytes = buildZip({ entries });
  const archive = readArchive(bytes);
  return new Set(documentVerdict(bytes, archive, support, VOCAB).findings.map((f) => f.code));
}

const DC = '{"version":"1.1","terms":{"title":"T","creator":"A. Author"}}';
const FIG1 = '<svg xmlns="http://www.w3.org/2000/svg" width="8" height="8"/>';
const FIG1_HASH = 'sha256:a5a035f4bdc412baf68e606049b8953e4295f276ce8e014b6e40e72c8e99bb86';
const INDEX_ONE = `{"version":"0.1","assets":[{"id":"fig1","path":"fig1.svg","type":"image/svg+xml","size":62,"hash":"${FIG1_HASH}"}]}`;
const INDEX_ONE_HASH = 'sha256:b437c9030604dd9d987bb6d165de2a651d787e251b665e5b13818921af3aba5d';
const CONTENT_IMAGE = '{"version":"0.1","blocks":[{"type":"image","id":"img1","src":"assets/images/fig1.svg","alt":"Figure 1"}]}';
const CONTENT_IMAGE_HASH = 'sha256:d4f68c68e67a9fff2870e84432e4e7572cc3ff2a8a784522d08298317bf52a4e';
/**
 * The id `CONTENT_IMAGE` + this Dublin Core + `INDEX_ONE` actually canonicalize to. Used
 * where a test needs the recompute to be ATTEMPTED (a real id, not `pending`) while
 * asserting it is suspended — so a suppression failure shows up as a spurious mismatch
 * rather than being masked by the id happening to be wrong anyway.
 */
const REAL_ID = 'sha256:b2c5654bd19fd2d70a36e33fc7d7ec4cb6bebedd406f55c08f11918dfd3840a8';

const manifest = (overrides: Record<string, unknown>): string =>
  JSON.stringify({
    cdx: '0.1',
    id: 'pending',
    state: 'draft',
    created: '2025-01-10T08:00:00Z',
    modified: '2025-01-10T08:00:00Z',
    content: { path: 'content/document.json', hash: CONTENT_IMAGE_HASH },
    metadata: { dublinCore: 'metadata/dublin-core.json' },
    ...overrides,
  });

const body = (content = CONTENT_IMAGE): ZipEntryRecipe[] => [
  { name: 'content/document.json', text: content },
  { name: 'metadata/dublin-core.json', text: DC },
];

const imagesCategory = { images: { count: 1, totalSize: 62, index: 'assets/images/index.json', hash: INDEX_ONE_HASH } };

// --- an INDETERMINATE asset category suspends, never accuses -----------------

test('an absent asset index suspends the document-ID recompute', () => {
  // A REAL id plus an unloadable category. Recomputing here would need an asset map the
  // reader does not have, so the id is indeterminate — reporting a mismatch would accuse a
  // document of tampering on the strength of a basis the reader could not assemble.
  const codes = codesFor([
    { name: 'manifest.json', text: manifest({ id: REAL_ID, state: 'review', assets: imagesCategory }) },
    ...body(),
    { name: 'assets/images/fig1.svg', text: FIG1 },
  ]);
  assert.ok(codes.has('CDX-E-PART-MISSING-BOUND'), 'the missing index itself is reported');
  assert.ok(!codes.has('CDX-E-DOCUMENT-ID-MISMATCH'), 'the recompute must be SKIPPED, not run over a partial asset map');
});

test('an absent asset index suspends its own asset references', () => {
  // The content references `assets/images/fig1.svg`. With no index the reference is
  // unresolvable-but-indeterminate, not dangling: reporting it would turn ONE missing index
  // into a finding per reference and claim a defect the document may not have.
  const codes = codesFor([
    { name: 'manifest.json', text: manifest({ assets: imagesCategory }) },
    ...body(),
    { name: 'assets/images/fig1.svg', text: FIG1 },
  ]);
  assert.ok(codes.has('CDX-E-PART-MISSING-BOUND'));
  assert.ok(!codes.has('CDX-E-ASSET-REFERENCE-DANGLING'), 'a reference into an indeterminate category is not dangling');
});

test('a structurally malformed asset index suspends the same two checks', () => {
  // `buildAssetMap` SKIPS a category whose index carries no `assets` array, without
  // throwing — so this is the arm where an empty map could silently look authoritative.
  for (const index of ['{"version":"0.1"}', '{"version":"0.1","assets":{}}', '[]']) {
    const codes = codesFor([
      { name: 'manifest.json', text: manifest({ id: REAL_ID, state: 'review', assets: imagesCategory }) },
      ...body(),
      { name: 'assets/images/index.json', text: index },
      { name: 'assets/images/fig1.svg', text: FIG1 },
    ]);
    assert.ok(codes.has('CDX-E-ASSET-INDEX-UNUSABLE'), index);
    assert.ok(!codes.has('CDX-E-DOCUMENT-ID-MISMATCH'), 'an unusable index leaves the id indeterminate');
    assert.ok(!codes.has('CDX-E-ASSET-REFERENCE-DANGLING'), 'and leaves its references indeterminate');
  }
});

test('an absent index is not ALSO reported as an unusable one', () => {
  // `buildAssetMap` throws for a declared category it was given no index text for. Letting
  // that throw through would report one defect twice, the second time under a code that
  // misdescribes it — "present but unusable" for a file that is absent.
  const codes = codesFor([
    { name: 'manifest.json', text: manifest({ assets: imagesCategory }) },
    ...body(),
    { name: 'assets/images/fig1.svg', text: FIG1 },
  ]);
  assert.ok(!codes.has('CDX-E-ASSET-INDEX-UNUSABLE'), 'the absent-index row already owns this defect');
});

test('an unbuildable asset map suspends even a reference with no identifiable category', () => {
  // Two index entries resolve to ONE archive path under different hashes, so `buildAssetMap`
  // rejects the whole map — asset resolution would be order-dependent. Per-CATEGORY
  // suppression cannot cover a reference like `assets/orphan`, which has no category segment
  // at all, so only the whole-map guard suspends it. Without that guard the reader reports a
  // dangling reference on a document whose asset resolution it could not establish.
  const conflicting =
    `{"version":"0.1","assets":[{"id":"a","path":"x.svg","hash":"${FIG1_HASH}"},{"id":"b","path":"x.svg","hash":"sha256:${'0'.repeat(64)}"}]}`;
  const content = '{"version":"0.1","blocks":[{"type":"image","id":"img1","src":"assets/orphan","alt":"F"}]}';
  const codes = codesFor([
    {
      name: 'manifest.json',
      text: manifest({ content: { path: 'content/document.json', hash: `sha256:${'0'.repeat(64)}` }, assets: imagesCategory }),
    },
    ...body(content),
    { name: 'assets/images/index.json', text: conflicting },
    { name: 'assets/images/x.svg', text: FIG1 },
  ]);
  assert.ok(codes.has('CDX-E-ASSET-INDEX-UNUSABLE'), 'the unbuildable map itself is reported');
  assert.ok(!codes.has('CDX-E-ASSET-REFERENCE-DANGLING'), 'no reference may be called dangling against a map that could not be built');
});

test('an unrelated file under presentation/ is IGNOREd, not flagged as an undeclared layout', () => {
  // 04 §12's concern is a file a renderer could MISTAKE for authoritative appearance, and
  // §13.3 says what makes it one: a `presentationType`, or a `type` from the closed set. A
  // location-only sweep would collide with §5.4.2's "Unrecognized file or directory in the
  // archive → IGNORE" row and warn about any byte parked under the directory.
  const codes = codesFor([
    { name: 'manifest.json', text: manifest({ content: { path: 'content/document.json', hash: CONTENT_IMAGE_HASH } }) },
    ...body(),
    { name: 'presentation/notes.json', text: '{"version":"0.1","note":"editorial scratch"}' },
  ]);
  assert.ok(!codes.has('CDX-E-PRESENTATION-UNDECLARED'), 'no discriminator, so not a layout');
});

test('an undeclared file WITH a presentation discriminator is flagged', () => {
  // The counterpart: the sweep must not become so narrow that an injected layout escapes.
  for (const [label, text] of [
    ['precise', '{"version":"0.1","presentationType":"precise","targetFormat":"letter"}'],
    ['reactive', '{"version":"0.1","type":"paginated","pages":[]}'],
  ] as const) {
    const codes = codesFor([
      { name: 'manifest.json', text: manifest({ content: { path: 'content/document.json', hash: CONTENT_IMAGE_HASH } }) },
      ...body(),
      { name: 'presentation/layouts/injected.json', text },
    ]);
    assert.ok(codes.has('CDX-E-PRESENTATION-UNDECLARED'), `an undeclared ${label} layout must be surfaced`);
  }
});

test('a declared index path diverging from the derived one is reported, and the index is still read from the derived path', () => {
  // 05 §3.1 states the equality as a MUST and the erratum gave it a §5.4.2 row: REJECT in
  // both columns. §3.1 formerly resolved the conflict itself ("the derived path governs"),
  // which left the document loadable and the defect with no disposition. REJECTING is the
  // verdict, not a relocation of the read: the reader still loads the DERIVED path, proved
  // here by the category resolving cleanly against an index present only there. That
  // matters because a reader that followed the declared path would resolve the category's
  // assets differently — the ambiguity the REJECT exists to remove.
  //
  // The fixture `reject-asset-index-path-divergent` now pins the disposition; this test
  // pins what the fixture's subset comparator cannot — that nothing ELSE is reported.
  const codes = codesFor([
    {
      name: 'manifest.json',
      text: manifest({
        content: { path: 'content/document.json', hash: CONTENT_IMAGE_HASH },
        assets: { images: { count: 1, totalSize: 62, index: 'assets/images/catalog.json', hash: INDEX_ONE_HASH } },
      }),
    },
    ...body(),
    { name: 'assets/images/index.json', text: INDEX_ONE },
    { name: 'assets/images/fig1.svg', text: FIG1 },
  ]);
  assert.ok(codes.has('CDX-E-ASSET-INDEX-PATH-DIVERGENT'), 'the divergence is surfaced');
  assert.ok(!codes.has('CDX-E-PART-MISSING-BOUND'), 'the index is read from the derived path, so the category resolved');
  assert.ok(!codes.has('CDX-E-ASSET-REFERENCE-DANGLING'), 'and its references resolve against it');
});

test('an asset category without a usable index or hash REJECTs, whether or not its index file is there', () => {
  const good = { count: 1, totalSize: 62, index: 'assets/images/index.json', hash: `sha256:${'0'.repeat(64)}` };
  const [HASH, REFERENCE] = ['CDX-E-MANIFEST-HASH-MALFORMED', 'CDX-E-MANIFEST-REFERENCE-MALFORMED'];
  for (const [category, expected] of [
    [good, []],
    [{ ...good, hash: 'nope' }, [HASH]],
    [{ ...good, hash: undefined }, [HASH]],
    [{ ...good, index: undefined }, [REFERENCE]],
    [{ ...good, index: 5, hash: 'nope' }, [REFERENCE]],
    ['nope', [REFERENCE]],
  ] as Array<[unknown, string[]]>) {
    const entries = [
      { name: 'manifest.json', text: manifest({ content: { path: 'content/document.json', hash: CONTENT_IMAGE_HASH }, assets: { images: category } }) },
      ...body(),
      { name: 'assets/images/fig1.svg', text: FIG1 },
    ];
    for (const index of [[], [{ name: 'assets/images/index.json', text: INDEX_ONE }]]) {
      const found = codesFor([...entries, ...index]);
      assert.deepEqual([HASH, REFERENCE].filter((code) => found.has(code)), expected, JSON.stringify(category));
      assert.equal(found.has('CDX-E-PART-MISSING-BOUND'), index.length === 0);
    }
  }
});

test('an aliasOf entry whose bytes are stored once is not reported missing', () => {
  // 05 §10.2: `aliasOf` "marks that an entry's bytes are identical to another entry's — a
  // hint that storage tooling MAY keep the bytes once". A document following that guidance
  // stores one copy, so flagging the alias's own path would report the specification's own
  // worked example as defective.
  const aliased =
    `{"version":"0.1","assets":[{"id":"fig1","path":"fig1.svg","type":"image/svg+xml","size":62,"hash":"${FIG1_HASH}"},` +
    `{"id":"fig1alias","path":"fig1-copy.svg","type":"image/svg+xml","size":62,"hash":"${FIG1_HASH}","aliasOf":"fig1"}]}`;
  const codes = codesFor([
    {
      name: 'manifest.json',
      text: manifest({
        content: { path: 'content/document.json', hash: CONTENT_IMAGE_HASH },
        assets: { images: { count: 2, totalSize: 124, index: 'assets/images/index.json', hash: `sha256:${'0'.repeat(64)}` } },
      }),
    },
    ...body(),
    { name: 'assets/images/index.json', text: aliased },
    { name: 'assets/images/fig1.svg', text: FIG1 },
  ]);
  assert.ok(!codes.has('CDX-E-PART-MISSING-BOUND'), 'the alias may legitimately share one stored copy');
});

test('an index path declared twice with conflicting hashes reports the ambiguity, not a byte mismatch', () => {
  // `buildAssetMap` rejects such an index because the reference would resolve
  // order-dependently, and that ambiguity IS the defect. Comparing the bytes against each
  // declaration in turn would additionally report the loser as a byte-level mismatch — which
  // is guaranteed (at most one of two conflicting declarations can match) and so says nothing
  // about the document beyond what the ambiguity already said.
  const conflicting =
    `{"version":"0.1","assets":[{"id":"a","path":"fig1.svg","type":"image/svg+xml","size":62,"hash":"${FIG1_HASH}"},` +
    `{"id":"b","path":"fig1.svg","type":"image/svg+xml","size":62,"hash":"sha256:${'0'.repeat(64)}"}]}`;
  const codes = codesFor([
    { name: 'manifest.json', text: manifest({ content: { path: 'content/document.json', hash: CONTENT_IMAGE_HASH }, assets: imagesCategory }) },
    ...body(),
    { name: 'assets/images/index.json', text: conflicting },
    { name: 'assets/images/fig1.svg', text: FIG1 },
  ]);
  assert.ok(codes.has('CDX-E-ASSET-INDEX-UNUSABLE'), 'the ambiguous index is the defect');
  assert.ok(!codes.has('CDX-E-ASSET-HASH-MISMATCH'), 'the guaranteed byte mismatch adds nothing and is suppressed');
});

test("a stored variant is checked against its own hash, not only the full-size image's", () => {
  const codesWithVariantHash = (hash: string): Set<string> => codesFor([
    { name: 'manifest.json', text: manifest({ content: { path: 'content/document.json', hash: CONTENT_IMAGE_HASH }, assets: imagesCategory }) },
    ...body(),
    {
      name: 'assets/images/index.json',
      text:
        `{"version":"0.1","assets":[{"id":"a","path":"fig1.svg","type":"image/svg+xml","size":62,"hash":"${FIG1_HASH}",` +
        `"variants":[{"path":"fig1-4.svg","width":4,"size":62,"hash":"${hash}"}]}]}`,
    },
    { name: 'assets/images/fig1.svg', text: FIG1 },
    { name: 'assets/images/fig1-4.svg', text: FIG1 },
  ]);
  assert.ok(codesWithVariantHash(`sha256:${'0'.repeat(64)}`).has('CDX-E-ASSET-HASH-MISMATCH'));
  assert.ok(!codesWithVariantHash(FIG1_HASH).has('CDX-E-ASSET-HASH-MISMATCH'));
});

// --- the declared type and size of an asset file (05 §11.1, §11.3) -----------

const latin1 = (text: string): Buffer => Buffer.from(text, 'latin1');
const utf16be = (text: string): Buffer => Buffer.from(`\ufeff${text}`, 'utf16le').swap16();
const ftyp = (size: number, major: string, ...compatible: string[]): Buffer => {
  const box = latin1(`....ftyp${major}\0\0\0\0${compatible.join('')}`);
  box.writeUInt32BE(size);
  return box;
};

const TYPE_CASES: [type: string, file: Buffer, matches: boolean][] = [
  ['image/avif', ftyp(16, 'avif'), true],
  ['image/avif', ftyp(16, 'avis'), true],
  ['image/avif', ftyp(24, 'mif1', 'miaf', 'avis'), true],
  ['image/avif', ftyp(16, 'mif1', 'avif'), false], // past the end of the box
  ['image/avif', ftyp(99, 'mif1', 'avif'), true],
  ['image/avif', ftyp(20, 'mif1', 'avi'), false],
  ['image/avif', ftyp(24, 'mif1', 'xxav', 'ifxx'), false],
  ['image/avif', latin1('....ftyp....avif'), false], // the version of the major brand
  ['image/avif', latin1('....ftypavi'), false],
  ['image/avif', latin1('ftypavif'), false],
  ['image/webp', latin1('RIFF\0\0\0\0WEBPVP8 '), true],
  ['image/webp', latin1('RIFF\0\0\0\0WAVEfmt '), false],
  ['image/webp', latin1('....\0\0\0\0WEBP'), false],
  ['image/png', latin1('\x89PNG\r\n\x1a\n'), true],
  ['image/png', latin1('\x89PNG\n\x1a\n'), false],
  ['image/png', latin1(''), false],
  ['image/PNG', latin1('GIF89a'), false],
  ['image/jpeg', latin1('\xff\xd8\xff\xe1'), true],
  ['image/jpeg', latin1('\xff\xd8'), false],
  ['font/woff2', latin1('wOF2'), true],
  ['font/woff2', latin1('wOFF'), false],
  ['font/woff', latin1('wOFF'), true],
  ['font/woff', latin1('wOF2'), false],
  ['font/ttf', latin1('\0\x01\0\0'), true],
  ['font/ttf', latin1('OTTO'), false],
  ['font/otf', latin1('OTTO'), true],
  ['font/otf', latin1('\0\x01\0\0'), true],
  ['font/otf', latin1('ttcf'), false],
  ['image/gif', latin1('not a GIF'), true], // not a type that §11.3 lists
  ['application/pdf', latin1(''), true],
  ...([
    ['<svg/>', true],
    ['<svg>', true],
    [' \t\r\n<svg\n/>', true],
    ['<s:svg/>', true],
    ['<!-- <html> > --><svg/>', true],
    ['<!--><svg/>', false],
    ['<?a ?><?b > ?><svg/>', true],
    ['<!DOCTYPE svg><svg/>', true],
    ['<!DOCTYPE svg SYSTEM "a>b"><svg/>', true],
    ["<!DOCTYPE svg [<!ENTITY a ']>\"'>]><svg/>", true],
    ['<!DOCTYPE svg [<!-- it\'s ]> --><?p ]>"?>] ><svg/>', true],
    ['<!DOCTYPE svg [<!ENTITY a "b">><svg/>', false],
    ['<!DOCTYPE svg [<!-- ]> <svg/>', false],
    ['<!DOCTYPE svg "><svg/>', false],
    ['<?xml <svg/>', false],
    ['<?><svg/>', false],
    ['<?><?x?><svg/>', true],
    ['text<svg/>', false],
    ['xsvg/>', false],
    ['<html><svg/></html>', false],
    ['<!doctype html><svg/>', false],
    ['</svg>', false],
    ['< svg/>', false],
    ['<svg', false],
    ['<svgs/>', false],
    ['<SVG/>', false],
    ['<:svg/>', false],
    ['<a:b:svg/>', false],
    ['<svg:a/>', false],
    ['\x1f\x8b\x08', false], // gzip
    ['', false],
  ] as const).flatMap(([text, matches]): [string, Buffer, boolean][] => [
    ['image/svg+xml', latin1(text), matches],
    ['image/svg+xml', latin1(`\xef\xbb\xbf${text}`), matches],
    ['image/svg+xml', utf16be(text), matches],
    ['image/svg+xml', Buffer.concat([Buffer.from(`\ufeff${text}`, 'utf16le'), latin1('x')]), matches],
  ]),
  ['image/svg+xml', Buffer.from('\ufeff<!-- \u2d2d\u2d2d\u3e3e<html> --><svg/>', 'utf16le'), true],
  ['image/svg+xml', Buffer.from('\ufeff\u3c3csvg/>', 'utf16le'), false],
];

test("a file's type is recognized from its contents, by both readers", () => {
  const oracle = path.join(__dirname, '..', 'conformance', 'oracles', 'document_oracle.py');
  const input = JSON.stringify(TYPE_CASES.map(([type, file]) => [type, file.toString('base64')]));
  const answers = JSON.parse(execFileSync('python3', [oracle, 'types'], { input, encoding: 'utf8' })) as boolean[];
  assert.equal(answers.length, TYPE_CASES.length);
  TYPE_CASES.forEach(([type, file, matches], i) => {
    const what = `${type} ${JSON.stringify(file.toString('latin1'))}`;
    assert.equal(isOfDeclaredType(type, file), matches, what);
    assert.equal(answers[i], matches, `the Python reader: ${what}`);
  });
});

test('a crafted asset does not hold up a reader', () => {
  const svg = Buffer.from(`<!DOCTYPE svg [${' '.repeat(4 << 20)}]><svg/>`);
  const file = { path: 'a.svg', size: svg.length, hash: `sha256:${createHash('sha256').update(svg).digest('hex')}` };
  const cpuTime = (assets: unknown[]): number => {
    const start = process.cpuUsage();
    codesFor([
      { name: 'manifest.json', text: manifest({ assets: imagesCategory }) },
      ...body(),
      { name: 'assets/images/index.json', text: JSON.stringify({ version: '0.1', assets }) },
      { name: 'assets/images/a.svg', text: svg.toString(), method: 'deflate' },
    ]);
    const { user, system } = process.cpuUsage(start);
    return user + system;
  };
  const unchecked = [{ ...file, type: 'text/plain' }];
  cpuTime(unchecked);
  const limit = 10 * cpuTime(unchecked);
  const inCase = (i: number): string => [...'image/svg+xml'].map((c, k) => ((i >> k) & 1 ? c.toUpperCase() : c)).join('');
  const oftenListed = Array.from({ length: 400 }, (_, i) => ({ ...file, type: inCase(i) }));
  assert.ok(cpuTime(oftenListed) < limit, 'one file listed many times');
  const longType = [{ ...file, type: 'x'.repeat(1 << 20), variants: Array(4000).fill(file) }];
  assert.ok(cpuTime(longType) < limit, 'a long type and many variants');
});

test('the size and type of an asset are those of its file, whatever else is wrong with it', () => {
  const SIZE = 'CDX-E-ASSET-SIZE-MISMATCH';
  const TYPE = 'CDX-E-ASSET-TYPE-MISMATCH';
  const HASH = 'CDX-E-ASSET-HASH-MISMATCH';
  const wrongHash = `sha256:${'0'.repeat(64)}`;
  const svg = { id: 'a', path: 'fig1.svg', type: 'image/svg+xml', size: 62, hash: FIG1_HASH };
  const reported = (assets: unknown[], file: Partial<ZipEntryRecipe> = {}): string[] => {
    const codes = codesFor([
      { name: 'manifest.json', text: manifest({ assets: imagesCategory }) },
      ...body(),
      { name: 'assets/images/index.json', text: JSON.stringify({ version: '0.1', assets }) },
      { name: 'assets/images/fig1.svg', text: FIG1, ...file },
    ]);
    return [SIZE, TYPE, HASH].filter((c) => codes.has(c));
  };
  const compressed = deflateRawSync(FIG1).length;
  assert.notEqual(compressed, 62);
  assert.deepEqual(reported([svg]), []);
  assert.deepEqual(reported([svg], { method: 'deflate' }), []);
  assert.deepEqual(reported([{ ...svg, size: compressed }], { method: 'deflate' }), [SIZE]);
  assert.deepEqual(reported([{ ...svg, size: 61, type: 'image/png', hash: wrongHash }]), [SIZE, TYPE, HASH]);
  assert.deepEqual(reported([{ ...svg, type: 7 }]), []);
  for (const size of [undefined, null, '62', true, [62]]) {
    for (const path of ['fig1.svg', 'gone.svg', '../fig1.svg', 5]) {
      assert.deepEqual(reported([{ ...svg, path, size }]), [SIZE], `${String(path)}, size ${JSON.stringify(size)}`);
      assert.deepEqual(reported([{ ...svg, variants: [{ path, width: 4, size, hash: FIG1_HASH }] }]), [SIZE], `variant ${String(path)}, size ${JSON.stringify(size)}`);
    }
  }
  assert.deepEqual(reported([{ ...svg, size: 61, hash: 'sha256:XYZ' }]), [SIZE]);
  assert.deepEqual(reported([svg, { ...svg, id: 'b', type: 'image/png' }]), [TYPE]);
  assert.deepEqual(reported([svg, { ...svg, id: 'b', type: 'text/plain' }]), []);
  const sha512 = `sha512:${createHash('sha512').update(FIG1).digest('hex')}`;
  assert.deepEqual(reported([{ ...svg, variants: [{ path: 'fig1.svg', width: 4, size: 62, hash: sha512 }] }]), []);
  const ambiguous = { ...svg, id: 'b', hash: wrongHash };
  assert.deepEqual(reported([{ ...svg, size: 61, type: 'image/png' }, ambiguous]), [SIZE, TYPE]);
  assert.deepEqual(reported([{ ...svg, variants: [{ path: 'fig1.svg', width: 4, size: 61, hash: wrongHash }] }, ambiguous]), [SIZE]);
});

test('a PATH-ONLY side file still establishes its namespace', () => {
  // `configValues` holds only the refs the projection binds — exactly `{path, hash}`. A
  // declaration written path-only names a file that is present and perfectly loadable, so
  // reading only `configValues` would leave the namespace indeterminate and silently switch
  // the ENTIRE citation row off. Binding less than it should is a separate defect from
  // whether the namespace can be established.
  const bib = '{"version":"0.1","entries":[{"id":"smith2024","type":"book","title":"A"}]}';
  const content =
    '{"version":"0.1","blocks":[{"type":"paragraph","id":"p1","children":' +
    '[{"type":"text","value":"a","marks":[{"type":"citation","refs":["nosuchkey"]}]}]}]}';
  const codes = codesFor([
    {
      name: 'manifest.json',
      text: manifest({
        content: { path: 'content/document.json', hash: `sha256:${'0'.repeat(64)}` },
        semantic: { bibliography: { path: 'semantic/bibliography.json' } },
      }),
    },
    ...body(content),
    { name: 'semantic/bibliography.json', text: bib },
  ]);
  assert.ok(codes.has('CDX-E-CITATION-REFERENCE-DANGLING'), 'the namespace loaded, so the bad ref is genuinely dangling');
});

/**
 * What a reader reports whose runtime has no Zstandard decoder, which §3.2 recommends and does not
 * require. A child process, because the archive reader takes its decoder when it is loaded.
 */
function withoutZstandard(entries: ZipEntryRecipe[]): { codes: string[]; states?: SignatureState[] } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cdx-nozstd-doc-'));
  try {
    const [preload, script, archive] = ['hide.cjs', 'probe.ts', 'case.cdx'].map((name) => path.join(dir, name));
    fs.writeFileSync(preload, "const z = require('zlib'); delete z.zstdDecompressSync;\n");
    fs.writeFileSync(archive, buildZip({ entries }));
    const lib = (name: string): string => JSON.stringify(path.resolve('scripts/lib', name));
    fs.writeFileSync(script, `
      import { readFileSync } from 'fs';
      import { readArchive } from ${lib('zip-reader.ts')};
      import { documentVerdict } from ${lib('document-verdict.ts')};
      import { deriveContentVocabulary } from ${lib('content-classifier.ts')};
      const bytes = readFileSync(${JSON.stringify(archive)});
      const support = {
        major: 0, minor: 1, extensions: new Map(${JSON.stringify([...SIGNED_SUPPORT.extensions])}),
        trustedDids: new Set(${JSON.stringify([...PINNED])}), trustedCertificates: [], time: ${TIME},
      };
      const v = documentVerdict(bytes, readArchive(bytes), support, deriveContentVocabulary());
      console.log(JSON.stringify({ codes: v.findings.map((f) => f.code), states: v.signatures?.map((s) => s.state) }));
    `);
    const out = execFileSync('npx', ['tsx', '--require', preload, script], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    return JSON.parse(out.trim().split('\n').pop()!);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test('a hash-bound part this reader cannot decode is NOT reported missing', () => {
  // §5.4.2 note 6, mirroring note 5 for encrypted parts: such a part is PRESENT and intact,
  // and the missing-part rows MUST NOT fire for it. Reporting it missing blames the document
  // for the READER's capability envelope — and on a frozen document that escalates to an
  // INTEGRITY-ERROR against an archive that is not damaged. Before the fix the container
  // layer said "integrity-indeterminate, document unaffected" while the document layer said
  // PART-MISSING-BOUND: two contradictory instructions for one archive.
  const { codes } = withoutZstandard([
    {
      name: 'manifest.json',
      text: JSON.stringify({
        cdx: '0.1', id: 'pending', state: 'draft', created: '2025-01-10T08:00:00Z', modified: '2025-01-10T08:00:00Z',
        content: { path: 'content/document.json', hash: `sha256:${'0'.repeat(64)}` },
        metadata: { dublinCore: 'metadata/dublin-core.json' },
        presentation: [{ type: 'paginated', path: 'presentation/p.json', hash: `sha256:${'0'.repeat(64)}` }],
      }),
    },
    ...body(),
    { name: 'presentation/p.json', text: '{"version":"0.1","type":"paginated","pages":[]}', method: 'zstd' },
  ]);
  assert.ok(!codes.includes('CDX-E-PART-MISSING-BOUND'), `a present-but-undecodable part must not be reported missing, got ${JSON.stringify(codes)}`);
});

// --- a declared-but-unloadable side file suspends its namespace --------------

test('a declared-but-absent bibliography suspends the citation row', () => {
  const content =
    '{"version":"0.1","blocks":[{"type":"paragraph","id":"p1","children":[{"type":"text","value":"a","marks":[{"type":"citation","refs":["nosuchkey"]}]}]}]}';
  const codes = codesFor([
    {
      name: 'manifest.json',
      text: manifest({
        content: { path: 'content/document.json', hash: 'sha256:0000000000000000000000000000000000000000000000000000000000000000' },
        semantic: { bibliography: { path: 'semantic/bibliography.json', hash: `sha256:${'0'.repeat(64)}` } },
      }),
    },
    ...body(content),
  ]);
  assert.ok(codes.has('CDX-E-CONFIG-PART-MISSING'), 'the missing side file itself is reported');
  assert.ok(!codes.has('CDX-E-CITATION-REFERENCE-DANGLING'), 'the namespace is indeterminate, not empty');
});

test('with no external glossary, a glossary ref resolves against in-document semantic:term ids', () => {
  // Semantic Extension §8.3 rule 2: "Otherwise, the in-document `semantic:term` blocks are
  // the source … a `glossary` `ref` (or a `see`) resolves against their `id`s." Treating that
  // namespace as empty reports a dangling reference on EVERY document that defines its terms
  // inline — the ordinary case for a document carrying no external glossary at all.
  const content =
    '{"version":"0.1","blocks":[{"type":"semantic:term","id":"crdt","term":"CRDT","definition":"x"},' +
    '{"type":"paragraph","id":"p1","children":[{"type":"text","value":"see","marks":[{"type":"glossary","ref":"crdt"}]}]}]}';
  const codes = codesFor([
    { name: 'manifest.json', text: manifest({ content: { path: 'content/document.json', hash: `sha256:${'0'.repeat(64)}` } }) },
    ...body(content),
  ]);
  assert.ok(!codes.has('CDX-E-GLOSSARY-REFERENCE-DANGLING'), 'an inline term definition IS the namespace when no file is declared');
});

test('a semantic:term see[] entry resolves against the same in-document namespace', () => {
  const content =
    '{"version":"0.1","blocks":[{"type":"semantic:term","id":"crdt","term":"CRDT","definition":"x","see":["gone"]},' +
    '{"type":"semantic:term","id":"ot","term":"OT","definition":"y"}]}';
  const codes = codesFor([
    { name: 'manifest.json', text: manifest({ content: { path: 'content/document.json', hash: `sha256:${'0'.repeat(64)}` } }) },
    ...body(content),
  ]);
  assert.ok(codes.has('CDX-E-GLOSSARY-REFERENCE-DANGLING'), '"gone" names no term block, so it dangles');
});

test('a DECLARED external bibliography is authoritative — inline entries are not consulted', () => {
  // Semantic Extension §4.4: "When an external bibliography is declared it is the single
  // authoritative source and inline `entries` are not consulted, so the two cannot diverge."
  // Unioning the two would accept a `ref` naming an inline entry the authoritative file
  // omits, reporting a genuinely dangling citation as clean.
  const bib = '{"version":"0.1","entries":[{"id":"smith2024","type":"book","title":"A"}]}';
  const bibHash = `sha256:${createHash('sha256').update(bib, 'utf8').digest('hex')}`;
  const content =
    '{"version":"0.1","blocks":[{"type":"semantic:bibliography","id":"b1","entries":[{"id":"inline2024","type":"book","title":"B"}]},' +
    '{"type":"paragraph","id":"p1","children":[{"type":"text","value":"a","marks":[{"type":"citation","refs":["inline2024"]}]}]}]}';
  const codes = codesFor([
    {
      name: 'manifest.json',
      text: manifest({
        content: { path: 'content/document.json', hash: `sha256:${'0'.repeat(64)}` },
        semantic: { bibliography: { path: 'semantic/bibliography.json', hash: bibHash } },
      }),
    },
    ...body(content),
    { name: 'semantic/bibliography.json', text: bib },
  ]);
  assert.ok(codes.has('CDX-E-CITATION-REFERENCE-DANGLING'), 'the inline entry does not rescue a ref the authoritative file omits');
});

test('with NO external bibliography declared, inline entries ARE the namespace', () => {
  const content =
    '{"version":"0.1","blocks":[{"type":"semantic:bibliography","id":"b1","entries":[{"id":"inline2024","type":"book","title":"B"}]},' +
    '{"type":"paragraph","id":"p1","children":[{"type":"text","value":"a","marks":[{"type":"citation","refs":["inline2024"]}]}]}]}';
  const codes = codesFor([
    { name: 'manifest.json', text: manifest({ content: { path: 'content/document.json', hash: `sha256:${'0'.repeat(64)}` } }) },
    ...body(content),
  ]);
  assert.ok(!codes.has('CDX-E-CITATION-REFERENCE-DANGLING'), 'the inline entries are authoritative here');
});

test('a PARTIAL asset map must never reach the content walk', () => {
  // The worst outcome this layer can produce. With one category unresolvable, a partial map
  // resolves hrefs into the good category to a real hash while hrefs into the broken one fall
  // back to the placeholder — so two adjacent text nodes sharing an `anchor` id UNDER-merge
  // and the walk reports a duplicate the canonicalizer, holding every index, does not. That
  // is a FALSE CDX-E-ID-COLLISION: an INTEGRITY-ERROR on a conformant document.
  const H = `sha256:${'a'.repeat(64)}`; // the SAME bytes registered in both categories
  const imgIdx = `{"version":"0.1","assets":[{"id":"i","path":"a.svg","type":"image/svg+xml","size":1,"hash":"${H}"}]}`;
  const content =
    '{"version":"0.1","blocks":[{"type":"paragraph","id":"p1","children":' +
    '[{"type":"text","value":"a","marks":[{"type":"anchor","id":"dup"},{"type":"link","href":"assets/images/a.svg"}]},' +
    '{"type":"text","value":"b","marks":[{"type":"anchor","id":"dup"},{"type":"link","href":"assets/fonts/b.woff2"}]}]}]}';
  const codes = codesFor([
    {
      name: 'manifest.json',
      text: manifest({
        content: { path: 'content/document.json', hash: `sha256:${'0'.repeat(64)}` },
        assets: {
          images: { count: 1, totalSize: 1, index: 'assets/images/index.json', hash: `sha256:${'0'.repeat(64)}` },
          fonts: { count: 1, totalSize: 1, index: 'assets/fonts/index.json', hash: `sha256:${'0'.repeat(64)}` },
        },
      }),
    },
    ...body(content),
    { name: 'assets/images/index.json', text: imgIdx },
    { name: 'assets/images/a.svg', text: FIG1 },
    // No assets/fonts/index.json — the fonts category is unresolvable.
  ]);
  assert.ok(codes.has('CDX-E-PART-MISSING-BOUND'), 'the missing fonts index is reported');
  assert.ok(!codes.has('CDX-E-ID-COLLISION'), 'a partial map must not manufacture a collision');
});

test('an UNDECLARED bibliography leaves the namespace empty, so a citation does dangle', () => {
  // The counterpart of the test above, and the reason indeterminate and empty must stay
  // distinct: a document that declares no bibliography at all genuinely resolves its
  // citations to nothing, and suppressing there would hide a real defect.
  const content =
    '{"version":"0.1","blocks":[{"type":"paragraph","id":"p1","children":[{"type":"text","value":"a","marks":[{"type":"citation","refs":["nosuchkey"]}]}]}]}';
  const codes = codesFor([
    {
      name: 'manifest.json',
      text: manifest({ content: { path: 'content/document.json', hash: `sha256:${'0'.repeat(64)}` } }),
    },
    ...body(content),
  ]);
  assert.ok(codes.has('CDX-E-CITATION-REFERENCE-DANGLING'));
});

// --- a dangling asset href must not switch off the collision check -----------

test('a dangling asset href does not suppress the id-collision finding', () => {
  // Two adjacent text nodes share the anchor id `x` and link to two DIFFERENT unregistered
  // assets. If the raw-content merge key resolved hrefs with `resolveAssetRef`, its throw
  // would propagate into document-verdict's CanonicalizationError catch and discard the
  // whole reference pass — so one dangling href would switch off an INTEGRITY-ERROR. The
  // non-throwing lookup keeps both findings alive.
  // One href RESOLVES and the other does not, deliberately: two unresolvable hrefs would both
  // key to the same placeholder, the nodes would merge, and there would be no collision left
  // to assert — the test would pass with the collision check deleted outright. With one
  // resolvable href the keys differ, the nodes stay apart, and both `anchor` ids survive.
  const content =
    '{"version":"0.1","blocks":[{"type":"paragraph","id":"p1","children":' +
    '[{"type":"text","value":"a","marks":[{"type":"anchor","id":"x"},{"type":"link","href":"assets/images/fig1.svg"}]},' +
    '{"type":"text","value":"b","marks":[{"type":"anchor","id":"x"},{"type":"link","href":"assets/images/gone.svg"}]}]}]}';
  const codes = codesFor([
    { name: 'manifest.json', text: manifest({ content: { path: 'content/document.json', hash: `sha256:${'0'.repeat(64)}` }, assets: imagesCategory }) },
    ...body(content),
    { name: 'assets/images/index.json', text: INDEX_ONE },
    { name: 'assets/images/fig1.svg', text: FIG1 },
  ]);
  assert.ok(codes.has('CDX-E-ASSET-REFERENCE-DANGLING'), 'the dangling href is reported');
  assert.ok(codes.has('CDX-E-ID-COLLISION'), 'and the collision survives alongside it');
});


// --- footnote resolution: the properties a SUBSET check cannot express -------
//
// Semantic Extension §4.5.2 is mostly a rule about what a reader MUST NOT conclude, and the
// fixture comparator asserts only that expected findings are present.
//
// NOT tested here, deliberately: §4.5.2's "resolves to the first block in document order".
// That is a RENDERER selection, and this layer performs no selection — it reports the
// ambiguity and stops. Asserting it at this layer would be asserting something the code
// does not claim to do.

const fnMark = (mark: Record<string, unknown>, blocks: Record<string, unknown>[]): string =>
  JSON.stringify({
    version: '0.1',
    blocks: [
      { type: 'paragraph', id: 'p1', children: [{ type: 'text', value: 'a', marks: [{ type: 'footnote', ...mark }] }] },
      ...blocks.map((b) => ({ type: 'semantic:footnote', content: 'note', ...b })),
    ],
  });

const footnoteCodes = (content: string): Set<string> =>
  codesFor([{ name: 'manifest.json', text: manifest({}) }, ...body(content)]);

const footnoteFindings = (content: string): string[] => [...footnoteCodes(content)].filter((code) => code.startsWith('CDX-E-FOOTNOTE-'));

test('footnote: an id match suppresses an otherwise-ambiguous marker', () => {
  // Two blocks share `number: 1`, so the MARKER is ambiguous — but the mark carries an `id`
  // that identifies one block exactly, and §4.5.2 resolves it by that alone. Reporting the
  // ambiguity here would warn about a reference the specification resolves unambiguously,
  // and would do it on the very shape §4.5.2 tells authors to use to disambiguate.
  const codes = footnoteCodes(fnMark({ number: 1, id: 'fn1' }, [{ id: 'fn1', number: 1 }, { number: 1 }]));
  assert.ok(!codes.has('CDX-E-FOOTNOTE-REFERENCE-AMBIGUOUS'), 'an id match must not report the marker ambiguity');
  assert.ok(!codes.has('CDX-E-FOOTNOTE-REFERENCE-DANGLING'), 'an id match must not report dangling');
});

test('footnote: an ambiguous marker reports AMBIGUOUS and not DANGLING', () => {
  // The mark does resolve — to more than one block. Reporting it as dangling would say the
  // target is absent, which is the opposite of the defect.
  const codes = footnoteCodes(fnMark({ number: 1 }, [{ number: 1 }, { number: 1 }]));
  assert.ok(codes.has('CDX-E-FOOTNOTE-REFERENCE-AMBIGUOUS'), 'the ambiguity is reported');
  assert.ok(!codes.has('CDX-E-FOOTNOTE-REFERENCE-DANGLING'), 'an ambiguous marker is not a dangling one');
});

test('footnote: a dangling marker reports DANGLING and not AMBIGUOUS', () => {
  const codes = footnoteCodes(fnMark({ number: 9 }, [{ number: 1 }]));
  assert.ok(codes.has('CDX-E-FOOTNOTE-REFERENCE-DANGLING'), 'the dangling mark is reported');
  assert.ok(!codes.has('CDX-E-FOOTNOTE-REFERENCE-AMBIGUOUS'), 'nothing matched, so nothing is ambiguous');
});

test('footnote: a marker of blocks that each have an id is ambiguous, and the blocks are in order', () => {
  for (const marker of [{ number: 1 }, { symbol: 'dagger' }]) {
    assert.deepEqual(footnoteFindings(fnMark(marker, [{ ...marker, id: 'a' }, { ...marker, id: 'b' }])), ['CDX-E-FOOTNOTE-REFERENCE-AMBIGUOUS'], JSON.stringify(marker));
  }
});

test('footnote: a mark with an id resolves by it alone', () => {
  for (const marker of [{ number: 1 }, { symbol: 'dagger' }]) {
    for (const id of ['nosuch', 'p1']) {
      assert.deepEqual(footnoteFindings(fnMark({ ...marker, id }, [marker])), ['CDX-E-FOOTNOTE-REFERENCE-DANGLING'], JSON.stringify({ ...marker, id }));
    }
  }
  assert.deepEqual(footnoteFindings(fnMark({ number: 2, id: 'fn1' }, [{ number: 1, id: 'fn1' }])), [], 'its number is not read');
});

test('footnote: blocks that share a key they may not share are reported, used or not', () => {
  const KEY = ['CDX-E-FOOTNOTE-KEY-DUPLICATE'];
  const cases: Array<[string, Record<string, unknown>[], string[]]> = [
    ['one number', [{ number: 1 }, { number: 1 }], KEY],
    ['one symbol', [{ symbol: 'dagger' }, { symbol: 'dagger' }], KEY],
    ['one number, the first with an id', [{ number: 1, id: 'a' }, { number: 1 }], KEY],
    ['one symbol, the last with an id', [{ symbol: 'dagger' }, { symbol: 'dagger', id: 'a' }], KEY],
    ['a third block without an id', [{ number: 1, id: 'a' }, { number: 1, id: 'b' }, { number: 1 }], KEY],
    ['a malformed id', [{ number: 1, id: 7 }, { number: 1, id: 'a' }], KEY],
    ['a number and a symbol', [{ number: 1 }, { symbol: '1' }], []],
    ['an id and a symbol', [{ number: 1, id: 'dagger' }, { symbol: 'dagger' }], []],
    ['each has an id', [{ number: 1, id: 'a' }, { number: 1, id: 'b' }], []],
    ['two markers', [{ number: 1 }, { number: 2 }], []],
  ];
  for (const [label, blocks, expected] of cases) assert.deepEqual(footnoteFindings(fnMark({ number: 9 }, [...blocks, { number: 9 }])), expected, label);
});

test('footnote: a repeated id is reported where the shared namespace does not compare it', () => {
  const note = (id: string, number: number): unknown => ({ type: 'semantic:footnote', id, number, content: 'note' });
  const own = (...notes: unknown[]): unknown => ({ type: 'academic:theorem', variant: 'lemma', children: [], notes });
  const found = (...blocks: unknown[]): string[] => [...codesFor(contentDoc({ version: '0.1', blocks }))].filter((code) => /FOOTNOTE|COLLISION/.test(code));
  assert.deepEqual(found(own(note('a', 1), note('a', 2))), ['CDX-E-FOOTNOTE-KEY-DUPLICATE'], 'both outside it');
  assert.deepEqual(found(note('a', 1), own(note('a', 2))), ['CDX-E-FOOTNOTE-KEY-DUPLICATE'], 'one outside it');
  assert.deepEqual(found(note('a', 1), note('a', 2)), ['CDX-E-ID-COLLISION'], 'both inside it');
  assert.deepEqual(found(own(note('a', 1), note('b', 2))), [], 'two ids');
  assert.deepEqual(found({ type: 'vendor:x', notes: [note('a', 1), note('a', 2)] }), [], 'inside an unrecognized block');
});

test('footnote: a mark with NO resolution key is not reported as dangling', () => {
  // §4.5.1 requires either `number` or `symbol`, so a mark with neither (and no `id`) is a
  // structurally malformed mark — §5.4.2's malformed row, WARNING in draft/review and
  // INTEGRITY-ERROR when frozen. Reporting it as a dangling cross-reference would file it
  // under a row whose WARNING holds in every state.
  const codes = footnoteCodes(fnMark({}, [{ number: 1 }]));
  assert.ok(!codes.has('CDX-E-FOOTNOTE-REFERENCE-DANGLING'), 'a keyless mark is malformed, not dangling');
  assert.ok(!codes.has('CDX-E-FOOTNOTE-REFERENCE-AMBIGUOUS'));
});

test('footnote: a `semantic:footnote` INSIDE a marks array is not a resolution target', () => {
  // The collector's `!ctx.inMarks` guard. A block type appearing at a mark position is an
  // unknown namespaced MARK (IGNORE), not a footnote block — counting it would let a mark
  // resolve against something that is not a target. Mutation-verified: without the guard this
  // document reports nothing.
  const content = JSON.stringify({
    version: '0.1',
    blocks: [
      {
        type: 'paragraph',
        id: 'p1',
        children: [
          { type: 'text', value: 'a', marks: [{ type: 'footnote', number: 1 }, { type: 'semantic:footnote', number: 1 }] },
        ],
      },
    ],
  });
  assert.ok(footnoteCodes(content).has('CDX-E-FOOTNOTE-REFERENCE-DANGLING'), 'the mark has no real block to resolve to');
});

test('footnote: a `footnote`-typed object OUTSIDE a marks array is not a mark', () => {
  // The resolver's `ctx.inMarks` guard on the mark walk. A `{type:"footnote"}` object sitting
  // in a block position is not a footnote MARK, so it must not be resolved — otherwise a
  // document with no footnote marks at all reports one dangling.
  const content = JSON.stringify({
    version: '0.1',
    blocks: [
      { type: 'paragraph', id: 'p1', children: [{ type: 'text', value: 'a' }] },
      { type: 'footnote', number: 9 },
    ],
  });
  const codes = footnoteCodes(content);
  assert.ok(!codes.has('CDX-E-FOOTNOTE-REFERENCE-DANGLING'), 'a block-position object is not a mark');
});

test('footnote: the `symbol` marker resolves, is ambiguous, and dangles on its own terms', () => {
  // §4.5.1a's six symbols are a second, independent marker: "a `symbol` mark to the block
  // with the equal `symbol`". Every other case here uses `number`, and with no symbol case
  // the whole branch could be deleted with all 31 gates green — mutation-verified, which is
  // how this test came to exist.
  const resolved = footnoteCodes(fnMark({ symbol: 'dagger' }, [{ symbol: 'dagger' }]));
  assert.ok(!resolved.has('CDX-E-FOOTNOTE-REFERENCE-DANGLING'), 'a matching symbol resolves');
  assert.ok(!resolved.has('CDX-E-FOOTNOTE-REFERENCE-AMBIGUOUS'), 'and is unambiguous');

  const dangling = footnoteCodes(fnMark({ symbol: 'dagger' }, [{ symbol: 'asterisk' }]));
  assert.ok(dangling.has('CDX-E-FOOTNOTE-REFERENCE-DANGLING'), 'a symbol matching no block dangles');

  const ambiguous = footnoteCodes(fnMark({ symbol: 'dagger' }, [{ symbol: 'dagger' }, { symbol: 'dagger' }]));
  assert.ok(ambiguous.has('CDX-E-FOOTNOTE-REFERENCE-AMBIGUOUS'), 'a repeated symbol is ambiguous');

  // §4.5.1a permits a stored symbol to repeat past the sixth note (the doubling is a display
  // convention, and the stored value "remains one of the six enumerated names"), which is
  // exactly why §4.5.2 tells an author who repeats a marker to disambiguate with an `id`.
  const disambiguated = footnoteCodes(fnMark({ symbol: 'dagger', id: 'fn7' }, [{ symbol: 'dagger' }, { id: 'fn7', symbol: 'dagger' }]));
  assert.ok(!disambiguated.has('CDX-E-FOOTNOTE-REFERENCE-AMBIGUOUS'), 'an id disambiguates a legitimately reused symbol');
});

test('footnote: the raw walk erases what canon erases — a crdt-nested block is not a target', () => {
  // The resolver walks RAW stored content, so it must reproduce every `canon` transform that
  // changes which nodes exist (canonicalize.ts `CollectOptions.rawInput`). §4.3.1 item 1
  // strips `crdt`, so a `semantic:footnote` inside one does not exist canonically. A walk
  // that saw it would resolve this mark against a block the canonicalizer deleted — a MISSED
  // dangling reference, invisible to any test that only checks reported findings.
  //
  // Asserted DIFFERENTIALLY against the canonicalizer rather than by mutation: a wrong model
  // of the transforms passes its own mutants, because both sides would share the error.
  const content = JSON.stringify({
    version: '0.1',
    blocks: [
      {
        type: 'paragraph',
        id: 'p1',
        crdt: { ghost: { type: 'semantic:footnote', number: 7, content: 'ghost' } },
        children: [{ type: 'text', value: 'a', marks: [{ type: 'footnote', number: 7 }] }],
      },
    ],
  });
  const canon = canonicalContent({ manifest: '{}', content, dublinCore: '{}' }) as { content: unknown };
  assert.ok(
    !JSON.stringify(canon.content).includes('semantic:footnote'),
    'precondition: canon strips the crdt payload, so no footnote block survives',
  );
  const codes = footnoteCodes(content);
  assert.ok(
    codes.has('CDX-E-FOOTNOTE-REFERENCE-DANGLING'),
    'the mark must be dangling: its only candidate block exists solely in stripped crdt state',
  );
});


// --- anchor POSITION validity ------------------------------------------------
//
// A property that a reader must NOT report is pinned here, because the findings check of the
// fixture comparator is a SUBSET check.

/** A one-block-plus-reference document whose content is `blocks`. */
const anchorDoc = (blocks: unknown[]): ZipEntryRecipe[] => contentDoc({ version: '0.1', blocks });

function contentDoc(root: unknown): ZipEntryRecipe[] {
  const content = JSON.stringify(root);
  const hash = 'sha256:' + createHash('sha256').update(Buffer.from(content, 'utf8')).digest('hex');
  return [
    { name: 'manifest.json', text: JSON.stringify({ cdx: '0.1', id: 'pending', state: 'draft', created: '2025-01-10T08:00:00Z', modified: '2025-01-10T08:00:00Z', content: { path: 'content/document.json', hash }, metadata: { dublinCore: 'metadata/dublin-core.json' } }) },
    { name: 'content/document.json', text: content },
    { name: 'metadata/dublin-core.json', text: DC },
  ];
}

const para = (id: string | undefined, text: string, marks?: unknown[]): unknown => ({
  type: 'paragraph',
  ...(id ? { id } : {}),
  children: [{ type: 'text', value: text, ...(marks ? { marks } : {}) }],
});
const linkPara = (href: string): unknown => para(undefined, 'see', [{ type: 'link', href }]);

test('a position into an unrecognized block is reported only when it is malformed', () => {
  const widget = { type: 'vendor:widget', id: 'w', children: [para('in', 'abc'), para(undefined, 'x', [{ type: 'anchor', id: 'spot' }])] };
  for (const href of ['#w/0', '#in/99', '#spot/1']) {
    assert.deepEqual([...codesFor(anchorDoc([widget, linkPara(href)]))], ['CDX-E-BLOCK-TYPE-UNKNOWN-NAMESPACED'], href);
  }
  for (const href of ['#w/3-1', '#in/x']) {
    assert.ok(codesFor(anchorDoc([widget, linkPara(href)])).has('CDX-E-ANCHOR-POSITION-INVALID'), href);
  }
  const inner = { type: 'vendor:widget', children: [linkPara('#p/3-1'), linkPara('#p/x')] };
  assert.deepEqual([...codesFor(anchorDoc([para('p', 'abc'), inner]))], ['CDX-E-BLOCK-TYPE-UNKNOWN-NAMESPACED'], 'carried inside one');
});

test('an unrecognized type is a namespaced one', () => {
  const inside = (type: string): unknown => ({ type, variant: 'v', children: [linkPara('#gone')] });
  assert.ok(codesFor(anchorDoc([inside('academic:theorem')])).has('CDX-E-ANCHOR-DANGLING'), 'a registered type');
  assert.ok(codesFor(anchorDoc([inside('paragrph')])).has('CDX-E-ANCHOR-DANGLING'), 'a bare type');
});

test('a namespaced `type` makes an object an unrecognized block only where a block can sit', () => {
  const node = { type: 'vendor:x', children: [linkPara('#gone')] };
  const dangles = (root: unknown): boolean => codesFor(contentDoc(root)).has('CDX-E-ANCHOR-DANGLING');
  const inBlock = (block: unknown): boolean => dangles({ version: '0.1', blocks: [block] });

  assert.ok(!inBlock(node), 'blocks');
  assert.ok(!inBlock({ type: 'blockquote', children: [node] }), 'children');
  assert.ok(!inBlock({ type: 'academic:exercise-set', exercises: [node] }), 'exercises');
  assert.ok(!inBlock({ type: 'forms:textInput', name: 'n', label: 'L', fallback: node }), 'fallback');

  assert.ok(dangles({ version: '0.1', type: 'vendor:doc', blocks: [linkPara('#gone')] }), 'the content root');
  assert.ok(inBlock({ type: 'semantic:bibliography', entries: [{ id: 'e', ...node }] }), 'a bibliography entry');
  assert.ok(inBlock({ type: 'figure', subfigures: [node], children: [] }), 'a subfigure');
  assert.ok(inBlock({ type: 'paragraph', extra: node, children: [] }), 'an unknown member');
  assert.ok(inBlock({ type: 'paragraph', extra: [node], children: [] }), 'an item of an unknown array');
  assert.ok(inBlock(para('p', 'x', [{ type: 'link', href: '#p', extra: { children: [node] } }])), 'data in a mark');
});

// --- the interiors of extension blocks and marks (Content Blocks §5) ---------
// What a supporting reader must report is in the fixtures. These are what it must not.

const without = (extension: string): ReaderSupport => ({ ...SUPPORT, extensions: new Map(EXTENSIONS.filter((e) => e !== extension).map((e) => [e, 0])) });
const BARE = { type: 'paragrph', children: [] };

test('a reader judges nothing inside a block or mark of an extension it does not support', () => {
  const blocks: Array<[string, unknown]> = [
    ['cdx.academic', { type: 'academic:theorem', children: [BARE, linkPara('#gone')] }],
    ['cdx.semantic', { type: 'semantic:footnote', children: [BARE] }],
    ['cdx.forms', { type: 'forms:textInput', fallback: BARE }],
    ['cdx.legal', { type: 'legal:caption' }],
    ['cdx.presentation', { type: 'presentation:reference' }],
  ];
  for (const [extension, block] of blocks) {
    assert.ok(codesFor(anchorDoc([block])).has('CDX-E-EXTENSION-BLOCK-MALFORMED'), `${extension} supported`);
    assert.deepEqual([...codesFor(anchorDoc([block]), without(extension))], ['CDX-E-BLOCK-TYPE-UNKNOWN-NAMESPACED'], extension);
  }
  for (const [extension, type] of [['cdx.academic', 'academic:theorem-ref'], ['cdx.legal', 'legal:cite'], ['cdx.presentation', 'presentation:footnote']]) {
    const doc = anchorDoc([para(undefined, 'x', [{ type, id: 1, content: [BARE] }])]);
    assert.ok(codesFor(doc).has('CDX-E-EXTENSION-MARK-MALFORMED'), `${extension} supported`);
    assert.deepEqual([...codesFor(doc, without(extension))], ['CDX-E-MARK-TYPE-UNKNOWN-NAMESPACED'], extension);
  }
});

test('the unprefixed semantic marks are not judged, or rejected, without the semantic extension', () => {
  const marks = [{ type: 'citation', refs: ['gone'] }, { type: 'glossary', ref: 'gone' }, { type: 'footnote', number: 9 }, { type: 'entity', uri: 'https://example.com/' }];
  const broken = marks.map(({ type }) => ({ type }));
  const strings = marks.map(({ type }) => type);
  assert.equal(codesFor(anchorDoc([para(undefined, 'x', marks)])).size, 3, 'each reference dangles where it is supported');
  assert.deepEqual([...codesFor(anchorDoc([para(undefined, 'x', broken)]))], ['CDX-E-EXTENSION-MARK-MALFORMED']);
  assert.deepEqual([...codesFor(anchorDoc([para(undefined, 'x', strings)]))], ['CDX-E-MARK-MALFORMED']);
  for (const m of [marks, broken, strings]) assert.deepEqual([...codesFor(anchorDoc([para(undefined, 'x', m)]), without('cdx.semantic'))], []);
});

test('semantic references inside a block of an unsupported extension are not judged', () => {
  const inside = [
    para(undefined, 'x', [{ type: 'citation', refs: ['gone'] }, { type: 'glossary', ref: 'gone' }, { type: 'footnote', number: 9 }]),
    { type: 'semantic:footnote', number: 1, content: 'inner' },
  ];
  const doc = anchorDoc([
    para(undefined, 'x', [{ type: 'footnote', number: 1 }]),
    { type: 'semantic:footnote', number: 1, content: 'outer' },
    { type: 'academic:theorem', variant: 'lemma', children: inside },
  ]);
  assert.equal(codesFor(doc).size, 5, 'three dangle, one is ambiguous and the blocks share a marker where academic is supported');
  assert.deepEqual([...codesFor(doc, without('cdx.academic'))], ['CDX-E-BLOCK-TYPE-UNKNOWN-NAMESPACED']);
});

test('an extension is judged by its rules up to the major version the reader supports', () => {
  const codes = (version: unknown): string[] => {
    const doc = anchorDoc([{ type: 'academic:theorem', children: [], sketch: 1 }]);
    const manifest = JSON.parse(doc[0].text as string) as Record<string, unknown>;
    manifest.extensions = [{ id: 'cdx.academic', version, required: false }];
    doc[0] = { name: 'manifest.json', text: JSON.stringify(manifest) };
    return [...codesFor(doc)].sort();
  };
  for (const version of ['0.1', '0.9', '0']) assert.deepEqual(codes(version), ['CDX-E-EXTENSION-BLOCK-MALFORMED'], version);
  assert.deepEqual(codes(1), ['CDX-E-EXTENSION-BLOCK-MALFORMED', 'CDX-E-MANIFEST-EXTENSION-MALFORMED']);
  for (const version of ['1.0', '10.0', '1', '1.0.0', 'x', '', 'v0.1', '-0.1', '0-beta', ' 0.1']) {
    assert.deepEqual(codes(version), ['CDX-E-BLOCK-TYPE-UNKNOWN-NAMESPACED', 'CDX-E-EXTENSION-OPTIONAL-UNSUPPORTED'], version);
  }
});

test('a field an extension adds to another block is judged only where that extension is supported', () => {
  const image = { type: 'image', src: 'https://example.com/a.png', alt: 'a', external: true };
  const annotated = { attributes: { semantic: { '@type': 1 } } };
  const fields: Array<[string, string, unknown]> = [
    ['cdx.presentation', 'CDX-E-BLOCK-MALFORMED', { ...image, float: { span: 'all' } }],
    ['cdx.presentation', 'CDX-E-BLOCK-MALFORMED', { type: 'figure', children: [image], numberingConfig: { chapter: 'yes' } }],
    ['cdx.semantic', 'CDX-E-BLOCK-MALFORMED', { type: 'break', ...annotated }],
    ['cdx.semantic', 'CDX-E-EXTENSION-BLOCK-MALFORMED', { type: 'academic:theorem', variant: 'lemma', children: [], ...annotated }],
  ];
  for (const [extension, code, block] of fields) {
    assert.deepEqual([...codesFor(anchorDoc([block]))], [code], JSON.stringify(block));
    assert.deepEqual([...codesFor(anchorDoc([block]), without(extension))], [], JSON.stringify(block));
  }
});

test('what is not judged in a core block\'s fields', () => {
  const image = { type: 'image', src: 'https://example.com/a.png', alt: 'a', external: true };
  const quiet: Array<[string, unknown]> = [
    ['an unrecognized field', { type: 'break', style: { type: 'paragrph' } }],
    ['an unrecognized attribute', { type: 'break', attributes: { colour: 'red' } }],
    ['an unrecognized inner field', { type: 'signature', signatureType: 'digital', signer: { role: 1 } }],
    ['a date and an email', { type: 'signature', signatureType: 'digital', timestamp: 'soon', signer: { email: 'none' } }],
    ['a link scheme', { ...image, src: 'javascript:void(0)' }],
    ['a fallback path', { ...image, fallback: '../a.png' }],
    ['a mark\'s unrecognized field', para(undefined, 'x', [{ type: 'link', href: 'javascript:void(0)', rel: 1 }])],
  ];
  for (const [label, block] of quiet) assert.deepEqual([...codesFor(anchorDoc([block]))], [], label);
});

test('children of a block that takes none are reported, and still judged', () => {
  const rule = (children: unknown[]): unknown => ({ type: 'horizontalRule', children });
  assert.deepEqual([...codesFor(anchorDoc([rule([])]))], []);
  assert.deepEqual([...codesFor(anchorDoc([rule([para(undefined, 'x')])]))], ['CDX-E-BLOCK-MALFORMED']);
  assert.deepEqual([...codesFor(anchorDoc([rule([BARE])]))].sort(), ['CDX-E-BLOCK-MALFORMED', 'CDX-E-BLOCK-TYPE-UNKNOWN-BARE']);
});

test('a malformed text node still has its marks judged', () => {
  const codes = codesFor(anchorDoc([{ type: 'paragraph', children: [{ type: 'text', marks: ['itlaic'] }] }]));
  assert.deepEqual([...codes].sort(), ['CDX-E-BLOCK-MALFORMED', 'CDX-E-MARK-TYPE-UNKNOWN-BARE']);
});

test('a block with several defects is reported once', () => {
  const found = classifyContent({ blocks: [{ type: 'image', src: 's', id: 1, children: [para(undefined, 'x')], float: { position: 'left' } }] }, VOCAB);
  assert.deepEqual(found.map((f) => [f.code, f.where]), [['CDX-E-BLOCK-MALFORMED', 'blocks[0]']]);
  assert.match(found[0].detail, /\/float\/position must be/);
});

test('narrowing a vocabulary twice supports only what both allow', () => {
  const academic = supportedVocabulary(VOCAB, new Set(['cdx.academic']));
  const both = supportedVocabulary(academic, new Set(EXTENSIONS));
  const content = { blocks: [para(undefined, 'x', ['citation']), { type: 'break', attributes: { semantic: 1 } }, { type: 'academic:theorem' }] };
  assert.deepEqual(classifyContent(content, both), classifyContent(content, academic));
  assert.deepEqual(classifyContent(content, both).map((f) => f.code), ['CDX-E-EXTENSION-BLOCK-MALFORMED']);
});

// The rules are derived from the schema. These rows are transcribed from Content Blocks §4.
const TEXT = { type: 'text', value: 'x' };
const PIC = { type: 'image', src: 's', alt: 'a' };
const BAR = { type: 'barcode', format: 'qr', data: 'd', alt: 'a' };
const TERM = { type: 'definitionTerm', children: [TEXT] };
const DESCRIPTION = { type: 'definitionDescription', children: [para(undefined, 'x')] };
const malformed = (block: unknown): boolean =>
  classifyContent({ blocks: [block] }, VOCAB).some((f) => f.code === 'CDX-E-BLOCK-MALFORMED' || f.code === 'CDX-E-MARK-MALFORMED');
const inTable = (row: unknown): unknown => ({ type: 'table', children: [row] });
const inFigure = (caption: unknown): unknown => ({ type: 'figure', children: [PIC, caption] });
const marked = (mark: unknown): unknown => para(undefined, 'x', [mark]);

test('a schema the rules cannot follow is refused when they are derived', () => {
  type Defs = Record<string, { properties: Record<string, unknown> }>;
  const derived = (edit: (defs: Defs) => void) => (): unknown => {
    const schema = structuredClone(loadSchema('content.schema.json')) as { $defs: Defs };
    edit(schema.$defs);
    return deriveContentVocabulary(schema);
  };
  const float = { $ref: 'https://cdx.dev/schemas/presentation.schema.json#/$defs/float' };
  const blocks = { type: 'array', items: { $ref: '#/$defs/block' } };
  assert.doesNotThrow(derived(() => {}));
  assert.throws(derived((d) => { d.subfigure.properties.label = { $ref: '#/$defs/absent' }; }), /absent/);
  assert.throws(derived((d) => { d.subfigure.properties.float = float; }), /not judged/);
  for (const place of [{ oneOf: [float, { type: 'string' }] }, { ...float, required: ['span'] }, { $ref: '#/$defs/blockAttributes', items: float }]) {
    assert.throws(derived((d) => { d.blockBase.properties.float = place; }), /not judged/, JSON.stringify(place));
  }
  assert.throws(derived((d) => { d.subfigure.properties.notes = blocks; }), /would not be classified/);
  assert.throws(derived((d) => { d.blockBase.properties.notes = blocks; }), /would not be classified/);
});

test('each field Content Blocks §4 requires is reported when it is missing', () => {
  const required: Array<[Record<string, unknown>, ((node: unknown) => unknown)?]> = [
    [TEXT], [{ type: 'paragraph', children: [] }], [{ type: 'heading', level: 1, children: [] }], [{ type: 'list', ordered: true, children: [] }],
    [{ type: 'listItem', children: [] }], [{ type: 'blockquote', children: [] }], [{ type: 'codeBlock', children: [TEXT] }], [PIC],
    [{ type: 'table', children: [] }], [{ type: 'tableRow', children: [] }, inTable],
    [{ type: 'tableCell', children: [] }, (cell) => inTable({ type: 'tableRow', children: [cell] })],
    [{ type: 'math', display: true, format: 'latex', value: 'x' }], [{ type: 'definitionList', children: [{ type: 'definitionItem', children: [TERM, DESCRIPTION] }] }],
    [{ type: 'definitionItem', children: [TERM, DESCRIPTION] }], [TERM], [DESCRIPTION], [{ type: 'measurement', value: 1 }],
    [{ type: 'signature', signatureType: 'digital' }], [{ type: 'svg', alt: 'a', src: 's' }], [{ type: 'svg', alt: 'a', content: '<svg/>' }], [BAR],
    [{ type: 'figure', children: [PIC] }], [{ type: 'figure', subfigures: [{ children: [PIC] }] }], [{ type: 'figcaption', children: [] }, inFigure],
    [{ type: 'admonition', variant: 'note', children: [] }],
    [{ type: 'link', href: '#a' }, marked], [{ type: 'anchor', id: 'a' }, marked], [{ type: 'math', format: 'latex', source: 'x' }, marked],
  ];
  for (const [node, place = (n: unknown): unknown => n] of required) {
    assert.ok(!malformed(place(node)), `${JSON.stringify(node)} is complete`);
    for (const field of Object.keys(node).filter((k) => k !== 'type')) {
      const { [field]: _, ...rest } = node;
      assert.ok(malformed(place(rest)), `${String(node.type)} without ${field}`);
    }
  }
});

test('the id pattern in the schema refuses the characters Anchors and References §2.1 names up to U+FFFF, and no others', () => {
  const { identifier, contentAnchorUri } = (loadSchema('anchor.schema.json') as { $defs: Record<string, { pattern: string }> }).$defs;
  const id = new RegExp(identifier.pattern, 'u');
  const named = /[/#%\p{White_Space}\p{Cc}\p{Default_Ignorable_Code_Point}]/u;
  const wrong = Array.from({ length: 0x110000 }, (_, c) => String.fromCodePoint(c)).filter((c) => id.test(c) === (c.length === 1 && named.test(c)));
  assert.deepEqual(wrong.map((c) => c.codePointAt(0)!.toString(16)), []);
  assert.equal(contentAnchorUri.pattern, `^#${identifier.pattern.slice(1, -1)}(/[0-9]+(-[0-9]+)?)?$`);
  assert.ok(!id.test(''));
  // Some engines read a pattern as UTF-16 units, and PCRE2 has no `\u`.
  for (const { pattern } of [identifier, contentAnchorUri]) {
    assert.ok(new RegExp(pattern).test('#第😀'.slice(pattern === identifier.pattern ? 1 : 0)));
    assert.ok(!pattern.includes('\\u'));
  }
});

const idCodes = (id: string, uses: string): string[] => classifyContent({ blocks: [
  { type: 'paragraph', children: [{ type: 'text', value: 'x', marks: [{ type: 'anchor', id }] }] },
  { type: 'academic:theorem', variant: 'lemma', uses: [uses], children: [] },
] }, VOCAB).map((f) => f.code);
const BAD_ID = 'CDX-E-MARK-MALFORMED';
const BAD_REFERENCE = 'CDX-E-EXTENSION-BLOCK-MALFORMED';

test('an anchor mark and a reference are held to the id grammar', () => {
  for (const id of ['第一章', 'sec:intro', '"<&']) for (const position of ['', '/0', '/0-2']) assert.deepEqual(idCodes(id, `#${id}${position}`), [], id + position);
  for (const id of ['', 'a b', 'a/b', 'a#b', 'a%20b']) assert.deepEqual(idCodes(id, '#a'), [BAD_ID], id);
  for (const uses of ['', 'abc', '#', '#/0', '#a b', '#a#b', '#a%20b/0']) assert.deepEqual(idCodes('a', uses), [BAD_REFERENCE], uses);
});

test('a very long id gets a verdict', () => {
  const id = '第'.repeat(9_000_000);
  assert.deepEqual(idCodes(id, `#${id}`), []);
  assert.deepEqual(idCodes(`${id}%`, `#${id}%`), [BAD_ID, BAD_REFERENCE]);
});

test('only a path is held to the ASCII pattern that ids had', () => {
  const found: string[] = [];
  const walk = (node: unknown, where: string): void => {
    if (typeof node !== 'object' || node === null) return;
    for (const [key, value] of Object.entries(node)) {
      if (key === 'pattern' && typeof value === 'string') {
        const accepts = (id: string): boolean => new RegExp(value, 'u').test(id);
        if (accepts('a.b_c-1') && !accepts('第一章')) found.push(where);
      }
      walk(value, `${where}/${key}`);
    }
  };
  const schemas = path.join(__dirname, '../schemas');
  for (const file of fs.readdirSync(schemas).filter((f) => f.endsWith('.json'))) walk(loadSchema(file), file);
  assert.deepEqual(found, ['anchor.schema.json/$defs/relativePath']);
});

test('a value just outside a bound in Content Blocks §4 is reported', () => {
  const cell = (span: object): unknown => inTable({ type: 'tableRow', children: [{ type: 'tableCell', ...span, children: [] }] });
  const outside: unknown[] = [
    { type: 'heading', level: 0, children: [] }, { type: 'heading', level: 7, children: [] }, { type: 'list', ordered: true, start: -1, children: [] },
    { ...PIC, width: 0 }, { ...PIC, height: 0 }, { type: 'svg', src: 's', alt: 'a', width: 0 }, { type: 'svg', src: 's', alt: 'a', height: 0 },
    cell({ colspan: 0 }), cell({ rowspan: 0 }), { ...BAR, size: 0 }, { ...BAR, quietZone: -1 }, { type: 'figure', numbering: 0, children: [PIC] },
    { type: 'definitionList', children: [] }, { type: 'figure', subfigures: [] }, { type: 'figure', subfigures: [{ children: [] }] },
    { type: 'codeBlock', children: [] }, { type: 'codeBlock', children: [TEXT, TEXT] },
  ];
  for (const block of outside) assert.ok(malformed(block), JSON.stringify(block));
});

test('a block with an unhashed field\'s name is judged by its own type', () => {
  const codes = (block: unknown): string[] => [...codesFor(anchorDoc([block]))];
  assert.deepEqual(codes({ type: 'math', format: 'latex', value: 'x' }), ['CDX-E-BLOCK-MALFORMED'], 'a math block needs `display`');
  assert.deepEqual(codes({ type: 'measurement' }), ['CDX-E-BLOCK-MALFORMED'], 'a measurement still needs `value`');
});

test('the detail of an extension block does not grow with its defects', () => {
  // Work that grows with the number of defects is a denial-of-service hazard on untrusted content.
  const detail = (entries: number): string[] =>
    classifyContent({ blocks: [{ type: 'semantic:bibliography', entries: Array.from({ length: entries }, () => ({})) }] }, VOCAB).map((f) => f.detail);
  assert.equal(detail(1).length, 1);
  assert.deepEqual(detail(50), detail(1));
});

test('a supported extension\'s fields are not judged beyond presence, type and allowed values', () => {
  const quiet: Array<[string, unknown]> = [
    ['an unrecognized field', { type: 'academic:theorem', variant: 'lemma', children: [], sketch: { type: 'paragrph' } }],
    ['an unrecognized inner field', { type: 'academic:algorithm', lines: [{ content: 'x', colour: 1 }] }],
    ['a date', { type: 'legal:signatureBlock', role: 'party', signer: { email: 'none' }, date: 'soon' }],
    ['a link scheme', { type: 'forms:form', action: 'javascript:void(0)', children: [] }],
    ['the position in a target', { type: 'academic:proof', of: '#p/0', children: [] }],
  ];
  for (const [label, block] of quiet) {
    assert.deepEqual([...codesFor(anchorDoc([para('p', 'abc'), block]))], [], label);
  }
  assert.deepEqual([...codesFor(anchorDoc([para('p', 'abc'), { type: 'academic:proof', of: '#p/x', children: [] }]))], ['CDX-E-BLOCK-REFERENCE-POSITION-INVALID']);
});

test('a defect in a nested block is reported for that block alone', () => {
  const exercise = { type: 'academic:exercise' };
  const found = classifyContent({ blocks: [{ type: 'academic:exercise-set', exercises: [exercise] }] }, VOCAB);
  assert.deepEqual(found.map((f) => [f.code, f.where]), [['CDX-E-EXTENSION-BLOCK-MALFORMED', 'blocks[0].exercises[0]']]);
  const core = classifyContent({ blocks: [{ type: 'blockquote', children: [{ type: 'heading', children: [] }] }] }, VOCAB);
  assert.deepEqual(core.map((f) => [f.code, f.where]), [['CDX-E-BLOCK-MALFORMED', 'blocks[0].children[0]']]);
});

test('extension blocks nested to the canonicalization bound are walked without overflowing', () => {
  const nested = (levels: number, wrap: (inner: unknown) => unknown): unknown => {
    let block: unknown = BARE;
    for (let i = 0; i < levels; i++) block = wrap(block);
    return { blocks: [block] };
  };
  for (const wrap of [
    (inner: unknown): unknown => ({ type: 'academic:proof', children: [inner] }),
    (inner: unknown): unknown => ({ type: 'text', value: 'x', marks: [{ type: 'presentation:footnote', content: [inner] }] }),
  ]) {
    assert.equal(classifyContent(nested(MAX_CANONICALIZATION_DEPTH - 1, wrap), VOCAB).filter((f) => f.code === 'CDX-E-BLOCK-TYPE-UNKNOWN-BARE').length, 1);
    assert.deepEqual(classifyContent(nested(MAX_CANONICALIZATION_DEPTH * 20, wrap), VOCAB).filter((f) => f.code === 'CDX-E-BLOCK-TYPE-UNKNOWN-BARE'), []);
  }
});

test('an id repeated inside an unrecognized block collides, with or without a document ID to compute', () => {
  const doc = anchorDoc([para('p', 'x'), { type: 'vendor:widget', children: [para('p', 'y')] }]);
  assert.ok(codesFor(doc).has('CDX-E-ID-COLLISION'));
  const manifest = JSON.parse(doc[0].text as string) as Record<string, unknown>;
  manifest.assets = { images: { index: 'assets/images/index.json', hash: 'sha256:' + '0'.repeat(64) } };
  const unindexed = [{ name: 'manifest.json', text: JSON.stringify(manifest) }, ...doc.slice(1)];
  assert.ok(codesFor(unindexed).has('CDX-E-ID-COLLISION'), 'no asset index');
});

test('a semantic:ref block takes an anchor to the whole block but not to a position in it', () => {
  const ref = { type: 'semantic:ref', id: 'r', target: '#p1', children: [{ type: 'text', value: 'Section 3' }] };
  assert.deepEqual([...codesFor(anchorDoc([para('p1', 'x'), ref, linkPara('#r')]))], []);
  assert.deepEqual([...codesFor(anchorDoc([para('p1', 'x'), ref, linkPara('#r/2')]))], ['CDX-E-ANCHOR-POSITION-INVALID']);
});

test('an inverted range reports POSITION-INVALID', () => {
  const codes = codesFor(anchorDoc([para('p1', 'Hello, world!'), linkPara('#p1/10-5')]));
  assert.ok(codes.has('CDX-E-ANCHOR-POSITION-INVALID'), 'start not less than end is a structural defect');
  assert.ok(!codes.has('CDX-E-ANCHOR-POSITION-OUT-OF-RANGE'), 'an inverted range is invalid, not out of range');
});

test('a URI suffix that is neither an offset nor a range reports POSITION-INVALID', () => {
  const codes = codesFor(anchorDoc([para('p1', 'Hello, world!'), linkPara('#p1/x')]));
  assert.ok(codes.has('CDX-E-ANCHOR-POSITION-INVALID'), 'the URI grammar admits only #id, #id/n and #id/n-m');
});

test('a position on a named-anchor target reports POSITION-INVALID', () => {
  // 03a §2.2: a named anchor already denotes a position, so it MUST NOT carry one.
  const anchored = { type: 'paragraph', children: [{ type: 'text', value: 'key', marks: [{ type: 'anchor', id: 'a1' }] }] };
  const codes = codesFor(anchorDoc([anchored, linkPara('#a1/0-2')]));
  assert.ok(codes.has('CDX-E-ANCHOR-POSITION-INVALID'), 'a position on an anchor mark is invalid');
  assert.ok(!codes.has('CDX-E-ANCHOR-POSITION-OUT-OF-RANGE'), 'an anchor mark has no text, so nothing is OUT of range');
});

test('a position on a non-text-bearing block reports POSITION-INVALID, not out-of-range', () => {
  // 03a §3: a character-offset anchor MUST target a text-bearing block. A container has
  // no text content of its own, so this is a different defect from exceeding a length —
  // and offset 0, which no length bound would reject, is still invalid.
  const list = { type: 'list', id: 'l1', ordered: false, children: [{ type: 'listItem', children: [para(undefined, 'x')] }] };
  const codes = codesFor(anchorDoc([list, linkPara('#l1/0')]));
  assert.ok(codes.has('CDX-E-ANCHOR-POSITION-INVALID'), 'a container block has no text content to address');
  assert.ok(!codes.has('CDX-E-ANCHOR-POSITION-OUT-OF-RANGE'), 'a container must not be reported as a zero-length text block');
});

test('a dangling target with a malformed position reports BOTH, and not out-of-range', () => {
  const codes = codesFor(anchorDoc([para('p1', 'Hello, world!'), linkPara('#gone/10-5')]));
  assert.ok(codes.has('CDX-E-ANCHOR-DANGLING'), 'the target resolves to nothing');
  assert.ok(codes.has('CDX-E-ANCHOR-POSITION-INVALID'), 'the position is malformed whether or not the target exists');
  assert.ok(!codes.has('CDX-E-ANCHOR-POSITION-OUT-OF-RANGE'), 'with no target there is no length to exceed');
});

test('a dangling target with a well-formed position reports only the dangle', () => {
  const codes = codesFor(anchorDoc([para('p1', 'Hello, world!'), linkPara('#gone/0-2')]));
  assert.ok(codes.has('CDX-E-ANCHOR-DANGLING'), 'the target resolves to nothing');
  assert.ok(!codes.has('CDX-E-ANCHOR-POSITION-INVALID'), 'a well-formed position on an absent target is not itself a defect');
  assert.ok(!codes.has('CDX-E-ANCHOR-POSITION-OUT-OF-RANGE'), 'nothing to bound-check against');
});

test('a block-level anchor with no position is never a position defect', () => {
  const codes = codesFor(anchorDoc([para('p1', 'Hello, world!'), linkPara('#p1')]));
  assert.ok(!codes.has('CDX-E-ANCHOR-POSITION-INVALID'), 'no position, no position defect');
  assert.ok(!codes.has('CDX-E-ANCHOR-POSITION-OUT-OF-RANGE'), 'no position, no position defect');
});

test('an empty text-bearing block is length 0, not "no text content"', () => {
  // A paragraph with `children: []` is text-bearing and legitimately empty, so offset 0
  // is in bounds while offset 1 exceeds it. A model that treated it as non-text-bearing
  // would report the first as invalid.
  const empty = { type: 'paragraph', id: 'e1', children: [] };
  const ok = codesFor(anchorDoc([empty, linkPara('#e1/0')]));
  assert.ok(!ok.has('CDX-E-ANCHOR-POSITION-INVALID') && !ok.has('CDX-E-ANCHOR-POSITION-OUT-OF-RANGE'), 'offset 0 into an empty block is in bounds');
  const over = codesFor(anchorDoc([empty, linkPara('#e1/1')]));
  assert.ok(over.has('CDX-E-ANCHOR-POSITION-OUT-OF-RANGE'), 'offset 1 exceeds a zero-length block');
});

// --- B1b-3c-1a: exact range bounds, and §3's concatenation model -------------

test('a range whose bounds exceed 2^53 is ordered exactly, not by double', () => {
  // Two DISTINCT integers that round to the same double. Deciding `start < end` after
  // conversion finds them equal. Pinned here as well as by the fixture because only a unit
  // test can assert the INVALID code is absent.
  const codes = codesFor(anchorDoc([para('p1', 'short'), linkPara('#p1/9007199254740992-9007199254740993')]));
  assert.ok(codes.has('CDX-E-ANCHOR-POSITION-OUT-OF-RANGE'), 'the range is well-ordered and exceeds a 5-code-point block');
  assert.ok(!codes.has('CDX-E-ANCHOR-POSITION-INVALID'), 'start IS less than end; a double comparison is what makes them look equal');
});

test('a genuinely inverted range above 2^53 is still INVALID', () => {
  // The mirror case, so the fix cannot be "never report inverted above 2^53".
  const codes = codesFor(anchorDoc([para('p1', 'short'), linkPara('#p1/9007199254740993-9007199254740992')]));
  assert.ok(codes.has('CDX-E-ANCHOR-POSITION-INVALID'), 'start greater than end is inverted at any magnitude');
});

test('leading zeros compare by magnitude, not by digit count', () => {
  // `[0-9]+` admits `007`, so a length-first comparison of the raw digit strings calls this
  // inverted and reports a conformant anchor. `Number()` got this case right, and the
  // exact-comparison fix must not regress it.
  const codes = codesFor(anchorDoc([para('p1', 'Hello, world!'), linkPara('#p1/007-10')]));
  assert.ok(!codes.has('CDX-E-ANCHOR-POSITION-INVALID'), '007 is 7, which is less than 10');
  assert.ok(!codes.has('CDX-E-ANCHOR-POSITION-OUT-OF-RANGE'), '7 to 10 is inside a 13-code-point block');
});

test('an in-bounds anchor into a codeBlock is clean', () => {
  // The positive control the corpus fixture cannot express: it pins that the out-of-bounds
  // case WARNs, and a subset check cannot also assert that the in-bounds case reports
  // nothing. Both halves are needed — an implementation that dropped `codeBlock` from the
  // text-bearing set failed them in opposite directions, reporting a defect here and the
  // WRONG code there.
  const code = { type: 'codeBlock', id: 'code1', children: [{ type: 'text', value: 'const x = 1;' }] };
  const codes = codesFor(anchorDoc([code, linkPara('#code1/0-5')]));
  assert.ok(!codes.has('CDX-E-ANCHOR-POSITION-INVALID'), 'a codeBlock is text-bearing (§3), so it has text to address');
  assert.ok(!codes.has('CDX-E-ANCHOR-POSITION-OUT-OF-RANGE'), '0-5 is inside 12 code points');
});

test("a block's text content is its text nodes concatenated with nothing between them", () => {
  // §3. The corpus fixture pins the out-of-range side; this pins the exact length from both
  // directions, which is what rules out every separator AND any off-by-one: `abc` + `def` is
  // six code points, so 0-6 is in bounds and 0-7 is not. With a single-text-node target —
  // every other positional case — the concatenation model is unobservable.
  const target = { type: 'paragraph', id: 'p1', children: [{ type: 'text', value: 'abc' }, { type: 'text', value: 'def' }] };
  const atEnd = codesFor(anchorDoc([target, linkPara('#p1/0-6')]));
  assert.ok(!atEnd.has('CDX-E-ANCHOR-POSITION-OUT-OF-RANGE'), 'six code points, so a range ending at 6 is in bounds');
  const over = codesFor(anchorDoc([target, linkPara('#p1/0-7')]));
  assert.ok(over.has('CDX-E-ANCHOR-POSITION-OUT-OF-RANGE'), 'a separator between the nodes would make this fit');
});

// --- B1b-3c-1a: which code an out-of-range position takes --------------------
//
// A core anchor and an extension cross-reference have different frozen/published
// dispositions (§5.4.2), which an append-only vocabulary cannot separate after
// publication. Every reference field is asserted, not a sample: the defect this guards
// against is one field routed to the wrong code, which is invisible in any test that
// checks only the fields it happens to name. Two fixtures cover the `link` and `semantic:ref` cases end to end;
// these cover all eight, including `academic:theorem` `uses[]`, the only `many` path.
//
// Each case asserts the OTHER two codes are absent as well. A reader emitting all three
// would satisfy a presence-only assertion while publishing three dispositions for one
// defect — and the fixture comparator, a subset check, cannot catch that either.

const OUT_OF_RANGE_ROWS: { label: string; node: unknown; code: string }[] = [
  { label: 'link href', node: linkPara('#p1/20-25'), code: 'CDX-E-ANCHOR-POSITION-OUT-OF-RANGE' },
  { label: 'academic:theorem-ref target', node: para(undefined, 'see', [{ type: 'academic:theorem-ref', target: '#p1/20-25' }]), code: 'CDX-E-CROSS-REFERENCE-POSITION-OUT-OF-RANGE' },
  { label: 'academic:equation-ref target', node: para(undefined, 'see', [{ type: 'academic:equation-ref', target: '#p1/20-25' }]), code: 'CDX-E-CROSS-REFERENCE-POSITION-OUT-OF-RANGE' },
  { label: 'academic:algorithm-ref target', node: para(undefined, 'see', [{ type: 'academic:algorithm-ref', target: '#p1/20-25' }]), code: 'CDX-E-CROSS-REFERENCE-POSITION-OUT-OF-RANGE' },
  { label: 'academic:proof of', node: { type: 'academic:proof', of: '#p1/20-25' }, code: 'CDX-E-BLOCK-REFERENCE-POSITION-OUT-OF-RANGE' },
  { label: 'academic:theorem uses[]', node: { type: 'academic:theorem', uses: ['#p1/20-25'] }, code: 'CDX-E-BLOCK-REFERENCE-POSITION-OUT-OF-RANGE' },
  { label: 'semantic:ref target', node: { type: 'semantic:ref', target: '#p1/20-25' }, code: 'CDX-E-BLOCK-REFERENCE-POSITION-OUT-OF-RANGE' },
  { label: 'presentation:reference target', node: { type: 'presentation:reference', target: '#p1/20-25' }, code: 'CDX-E-BLOCK-REFERENCE-POSITION-OUT-OF-RANGE' },
];

const ALL_OUT_OF_RANGE_CODES = [
  'CDX-E-ANCHOR-POSITION-OUT-OF-RANGE',
  'CDX-E-BLOCK-REFERENCE-POSITION-OUT-OF-RANGE',
  'CDX-E-CROSS-REFERENCE-POSITION-OUT-OF-RANGE',
];

for (const row of OUT_OF_RANGE_ROWS) {
  test(`an out-of-range position on ${row.label} takes the code of its kind of reference`, () => {
    const codes = codesFor(anchorDoc([para('p1', 'Hello, world!'), row.node]));
    assert.ok(codes.has(row.code), `${row.label} should report ${row.code}`);
    for (const other of ALL_OUT_OF_RANGE_CODES) {
      if (other === row.code) continue;
      assert.ok(!codes.has(other), `${row.label} must not also report ${other} — one defect, one row`);
    }
  });
}

test('a `marks` that is not an array holds no mark and no identifier', () => {
  const text = (marks: unknown): unknown => ({ type: 'paragraph', children: [{ type: 'text', value: 'x', marks }] });
  for (const marks of [{ type: 'anchor', id: 'p1' }, { type: 'link', href: '#gone' }, { type: 'footnote', number: 9 }]) {
    assert.deepEqual([...codesFor(anchorDoc([para('p1', 'x'), text(marks)]))].sort(), ['CDX-E-BLOCK-MALFORMED', 'CDX-E-DOCUMENT-ID-UNCOMPUTABLE'], marks.type);
  }
  const data = { semantic: { '@type': 'Quotation', note: { type: 'text', value: 'x', marks: { type: 'anchor', id: 'q' } } } };
  assert.deepEqual([...codesFor(anchorDoc([{ type: 'paragraph', attributes: data, children: [] }, linkPara('#q')]))], [], 'beneath `attributes` it is data, and its id can be a target');
});

test('marks that are equal stay equal where a `marks` in their content is not an array', () => {
  const node = (marks: unknown): unknown => ({ type: 'text', value: 'x', marks });
  for (const inner of [{ type: 'paragraph', id: 'a', children: [] }, { type: 'semantic:footnote', number: 1, content: 'n' }]) {
    const mark = { type: 'presentation:footnote', number: 7, content: [{ type: 'paragraph', children: [node('bold')] }, inner] };
    for (const [label, children] of [['one text node', [node([mark, mark])]], ['two text nodes', [node([mark]), node([mark])]]] as const) {
      const codes = [...codesFor(anchorDoc([{ type: 'paragraph', children }]))].sort();
      assert.deepEqual(codes, ['CDX-E-BLOCK-MALFORMED', 'CDX-E-DOCUMENT-ID-UNCOMPUTABLE'], `${inner.type}, ${label}`);
    }
  }
  const noteWith = (...text: unknown[]): unknown => ({ type: 'presentation:footnote', number: 7, content: [...text, { type: 'paragraph', id: 'a', children: [] }] });
  const plain = { type: 'text', value: 'x' };
  const differing = { type: 'paragraph', children: [node([noteWith(node(null), plain), noteWith(node(null), node(null))])] };
  assert.ok(codesFor(anchorDoc([differing])).has('CDX-E-ID-COLLISION'), 'null is not an absent `marks`, so the marks differ and the id is repeated');
});

test('the schema does not limit the number of required signers', () => {
  const { signaturePolicy } = (loadSchema('anchor.schema.json') as { $defs: Record<string, { properties: Record<string, object> }> }).$defs;
  assert.ok(!('maxItems' in signaturePolicy.properties.requiredSigners));
});

test('an invalid position has the code of its kind of reference', () => {
  for (const suffix of ['10-5', '5-5', 'x', '1-2-3', '-1', '']) {
    const target = `#p1/${suffix}`;
    for (const [code, block] of [
      ['CDX-E-ANCHOR-POSITION-INVALID', linkPara(target)],
      ['CDX-E-BLOCK-REFERENCE-POSITION-INVALID', { type: 'semantic:ref', target }],
      ['CDX-E-BLOCK-REFERENCE-POSITION-INVALID', { type: 'academic:proof', of: target, children: [] }],
      ['CDX-E-CROSS-REFERENCE-POSITION-INVALID', para(undefined, 'see', [{ type: 'academic:theorem-ref', target }])],
    ] as const) {
      assert.deepEqual([...codesFor(anchorDoc([para('p1', 'Hello, world!'), block]))], [code], target);
    }
  }
});

// --- B1b-3c-1a: stored-byte text scope --------------------------------------

test('a non-NFC NON-projected Dublin Core term is not reported', () => {
  // §4.3.1 projects only title/description/creator/subject/language, so `rights` never
  // enters the document ID. Reporting it would reject a document over bytes the identity
  // does not depend on.
  const dc = JSON.stringify({ version: '1.1', terms: { title: 'T', creator: 'A. Author', rights: 'cafe\u0301' } });
  const content = '{"version":"0.1","blocks":[]}';
  const hash = 'sha256:' + createHash('sha256').update(Buffer.from(content, 'utf8')).digest('hex');
  const codes = codesFor([
    { name: 'manifest.json', text: JSON.stringify({ cdx: '0.1', id: 'pending', state: 'draft', created: '2025-01-10T08:00:00Z', modified: '2025-01-10T08:00:00Z', content: { path: 'content/document.json', hash }, metadata: { dublinCore: 'metadata/dublin-core.json' } }) },
    { name: 'content/document.json', text: content },
    { name: 'metadata/dublin-core.json', text: dc },
  ]);
  assert.ok(!codes.has('CDX-E-PART-STRING-NOT-NFC'), 'a non-projected term is not part of the hashed basis');
});

test('a non-NFC PROJECTED Dublin Core term IS reported', () => {
  const dc = JSON.stringify({ version: '1.1', terms: { title: 'cafe\u0301', creator: 'A. Author' } });
  const content = '{"version":"0.1","blocks":[]}';
  const hash = 'sha256:' + createHash('sha256').update(Buffer.from(content, 'utf8')).digest('hex');
  const codes = codesFor([
    { name: 'manifest.json', text: JSON.stringify({ cdx: '0.1', id: 'pending', state: 'draft', created: '2025-01-10T08:00:00Z', modified: '2025-01-10T08:00:00Z', content: { path: 'content/document.json', hash }, metadata: { dublinCore: 'metadata/dublin-core.json' } }) },
    { name: 'content/document.json', text: content },
    { name: 'metadata/dublin-core.json', text: dc },
  ]);
  assert.ok(codes.has('CDX-E-PART-STRING-NOT-NFC'), '`title` projects into the document ID');
});

for (const term of ['creator', 'subject', 'language'] as const) {
  test(`a non-NFC element of the ARRAY-valued projected Dublin Core term \`${term}\` IS reported`, () => {
    // §4.3.1 keeps exactly five terms and projects `creator`, `subject` and `language` as
    // ARRAYS — "a scalar value is coerced to a one-element array". It is the AUTHORED value
    // that may be a string or an array of strings (dublin-core.schema.json makes each a
    // `oneOf`); after projection all three are arrays. So a violation inside an ELEMENT is
    // inside the hashed basis exactly as a bare string is.
    //
    // All three are asserted, not just one: narrowing the scan loop to
    // PROJECTED_STRING_TERMS + 'creator' was measured to leave the entire corpus green —
    // 366/366, both oracles, every verdict test — so pinning one term leaves the other two
    // unscanned in BOTH implementations, which is the shared-misreading case this suite exists
    // to catch.
    const terms: Record<string, unknown> = { title: 'T', creator: 'A. Author' };
    terms[term] = term === 'creator' ? ['A. Author', 'cafe\u0301'] : ['ok', 'cafe\u0301'];
    const dc = JSON.stringify({ version: '1.1', terms });
    const content = '{"version":"0.1","blocks":[]}';
    const hash = 'sha256:' + createHash('sha256').update(Buffer.from(content, 'utf8')).digest('hex');
    const codes = codesFor([
      { name: 'manifest.json', text: JSON.stringify({ cdx: '0.1', id: 'pending', state: 'draft', created: '2025-01-10T08:00:00Z', modified: '2025-01-10T08:00:00Z', content: { path: 'content/document.json', hash }, metadata: { dublinCore: 'metadata/dublin-core.json' } }) },
      { name: 'content/document.json', text: content },
      { name: 'metadata/dublin-core.json', text: dc },
    ]);
    assert.ok(codes.has('CDX-E-PART-STRING-NOT-NFC'), 'an array ELEMENT is hashed basis exactly as a bare string is');
    assert.ok(!codes.has('CDX-E-METADATA-PART-UNPARSEABLE'), 'a string array is projectable, so this is the scan arm, not the malformed one');
  });
}

// The three absence/presence properties the fixture comparator cannot express: it is a
// SUBSET check, so "this document reports NOTHING" is unassertable there. Each pairs the
// scan against `canonicalContent`, because the scan's scope claim is a claim ABOUT canon —
// asserting only the scan would pass under a wrong model of what canon deletes.

test('a split run inside a `crdt` on a BLOCK is silent, and canon accepts it', () => {
  // §4.3.1 item 1 deletes `crdt`, so the run is not hashed and the split-view harm cannot
  // reach it. Both directions asserted: a scan that reported it would REJECT a document the
  // canonicalizer accepts, which is a false reject in every state on real collaborative
  // content.
  const doc = '{"version":"0.1","blocks":[{"type":"paragraph","crdt":{"kids":[{"type":"text","value":"cafe"},{"type":"text","value":"\\u0301"}]},"children":[{"type":"text","value":"ok"}]}]}';
  assert.equal(collectStoredTextViolations(JSON.parse(doc)), null, 'a deleted field is not hashed material');
  assert.doesNotThrow(() => canonicalContent({ manifest: '{}', content: doc, dublinCore: '{}' }), 'and canon deletes it before validating');
});

test("a non-NFC STRING inside a `crdt` under a TEXT NODE's `marks` IS reported", () => {
  // The carve-out, and the case that kills a gate keyed on the field NAME alone: a mark is
  // neither a block nor a text node, so this `crdt` SURVIVES, is hashed, and canon throws. Suppressing it by name would go silent on a document canon rejects — the
  // completeness property broken in the direction that matters.
  //
  // Pinned with a single non-NFC STRING rather than a split RUN. A run here would prove
  // nothing about derived-field suppression once §4.3.2 item 2 is scoped to block content
  // (BLOCK_CONTENT_KEYS): a `crdt` payload's own member is not a block's text content, so
  // the run rule is withheld there for a reason that has nothing to do with `crdt`. The
  // per-string arm isolates the property this test is actually for.
  const doc = '{"version":"0.1","blocks":[{"type":"paragraph","children":[{"type":"text","value":"v","marks":[{"type":"anchor","id":"a","crdt":{"s":"cafe\\u0301"}}]}]}]}';
  assert.equal(collectStoredTextViolations(JSON.parse(doc))?.code, 'CDX-E-PART-STRING-NOT-NFC', 'a derived field under a text node\'s marks is still hashed');
  assert.throws(() => canonicalContent({ manifest: '{}', content: doc, dublinCore: '{}' }), 'and canon throws on it');
});

test('a non-NFC STRING inside a derived field beneath `attributes` IS reported', () => {
  for (const [label, m] of [
    ['crdt', '{"type":"paragraph","crdt":{"s":"cafe\\u0301"}}'],
    ['display', '{"type":"measurement","value":1,"display":"cafe\\u0301"}'],
    ['tokens', '{"type":"codeBlock","tokens":["cafe\\u0301"]}'],
  ]) {
    const doc = `{"version":"0.1","blocks":[{"type":"paragraph","attributes":{"semantic":{"@type":"Q","m":${m}}},"children":[]}]}`;
    assert.equal(collectStoredTextViolations(JSON.parse(doc))?.code, 'CDX-E-PART-STRING-NOT-NFC', label);
    assert.throws(() => canonicalContent({ manifest: '{}', content: doc, dublinCore: '{}' }), /NFC/, label);
  }
});

test('a reference defect reported in the body is not reported beneath `attributes`', () => {
  const target = { type: 'paragraph', id: 'p', children: [{ type: 'text', value: 'abc' }] };
  const marked = (mark: unknown) => ({ type: 'paragraph', children: [{ type: 'text', value: 'x', marks: [mark] }] });
  for (const [code, node] of [
    ['CDX-E-ANCHOR-DANGLING', marked({ type: 'link', href: '#gone' })],
    ['CDX-E-ANCHOR-POSITION-OUT-OF-RANGE', marked({ type: 'link', href: '#p/99' })],
    ['CDX-E-ANCHOR-POSITION-INVALID', marked({ type: 'link', href: '#p/3-1' })],
    ['CDX-E-BLOCK-REFERENCE-DANGLING', { type: 'semantic:ref', target: '#gone' }],
    ['CDX-E-BLOCK-REFERENCE-DANGLING', { type: 'academic:theorem', uses: ['#gone'] }],
    ['CDX-E-CROSS-REFERENCE-DANGLING', marked({ type: 'academic:theorem-ref', target: '#gone' })],
    ['CDX-E-CROSS-REFERENCE-DANGLING', marked({ type: 'academic:equation-ref', target: '#gone' })],
    ['CDX-E-CROSS-REFERENCE-DANGLING', marked({ type: 'academic:algorithm-ref', target: '#gone' })],
    ['CDX-E-CITATION-REFERENCE-DANGLING', marked({ type: 'citation', refs: ['gone'] })],
    ['CDX-E-GLOSSARY-REFERENCE-DANGLING', marked({ type: 'glossary', ref: 'gone' })],
    ['CDX-E-GLOSSARY-REFERENCE-DANGLING', { type: 'semantic:term', see: ['gone'] }],
    ['CDX-E-FOOTNOTE-REFERENCE-DANGLING', marked({ type: 'footnote', number: 9 })],
  ] as const) {
    assert.ok(codesFor(anchorDoc([target, node])).has(code), `${code} in the body`);
    const annotated = { type: 'paragraph', attributes: { semantic: { '@type': 'Q', n: [node] } }, children: [] };
    assert.deepEqual([...codesFor(anchorDoc([target, annotated]))], [], `${code} beneath attributes`);
  }
});

test('a legal citation is reported only if no Table of Authorities lists its category', () => {
  const mark = { type: 'legal:cite', category: 'statutes', form: 'code', title: '42', code: 'U.S.C.', section: '1983' };
  const table = (...keys: string[]) => ({ type: 'legal:tableOfAuthorities', categories: keys.map((key) => ({ name: key, key })) });
  const every = { type: 'legal:tableOfAuthorities' };
  const withCategories = (categories: unknown) => ({ ...every, categories });
  const withMark = (m: unknown) => ({ type: 'paragraph', children: [{ type: 'text', value: 'x', marks: [m] }] });
  const cite = withMark(mark);
  const unknown = (...children: unknown[]) => ({ type: 'vendor:x', children });
  const beneath = (node: unknown) => ({ type: 'paragraph', attributes: { semantic: { '@type': 'Q', n: [node] } }, children: [] });
  const deleted = (node: unknown) => ({ type: 'paragraph', crdt: { x: node }, children: [] });
  const unlisted = (...blocks: unknown[]) => codesFor(anchorDoc(blocks)).has('CDX-E-LEGAL-CATEGORY-UNLISTED');

  for (const [label, blocks] of [
    ['one table', [table('cases'), cite]],
    ['a table after the citation', [cite, table('cases')]],
    ['two tables', [table('cases'), table('rules'), cite]],
    ['a table with no entries', [table(), cite]],
    ['a table that lists it beneath `attributes`', [table('cases'), beneath(table('statutes')), cite]],
    ['a table that lists it in deleted state', [table('cases'), deleted(table('statutes')), cite]],
    ['a table that lists it among marks', [table('cases'), withMark(table('statutes')), cite]],
    ['another category listed inside an unrecognized block', [table('cases'), unknown(table('rules')), cite]],
  ] as const) {
    assert.ok(unlisted(...blocks), label);
  }
  for (const [label, blocks] of [
    ['no table', [cite]],
    ['listed by the second table', [table('cases'), table('statutes'), cite]],
    ['a table without `categories`', [table('cases'), every, cite]],
    ['listed inside an unrecognized block', [table('cases'), unknown(table('statutes')), cite]],
    ['a table without `categories` inside an unrecognized block', [table('cases'), unknown(every), cite]],
    ['the only table is inside an unrecognized block', [unknown(table('cases')), cite]],
    ['a citation inside an unrecognized block', [table('cases'), unknown(cite)]],
    ['a citation beneath `attributes`', [table('cases'), beneath(cite)]],
    ['a citation in deleted state', [table('cases'), deleted(cite)]],
    ['a category that nothing cites', [table('cases', 'statutes'), cite]],
    ['an entry without a `key`', [table('cases'), withCategories([{ name: 'Statutes' }]), cite]],
    ['an entry that is not an object', [table('cases'), withCategories([null]), cite]],
    ['`categories` that is not an array', [table('cases'), withCategories('rules'), cite]],
    ['a citation without a category', [table('cases'), withMark({ ...mark, category: undefined })]],
    ['an entry of another block that looks like a citation', [table('cases'), { type: 'semantic:bibliography', entries: [mark] }]],
  ] as const) {
    assert.ok(!unlisted(...blocks), label);
  }
  assert.ok(!codesFor(anchorDoc([table('cases'), cite]), without('cdx.legal')).has('CDX-E-LEGAL-CATEGORY-UNLISTED'), 'extension not supported');
});

test('a body reference to an id beneath `attributes` is checked against it', () => {
  const holder = { type: 'paragraph', attributes: { semantic: { '@type': 'Q', n: { type: 'paragraph', id: 'k', children: [{ type: 'text', value: 'abc' }] } } }, children: [] };
  const link = (href: string) => ({ type: 'paragraph', children: [{ type: 'text', value: 'x', marks: [{ type: 'link', href }] }] });
  assert.deepEqual([...codesFor(anchorDoc([holder, link('#k/3')]))], []);
  assert.deepEqual([...codesFor(anchorDoc([holder, link('#k/4')]))], ['CDX-E-ANCHOR-POSITION-OUT-OF-RANGE']);
});

test('the number scan and canon agree on which fields are hashed', () => {
  const crdt = '{"n":1e400}';
  for (const [label, block, hashed] of [
    ['crdt', `{"type":"paragraph","crdt":${crdt}}`, false],
    ['display', '{"type":"measurement","value":1,"display":[1e400]}', false],
    ['tokens', '{"type":"codeBlock","tokens":[1e400]}', false],
    ['display on another type', '{"type":"paragraph","display":[1e400]}', true],
    ['tokens on another type', '{"type":"paragraph","tokens":[1e400]}', true],
    ['untyped object', `{"type":"x:w","data":{"crdt":${crdt}}}`, true],
    ['mark', `{"type":"paragraph","children":[{"type":"text","value":"v","marks":[{"type":"vendor:m","crdt":${crdt}}]}]}`, true],
    ['mark content', `{"type":"paragraph","children":[{"type":"text","value":"v","marks":[{"type":"vendor:m","content":[{"type":"paragraph","crdt":${crdt}}]}]}]}`, false],
    ['mark data', `{"type":"paragraph","children":[{"type":"text","value":"v","marks":[{"type":"vendor:m","data":[{"type":"paragraph","crdt":${crdt}}]}]}]}`, true],
    ['attributes', `{"type":"paragraph","attributes":{"semantic":{"type":"q","crdt":${crdt}}}}`, true],
    ['array beneath attributes', `{"type":"paragraph","attributes":{"semantic":{"a":[{"type":"q","crdt":${crdt}}]}}}`, true],
  ] as const) {
    const doc = `{"version":"0.1","blocks":[${block}]}`;
    assert.equal(firstNonRepresentableNumber(JSON.parse(doc), true) !== null, hashed, label);
    const run = () => canonicalContent({ manifest: '{}', content: doc, dublinCore: '{}' });
    if (hashed) assert.throws(run, /non-finite/, label);
    else assert.doesNotThrow(run, label);
  }
});

test('an id under `attributes` reaches the raw walk and canon alike', () => {
  // Agreement, not correctness: whether such an id belongs in the namespace at all is open.
  // What must not happen is the two disagreeing — a duplicate canon rejects while the walk
  // that feeds the verdict reports nothing.
  const doc = '{"version":"0.1","blocks":[{"type":"paragraph","attributes":{"semantic":{"@type":"Q","children":[{"@type":"A","children":[{"type":"text","value":"a","marks":[{"type":"anchor","id":"dup"}]},{"type":"text","value":"a","marks":[{"type":"anchor","id":"dup"}]}]}]}},"children":[{"type":"text","value":"ok"}]}]}';
  assert.deepEqual(collectDefinedIds(JSON.parse(doc), { rawInput: true }).duplicates, ['dup']);
  assert.throws(() => canonicalContent({ manifest: '{}', content: doc, dublinCore: '{}' }), /duplicate id/);

  // Without this the assertion above passes on a walk that reports every id twice.
  const once = '{"version":"0.1","blocks":[{"type":"paragraph","attributes":{"semantic":{"@type":"Q","children":[{"@type":"A","children":[{"type":"text","value":"a","marks":[{"type":"anchor","id":"solo"}]}]}]}},"children":[{"type":"text","value":"ok"}]}]}';
  assert.deepEqual(collectDefinedIds(JSON.parse(once), { rawInput: true }).duplicates, []);
  assert.doesNotThrow(() => canonicalContent({ manifest: '{}', content: once, dublinCore: '{}' }));
});

test('the run rule is withheld OUTSIDE block content, scan and canon agreeing', () => {
  // §4.3.1 item 4 and §4.3.2 item 2 are properties of POSITION, not of element shape
  // (BLOCK_CONTENT_KEYS). These are the positions where an array may hold objects shaped
  // like text nodes without being block content, and where keying on shape made
  // canonicalization REJECT a conformant document.
  //
  // Both directions asserted on every case. Asserting only the scan would pass under a wrong
  // model of what canon merges — and a scan that goes silent where canon still throws is not
  // a smaller defect but an INVERTED one, a document canonicalization rejects loading clean.
  const pair = '{"type":"text","value":"cafe"},{"type":"text","value":"\\u0301"}';
  const silent: [string, string][] = [
    ['attributes.semantic', `{"version":"0.1","blocks":[{"type":"paragraph","attributes":{"semantic":{"h":[${pair}]}},"children":[{"type":"text","value":"ok"}]}]}`],
    ['an extension block\'s own data array', `{"version":"0.1","blocks":[{"type":"forms:field","history":[${pair}]}]}`],
  ];
  for (const [label, doc] of silent) {
    assert.equal(collectStoredTextViolations(JSON.parse(doc)), null, `${label}: not a block\'s text content, so no run`);
    assert.doesNotThrow(() => canonicalContent({ manifest: '{}', content: doc, dublinCore: '{}' }), `${label}: and canon accepts it`);
  }

  // THE CONTROLS. Without them "withhold the run rule" is satisfied by withholding it
  // everywhere, which is the mutant that matters — it would silence every real split run.
  // The ROOT array is here because a strict `children` key was measured to lose it, and a
  // published fixture depends on it.
  const reported: [string, string][] = [
    ['the root blocks array', `{"version":"0.1","blocks":[${pair},{"type":"paragraph","children":[{"type":"text","value":"ok"}]}]}`],
    ['a paragraph\'s children', `{"version":"0.1","blocks":[{"type":"paragraph","children":[${pair}]}]}`],
    ['a figure caption rich array', `{"version":"0.1","blocks":[{"type":"figure","caption":[${pair}],"children":[]}]}`],
  ];
  for (const [label, doc] of reported) {
    assert.equal(collectStoredTextViolations(JSON.parse(doc))?.code, 'CDX-E-PART-STRING-NOT-NFC', `${label}: a split run IS still reported`);
    assert.throws(() => canonicalContent({ manifest: '{}', content: doc, dublinCore: '{}' }), `${label}: and canon still rejects it`);
  }
});

test('only the RUN rule is withheld — strings inside `attributes` are still checked', () => {
  // The scoping must not be mistakable for exempting `attributes` wholesale. Every string in
  // there is still hashed material and still individually bound by §4.3.2 item 2.
  const nfc = '{"version":"0.1","blocks":[{"type":"paragraph","attributes":{"style":"cafe\\u0301"},"children":[{"type":"text","value":"ok"}]}]}';
  const ill = '{"version":"0.1","blocks":[{"type":"paragraph","attributes":{"style":"\\ud83d"},"children":[{"type":"text","value":"ok"}]}]}';
  assert.equal(collectStoredTextViolations(JSON.parse(nfc))?.code, 'CDX-E-PART-STRING-NOT-NFC', 'a non-NFC attribute value still rejects');
  assert.equal(collectStoredTextViolations(JSON.parse(ill))?.code, 'CDX-E-PART-STRING-ILL-FORMED', 'an ill-formed attribute value still rejects');
  assert.throws(() => canonicalContent({ manifest: '{}', content: nfc, dublinCore: '{}' }), 'and canon agrees on the NFC one');
  assert.throws(() => canonicalContent({ manifest: '{}', content: ill, dublinCore: '{}' }), 'and on the ill-formed one');
});

test('a split run in a `figure` `caption` rich array IS reported', () => {
  // A rich array that is not a block's `children`, so it pins that the run rule follows
  // hashed text rather than one field name. Canon reaches the same verdict by a DIFFERENT
  // arm — it merges the two adjacent text nodes (equal marks) and the per-STRING check fires
  // on the merged value — so the two implementations agree on the reject without agreeing on
  // the route, which is why the scan cannot be derived from canon's message.
  const doc = '{"version":"0.1","blocks":[{"type":"figure","caption":[{"type":"text","value":"cafe"},{"type":"text","value":"\\u0301"}],"children":[]}]}';
  assert.equal(collectStoredTextViolations(JSON.parse(doc))?.code, 'CDX-E-PART-STRING-NOT-NFC', 'a caption is hashed text');
  assert.throws(() => canonicalContent({ manifest: '{}', content: doc, dublinCore: '{}' }), 'and canon throws, via its merge arm');
});

test('an array content root is not a block-content position, in the scan or in canon', () => {
  const pair = [{ type: 'text', value: 'cafe' }, { type: 'text', value: '\u0301' }];
  assert.equal(collectStoredTextViolations(pair), null);
  assert.doesNotThrow(() => canonicalContent({ manifest: '{}', content: JSON.stringify(pair), dublinCore: '{}' }));
  assert.deepEqual([...codesFor(contentDoc(pair))], ['CDX-E-CONTENT-ROOT-MALFORMED']);
  assert.ok(codesFor(contentDoc({ version: '0.1', blocks: pair })).has('CDX-E-PART-STRING-NOT-NFC'));
});

test('a non-text element BREAKS the run, so the strings either side are never concatenated', () => {
  // The NEGATIVE control for the mid-array flush. `reject-content-split-combining-sequence-mid-array`
  // pins that a run IS flushed and reported at a non-text element, but nothing pinned that the
  // flush actually SEPARATES: deleting the `run = ''` reset leaves that fixture green, because
  // the longer merged run still violates NFC. Only a document whose runs are individually clean
  // can tell the two apart.
  //
  // The PAIR is the control. Both documents carry the same four text-node values in the same
  // order and differ only by a paragraph between the second and third. Each run is NFC-stable
  // alone ('ae', and U+0301 followed by 'c'); only the concatenation across the boundary is not.
  // So a scan that fails to reset reports `separated`, and one that resets too eagerly stops
  // reporting `adjacent` — the second assertion is what stops "never concatenate" passing.
  //
  // Both sit in a `blockquote`, whose `children` take `#/$defs/block` and so admit a text node
  // beside a paragraph. Verified with the repo's own validator against a negative control (a
  // paragraph's children holding a paragraph is INVALID, Content Blocks §7.2 rule 1). The
  // shape is deliberately NOT at the root: the root array would work too, but its admissibility
  // for a bare text node is settled only by the schema, and a control does not need to rest on
  // that. `blockquote`, `listItem`, `tableCell`, `admonition` and `definitionDescription` all
  // admit it.
  const separated = '{"version":"0.1","blocks":[{"type":"blockquote","children":[{"type":"text","value":"a"},{"type":"text","value":"e"},{"type":"paragraph","children":[{"type":"text","value":"x"}]},{"type":"text","value":"\\u0301"},{"type":"text","value":"c"}]}]}';
  const adjacent = '{"version":"0.1","blocks":[{"type":"blockquote","children":[{"type":"text","value":"a"},{"type":"text","value":"e"},{"type":"text","value":"\\u0301"},{"type":"text","value":"c"}]}]}';
  assert.equal(collectStoredTextViolations(JSON.parse(separated)), null, 'the non-text element ends the run');
  assert.equal(collectStoredTextViolations(JSON.parse(adjacent))?.code, 'CDX-E-PART-STRING-NOT-NFC', 'and the same values adjacent DO violate');
  // Canon agrees in both directions, by its merge arm: with no marks to differ, the adjacent
  // nodes merge into one value and the per-STRING check fires on it, while the separated pair
  // merges into two individually clean values.
  assert.doesNotThrow(() => canonicalContent({ manifest: '{}', content: separated, dublinCore: '{}' }), 'canon accepts the separated runs');
  assert.throws(() => canonicalContent({ manifest: '{}', content: adjacent, dublinCore: '{}' }), 'and throws on the adjacent ones');
});

test('the derived text-bearing set contains every block §3 names, and no container', () => {
  // TWO ONE-SIDED ASSERTIONS, NOT AN EQUALITY, and the difference is the point. §3 defines a
  // text-bearing block as "a block whose `children` are text nodes" and then illustrates it —
  // "(SUCH AS `paragraph`, `heading`, `figcaption`, `definitionTerm`, and `codeBlock`)". The
  // children test is the definition; the list is examples. So the specification supports only
  // a superset relation, and an equality assertion would FAIL ON A CORRECT WIDENING — whereupon
  // the cheapest way to green is to narrow the derivation back, re-creating the very defect
  // this exists to catch. An earlier version of this test did assert equality, and it did so
  // having just been written to catch `codeBlock` going missing.
  //
  // The lower bound catches a derivation that drops a type: `codeBlock` reaches `textNode`
  // through an `allOf` that narrows it (§4: exactly one marks-free text node), so a derivation
  // following only direct references dropped it, reported a conformant anchor into source code
  // as targeting a non-text-bearing block.
  //
  // The upper bound catches the opposite error, which is what a widening fix risks: §3 is
  // explicit that "a container block whose children are other blocks (`list`, `listItem`,
  // `blockquote`, `table`, and the like) has no text content of its own", so a derivation that
  // swept one in would accept a character offset against a block that has no text.
  //
  // Neither bound is redundant with the throw-on-empty guard, which a partial refactor passes
  // with a non-empty WRONG set.
  const derived = deriveContentVocabulary().textBearingTypes;
  for (const named of ['paragraph', 'heading', 'figcaption', 'definitionTerm', 'codeBlock']) {
    assert.ok(derived.has(named), `§3 names \`${named}\` text-bearing, so the derivation must include it`);
  }
  for (const container of ['blockquote', 'list', 'listItem', 'table', 'tableCell', 'admonition', 'definitionDescription']) {
    assert.ok(!derived.has(container), `§3: a container block has no text content of its own, so \`${container}\` must not be derived`);
  }
});

// --- B1b-3c-1a: the out-of-hash position arm (§2.2's combination rule) -------
//
// `contentAnchorPosition` is reachable only through an annotation layer — the object form is
// the one that can express `offset` alongside `start`/`end`, a half range, and a negative or
// fractional bound, none of which the URI grammar admits.
//
// Four of the five structural guards are killed by deleting them (verified). The HALF-RANGE
// guard is not, and that is a property of the code rather than a gap here: a half range falls
// through to the numeric guard, which reports the same code because the absent half is not a
// number. It survives as a diagnostic, and `contentAnchorPosition` says so at the line itself.

/** A document whose content is one 1-code-point block `p1`, plus an annotation anchored at it. */
function annotationDoc(anchor: unknown): ZipEntryRecipe[] {
  const content = '{"version":"0.1","blocks":[{"type":"paragraph","id":"p1","children":[{"type":"text","value":"x"}]}]}';
  const hash = 'sha256:' + createHash('sha256').update(Buffer.from(content, 'utf8')).digest('hex');
  const annotation = { id: 'a1', type: 'comment', anchor, author: { name: 'A' }, created: '2025-01-10T08:00:00Z', content: 'ok' };
  return [
    { name: 'manifest.json', text: JSON.stringify({ cdx: '0.1', id: 'pending', state: 'draft', created: '2025-01-10T08:00:00Z', modified: '2025-01-10T08:00:00Z', content: { path: 'content/document.json', hash }, metadata: { dublinCore: 'metadata/dublin-core.json' } }) },
    { name: 'content/document.json', text: content },
    { name: 'metadata/dublin-core.json', text: DC },
    { name: 'security/annotations.json', text: JSON.stringify({ version: '0.1', annotations: [annotation] }) },
  ];
}

const POSITION_DEFECTIVE = 'CDX-E-ANNOTATION-ANCHOR-POSITION-INVALID';

for (const c of [
  { label: '`offset` alongside `start`/`end`', anchor: { blockId: 'p1', offset: 0, start: 0, end: 1 } },
  { label: 'a half range (`start` without `end`)', anchor: { blockId: 'p1', start: 0 } },
  { label: 'a half range (`end` without `start`)', anchor: { blockId: 'p1', end: 1 } },
  { label: 'a negative `offset`', anchor: { blockId: 'p1', offset: -1 } },
  { label: 'a fractional `offset`', anchor: { blockId: 'p1', offset: 0.5 } },
  { label: 'a fractional range bound', anchor: { blockId: 'p1', start: 0, end: 1.5 } },
  { label: 'a negative range bound', anchor: { blockId: 'p1', start: -1, end: 1 } },
]) {
  test(`an annotation anchor with ${c.label} is reported`, () => {
    const codes = codesFor(annotationDoc(c.anchor));
    assert.ok(codes.has(POSITION_DEFECTIVE), `${c.label} violates §2.2's combination rule`);
    assert.ok(!codes.has('CDX-E-ANNOTATION-ANCHOR-DANGLING'), 'the target block exists; only the position is at fault');
  });
}

test('a present-but-null position field is a defect, not an absent one', () => {
  // Pins `!== undefined` rather than a loose null check: reading `{offset: null}` as "no
  // position" makes a malformed anchor silently block-level, which is the wrong direction —
  // a reader would place the annotation on the whole block rather than report it.
  const codes = codesFor(annotationDoc({ blockId: 'p1', offset: null }));
  assert.ok(codes.has(POSITION_DEFECTIVE), 'a null offset is present and not an integer');
});

test('an annotation anchor with no position at all is clean', () => {
  // The positive control for all of the above: block-level anchoring is the declared common
  // case, and a reader reporting every annotation would fail here.
  const codes = codesFor(annotationDoc({ blockId: 'p1' }));
  assert.ok(!codes.has(POSITION_DEFECTIVE), 'no position fields is the block-level form §2.2 permits');
  assert.ok(!codes.has('CDX-E-ANNOTATION-ANCHOR-DANGLING'), 'and the target resolves');
});

test('an annotation anchor in URI form has its position checked too', () => {
  // The object form is what the schemas declare, so the string form is the arm most likely to
  // rot unnoticed. A layer writing `#p1/20-25` has the same stale anchor as one writing
  // `{blockId, start, end}`, and `p1` holds one code point.
  const codes = codesFor(annotationDoc('#p1/20-25'));
  assert.ok(codes.has(POSITION_DEFECTIVE), 'the URI spelling points past the end of the same block');
});

test('an annotation anchor in URI form with no position is clean', () => {
  const codes = codesFor(annotationDoc('#p1'));
  assert.ok(!codes.has(POSITION_DEFECTIVE), 'no position, no position defect');
  assert.ok(!codes.has('CDX-E-ANNOTATION-ANCHOR-DANGLING'), 'and the target resolves');
});

test('the stored-text scan agrees with the canonicalizer it shares a predicate with', () => {
  // Differential, not a restatement: the scan walks the RAW part while canonicalization
  // validates the transformed one, so they agree only because the predicate is shared and
  // the raw scope is a superset. A conformant document must satisfy both.
  const clean = '{"version":"0.1","blocks":[{"type":"paragraph","children":[{"type":"text","value":"a\\ud83d\\ude00b"}]}]}';
  assert.equal(collectStoredTextViolations(JSON.parse(clean)), null, 'the scan accepts it');
  assert.doesNotThrow(
    () => canonicalContent({ manifest: '{}', content: clean, dublinCore: '{}' }),
    'and so does the canonicalizer',
  );
  const dirty = '{"version":"0.1","blocks":[{"type":"paragraph","children":[{"type":"text","value":"cafe\\u0301"}]}]}';
  assert.equal(collectStoredTextViolations(JSON.parse(dirty))?.code, 'CDX-E-PART-STRING-NOT-NFC', 'the scan rejects it');
  assert.throws(
    () => canonicalContent({ manifest: '{}', content: dirty, dublinCore: '{}' }),
    'and so does the canonicalizer',
  );
});


// ---------------------------------------------------------------------------
// Content nested past the canonicalization depth bound is rejected
// ---------------------------------------------------------------------------
//
// Reference resolution and the document ID both stop at the bound, so nothing they would
// report is known. The document is rejected for the depth itself (Container Format §5.3);
// the pre-canonicalization scans still run.
//
// PINNED AGAINST THE BOUND, NOT A BLOCK COUNT. `MAX_CANONICALIZATION_DEPTH` counts
// CONTAINERS, and a blockquote contributes two, itself and its `children`, so the boundary
// is searched for rather than written down.

/** Container depth of a parsed value, counting objects and arrays as assertBoundedDepth does. */
function containerDepth(v: unknown): number {
  if (v === null || typeof v !== 'object') return 0;
  const kids = Object.values(v as Record<string, unknown>).map(containerDepth);
  return 1 + (kids.length > 0 ? Math.max(...kids) : 0);
}

/** `n` nested blockquotes wrapping `inner`. Each contributes TWO containers. */
function nestBlockquotes(n: number, inner: unknown[]): unknown[] {
  let nodes = inner;
  for (let i = 0; i < n; i++) nodes = [{ type: 'blockquote', children: nodes }];
  return nodes;
}

/**
 * The largest `n` for which `build(n)` still canonicalizes, and the first that does not.
 * Throws rather than returning a degenerate pair, so a shape that never crosses the bound
 * fails loudly instead of vacuously satisfying every assertion below.
 */
function depthBoundary(build: (n: number) => unknown): { under: number; over: number } {
  for (let n = 1; n <= 400; n++) {
    if (containerDepth(build(n)) > MAX_CANONICALIZATION_DEPTH) {
      if (n === 1) throw new Error('shape exceeds the bound with a single wrapper: no boundary to pin');
      return { under: n - 1, over: n };
    }
  }
  throw new Error('shape never reaches the canonicalization depth bound within 400 wrappers');
}

/**
 * A second defect that fires at any depth, so a reader that never read the part cannot
 * satisfy a test that uses it. An unknown block type would not serve: `classifyContent`
 * has a bound of its own. Written as an escape, so an editor cannot normalize it.
 */
const NFD_WITNESS = 'cafe\u0301';
const WITNESS_CODE = 'CDX-E-PART-STRING-NOT-NFC';
const NESTING_CODE = 'CDX-E-PART-NESTING-EXCEEDED';
const sorted = (s: Set<string>): string[] => [...s].sort();

test('past the depth bound the document is rejected and hashed anchor positions are not checked', () => {
  const build = (n: number): unknown => ({
    version: '0.1',
    blocks: [...nestBlockquotes(n, [para('p1', NFD_WITNESS)]), linkPara('#p1/20-25')],
  });
  const { under, over } = depthBoundary(build);
  const blocks = (n: number) => (build(n) as { blocks: unknown[] }).blocks;

  assert.deepEqual(
    sorted(codesFor(anchorDoc(blocks(under)))),
    ['CDX-E-ANCHOR-POSITION-OUT-OF-RANGE', WITNESS_CODE].sort(),
    'below the bound both the anchor defect and the witness are reported',
  );

  assert.deepEqual(
    sorted(codesFor(anchorDoc(blocks(over)))),
    [NESTING_CODE, WITNESS_CODE],
    'one container deeper the depth is reported in place of the anchor defect',
  );

  // ON THE BOUND EXACTLY. A blockquote contributes two containers, so the chain above
  // steps in twos and straddles the bound without ever landing on it: `under` is 255 and
  // `over` is 257. That leaves the guard's comparison untested on the one value that
  // distinguishes `>` from `>=`, and TIGHTENING it by one was measured to pass every gate
  // in the repository. An empty `marks` array on the innermost text node adds a single
  // container, shifting the parity so a document sits at exactly MAX_CANONICALIZATION_DEPTH
  // — which the specification admits, the bound being a maximum and not a limit exceeded.
  const onBound = (n: number): unknown => ({
    version: '0.1',
    blocks: [
      ...nestBlockquotes(n, [{ type: 'paragraph', id: 'p1', children: [{ type: 'text', value: NFD_WITNESS, marks: [] }] }]),
      linkPara('#p1/20-25'),
    ],
  });
  const exact = depthBoundary(onBound).under;
  assert.equal(
    containerDepth(onBound(exact)),
    MAX_CANONICALIZATION_DEPTH,
    'the padded shape lands on the bound itself, not one short of it',
  );
  assert.deepEqual(
    sorted(codesFor(anchorDoc((onBound(exact) as { blocks: unknown[] }).blocks))),
    ['CDX-E-ANCHOR-POSITION-OUT-OF-RANGE', WITNESS_CODE].sort(),
    'a document AT the bound is still fully checked',
  );
});

test('past the depth bound OUT-OF-HASH annotation positions are not checked either', () => {
  const build = (n: number): unknown => ({
    version: '0.1',
    blocks: nestBlockquotes(n, [para('p1', NFD_WITNESS)]),
  });
  const { under, over } = depthBoundary(build);

  const deepAnnotationDoc = (n: number): ZipEntryRecipe[] => {
    const content = JSON.stringify(build(n));
    const hash = 'sha256:' + createHash('sha256').update(Buffer.from(content, 'utf8')).digest('hex');
    const annotation = { id: 'a1', type: 'comment', anchor: { blockId: 'p1', start: 20, end: 25 }, author: { name: 'A' }, created: '2025-01-10T08:00:00Z', content: 'ok' };
    return [
      { name: 'manifest.json', text: JSON.stringify({ cdx: '0.1', id: 'pending', state: 'draft', created: '2025-01-10T08:00:00Z', modified: '2025-01-10T08:00:00Z', content: { path: 'content/document.json', hash }, metadata: { dublinCore: 'metadata/dublin-core.json' } }) },
      { name: 'content/document.json', text: content },
      { name: 'metadata/dublin-core.json', text: DC },
      { name: 'security/annotations.json', text: JSON.stringify({ version: '0.1', annotations: [annotation] }) },
    ];
  };

  assert.deepEqual(
    sorted(codesFor(deepAnnotationDoc(under))),
    [POSITION_DEFECTIVE, WITNESS_CODE].sort(),
    'below the bound the stale annotation anchor and the witness are both reported',
  );
  assert.deepEqual(
    sorted(codesFor(deepAnnotationDoc(over))),
    [NESTING_CODE, WITNESS_CODE],
    'past the bound the depth is reported in place of the annotation defect',
  );
});

test('past the depth bound an id COLLISION is covered by the rejection', () => {
  const build = (n: number): unknown => ({
    version: '0.1',
    blocks: nestBlockquotes(n, [para('dup', NFD_WITNESS), para('dup', 'b')]),
  });
  const { under, over } = depthBoundary(build);
  const blocks = (n: number) => (build(n) as { blocks: unknown[] }).blocks;

  assert.deepEqual(
    sorted(codesFor(anchorDoc(blocks(under)))),
    ['CDX-E-ID-COLLISION', WITNESS_CODE].sort(),
    'below the bound the collision is reported',
  );
  assert.deepEqual(
    sorted(codesFor(anchorDoc(blocks(over)))),
    [NESTING_CODE, WITNESS_CODE],
    'past the bound the depth is reported in place of the collision',
  );
});

/** The document with its manifest changed by `edit`. */
function withManifest(entries: ZipEntryRecipe[], edit: (manifest: Record<string, unknown>) => void): ZipEntryRecipe[] {
  const manifest = JSON.parse(entries[0].text!) as Record<string, unknown>;
  edit(manifest);
  return [{ ...entries[0], text: JSON.stringify(manifest) }, ...entries.slice(1)];
}
const FABRICATED_ID = `sha256:${'0'.repeat(64)}`;
/** Declares an asset category whose index the archive does not carry, and a fabricated id. */
const withoutIndex = (entries: ZipEntryRecipe[]): ZipEntryRecipe[] =>
  withManifest(entries, (m) => {
    m.id = FABRICATED_ID;
    m.assets = { images: { count: 1, totalSize: 1, index: 'assets/images/index.json', hash: FABRICATED_ID } };
  });

test('an unloadable input to the document ID is reported once, as itself', () => {
  const doc = anchorDoc([para('p1', 'x')]);
  assert.deepEqual(sorted(codesFor(withManifest(doc, (m) => { m.id = FABRICATED_ID; }))), ['CDX-E-DOCUMENT-ID-MISMATCH'], 'control');
  const illustrated = anchorDoc([{ type: 'image', src: 'assets/images/a.png', alt: 'x' }]);
  assert.deepEqual(sorted(codesFor(withoutIndex(illustrated))), ['CDX-E-PART-MISSING-BOUND']);
  assert.deepEqual(sorted(codesFor(withoutIndex(doc))), ['CDX-E-DOCUMENT-ID-MISMATCH', 'CDX-E-PART-MISSING-BOUND'], 'content that refers to no asset');
  const reserved = anchorDoc([{ type: 'paragraph', children: [{ type: 'text', value: 'x', id: 'b0' }] }]);
  assert.deepEqual(sorted(codesFor(withoutIndex(reserved))), ['CDX-E-DOCUMENT-ID-UNCOMPUTABLE', 'CDX-E-PART-MISSING-BOUND']);
  const withoutMetadata = (entries: ZipEntryRecipe[]): ZipEntryRecipe[] => entries.filter((e) => e.name !== 'metadata/dublin-core.json');
  const noMetadata = withoutMetadata(withManifest(doc, (m) => { m.id = FABRICATED_ID; }));
  assert.deepEqual(sorted(codesFor(noMetadata)), ['CDX-E-METADATA-PART-MISSING']);

  const figure = { type: 'image', src: 'assets/images/a.png', alt: 'x' };
  for (const [block, own] of [
    [{ type: 'paragraph', children: [{ type: 'text', value: 'x', id: 'b0' }] }, []],
    [{ type: 'paragraph', children: [{ type: 'text', value: 'x', marks: 'bold' }] }, ['CDX-E-BLOCK-MALFORMED']],
  ] as const) {
    const noId = [...own, 'CDX-E-DOCUMENT-ID-UNCOMPUTABLE'];
    for (const blocks of [[figure, block], [block, figure]]) {
      assert.deepEqual(sorted(codesFor(withoutIndex(anchorDoc(blocks)))), [...noId, 'CDX-E-PART-MISSING-BOUND'].sort(), 'no index');
      assert.deepEqual(sorted(codesFor(anchorDoc(blocks))), [...noId, 'CDX-E-ASSET-REFERENCE-DANGLING'].sort(), 'no such asset');
    }
    assert.deepEqual(sorted(codesFor(withoutMetadata(anchorDoc([block])))), [...noId, 'CDX-E-METADATA-PART-MISSING'].sort(), 'no metadata');
  }
});

test('a part past the depth bound is rejected, also when the document ID is not computed', () => {
  const without = (entries: ZipEntryRecipe[], part: string): ZipEntryRecipe[] => entries.filter((e) => e.name !== part);
  const deep = anchorDoc(nestBlockquotes(200, [para('p1', 'x')]));
  assert.deepEqual(sorted(codesFor(without(deep, 'metadata/dublin-core.json'))), ['CDX-E-METADATA-PART-MISSING', NESTING_CODE].sort());

  const withRights = (depth: number): ZipEntryRecipe[] => {
    let rights: unknown = 'x';
    for (let i = 0; i < depth; i++) rights = [rights];
    const dc = JSON.stringify({ version: '1.1', terms: { title: 'T', creator: 'C', rights } });
    return anchorDoc([para('p1', 'x')]).map((e) => (e.name === 'metadata/dublin-core.json' ? { ...e, text: dc } : e));
  };
  // The part and its `terms` are two containers.
  assert.deepEqual(sorted(codesFor(withRights(MAX_CANONICALIZATION_DEPTH - 2))), []);
  assert.deepEqual(sorted(codesFor(withRights(MAX_CANONICALIZATION_DEPTH - 1))), [NESTING_CODE]);
  const deep300 = (): unknown => {
    let v: unknown = 'x';
    for (let i = 0; i < 300; i++) v = [v];
    return v;
  };
  const withDublinCore = (dc: unknown): ZipEntryRecipe[] =>
    anchorDoc([para('p1', 'x')]).map((e) => (e.name === 'metadata/dublin-core.json' ? { ...e, text: JSON.stringify(dc) } : e));
  for (const [name, dc] of [
    ['a projected term', { version: '1.1', terms: { title: 'T', creator: deep300() } }],
    ['the root', deep300()],
    ['beside a malformed term', { version: '1.1', terms: { title: 'T', creator: 'C', subject: 42, rights: deep300() } }],
  ] as const) {
    assert.deepEqual(sorted(codesFor(withDublinCore(dc))), ['CDX-E-METADATA-PART-UNPARSEABLE', NESTING_CODE].sort(), name);
  }
  assert.deepEqual(sorted(codesFor(without(withRights(MAX_CANONICALIZATION_DEPTH - 1), 'content/document.json'))), ['CDX-E-CONTENT-PART-MISSING', NESTING_CODE].sort());
});

test('a canonicalization failure with a row of its own is reported under that code alone', () => {
  assert.deepEqual(sorted(codesFor(anchorDoc([para('dup', 'a'), para('dup', 'b')]))), ['CDX-E-ID-COLLISION']);
  const image = { type: 'image', src: 'assets/images/gone.png', alt: 'x' };
  assert.deepEqual(sorted(codesFor(anchorDoc([image]))), ['CDX-E-ASSET-REFERENCE-DANGLING']);
  // Through a string: `JSON.stringify` writes a non-finite number as null.
  const text = JSON.stringify({ version: '0.1', blocks: [{ type: 'paragraph', children: [{ type: 'text', value: 'x', marks: [{ type: 'link', href: 'https://a', weight: 'BIG' }] }] }] }).replace('"BIG"', '1e400');
  const hash = 'sha256:' + createHash('sha256').update(Buffer.from(text, 'utf8')).digest('hex');
  const doc = withManifest(anchorDoc([]), (m) => { (m.content as { hash: string }).hash = hash; });
  const nonFinite = doc.map((e) => (e.name === 'content/document.json' ? { ...e, text } : e));
  assert.deepEqual(sorted(codesFor(nonFinite)), ['CDX-E-PART-NUMBER-NON-REPRESENTABLE']);
});

test('an asset category named `__proto__` is an ordinary category', () => {
  const sha = (text: string): string => 'sha256:' + createHash('sha256').update(Buffer.from(text, 'utf8')).digest('hex');
  const index = JSON.stringify({ version: '0.1', assets: [{ id: 'a', type: 'text/plain', path: 'a.png', size: 1, hash: sha('x') }] });
  const hash = sha(index);
  const path = 'assets/__proto__/index.json';
  for (const [id, expected] of [['pending', []], [FABRICATED_ID, ['CDX-E-DOCUMENT-ID-MISMATCH']]] as const) {
    const entries = withManifest(anchorDoc([{ type: 'image', src: 'assets/__proto__/a.png', alt: 'x' }]), (m) => {
      m.id = id;
      // A computed key: a literal `__proto__:` would set the prototype.
      m.assets = { ['__proto__']: { count: 1, totalSize: 1, index: path, hash } };
    });
    assert.deepEqual(sorted(codesFor([...entries, { name: path, text: index }, { name: 'assets/__proto__/a.png', text: 'x' }])), expected, id);
  }
});

test('a document id under an algorithm the runtime lacks is not a defect, and hides none', () => {
  const blake3 = (blocks: unknown[]): ZipEntryRecipe[] =>
    withManifest(anchorDoc(blocks), (m) => { m.id = `blake3:${'0'.repeat(64)}`; });
  assert.deepEqual(sorted(codesFor(blake3([para('p1', 'x')]))), []);
  const reserved = { type: 'paragraph', children: [{ type: 'text', id: 'b0', value: 'x' }] };
  assert.deepEqual(sorted(codesFor(blake3([reserved]))), ['CDX-E-DOCUMENT-ID-UNCOMPUTABLE']);
});

test('a reference that dangles and spells a canonical name draws both codes', () => {
  assert.deepEqual(sorted(codesFor(anchorDoc([linkPara('#b0')]))), ['CDX-E-ANCHOR-DANGLING', 'CDX-E-DOCUMENT-ID-UNCOMPUTABLE']);
  assert.deepEqual(sorted(codesFor(anchorDoc([linkPara('#gone')]))), ['CDX-E-ANCHOR-DANGLING'], 'control');
});

// --- extension config slots: attempted hash bindings --------------------------

const CONFIG_UNBOUND = 'CDX-E-CONFIG-REFERENCE-UNBOUND';
const CONFIG_FILE = '{"version":"0.1","entries":[]}';
const CONFIG_FILE_HASH = 'sha256:' + createHash('sha256').update(CONFIG_FILE).digest('hex');
const WRONG_HASH = `sha256:${'0'.repeat(64)}`;
/** A well-formed hash that this runtime cannot compute. */
const BLAKE3_HASH = `blake3:${'0'.repeat(64)}`;
const CONFIG_PATH = 'semantic/side-file.json';

const LAYOUT_FILES: Record<string, Record<string, unknown>> = {
  paginated: { version: '0.1', type: 'paginated', pages: [] },
  continuous: { version: '0.1', type: 'continuous', sections: [] },
  responsive: { version: '0.1', type: 'responsive', breakpoints: [] },
  precise: { version: '0.1', presentationType: 'precise', pages: [{}] },
};
const sha256Of = (text: string): string => `sha256:${createHash('sha256').update(text).digest('hex')}`;
/** A manifest entry for the layout of this type that `configDoc` stores. */
const layoutEntry = (type: string): { type: string; path: string; hash: string } =>
  ({ type, path: `parts/${type}.json`, hash: sha256Of(JSON.stringify(LAYOUT_FILES[type])) });

/** A clean document whose manifest carries `slots`, with CONFIG_FILE stored at CONFIG_PATH, and a layout of each type. */
function configDoc(slots: Record<string, unknown>): ZipEntryRecipe[] {
  const [manifestEntry, ...rest] = anchorDoc([para('p1', 'x')]);
  const text = JSON.stringify({ ...JSON.parse(manifestEntry.text ?? '{}'), ...slots });
  const layouts = Object.entries(LAYOUT_FILES).map(([type, file]) => ({ name: layoutEntry(type).path, text: JSON.stringify(file) }));
  return [{ name: 'manifest.json', text }, ...rest, { name: CONFIG_PATH, text: CONFIG_FILE }, ...layouts];
}
const configCodes = (slots: Record<string, unknown>): string[] => [...codesFor(configDoc(slots))].sort();

for (const [label, member, also = []] of [
  ['a mistyped hash', { path: CONFIG_PATH, hash: 42 }],
  ['a hash one digit short', { path: CONFIG_PATH, hash: CONFIG_FILE_HASH.slice(0, -1) }],
  ['a mistyped path', { path: 42, hash: CONFIG_FILE_HASH }, ['CDX-E-MANIFEST-REFERENCE-MALFORMED']],
  ['a hash with no path', { hash: CONFIG_FILE_HASH }],
  ['a member beyond path and hash', { path: CONFIG_PATH, hash: CONFIG_FILE_HASH, note: 'y' }],
  ['a null hash', { path: CONFIG_PATH, hash: null }],
] as Array<[string, unknown, string[]?]>) {
  test(`config slot: ${label} is reported as an unbound reference`, () => {
    assert.deepEqual(configCodes({ semantic: { notes: member } }), [CONFIG_UNBOUND]);
    assert.deepEqual(configCodes({ semantic: { glossary: member } }), [CONFIG_UNBOUND, ...also]);
    const sibling = { numbering: { path: CONFIG_PATH, hash: WRONG_HASH } };
    assert.deepEqual(configCodes({ academic: sibling, semantic: { glossary: member } }), ['CDX-E-CONFIG-FILE-HASH-MISMATCH', CONFIG_UNBOUND, ...also]);
  });
}

for (const [label, member] of [
  ['a conformant {path, hash} pair', { path: CONFIG_PATH, hash: CONFIG_FILE_HASH }],
  ['a path-only declaration', { path: CONFIG_PATH }],
  ['advisory configuration naming a file', { path: CONFIG_PATH, style: 'apa', note: 'house style' }],
  // Residual limit: a misspelled key cannot be told from advisory configuration.
  ['a misspelled hash key', { path: CONFIG_PATH, hasg: CONFIG_FILE_HASH }],
] as Array<[string, unknown]>) {
  test(`config slot: ${label} reports nothing`, () => {
    // The mismatched sibling proves the slot was read, so the silence is about `member`.
    const witness = { path: 'metadata/dublin-core.json', hash: WRONG_HASH };
    assert.deepEqual(configCodes({ semantic: { glossary: member } }), []);
    assert.deepEqual(configCodes({ semantic: { glossary: member, witness } }), ['CDX-E-CONFIG-FILE-HASH-MISMATCH']);
  });
}

for (const invalid of ['../x.json', 'a/../../x.json', '/x.json', 'C:/x.json', '..\\x.json', './semantic/x.json', 'semantic/my file.json']) {
  test(`config slot: the invalid path ${invalid} REJECTs without hiding a sibling's mismatch`, () => {
    assert.deepEqual(
      configCodes({ academic: { numbering: { path: CONFIG_PATH, hash: WRONG_HASH } }, semantic: { glossary: { path: invalid, hash: CONFIG_FILE_HASH } } }),
      ['CDX-E-CONFIG-FILE-HASH-MISMATCH', 'CDX-E-MANIFEST-PATH-TRAVERSAL'],
    );
    assert.throws(
      () => collectConfigFileReferences({ semantic: { glossary: { path: invalid, hash: CONFIG_FILE_HASH } } }),
      { code: 'CDX-E-MANIFEST-PATH-TRAVERSAL' },
    );
  });
}

for (const [label, declare] of [
  ['presentation[].path', (p) => ({ presentation: [{ type: 'paginated', path: p, hash: WRONG_HASH }] })],
  ['metadata.dublinCore', (p) => ({ metadata: { dublinCore: p } })],
  ['metadata.jsonld', (p) => ({ metadata: { dublinCore: 'metadata/dublin-core.json', jsonld: p } })],
  ['provenance', (p) => ({ provenance: p })],
  ['phantoms.clusters', (p) => ({ phantoms: { clusters: p } })],
  ['collaboration.comments', (p) => ({ collaboration: { comments: p } })],
  ['collaboration.changes', (p) => ({ collaboration: { changes: p } })],
  ['security.signatures', (p) => ({ security: { signatures: p } })],
  ['security.encryption', (p) => ({ security: { encryption: p } })],
  ['a later presentation[] entry', (p) => ({ presentation: [layoutEntry('paginated'), { type: 'paginated', path: p, hash: WRONG_HASH }] })],
  ['semantic.bibliography.path', (p) => ({ semantic: { bibliography: { path: p } } })],
  ['semantic.glossary.path', (p) => ({ semantic: { glossary: { path: p } } })],
  ['academic.numbering.path', (p) => ({ academic: { numbering: { path: p } } })],
  ['security.accessControl.path', (p) => ({ security: { accessControl: { path: p, hash: WRONG_HASH } } })],
] as Array<[string, (path: string) => Record<string, unknown>]>) {
  test(`unsafe path: ${label} REJECTs, and is not also called missing`, () => {
    for (const unsafe of ['../x.json', 'a/../../x.json', '/x.json', './x.json', 'a//x.json', 'a b.json', '']) {
      assert.deepEqual(configCodes(declare(unsafe)), ['CDX-E-MANIFEST-PATH-TRAVERSAL'], unsafe);
    }
    assert.ok(!configCodes(declare('gone/x.json')).includes('CDX-E-MANIFEST-PATH-TRAVERSAL'));
  });

  test(`duplicate keys: the part ${label} declares is swept whatever its name`, () => {
    const entries = [...configDoc(declare('parts/x.dat')), { name: 'parts/x.dat', text: '{"a":1,"a":2}' }];
    assert.ok(codesFor(entries).has('CDX-E-PART-DUPLICATE-KEYS'));
  });
}

test('a content reference without a usable path or hash REJECTs', () => {
  const good = { path: 'content/document.json', hash: WRONG_HASH };
  for (const hash of [undefined, 5, 'garbage']) assert.ok(configCodes({ content: { ...good, hash } }).includes('CDX-E-MANIFEST-HASH-MALFORMED'));
  for (const content of ['content/document.json', null, { ...good, path: 5, hash: 'garbage' }]) {
    assert.ok(configCodes({ content }).includes('CDX-E-MANIFEST-REFERENCE-MALFORMED'));
  }
  assert.deepEqual(configCodes({ content: { path: '../document.json', hash: 'garbage' } }), ['CDX-E-MANIFEST-PATH-TRAVERSAL']);
});

test('a layout or an access-control reference without a usable path or hash REJECTs', () => {
  const [HASH, REFERENCE] = ['CDX-E-MANIFEST-HASH-MALFORMED', 'CDX-E-MANIFEST-REFERENCE-MALFORMED'];
  const good = layoutEntry('paginated');
  for (const [ref, layout, policy] of [
    [{ ...good, type: 'continuous' }, ['CDX-E-PRESENTATION-TYPE-MISMATCH'], []],
    [{ ...good, type: undefined }, [REFERENCE], []],
    ...[undefined, null, 5, 'garbage', good.hash.toUpperCase(), good.hash.slice(0, -1)].map((hash) => [{ ...good, hash }, [HASH], [HASH]] as const),
    ...[{ ...good, path: undefined }, { ...good, path: 5, hash: 'garbage' }, CONFIG_PATH, []].map((ref) => [ref, [REFERENCE], [REFERENCE]] as const),
  ] as Array<[unknown, string[], string[]]>) {
    assert.deepEqual(configCodes({ presentation: [good, ref] }), layout, JSON.stringify(ref));
    assert.deepEqual(configCodes({ security: { accessControl: ref } }), policy, JSON.stringify(ref));
  }
  assert.deepEqual(configCodes({ presentation: [null] }), [REFERENCE]);
  assert.deepEqual(configCodes({ security: { accessControl: null } }), []);
  assert.deepEqual(configCodes({ presentation: [{ ...good, hash: 'garbage' }], security: { accessControl: {} } }), [HASH, REFERENCE]);
});

test('one path with two different hashes REJECTs across two kinds of reference, and within one', () => {
  const CONFLICT = 'CDX-E-MANIFEST-REFERENCE-HASH-CONFLICT';
  const declaring: Array<[string, (hash: string) => Record<string, unknown>]> = [
    ['presentation', (hash) => ({ presentation: [{ type: 'paginated', path: CONFIG_PATH, hash }] })],
    ['accessControl', (hash) => ({ security: { accessControl: { path: CONFIG_PATH, hash } } })],
    ['assets', (hash) => ({ assets: { images: { index: CONFIG_PATH, hash } } })],
    ['content', (hash) => ({ content: { path: CONFIG_PATH, hash } })],
    ['config slot', (hash) => ({ semantic: { glossary: { path: CONFIG_PATH, hash } } })],
  ];
  for (const [one, first] of declaring) {
    for (const [other, second] of declaring.filter(([name]) => name !== one)) {
      assert.ok(configCodes({ ...first(CONFIG_FILE_HASH), ...second(WRONG_HASH) }).includes(CONFLICT), `${one}, ${other}`);
      assert.ok(!configCodes({ ...first(CONFIG_FILE_HASH), ...second(CONFIG_FILE_HASH) }).includes(CONFLICT), `${one}, ${other}, one hash`);
    }
  }
  const layout = (type: string, hash: string): unknown => ({ type, path: CONFIG_PATH, hash });
  const category = (index: string, hash: string): unknown => ({ index, hash });
  const index = 'assets/images/index.json';
  for (const members of [
    { presentation: [layout('paginated', WRONG_HASH), layout('continuous', CONFIG_FILE_HASH)] },
    { assets: { images: category(index, WRONG_HASH), fonts: category(index, CONFIG_FILE_HASH) } },
  ]) {
    assert.ok(configCodes(members).includes(CONFLICT), JSON.stringify(members));
  }
});

test('a second default and a null member are judged by their exact type', () => {
  const layouts = (...defaults: unknown[]): string[] => configCodes({
    presentation: defaults.map((value, i) => ({ ...layoutEntry(['paginated', 'continuous', 'precise'][i]), default: value })),
  });
  assert.deepEqual(layouts(true, 1, 'true'), []);
  assert.deepEqual(layouts(true, false, true), ['CDX-E-MANIFEST-PRESENTATION-DEFAULT-AMBIGUOUS']);
  const policy = (signaturePolicy: unknown, support: ReaderSupport): string[] => [...codesFor(configDoc({ signaturePolicy }), support)];
  assert.deepEqual(policy(undefined, SIGNED_SUPPORT), []);
  for (const unusable of [null, false, 'alice', []]) {
    assert.deepEqual(policy(unusable, SIGNED_SUPPORT), ['CDX-E-MANIFEST-REQUIRED-SIGNER-SET-INVALID'], JSON.stringify(unusable));
    assert.deepEqual(policy(unusable, SUPPORT), [], `${JSON.stringify(unusable)}, without the security extension`);
  }
  assert.deepEqual(configCodes({ extensions: null }), ['CDX-E-MANIFEST-EXTENSION-MALFORMED']);
  assert.deepEqual(configCodes({ presentation: null }), ['CDX-E-MANIFEST-REFERENCE-MALFORMED']);
});

test('a declaration is judged by itself, wherever it is in its array', () => {
  const [EXTENSION, TWICE] = ['CDX-E-MANIFEST-EXTENSION-MALFORMED', 'CDX-E-MANIFEST-EXTENSION-DUPLICATE'];
  const semantic = { id: 'cdx.semantic', version: '0.1', required: false };
  for (const unusable of [null, 'cdx.semantic', [], { ...semantic, id: 5 }, { ...semantic, id: undefined }]) {
    assert.deepEqual(configCodes({ extensions: [semantic, unusable] }), [EXTENSION], JSON.stringify(unusable));
  }
  assert.deepEqual(configCodes({ extensions: [semantic, { ...semantic, id: 'cdx.legal' }, semantic] }), [TWICE]);
  const layout = layoutEntry('paginated');
  const other = layoutEntry('continuous');
  assert.deepEqual(configCodes({ presentation: [layout, other, layout] }), ['CDX-E-MANIFEST-PRESENTATION-DUPLICATE']);
  for (const [unusable, code] of [[{ ...layout, hash: 'garbage' }, 'CDX-E-MANIFEST-HASH-MALFORMED'], [{ ...layout, path: 5 }, 'CDX-E-MANIFEST-REFERENCE-MALFORMED']] as const) {
    assert.deepEqual(configCodes({ presentation: [unusable, unusable] }), [code], code);
  }
  assert.deepEqual(configCodes({ presentation: [{ ...layout, type: 'brochure', default: true }, { ...other, default: true }] }),
    ['CDX-E-MANIFEST-PRESENTATION-DEFAULT-AMBIGUOUS', 'CDX-E-MANIFEST-PRESENTATION-TYPE-UNKNOWN']);
});

test('a required signer is checked against the form of its own kind', () => {
  const policy = (signer: unknown): string[] => [...codesFor(configDoc({ signaturePolicy: { requiredSigners: [signer] } }), SIGNED_SUPPORT)];
  for (const kind of ['jkt', 'x5tS256']) {
    assert.deepEqual(policy({ [kind]: 'AAAA' }), ['CDX-E-REQUIRED-SIGNER-PENDING'], kind);
    for (const value of ['', 'AAA', 'AAAA=', 'did:key:zA', 5, null]) assert.deepEqual(policy({ [kind]: value }), ['CDX-E-MANIFEST-REQUIRED-SIGNER-ID-MALFORMED'], `${kind} ${String(value)}`);
  }
  assert.deepEqual(policy({ did: 'AAAA' }), ['CDX-E-MANIFEST-REQUIRED-SIGNER-ID-MALFORMED']);
});

test('the access-control file is checked against the manifest', () => {
  const [MISMATCH, MISSING] = ['CDX-E-ACCESS-CONTROL-HASH-MISMATCH', 'CDX-E-PART-MISSING-BOUND'];
  const policy = (path: string, hash: unknown): string[] => configCodes({ security: { accessControl: { path, hash } } });
  assert.deepEqual(policy(CONFIG_PATH, CONFIG_FILE_HASH), []);
  assert.deepEqual(policy(CONFIG_PATH, WRONG_HASH), [MISMATCH]);
  assert.deepEqual(policy(CONFIG_PATH, `sha512:${createHash('sha512').update(CONFIG_FILE).digest('hex')}`), []);
  assert.deepEqual(policy(CONFIG_PATH, BLAKE3_HASH), []);
  assert.deepEqual(policy('gone/x.json', WRONG_HASH), [MISSING]);
  const withFile = (text: string): string[] =>
    sorted(codesFor([...configDoc({ security: { accessControl: { path: 'x.dat', hash: WRONG_HASH } } }), { name: 'x.dat', text }]));
  assert.deepEqual(withFile('{'), [MISSING]);
  assert.deepEqual(withFile('{"a":1,"a":2}'), ['CDX-E-PART-DUPLICATE-KEYS']);
});

test('the encryption metadata file is looked for and parsed, whether or not the reader supports encryption', () => {
  const codes = (support: ReaderSupport, ...file: ZipEntryRecipe[]): string[] =>
    sorted(codesFor([...configDoc({ security: { encryption: 'x.dat' } }), ...file], support));
  for (const extensions of [new Map<string, number>(), new Map([['cdx.security', 0]])]) {
    const support = { ...SUPPORT, extensions };
    assert.deepEqual(codes(support), ['CDX-E-PART-MISSING-UNBOUND']);
    assert.deepEqual(codes(support, { name: 'x.dat', text: '{' }), ['CDX-E-EXTENSION-DATA-PART-UNPARSEABLE']);
    assert.deepEqual(codes(support, { name: 'x.dat', text: '{}' }), []);
  }
});

test('a lineage with an ID that is not a content hash is malformed', () => {
  const id = WRONG_HASH;
  for (const lineage of [null, {}, { parent: null }, { parent: id, ancestors: [id], mergedFrom: [id], version: 2 }, { parent: BLAKE3_HASH, ancestors: [] }]) {
    assert.deepEqual(configCodes({ lineage }), [], JSON.stringify(lineage));
  }
  for (const lineage of ['x', [], { parent: 'pending' }, { parent: '' }, { parent: 5 }, { parent: id.slice(0, -1) }, { ancestors: id }, { ancestors: null },
    { ancestors: [id, 'garbage'] }, { parent: id, mergedFrom: [null] }, { mergedFrom: { 0: id } }]) {
    assert.deepEqual(configCodes({ lineage }), ['CDX-E-MANIFEST-LINEAGE-MALFORMED'], JSON.stringify(lineage));
  }
});

test('unsafe path: the rest of the document is still checked', () => {
  const presentation = [{ type: 'paginated', path: '../x.json', hash: WRONG_HASH }, { type: 'paginated', path: 'gone/x.json', hash: WRONG_HASH }];
  assert.deepEqual(configCodes({ presentation }), ['CDX-E-MANIFEST-PATH-TRAVERSAL', 'CDX-E-PART-MISSING-BOUND']);
  const files = [{ path: '../x.json', hash: WRONG_HASH }, { path: CONFIG_PATH, hash: WRONG_HASH }];
  assert.deepEqual(configCodes({ legal: { files } }), ['CDX-E-CONFIG-FILE-HASH-MISMATCH', 'CDX-E-MANIFEST-PATH-TRAVERSAL']);
});

test('unsafe path: an unsafe Dublin Core path leaves the document ID unjudged', () => {
  assert.ok(configCodes({ id: WRONG_HASH }).includes('CDX-E-DOCUMENT-ID-MISMATCH'));
  assert.deepEqual(configCodes({ id: WRONG_HASH, metadata: { dublinCore: '../dc.json' } }), ['CDX-E-MANIFEST-PATH-TRAVERSAL']);
});

test('an undeclared layout that a reader could miss is flagged', () => {
  const codes = (name: string, file: Buffer): string[] => sorted(codesFor([
    ...anchorDoc([para('p1', 'x')]), { name, base64: file.toString('base64') },
  ]));
  const UNDECLARED = ['CDX-E-PRESENTATION-UNDECLARED'];
  const layout = '{"presentationType":"precise","targetFormat":"\xff"}';
  assert.deepEqual(codes('presentation/layouts/x.json', Buffer.from(layout, 'latin1')), UNDECLARED);
  assert.deepEqual(codes('presentation/x.json', Buffer.from('{')), UNDECLARED);
  for (const presentationType of [null, 'other']) {
    assert.deepEqual(codes('presentation/x.json', Buffer.from(JSON.stringify({ presentationType, type: 'paginated' }))), UNDECLARED);
  }
  assert.deepEqual(codes('presentation/x.bin', Buffer.from('{')), []);
  assert.deepEqual(codes('presentation/x.bin', Buffer.from('{"type":"paginated","a":1,"a":2}')), UNDECLARED);
  assert.deepEqual(codes('presentation/x.json', Buffer.from('{"a":1,"a":2}')), ['CDX-E-PART-DUPLICATE-KEYS']);
});

test('an unparseable file under presentation/ that the manifest names elsewhere is not an undeclared layout', () => {
  const doc = withManifest(anchorDoc([para('p1', 'x')]), (m) => { m.collaboration = { comments: 'presentation/c.json' }; });
  assert.deepEqual(sorted(codesFor([...doc, { name: 'presentation/c.json', text: '{' }])), ['CDX-E-EXTENSION-DATA-PART-UNPARSEABLE']);
});

/** What a draft gives whose category `images` has these entries in its index, and one file, `a.svg`. */
const indexCodes = (assets: unknown[], blocks: unknown[] = []): string[] => sorted(codesFor([
  { name: 'manifest.json', text: manifest({ assets: imagesCategory }) },
  ...body(JSON.stringify({ version: '0.1', blocks })),
  { name: 'assets/images/index.json', text: JSON.stringify({ version: '0.1', assets }) },
  { name: 'assets/images/a.svg', text: FIG1 },
])).filter((code) => code !== 'CDX-E-FILE-HASH-MISMATCH' && code !== 'CDX-E-ASSET-INDEX-HASH-MISMATCH');

test('unsafe path: an asset index', () => {
  const file = { size: FIG1.length, hash: FIG1_HASH };
  const codes = (entry: Record<string, unknown>): string[] => indexCodes([{ type: 'image/svg+xml', ...file, ...entry }]);
  const UNSAFE = 'CDX-E-ASSET-PATH-TRAVERSAL';
  for (const path of ['', '/', '.', '..', '/a.svg', 'a.svg/', 'b//a.svg', './a.svg', 'b/../a.svg', '../images/a.svg', '../../../a.svg', '..\\a.svg', 'b\\a.svg']) {
    assert.deepEqual(codes({ path }), [UNSAFE], path);
    assert.deepEqual(codes({ path: 'a.svg', variants: [{ path, ...file }] }), [UNSAFE], `variant ${path}`);
  }
  for (const path of ['b.svg', '...', '..a', 'a..', 'b/.a', 'a b.svg', 'caf\u00e9.svg', 'a:b.svg', '%2e%2e/a.svg']) {
    assert.deepEqual(codes({ path }), ['CDX-E-PART-MISSING-BOUND'], path);
    assert.deepEqual(codes({ path: 'a.svg', variants: [{ path, ...file }] }), ['CDX-E-ASSET-VARIANT-MISSING'], `variant ${path}`);
  }
  assert.deepEqual(codes({ path: '../b.svg', variants: [{ path: 'b.svg', ...file }] }), [UNSAFE, 'CDX-E-ASSET-VARIANT-MISSING']);
  const safe = { id: 'a', path: 'a.svg', ...file };
  for (const second of [{ path: '../b.svg', ...file }, { path: '../b.svg', ...file, aliasOf: 'a' }]) {
    assert.deepEqual(indexCodes([safe, second]), [UNSAFE]);
  }
});

test('an index entry without a string `path` or a well-formed `hash` makes the index unusable', () => {
  const UNUSABLE = 'CDX-E-ASSET-INDEX-UNUSABLE';
  const size = FIG1.length;
  const good = { path: 'a.svg', size, hash: FIG1_HASH };
  const bad = [
    null, 'a.svg', [], { size },
    ...[undefined, null, 5, ['a.svg'], { toString: 1 }].map((path) => ({ ...good, path })),
    ...[undefined, null, 5, '', 'garbage', 'sha256:abc', `md5:${'a'.repeat(32)}`].map((hash) => ({ ...good, hash })),
  ];
  for (const entry of bad) {
    assert.deepEqual(indexCodes([good, entry]), [UNUSABLE], JSON.stringify(entry));
    assert.deepEqual(indexCodes([good, { ...good, variants: [good, entry] }]), [UNUSABLE], `variant ${JSON.stringify(entry)}`);
  }
  for (const variants of [undefined, [], [good]]) assert.deepEqual(indexCodes([{ ...good, variants }]), []);
  for (const variants of [null, {}, good, 'a.svg', 0, false]) {
    assert.deepEqual(indexCodes([good, { ...good, variants }], [{ type: 'image', src: 'assets/images/a.svg', alt: 'A' }]), [UNUSABLE], `variants ${JSON.stringify(variants)}`);
  }
  assert.deepEqual(indexCodes([{ path: '../b.svg', size }]), [UNUSABLE, 'CDX-E-ASSET-PATH-TRAVERSAL'], 'an unsafe path is still reported');
  assert.deepEqual(indexCodes([good, { ...good, hash: FABRICATED_ID }, { size }], [{ type: 'image', src: 'assets/images/a.svg', alt: 'A' }]), [UNUSABLE], 'entries that conflict');
  assert.deepEqual(indexCodes([{ ...good, hash: FABRICATED_ID }, { size }]), ['CDX-E-ASSET-HASH-MISMATCH', UNUSABLE], 'the other files are still checked');
});

test('a reference to an asset is compared after normalization', () => {
  for (const src of ['assets/images/./a.svg', 'assets/images/x/../a.svg']) {
    assert.deepEqual(indexCodes([{ path: 'a.svg', size: FIG1.length, hash: FIG1_HASH }], [{ type: 'image', src, alt: 'A' }]), [], src);
  }
});

test('the required manifest fields `id`, `created` and `modified`', () => {
  const [MISSING, ID, TIME] = ['CDX-E-MANIFEST-FIELD-MISSING', 'CDX-E-MANIFEST-ID-MALFORMED', 'CDX-E-MANIFEST-TIMESTAMP-MALFORMED'];
  const unsigned = ['CDX-E-DOCUMENT-ID-MISMATCH', 'CDX-E-SIGNATURE-NONE-VALID', 'CDX-E-SIGNATURE-POLICY-ABSENT'];
  for (const state of ['draft', 'review', 'frozen', 'published']) {
    const codes = (field: string, value: unknown): string[] => {
      const doc = withManifest(anchorDoc([para('p1', 'x')]), (m) => { m.state = state; m[field] = value; });
      return sorted(codesFor(doc)).filter((code) => !unsigned.includes(code));
    };
    for (const field of ['id', 'created', 'modified']) assert.deepEqual(codes(field, undefined), [MISSING], `${field}, ${state}`);
    const digest = 'a'.repeat(64);
    for (const id of [null, 1, '', 'Pending', 'pending ', digest, `md5:${'a'.repeat(32)}`, `sha256:${digest}a`, `SHA256:${digest}`, `sha256:${digest.toUpperCase()}`, `sha256:${digest}\n`]) {
      assert.deepEqual(codes('id', id), [ID], JSON.stringify(id));
    }
    for (const field of ['created', 'modified']) {
      for (const value of [null, 0, false, [], {}]) assert.deepEqual(codes(field, value), [TIME], JSON.stringify(value));
      for (const value of ['', 'yesterday', '2025-13-45']) assert.deepEqual(codes(field, value), [], value);
    }
  }
});

test('unsafe path: metadata.custom and the declared path of an asset index are outside the rule', () => {
  const metadata = { dublinCore: 'metadata/dublin-core.json', custom: { notes: '../x.json' } };
  assert.deepEqual(configCodes({ metadata }), ['CDX-E-PART-MISSING-UNBOUND']);
  const images = { count: 0, totalSize: 0, index: 'assets/./images/index.json', hash: WRONG_HASH };
  assert.deepEqual(configCodes({ assets: { images } }), ['CDX-E-ASSET-INDEX-PATH-DIVERGENT', 'CDX-E-PART-MISSING-BOUND']);
});

test('the declared path of an asset index is compared character for character', () => {
  const index = '{"version":"0.1","assets":[]}';
  const codes = (path: string): string[] => sorted(codesFor([
    ...configDoc({ assets: { images: { count: 0, totalSize: 0, index: path, hash: sha256Of(index) } } }), { name: 'assets/images/index.json', text: index },
  ]));
  assert.deepEqual(codes('assets/images/index.json'), []);
  for (const path of ['./assets/images/index.json', 'assets/./images/index.json', 'assets//images/index.json', 'assets/fonts/../images/index.json',
    '/assets/images/index.json', 'assets/images/index.json/', 'assets/Images/index.json', 'assets\\images\\index.json', '']) {
    assert.deepEqual(codes(path), ['CDX-E-ASSET-INDEX-PATH-DIVERGENT'], path);
  }
});

test('a manifest member that must be an object or a path, and is not, REJECTs', () => {
  const malformed = ['CDX-E-MANIFEST-REFERENCE-MALFORMED'];
  const everywhere = (slots: Record<string, unknown>): string[] => {
    const codes = configCodes(slots);
    assert.deepEqual(sorted(codesFor(configDoc(slots), SIGNED_SUPPORT)), codes, `${JSON.stringify(slots)}, with the security extension`);
    return codes;
  };
  const usual = { dublinCore: 'metadata/dublin-core.json' };
  for (const [at, slots] of [
    ...['assets', 'security', 'phantoms', 'academic', 'semantic', 'legal', 'collaboration'].map((name) => [name, (value: unknown) => ({ [name]: value })] as const),
    ['metadata.custom', (custom: unknown) => ({ metadata: { ...usual, custom } })] as const,
    ['semantic.bibliography', (bibliography: unknown) => ({ semantic: { bibliography } })] as const,
    ['semantic.glossary', (glossary: unknown) => ({ semantic: { glossary } })] as const,
    ['academic.numbering', (numbering: unknown) => ({ academic: { numbering } })] as const,
  ]) {
    assert.deepEqual(everywhere(slots({})), at === 'phantoms' ? ['CDX-E-MANIFEST-FIELD-MISSING'] : [], at);
    for (const value of [null, [], 'x.json', 0, false]) {
      assert.deepEqual(everywhere(slots(value)), at === 'security' && value === null ? [] : malformed, `${at} ${JSON.stringify(value)}`);
    }
  }
  for (const [at, slots] of [
    ['metadata.custom', (path) => ({ metadata: { ...usual, custom: { first: CONFIG_PATH, notes: path } } })],
    ['metadata.jsonld', (path) => ({ metadata: { ...usual, jsonld: path } })],
    ['provenance', (path) => ({ provenance: path })],
    ['phantoms.clusters', (path) => ({ phantoms: { clusters: path } })],
    ['collaboration.comments', (path) => ({ collaboration: { comments: path } })],
    ['collaboration.changes', (path) => ({ collaboration: { changes: path } })],
    ['security.signatures', (path) => ({ security: { signatures: path } })],
    ['security.encryption', (path) => ({ security: { encryption: path } })],
    ['semantic.bibliography.path', (path) => ({ semantic: { bibliography: { path } } })],
    ['semantic.glossary.path', (path) => ({ semantic: { glossary: { path } } })],
    ['academic.numbering.path', (path) => ({ academic: { numbering: { path } } })],
  ] as Array<[string, (path: unknown) => Record<string, unknown>]>) {
    assert.deepEqual(configCodes(slots(CONFIG_PATH)), [], at);
    for (const value of [null, 0, [CONFIG_PATH], { path: CONFIG_PATH }]) {
      const absent = value === null && at.startsWith('security.');
      assert.deepEqual(everywhere(slots(value)), absent ? [] : malformed, `${at} ${JSON.stringify(value)}`);
    }
  }
});

test('the `config` of an extension is an object, whether the extension is required or not', () => {
  const codes = (required: boolean, config: unknown): string[] => configCodes({ extensions: [{ id: 'cdx.semantic', version: '0.1', required, config }] });
  for (const required of [true, false]) {
    for (const config of [undefined, {}]) assert.deepEqual(codes(required, config), [], String(required));
    for (const config of [null, [], 'x', 0, false]) assert.deepEqual(codes(required, config), ['CDX-E-MANIFEST-EXTENSION-MALFORMED'], `${required} ${JSON.stringify(config)}`);
  }
});

test('a layout file is of the type that the manifest gives it, and has the structure of that type', () => {
  const MISMATCH = 'CDX-E-PRESENTATION-TYPE-MISMATCH';
  const codes = (type: string, text: string, hash = sha256Of(text)): string[] =>
    sorted(codesFor([...configDoc({ presentation: [{ type, path: 'parts/layout.dat', hash }] }), { name: 'parts/layout.dat', text }]));
  const arrays = { pages: [], sections: [], breakpoints: [] };
  for (const [type, file] of Object.entries(LAYOUT_FILES)) {
    for (const [other, otherFile] of Object.entries(LAYOUT_FILES)) {
      assert.deepEqual(codes(type, JSON.stringify(otherFile)), type === other ? [] : [MISMATCH], `${other} declared as ${type}`);
    }
    for (const member of Object.keys(file).filter((name) => name !== 'version')) {
      for (const value of [undefined, null, {}, 'x', 0]) {
        assert.deepEqual(codes(type, JSON.stringify({ ...file, [member]: value })), [MISMATCH], `${type} with ${member} ${JSON.stringify(value)}`);
      }
    }
    assert.deepEqual(codes(type, JSON.stringify({ ...arrays, ...file })), type === 'precise' ? [] : [MISMATCH], `${type} with each array`);
  }
  assert.deepEqual(codes('precise', JSON.stringify({ ...LAYOUT_FILES.precise, pages: [] })), [MISMATCH]);
  for (const text of ['[]', 'null', '"paginated"', '0']) assert.deepEqual(codes('paginated', text), [MISMATCH], text);
  assert.deepEqual(codes('paginated', '{}', WRONG_HASH), ['CDX-E-PRESENTATION-HASH-MISMATCH', MISMATCH]);
  assert.deepEqual(codes('brochure', '{}'), ['CDX-E-MANIFEST-PRESENTATION-TYPE-UNKNOWN']);
  assert.deepEqual(codes('paginated', '{"type":"x","type":"x"}'), ['CDX-E-PART-DUPLICATE-KEYS']);
  assert.ok(!codes('paginated', '{').includes(MISMATCH), 'a file that is not JSON has its own row');
  assert.deepEqual(configCodes({ presentation: [{ ...layoutEntry('paginated'), path: 'parts/gone.json' }] }), ['CDX-E-PART-MISSING-BOUND']);
});

test('a precise layout is stale in a frozen or published document unless its `contentHash` is the `id` in the manifest', () => {
  const STALE = 'CDX-E-PRESENTATION-STALE';
  const id = sha256Of('this document');
  const reported = (state: string, type: string, file: Record<string, unknown>): boolean => {
    const text = JSON.stringify(file);
    const presentation = [{ type, path: 'parts/layout.dat', hash: sha256Of(text), contentHash: id }];
    return codesFor([...configDoc({ id, state, presentation }), { name: 'parts/layout.dat', text }]).has(STALE);
  };
  const pending = JSON.stringify({ ...LAYOUT_FILES.precise, contentHash: 'pending' });
  const presentation = [{ type: 'precise', path: 'parts/layout.dat', hash: sha256Of(pending) }];
  assert.ok(codesFor([...configDoc({ id: 'pending', state: 'frozen', presentation }), { name: 'parts/layout.dat', text: pending }]).has(STALE), '`pending` is not a hash');
  for (const [state, locked] of [['draft', false], ['review', false], ['frozen', true], ['published', true]] as Array<[string, boolean]>) {
    for (const contentHash of [undefined, null, 5, [id], '', 'pending', id.slice(0, -1), id.toUpperCase(), id.replace('sha256', 'sha3-256'), WRONG_HASH]) {
      assert.equal(reported(state, 'precise', { ...LAYOUT_FILES.precise, contentHash }), locked, `${state} ${JSON.stringify(contentHash)}`);
    }
    assert.equal(reported(state, 'precise', { ...LAYOUT_FILES.precise, contentHash: id }), false, state);
    assert.equal(reported(state, 'precise', { ...LAYOUT_FILES.precise, pages: [] }), false, 'a file without a page has its own code');
    assert.equal(reported(state, 'paginated', { ...LAYOUT_FILES.paginated, contentHash: WRONG_HASH }), false, 'a paginated layout has no such rule');
  }
});

test('the signatures file is checked as the encryption file when the manifest names it as both', () => {
  const codes = (security: Record<string, string>, support: ReaderSupport): string[] =>
    sorted(codesFor([...configDoc({ security }), { name: 'parts/x.dat', text: '{' }], support));
  const unparseable = ['CDX-E-EXTENSION-DATA-PART-UNPARSEABLE'];
  const both = { signatures: 'parts/x.dat', encryption: 'parts/x.dat' };
  for (const support of [SUPPORT, SIGNED_SUPPORT]) assert.deepEqual(codes(both, support), unparseable);
  assert.deepEqual(codes({ signatures: 'parts/x.dat' }, SUPPORT), []);
  assert.deepEqual(codes({ signatures: 'parts/x.dat' }, SIGNED_SUPPORT), unparseable);
});

for (const [label, slots] of [
  ['a bound config side file', { legal: { files: [{ path: 'parts/x.dat', hash: WRONG_HASH }] } }],
  ['a nested config side file', { semantic: { files: { extra: { path: 'parts/x.dat', hash: WRONG_HASH } } } }],
] as Array<[string, Record<string, unknown>]>) {
  test(`duplicate keys: ${label} is swept whatever its name`, () => {
    const entries = [...configDoc(slots), { name: 'parts/x.dat', text: '{"a":1,"a":2}' }];
    assert.ok(codesFor(entries).has('CDX-E-PART-DUPLICATE-KEYS'));
  });
}

test('config slot: a defect names the slot member that holds it', () => {
  const { defects } = scanConfigFileReferences({ legal: { files: [{ inner: { hash: 'x' } }] }, semantic: { glossary: { path: '../x', hash: CONFIG_FILE_HASH } } });
  assert.deepEqual(defects, [
    { at: 'semantic.glossary', kind: 'invalid-path', path: '../x' },
    { at: 'legal.files', kind: 'unbound' },
  ]);
});

test('config slot: a deeply nested slot is read to the bottom', () => {
  const depth = 20000;
  const nest = (leaf: string): string => '['.repeat(depth) + leaf + ']'.repeat(depth);
  const deep = (leaf: unknown): string[] => {
    const [manifestEntry, ...rest] = configDoc({ semantic: { files: '@' } });
    const text = (manifestEntry.text ?? '').replace('"@"', nest(JSON.stringify(leaf)));
    return [...codesFor([{ name: 'manifest.json', text }, ...rest])];
  };
  assert.deepEqual(deep({ path: CONFIG_PATH, hash: CONFIG_FILE_HASH }), []);
  assert.deepEqual(deep({ path: CONFIG_PATH, hash: WRONG_HASH }), ['CDX-E-CONFIG-FILE-HASH-MISMATCH']);
});

test('config slot: conflicting hashes are not a mismatch while one of them matches', () => {
  const pair = [{ path: CONFIG_PATH, hash: WRONG_HASH }, { path: CONFIG_PATH, hash: CONFIG_FILE_HASH }];
  assert.deepEqual(configCodes({ semantic: { files: pair } }), ['CDX-E-MANIFEST-REFERENCE-HASH-CONFLICT']);
});

test('config slot: conflicting hashes are also a mismatch when none of them matches', () => {
  const pair = [{ path: CONFIG_PATH, hash: WRONG_HASH }, { path: CONFIG_PATH, hash: WRONG_HASH.replace(/0$/, '1') }];
  assert.deepEqual(configCodes({ semantic: { files: pair } }), ['CDX-E-CONFIG-FILE-HASH-MISMATCH', 'CDX-E-MANIFEST-REFERENCE-HASH-CONFLICT']);
  const uncomputable = [pair[0], { path: CONFIG_PATH, hash: WRONG_HASH.replace('sha256', 'blake3') }];
  assert.deepEqual(configCodes({ semantic: { files: uncomputable } }), ['CDX-E-MANIFEST-REFERENCE-HASH-CONFLICT']);
});

test('config slot: a conflict over an absent file still reports the absence', () => {
  const pair = [{ path: 'semantic/gone.json', hash: WRONG_HASH }, { path: 'semantic/gone.json', hash: CONFIG_FILE_HASH }];
  assert.deepEqual(configCodes({ semantic: { files: pair } }), ['CDX-E-CONFIG-PART-MISSING', 'CDX-E-MANIFEST-REFERENCE-HASH-CONFLICT']);
});

test('config slot: a reference nested in an unbound member is still bound and checked', () => {
  const nested = { path: CONFIG_PATH, hash: WRONG_HASH };
  const slots = { semantic: { glossary: { hash: 42, nested } } };
  assert.deepEqual(collectConfigFileReferences(slots), [nested]);
  assert.deepEqual(configCodes(slots), ['CDX-E-CONFIG-FILE-HASH-MISMATCH', CONFIG_UNBOUND]);
});

test('config slot: a member named `hash` that holds a reference is not unbound', () => {
  assert.deepEqual(configCodes({ semantic: { hash: { path: CONFIG_PATH, hash: CONFIG_FILE_HASH } } }), []);
});

test('config slot: a conflict does not hide a sibling reference to an absent file', () => {
  const pair = [{ path: CONFIG_PATH, hash: WRONG_HASH }, { path: CONFIG_PATH, hash: CONFIG_FILE_HASH }];
  assert.deepEqual(
    configCodes({ semantic: { files: pair, glossary: { path: 'semantic/gone.json', hash: CONFIG_FILE_HASH } } }),
    ['CDX-E-CONFIG-PART-MISSING', 'CDX-E-MANIFEST-REFERENCE-HASH-CONFLICT'],
  );
});

test('config slot: an unbound reference changes nothing the projection binds', () => {
  const good = { path: CONFIG_PATH, hash: CONFIG_FILE_HASH };
  assert.deepEqual(collectConfigFileReferences({ semantic: { bibliography: good, glossary: { ...good, note: 'y' } } }), [good]);
});

test('config slot: the projection refuses one path with two hashes, in one slot or in two', () => {
  const [one, other] = [WRONG_HASH, CONFIG_FILE_HASH].map((hash) => ({ path: CONFIG_PATH, hash }));
  for (const slots of [{ legal: [one, other] }, { legal: [one, one, other] }, { academic: { one }, collaboration: [{ other }] }]) {
    assert.throws(() => collectConfigFileReferences(slots), { code: 'CDX-E-MANIFEST-REFERENCE-HASH-CONFLICT' });
  }
});

// Literal, not CONFIG_SLOTS: a change to what a signature covers must be made here too.
for (const slot of ['academic', 'semantic', 'legal', 'collaboration']) {
  test(`config slot: the projection binds references declared in \`${slot}\``, () => {
    const ref = { path: CONFIG_PATH, hash: CONFIG_FILE_HASH };
    assert.deepEqual(collectConfigFileReferences({ [slot]: { file: ref } }), [ref]);
  });
}

// --- the version of an extension data file ---

const DATA_FILES: Array<[string, string, Record<string, unknown>]> = [
  ['cdx.semantic', 'x/bibliography.json', { semantic: { bibliography: { path: 'x/bibliography.json' } } }],
  ['cdx.semantic', 'x/glossary.json', { semantic: { glossary: { path: 'x/glossary.json' } } }],
  ['cdx.academic', 'x/numbering.json', { academic: { numbering: { path: 'x/numbering.json' } } }],
  ['cdx.security', 'x/signatures.json', { security: { signatures: 'x/signatures.json' } }],
  ['cdx.security', 'x/encryption.json', { security: { encryption: 'x/encryption.json' } }],
  ['cdx.security', 'x/access.json', { security: { accessControl: { path: 'x/access.json', hash: BLAKE3_HASH } } }],
  ['cdx.collaboration', 'x/comments.json', { collaboration: { comments: 'x/comments.json' } }],
  ['cdx.collaboration', 'x/changes.json', { collaboration: { changes: 'x/changes.json' } }],
  ['cdx.phantoms', 'x/clusters.json', { phantoms: { clusters: 'x/clusters.json' } }],
  ['cdx.collaboration', 'collaboration/comments.json', {}],
  ['cdx.collaboration', 'collaboration/changes.json', {}],
  ['cdx.phantoms', 'phantoms/clusters.json', {}],
  ['cdx.forms', 'forms/data.json', {}],
  ['cdx.collaboration', 'collaboration/older/comments.json', {}],
  ['cdx.forms', 'forms/older/answers.json', {}],
];
const VERSION_MISMATCH = 'CDX-E-EXTENSION-DATA-VERSION-MISMATCH';
const ALL_SUPPORTED: ReaderSupport = {
  ...SUPPORT, extensions: new Map([...EXTENSIONS, 'cdx.security', 'cdx.collaboration', 'cdx.phantoms'].map((e) => [e, 0])),
};
/** The codes for a document that declares `declared` versions of an extension and has a data file of it. */
const dataFileCodes = (extension: string, path: string, slots: Record<string, unknown>, declared: unknown[], file: unknown, support = ALL_SUPPORTED): string[] => {
  const doc = withManifest(anchorDoc([para('p1', 'x')]), (m) => {
    Object.assign(m, slots, { extensions: declared.map((version) => ({ id: extension, version, required: true })) });
  });
  return sorted(codesFor([...doc, { name: path, text: JSON.stringify(file) }], support));
};

for (const [extension, path, slots] of DATA_FILES) {
  test(`the version of ${path} (${extension}) is compared with the manifest's`, () => {
    const codes = (declared: unknown[], version: unknown): string[] => dataFileCodes(extension, path, slots, declared, { version });
    for (const version of ['0.2', '0.0', '1.0', '10.0', '1']) assert.deepEqual(codes(['0.1'], version), [VERSION_MISMATCH], version);
    for (const version of ['0.1', undefined, 1, null]) assert.deepEqual(codes(['0.1'], version), [], String(version));
    for (const version of ['0.1', '0.2']) {
      assert.deepEqual(codes(['0.1', '0.2'], version), ['CDX-E-MANIFEST-EXTENSION-DUPLICATE'], `one of two declarations, ${version}`);
    }
  });

  test(`the version of ${path} (${extension}) without a usable declaration`, () => {
    const codes = (declared: unknown[], version: string): string[] => dataFileCodes(extension, path, slots, declared, { version });
    for (const [declared, malformed] of [[[], []], [[1], ['CDX-E-MANIFEST-EXTENSION-MALFORMED']]] as const) {
      assert.deepEqual(codes([...declared], '0.2'), malformed);
      assert.deepEqual(codes([...declared], '1.0'), [VERSION_MISMATCH, ...malformed].sort());
    }
  });

  test(`the version of ${path} is not reported where ${extension} is unsupported`, () => {
    const required = ['CDX-E-EXTENSION-REQUIRED-UNSUPPORTED'];
    for (const version of ['0.1', '1.0']) assert.deepEqual(dataFileCodes(extension, path, slots, ['1.0'], { version }), required, version);
    const extensions = new Map([...ALL_SUPPORTED.extensions].filter(([e]) => e !== extension));
    assert.deepEqual(dataFileCodes(extension, path, slots, ['0.1'], { version: '1.0' }, { ...ALL_SUPPORTED, extensions }), required);
  });
}

test('a data file is read up to the major version the reader supports', () => {
  const extensions = new Map([['cdx.forms', 1]]);
  const codes = (version: string): string[] => dataFileCodes('cdx.forms', 'forms/data.json', {}, [], { version }, { ...SUPPORT, extensions });
  assert.deepEqual(codes('1.0'), []);
  assert.deepEqual(codes('2.0'), [VERSION_MISMATCH]);
});

test('a file two extensions name is compared with the version of each', () => {
  const slots = { semantic: { glossary: { path: 'x.json' } }, academic: { numbering: { path: 'x.json' } } };
  for (const [semantic, academic] of [['0.1', '0.2'], ['0.2', '0.1']]) {
    const doc = withManifest(anchorDoc([para('p1', 'x')]), (m) => {
      Object.assign(m, slots, { extensions: [['cdx.semantic', semantic], ['cdx.academic', academic]].map(([id, version]) => ({ id, version, required: false })) });
    });
    assert.deepEqual(sorted(codesFor([...doc, { name: 'x.json', text: '{"version":"0.2"}' }])), [VERSION_MISMATCH], semantic);
  }
  for (const extension of ['cdx.semantic', 'cdx.academic']) {
    const support = { ...SUPPORT, extensions: new Map([[extension, 0]]) };
    assert.deepEqual(dataFileCodes(extension, 'x.json', slots, ['0.1'], { version: '1.0' }, support), [VERSION_MISMATCH], extension);
  }
});

test('a reference into a data file that is set aside is not judged', () => {
  const marked = (mark: unknown): unknown => para('p1', 'x', [mark]);
  const files: Array<[string, unknown, string]> = [
    ['bibliography', { type: 'citation', refs: ['gone'] }, 'CDX-E-CITATION-REFERENCE-DANGLING'],
    ['glossary', { type: 'glossary', ref: 'gone' }, 'CDX-E-GLOSSARY-REFERENCE-DANGLING'],
  ];
  for (const [member, mark, dangling] of files) {
    const path = `semantic/${member}.json`;
    const codes = (version: string): string[] => sorted(codesFor([
      ...withManifest(anchorDoc([marked(mark)]), (m) => { m.semantic = { [member]: { path } }; }),
      { name: path, text: JSON.stringify({ version, entries: [], terms: [] }) },
    ]));
    assert.deepEqual(codes('0.9'), [dangling]);
    assert.deepEqual(codes('1.0'), [VERSION_MISMATCH]);
  }
});

test('the anchors in a data file that is set aside are not judged', () => {
  const anchored = { anchor: { blockId: 'gone' } };
  for (const [path, array] of [['collaboration/comments.json', 'comments'], ['collaboration/changes.json', 'changes'], ['phantoms/clusters.json', 'clusters']]) {
    const codes = (version: string, support?: ReaderSupport): string[] =>
      sorted(codesFor([...anchorDoc([para('p1', 'x')]), { name: path, text: JSON.stringify({ version, [array]: [anchored] }) }], support));
    assert.deepEqual(codes('0.9'), ['CDX-E-ANNOTATION-ANCHOR-DANGLING'], path);
    assert.deepEqual(codes('1.0'), [], path);
    assert.deepEqual(codes('1.0', ALL_SUPPORTED), [VERSION_MISMATCH], path);
  }
});

test('a data file is compared with the declaration of its own extension', () => {
  const doc = withManifest(anchorDoc([para('p1', 'x')]), (m) => {
    m.extensions = [{ id: 'cdx.semantic', version: '0.1', required: true }, { id: 'cdx.forms', version: '0.2', required: true }];
  });
  const codes = (version: string): string[] => sorted(codesFor([...doc, { name: 'forms/data.json', text: JSON.stringify({ version }) }]));
  assert.deepEqual(codes('0.1'), [VERSION_MISMATCH]);
  assert.deepEqual(codes('0.2'), []);
});

test('setting one data file aside leaves the others in use', () => {
  const marks = [{ type: 'citation', refs: ['gone'] }, { type: 'glossary', ref: 'gone' }];
  const anchors = JSON.stringify([{ anchor: { blockId: 'gone' } }]);
  const doc = withManifest(anchorDoc([para('p1', 'x', marks)]), (m) => {
    m.semantic = { bibliography: { path: 'semantic/bibliography.json' }, glossary: { path: 'semantic/glossary.json' } };
  });
  const codes = (newer: string): string[] => {
    const version = (file: string): string => (file === newer ? '1.0' : '0.1');
    return sorted(codesFor([
      ...doc,
      { name: 'semantic/bibliography.json', text: `{"version":"${version('bibliography')}","entries":[]}` },
      { name: 'semantic/glossary.json', text: `{"version":"${version('glossary')}","terms":[]}` },
      { name: 'collaboration/comments.json', text: `{"version":"${version('comments')}","comments":${anchors}}` },
      { name: 'forms/data.json', text: `{"version":"${version('forms')}"}` },
    ]));
  };
  const [ANCHOR, CITATION, GLOSSARY] = ['CDX-E-ANNOTATION-ANCHOR-DANGLING', 'CDX-E-CITATION-REFERENCE-DANGLING', 'CDX-E-GLOSSARY-REFERENCE-DANGLING'];
  assert.deepEqual(codes('forms'), [ANCHOR, CITATION, VERSION_MISMATCH, GLOSSARY].sort());
  assert.deepEqual(codes('bibliography'), [ANCHOR, VERSION_MISMATCH, GLOSSARY].sort());
  assert.deepEqual(codes('glossary'), [ANCHOR, CITATION, VERSION_MISMATCH].sort());
  assert.deepEqual(codes('comments'), [CITATION, GLOSSARY]);
});

test('a data file whose version names no major version is read', () => {
  const doc = withManifest(anchorDoc([para('p1', 'x', [{ type: 'citation', refs: ['gone'] }])]), (m) => { m.semantic = { bibliography: { path: 'x.json' } }; });
  for (const version of ['', 'draft', 'v1', '-1.0', '1-beta']) {
    assert.deepEqual(sorted(codesFor([...doc, { name: 'x.json', text: JSON.stringify({ version, entries: [] }) }])), ['CDX-E-CITATION-REFERENCE-DANGLING'], version);
  }
});

test('a file that is not a data file is not compared, wherever it is stored', () => {
  const doc = anchorDoc([para('p1', 'x')]);
  const others = ['phantoms/assets/index.json', 'phantoms/sketch.svg', 'security/annotations.json', 'semantic/other.json', 'other.json'];
  assert.deepEqual(sorted(codesFor([...doc, ...others.map((name) => ({ name, text: '{"version":"9.0"}' }))], ALL_SUPPORTED)), []);
  const name = 'forms/other.json';
  const elsewhere: Array<(m: Record<string, unknown>) => void> = [
    (m) => { m.content = { ...(m.content as object), path: name }; },
    (m) => { m.metadata = { dublinCore: name }; },
    (m) => { m.provenance = name; },
    (m) => { m.presentation = [{ type: 'paginated', path: name }]; },
  ];
  for (const use of elsewhere) assert.ok(!codesFor([...withManifest(doc, use), { name, text: '{"version":"9.0","blocks":[]}' }], ALL_SUPPORTED).has(VERSION_MISMATCH));
});

test('a data file at an unsafe path is not used either', () => {
  const doc = withManifest(anchorDoc([para('p1', 'x', [{ type: 'glossary', ref: 'gone' }])]), (m) => { m.semantic = { glossary: { path: 'a b.json' } }; });
  assert.deepEqual(sorted(codesFor([...doc, { name: 'a b.json', text: '{"version":"1.0","terms":[]}' }])), [VERSION_MISMATCH, 'CDX-E-MANIFEST-PATH-TRAVERSAL']);
});

test('a data file of a later major version is still held to its hash', () => {
  const doc = withManifest(anchorDoc([para('p1', 'x')]), (m) => { m.semantic = { glossary: { path: 'x.json', hash: WRONG_HASH } }; });
  assert.deepEqual(sorted(codesFor([...doc, { name: 'x.json', text: '{"version":"1.0"}' }])), ['CDX-E-CONFIG-FILE-HASH-MISMATCH', VERSION_MISMATCH]);
});

// --- signatures ---------------------------------------------------------------

const NONE_VALID = 'CDX-E-SIGNATURE-NONE-VALID';
const UNSATISFIED = 'CDX-E-REQUIRED-SIGNER-UNSATISFIED';

const verdictOf = (entries: ZipEntryRecipe[], support = SIGNED_SUPPORT): DocumentVerdict => {
  const bytes = buildZip({ entries });
  return documentVerdict(bytes, readArchive(bytes), support, VOCAB);
};

test('a signature of the signed fixtures verifies unless its case says otherwise', () => {
  // A fixture for another defect proves nothing where the signature is bad as well.
  const keys = Object.values(TEST_SIGNERS).map(({ jwk }) => ({ key: createPublicKey({ key: jwk, format: 'jwk' }), digest: jwk.kty === 'EC' ? 'sha256' : null }));
  const failing = SIGNED_FIXTURES.flatMap((c) => {
    const text = c.recipe.entries.find((e) => e.name === 'security/signatures.json')?.text;
    let entries: Array<{ protected: string; signature: string; scope: unknown }>;
    try {
      entries = (JSON.parse(text ?? '{}') as { signatures?: typeof entries }).signatures ?? [];
    } catch {
      return [];
    }
    return entries.filter((e) => e.protected !== undefined).flatMap((e, i) => {
      const [input, signature] = [Buffer.from(jwsSigningInput(e.protected, e.scope)), Buffer.from(e.signature, 'base64url')];
      return keys.some(({ key, digest }) => verify(digest, input, { key, dsaEncoding: 'ieee-p1363' }, signature)) ? [] : [`${c.name} ${i}`];
    });
  });
  assert.deepEqual(failing.sort(), [
    'integrity-error-signature-all-zero 0', 'integrity-error-signature-altered 0', 'integrity-error-signature-der-encoded 0',
    'integrity-error-signature-did-jwk-altered 0', 'positive-frozen-second-signature-not-valid 1', 'positive-frozen-signature-rule-order 1',
    'positive-frozen-signature-states 2', 'positive-review-signature-not-valid 0', 'reject-frozen-required-signer-not-valid 1',
  ]);
});

/** A frozen document that requires alice, as the signature check sees it. */
const signedDocument = (overrides: Partial<SignedDocument> = {}, manifestOverrides: Record<string, unknown> = {}): SignedDocument => {
  const m = {
    cdx: '0.1', id: WRONG_HASH, state: 'frozen', content: { path: 'content/document.json', hash: WRONG_HASH },
    signaturePolicy: { requiredSigners: [{ did: TEST_SIGNERS.alice.did }] }, ...manifestOverrides,
  };
  return { manifest: m, manifestText: JSON.stringify(m), file: undefined, fileUnobtained: false, documentId: 'match', checkFile: () => 'match', trustedDids: PINNED, trustedCertificates: SIGNED_SUPPORT.trustedCertificates, time: TIME, ...overrides };
};
const signatureBy = (doc: SignedDocument, header: Record<string, unknown> = {}, scope: Record<string, unknown> = {}, signer: typeof TEST_SIGNERS.alice = TEST_SIGNERS.alice): Record<string, unknown> => {
  const protectedHeader = encodeProtectedHeader({ alg: 'ES256', b64: false, crit: ['b64'], kid: signer.did, sigT: '2025-01-15T10:00:00Z', ...header });
  const signedScope = { documentId: doc.manifest.id, manifest: projectManifest(doc.manifestText), ...scope };
  return { id: 's', protected: protectedHeader, signature: signer.sign(jwsSigningInput(protectedHeader, signedScope)).toString('base64url'), scope: signedScope };
};
const verdictWith = (doc: SignedDocument, ...signatures: unknown[]): SignatureVerdict => signatureVerdict({ ...doc, file: { signatures } });
const statesWith = (doc: SignedDocument, ...signatures: unknown[]): string[] => verdictWith(doc, ...signatures).signatures.map((s) => s.state);
const reported = (v: SignatureVerdict): [string[], string[]] => [v.signatures.map((s) => s.state), v.codes];

test('a signature whose scope the reader cannot check is no failure of the document', () => {
  // State Machine section 5.4.2, note 1.
  const doc = signedDocument({ documentId: 'indeterminate' });
  const good = signatureBy(doc);
  assert.deepEqual(reported(verdictWith(doc, good)), [['unknown'], []]);
  assert.deepEqual(reported(verdictWith(doc)), [[], [NONE_VALID, UNSATISFIED]], 'no signature at all');
  assert.deepEqual(reported(verdictWith(doc, { ...good, signature: 'AAAA' })), [['invalid'], [NONE_VALID, UNSATISFIED]], 'a signature proven false');
  const two = signedDocument({ documentId: 'indeterminate' }, { signaturePolicy: { requiredSigners: [{ did: TEST_SIGNERS.alice.did }, { did: TEST_SIGNERS.bob.did }] } });
  assert.deepEqual(reported(verdictWith(two, signatureBy(two))), [['unknown'], [UNSATISFIED]], 'a required signer that no signature names');
  assert.deepEqual(reported(verdictWith(doc, signatureBy(doc, {}, {}, TEST_SIGNERS.mallory))), [['untrusted'], [NONE_VALID, UNSATISFIED]], 'a signer that the reader does not trust');
  assert.deepEqual(signatureVerdict(signedDocument({ fileUnobtained: true })).codes, [], 'a signatures file that cannot be decompressed');
});

test('a part of a signed document that the reader cannot decompress is no failure', () => {
  const compressed = (fixture: string, part: string): ZipEntryRecipe[] => {
    const { recipe } = SIGNED_FIXTURES.find((c) => c.name === fixture) as (typeof SIGNED_FIXTURES)[number];
    assert.ok(recipe.entries.some((e) => e.name === part), part);
    return recipe.entries.map((e) => (e.name === part ? { ...e, methodCodeOverride: 93 } : e));
  };
  const cases: Array<[string, string, SignatureState[]]> = [
    ['positive-frozen-signed', 'content/document.json', ['unknown']],
    ['positive-frozen-signed', 'metadata/dublin-core.json', ['unknown']],
    ['positive-frozen-signed', 'security/signatures.json', []],
    ['positive-frozen-manifest-projection', 'assets/images/index.json', ['valid', 'valid']],
    ['positive-frozen-manifest-projection', 'security/access-control.json', ['valid', 'valid']],
    ['positive-frozen-layout-attested', 'presentation/layouts/letter.json', ['unknown']],
  ];
  for (const [fixture, part, states] of cases) {
    assert.deepEqual(withoutZstandard(compressed(fixture, part)), { codes: [], states }, `${fixture}, ${part}`);
  }
});

/** The signed document `name` with `parts` in place of its own, and a file for each part that it does not have. */
const signedWith = (name: string, parts: Record<string, string | null>): ZipEntryRecipe[] => {
  const { recipe } = SIGNED_FIXTURES.find((c) => c.name === name) as (typeof SIGNED_FIXTURES)[number];
  const own = recipe.entries.map((e) => String(e.name));
  return [
    ...recipe.entries.filter((e) => parts[String(e.name)] !== null).map((e) => ({ ...e, text: parts[String(e.name)] ?? e.text })),
    ...Object.entries(parts).flatMap(([part, text]) => (text === null || own.includes(part) ? [] : [{ name: part, text }])),
  ];
};
const statesOf = (v: DocumentVerdict): string[] | undefined => v.signatures?.map((s) => s.state);
const codesOf = (v: DocumentVerdict): string[] => [...new Set(v.findings.map((f) => f.code))].sort();

test('an asset index that the content does not need leaves the signatures valid', () => {
  for (const [index, code] of [[null, 'CDX-E-PART-MISSING-BOUND'], ['{', 'CDX-E-ASSET-INDEX-UNUSABLE']] as const) {
    const v = verdictOf(signedWith('positive-frozen-manifest-projection', { 'assets/images/index.json': index }));
    assert.deepEqual([statesOf(v), codesOf(v)], [['valid', 'valid'], [code]]);
  }
});

test('an asset with a usable entry counts in the document ID, whatever else its index has', () => {
  const [name, path] = ['integrity-error-frozen-asset-variant-hash-missing', 'assets/images/index.json'];
  const usable = { path: 'fig1.svg', hash: hashBytes('sha256', Buffer.from('<svg/>')) };
  const statesWithIndex = (...assets: unknown[]): string[] | undefined => statesOf(verdictOf(signedWith(name, { [path]: JSON.stringify({ assets }) })));
  const stored = (JSON.parse(signedWith(name, {}).find((e) => e.name === path)?.text as string) as { assets: Array<Record<string, unknown>> }).assets[0];
  assert.deepEqual(statesWithIndex(stored), ['valid']);
  assert.deepEqual(statesWithIndex(stored, {}, null, { path: 'b.svg' }, { path: 'b.svg', hash: 'garbage' }), ['valid']);
  for (const assets of [[usable], [usable, {}], [{ ...stored, hash: undefined }], [stored, usable, {}]]) {
    assert.deepEqual(statesWithIndex(...assets), ['invalid'], JSON.stringify(assets));
  }
});

test('no signature is valid where the content refers to an asset whose index is missing', () => {
  const content = '{"version":"0.1","blocks":[{"type":"image","src":"assets/images/fig1.svg","alt":"A figure"}]}';
  const v = verdictOf(signedWith('positive-frozen-manifest-projection', { 'assets/images/index.json': null, 'content/document.json': content }));
  assert.deepEqual(statesOf(v), ['invalid', 'invalid']);
  assert.ok(!codesOf(v).some((code) => ['CDX-E-ASSET-REFERENCE-DANGLING', 'CDX-E-DOCUMENT-ID-MISMATCH', 'CDX-E-DOCUMENT-ID-UNCOMPUTABLE'].includes(code)), codesOf(v).join(', '));
});

test('a defect that leaves no document ID is told apart from a part that the reader cannot obtain', () => {
  const { text: manifestText } = signedWith('positive-frozen-manifest-projection', {})[0];
  const image = (src: string): string => JSON.stringify({ version: '0.1', blocks: [{ type: 'image', src, alt: 'x' }] });
  const [content, metadata, images] = ['content/document.json', 'metadata/dublin-core.json', 'assets/images/index.json'];
  const statesWithout = (part: string, parts: Record<string, string | null>): string[] | undefined => {
    const entries = signedWith('positive-frozen-manifest-projection', parts);
    return withoutZstandard(entries.map((e) => (e.name === part ? { ...e, methodCodeOverride: 93 } : e))).states;
  };
  const figure = '{"type":"image","src":"assets/images/fig1.svg","alt":"x"}';
  const contentOf = (...blocks: string[]): string => `{"version":"0.1","blocks":[${blocks.join()}]}`;
  const reserved = '{"type":"paragraph","children":[{"type":"text","value":"x","id":"b0"}]}';
  const badMarks = '{"type":"paragraph","children":[{"type":"text","value":"x","marks":"bold"}]}';
  const named = '{"type":"paragraph","id":"a","children":[]}';
  assert.deepEqual(statesWithout(images, { [content]: image('assets/images/fig1.svg') }), ['unknown', 'unknown'], 'an asset of the category');
  const defects: Array<[string, string, Record<string, string | null>]> = [
    ['a reserved name', images, { [content]: contentOf(reserved) }],
    ['a reserved name after an asset of the category', images, { [content]: contentOf(figure, reserved) }],
    ['`marks` that is not an array after an asset of the category', images, { [content]: contentOf(figure, badMarks) }],
    ['`marks` that is not an array, and metadata that cannot be read', metadata, { [content]: contentOf(badMarks) }],
    ['a repeated id, and metadata that cannot be read', metadata, { [content]: contentOf(named, named) }],
    ['an asset that its category does not have, and metadata that cannot be read', metadata, { [content]: image('assets/images/none.svg') }],
    ['an asset that another category does not have', images, { [content]: image('assets/embeds/none.svg') }],
    ['an asset of an undeclared category', images, { [content]: image('assets/other/none.svg') }],
    ['no metadata', images, { [metadata]: null }],
    ['metadata that is not JSON', images, { [metadata]: '{' }],
    ['no metadata, and content that cannot be read', content, { [metadata]: null }],
    ['no content', metadata, { [content]: null }],
    ['content that is not JSON', metadata, { [content]: '{' }],
  ];
  for (const [name, part, parts] of defects) assert.deepEqual(statesWithout(part, parts), ['invalid', 'invalid'], name);

  // The signature covers the malformed ID, so nothing else about it is wrong.
  const manifest = { ...(JSON.parse(manifestText as string) as Record<string, unknown>), id: 'garbage' };
  const malformed = JSON.stringify(manifest);
  const signatures = [signatureBy(signedDocument({ manifest, manifestText: malformed }))];
  const parts = { 'manifest.json': malformed, 'security/signatures.json': JSON.stringify({ version: '0.1', signatures }) };
  assert.deepEqual(statesWithout(content, parts), ['invalid'], 'a malformed ID');
  assert.deepEqual(statesWithout(images, { ...parts, [content]: image('assets/images/fig1.svg') }), ['invalid'], 'a malformed ID, and an asset of the category');
});

test('a file that a scope attests is hashed as it is stored', () => {
  const signed = JSON.parse(signedWith('positive-frozen-signed', {})[0].text as string) as Record<string, unknown>;
  const doc = signedDocument({}, signed);
  const path = 'presentation/layouts/letter.json';
  const sha256Of = (text: string): string => hashBytes('sha256', Buffer.from(text, 'utf8'));
  const attested = (stored: string, hash: string): DocumentVerdict => verdictOf(signedWith('positive-frozen-signed', {
    [path]: stored,
    'security/signatures.json': JSON.stringify({ version: '0.1', signatures: [1, 2].map((id) => ({ ...signatureBy(doc, {}, { layouts: { [path]: hash } }), id: `s${id}` })) }),
  }));
  for (const stored of ['not JSON', '{"a":1,"a":2}']) assert.deepEqual(statesOf(attested(stored, sha256Of(stored))), ['valid', 'valid'], stored);
  assert.deepEqual(statesOf(attested('not JSON', sha256Of('other'))), ['invalid', 'invalid']);
  const uncheckable = attested('not JSON', `blake3:${'0'.repeat(64)}`);
  assert.deepEqual([statesOf(uncheckable), codesOf(uncheckable).filter((code) => code.includes('SIGN'))], [['unknown', 'unknown'], []]);
});

test('no signature is valid on a document whose ID a defect leaves uncomputable', () => {
  const [signed] = SIGNED_FIXTURES;
  const v = verdictOf(signed.recipe.entries.filter((e) => e.name !== 'metadata/dublin-core.json'));
  assert.deepEqual(v.signatures?.map((s) => s.state), ['invalid']);
});

test('the disposition of a defect follows the document state', () => {
  const of = (codes: string[], state?: string): unknown => resolveVerdict(codes, state).documentDisposition;
  const [dangling, annotation, bareType] = ['CDX-E-ANCHOR-DANGLING', 'CDX-E-ANNOTATION-ANCHOR-DANGLING', 'CDX-E-BLOCK-TYPE-UNKNOWN-BARE'];
  assert.deepEqual(['draft', 'review', 'frozen', 'published'].map((state) => of([dangling], state)), ['WARNING', 'WARNING', 'INTEGRITY-ERROR', 'INTEGRITY-ERROR']);
  assert.deepEqual([of([annotation], 'frozen'), of([bareType], 'frozen'), of([annotation, dangling], 'frozen')], ['WARNING', 'REJECT', 'INTEGRITY-ERROR']);
  assert.throws(() => of([dangling]), /depends on the document state/);
  assert.equal(of([annotation]), 'WARNING');
  const unassigned = 'CDX-E-ARCHIVE-ENTRY-INTEGRITY-INDETERMINATE';
  assert.deepEqual(resolveVerdict([unassigned], 'frozen'), { documentDisposition: 'IGNORE', findings: [{ code: unassigned, disposition: null }] });
  assert.equal(of([unassigned, annotation], 'frozen'), 'WARNING');
});

test('a document ID that is still pending after draft is a mismatch', () => {
  const inState = (state: string): unknown => {
    const v = verdictOf(withManifest(anchorDoc([para('p1', 'x')]), (m) => { m.state = state; m.id = 'pending'; }), SUPPORT);
    return v.findings.find((f) => f.code === 'CDX-E-DOCUMENT-ID-MISMATCH')?.disposition;
  };
  assert.deepEqual(['draft', 'review', 'frozen', 'published'].map(inState), [undefined, 'WARNING', 'INTEGRITY-ERROR', 'INTEGRITY-ERROR']);
});

test('a top-level document ID that differs is reported, and the signatures keep their state', () => {
  const COPY = 'CDX-E-SIGNATURES-DOCUMENT-ID-MISMATCH';
  const doc = signedDocument();
  const good = signatureBy(doc);
  const withCopy = (file: unknown, d = doc): [string[], string[]] => reported(signatureVerdict({ ...d, file }));
  assert.deepEqual(withCopy({ documentId: WRONG_HASH, signatures: [good] }), [['valid'], []]);
  assert.deepEqual(withCopy({ signatures: [good] }), [['valid'], []], 'no copy');
  for (const other of [`sha256:${'1'.repeat(64)}`, 'pending', 7, null, [WRONG_HASH]]) {
    assert.deepEqual(withCopy({ documentId: other, signatures: [good] }), [['valid'], [COPY]], JSON.stringify(other));
  }
  assert.deepEqual(withCopy([{ documentId: 'x' }]), [[], [NONE_VALID, UNSATISFIED]], 'a file that is no object');
  const pending = signedDocument({ documentId: 'mismatch' }, { id: 'pending', state: 'review', signaturePolicy: undefined });
  assert.deepEqual(withCopy({ documentId: WRONG_HASH, signatures: [] }, pending), [[], []], 'no document ID to compare with');
  const parts = SIGNED_FIXTURES.find((c) => c.name === 'warn-review-signatures-document-id-differs')?.recipe.entries ?? [];
  const optional = withManifest(parts, (m) => { m.extensions = [{ id: 'cdx.security', version: '0.1', required: false }]; });
  assert.deepEqual(codesOf(verdictOf(optional, SUPPORT)), ['CDX-E-EXTENSION-OPTIONAL-UNSUPPORTED'], 'a reader without the extension');
});

test('a signatures file at an unsafe path is not used', () => {
  const [signed] = SIGNED_FIXTURES;
  const moved = signed.recipe.entries.map((e) =>
    e.name === 'security/signatures.json' ? { ...e, name: 'a b.json' } : { ...e, text: e.text?.replace('security/signatures.json', 'a b.json') });
  const v = verdictOf(moved);
  assert.deepEqual([v.signatures, new Set(v.findings.map((f) => f.code))], [[], new Set([NONE_VALID, UNSATISFIED, 'CDX-E-MANIFEST-PATH-TRAVERSAL'])]);
});

test('a signer policy that is malformed is reported once, and no signature covers it', () => {
  const good = signatureBy(signedDocument());
  const doc = signedDocument({}, { signaturePolicy: { requiredSigners: [] } });
  assert.deepEqual(reported(verdictWith(doc, good)), [['invalid'], ['CDX-E-MANIFEST-REQUIRED-SIGNER-SET-INVALID', NONE_VALID]]);
  const inDocument = signedWith('positive-frozen-signed', {});
  const manifest = JSON.parse(inDocument[0].text as string) as Record<string, unknown>;
  const unreadable = signedWith('positive-frozen-signed', { 'manifest.json': JSON.stringify({ ...manifest, signaturePolicy: {} }) })
    .map((e) => (e.name === 'security/signatures.json' ? { ...e, methodCodeOverride: 93 } : e));
  assert.deepEqual(withoutZstandard(unreadable).codes, ['CDX-E-MANIFEST-REQUIRED-SIGNER-SET-INVALID']);
});

/** The header members of a signature whose `x5c[0]` is these octets. */
const certifiedBy = (octets: Buffer) => ({ kid: undefined, x5c: [octets.toString('base64')], 'x5t#S256': fingerprint(octets) });
const UNREADABLE = certifiedBy(Buffer.from('not a certificate', 'utf8'));

test('a certificate or WebAuthn signer that the reader cannot check is matched by its own kind of entry', () => {
  const { alice, bob } = TEST_SIGNERS;
  const thumbprint = jwkThumbprint(alice.jwk);
  const webauthn = (doc: SignedDocument, publicKey: unknown): Record<string, unknown> => {
    const { id, scope } = signatureBy(doc);
    return { id, scope, webauthn: { algorithm: 'ES256', publicKey } };
  };
  const requiring = (signer: Record<string, string>): SignedDocument =>
    signedDocument({ documentId: 'indeterminate' }, { signaturePolicy: { requiredSigners: [signer] } });
  for (const kind of ['x5tS256', 'jkt']) {
    const byCertificate = requiring({ [kind]: UNREADABLE['x5t#S256'] });
    assert.deepEqual(verdictWith(byCertificate, signatureBy(byCertificate, UNREADABLE)).codes, kind === 'x5tS256' ? [] : [UNSATISFIED], kind);
    const byAuthenticator = requiring({ [kind]: thumbprint });
    assert.deepEqual(verdictWith(byAuthenticator, webauthn(byAuthenticator, alice.jwk)).codes, kind === 'jkt' ? [] : [UNSATISFIED], kind);
  }
  const doc = requiring({ jkt: thumbprint });
  for (const other of [bob.jwk, {}, 'x']) assert.deepEqual(verdictWith(doc, webauthn(doc, other)).codes, [UNSATISFIED]);
});

test('a credential that this reader cannot evaluate is no valid signature where the scope can be checked', () => {
  const doc = signedDocument();
  const { alice } = TEST_SIGNERS;
  const headers = {
    'a certificate that cannot be read': UNREADABLE,
    'did:web': { kid: 'did:web:example.com', jkt: jwkThumbprint(alice.jwk) },
    'a did:key of an unknown kind': { kid: 'did:key:zUnknown' },
  };
  for (const [name, header] of Object.entries(headers)) {
    assert.deepEqual(reported(verdictWith(doc, signatureBy(doc, header))), [['unknown'], [NONE_VALID, UNSATISFIED]], name);
  }
  const { id, scope } = signatureBy(doc);
  assert.deepEqual(reported(verdictWith(doc, { id, scope, webauthn: { algorithm: 'ES256', publicKey: alice.jwk } })), [['unknown'], [NONE_VALID, UNSATISFIED]]);
});

test('the state of a signature with a certificate depends on what the reader trusts and can check', () => {
  const { dave, carol, underOther } = CERTIFIED_SIGNERS;
  const doc = signedDocument();
  const stateOf = (signer: typeof dave, header: Record<string, unknown> = {}, d = doc): string =>
    statesWith(d, signatureBy(d, { ...certifiedBy(signer.certificate), ...header }, {}, signer.key))[0];
  assert.deepEqual([stateOf(dave), stateOf(carol)], ['valid', 'unknown']);
  assert.equal(stateOf(dave, {}, signedDocument({ trustedCertificates: undefined })), 'unknown', 'a reader that evaluates no certificate');
  assert.equal(stateOf(dave, {}, signedDocument({ documentId: 'indeterminate' })), 'unknown', 'a document ID that the reader cannot compute');
  assert.equal(stateOf(dave, { 'x5t#S256': fingerprint(carol.certificate) }), 'invalid');
  assert.equal(stateOf(dave, { x5c: [`${dave.certificate.toString('base64')}\n`] }), 'unknown', 'text that is not base64');
  const [signer, intermediate, root] = [underOther.certificate, AUTHORITIES.otherIntermediate, AUTHORITIES.otherRoot].map((c) => c.toString('base64'));
  assert.equal(stateOf(underOther, { x5c: [signer, ...UNREADABLE.x5c, intermediate, root] }), 'untrusted', 'an unreadable certificate among the issuers');
  assert.equal(stateOf(CERTIFIED_SIGNERS.edwards, { alg: 'EdDSA' }), 'unknown', 'a key that the reader does not verify with');
});

test('the search for a certificate path ends for authorities that issued each other many certificates', () => {
  const [a, b, signer] = ['a', 'b', 'signer'].map((name) => party(name, name));
  const mutual = Array.from({ length: 24 }, (_, i) => certificate(...(i % 2 ? [a, b] as const : [b, a] as const), { serial: i, ...LONG, pathLength: null }));
  const doc = signedDocument();
  const end = certificate(a, a, { serial: 101, ...LONG, pathLength: null });
  const own = certificate(signer, a, { serial: 100, ...LONG });
  const stateWith = (...issuers: Buffer[]): string => {
    const x5c = [own, ...issuers];
    return statesWith(doc, signatureBy(doc, { ...certifiedBy(x5c[0]), x5c: x5c.map((c) => c.toString('base64')) }, {}, signer.key))[0];
  };
  const start = process.cpuUsage();
  assert.equal(stateWith(end), 'untrusted');
  assert.equal(stateWith(end, ...mutual), 'unknown', 'a wrong path does not decide where the search gave up');
  const chainWith = (...issuers: Buffer[]): string => trustInputs(readCertificate(own), issuers.map(readCertificate), [readCertificate(end)], TIME).chainResult;
  assert.deepEqual([chainWith(), chainWith(...mutual)], ['anchored', 'unknown'], 'the paths that it found do not decide either');
  assert.ok(process.cpuUsage(start).user < 2_000_000, 'the search takes too long');
});

test('a limit on names that this reader does not evaluate leaves the path undecided', () => {
  const [signer, authority] = [CERTIFIED_SIGNERS.underNames.certificate, AUTHORITIES.listedNames].map(readCertificate);
  assert.equal(trustInputs(signer, [], [authority], TIME).chainResult, 'unknown');
});

test('an authority whose certificate does not have version 3 may not issue, whatever its extensions say', () => {
  const [signer, authority] = [CERTIFIED_SIGNERS.underListed.certificate, AUTHORITIES.listedAuthority];
  const version = authority.indexOf(Buffer.from('a003020102', 'hex'));
  const version2 = Buffer.from(authority);
  version2[version + 4] = 1;
  const chainUnder = (anchor: Buffer): string => trustInputs(readCertificate(signer), [], [readCertificate(anchor)], TIME).chainResult;
  assert.deepEqual([chainUnder(authority), chainUnder(version2)], ['anchored', 'untrusted']);
});

test('an authority in the path that expired counts, and the anchor does not', () => {
  const [root, authority, signer] = ['root', 'authority', 'signer'].map((name) => party(name, name));
  const [expired, current] = [{ from: LONG.from, to: SHORT.from }, LONG];
  const expiredWith = (ofRoot: typeof LONG, ofAuthority: typeof LONG): boolean => trustInputs(
    readCertificate(certificate(signer, authority, { serial: 3, ...SHORT })),
    [readCertificate(certificate(authority, root, { serial: 2, ...ofAuthority, pathLength: null }))],
    [readCertificate(certificate(root, root, { serial: 1, ...ofRoot, pathLength: null }))], TIME).certCurrentlyExpired;
  assert.deepEqual([expiredWith(current, current), expiredWith(expired, current), expiredWith(current, expired)], [false, false, true]);
});

test('a DER tag number above 30 is refused', () => {
  assert.throws(() => elements(Buffer.from('1f0100', 'hex')), DerError);
});

test('the time of a case is a real one', () => {
  assert.equal(verificationTime({ verificationTime: '2025-06-01T00:00:00Z' }), Date.UTC(2025, 5));
  for (const text of ['2025-02-30T00:00:00Z', '2025-13-01T00:00:00Z', 'x']) assert.throws(() => verificationTime({ verificationTime: text }), text);
});

test('a did:jwk is a trusted identifier or not, whatever key it encodes', () => {
  const { alice, bob } = TEST_SIGNERS;
  const withExtras = `did:jwk:${Buffer.from(JSON.stringify({ ...alice.jwk, kid: 'x', note: { a: 1 } }, null, 2)).toString('base64url')}`;
  const doc = signedDocument({ trustedDids: new Set([withExtras]) });
  const stateOf = (kid: string, signer = alice): string => statesWith(doc, signatureBy(doc, { kid }, {}, signer))[0];
  assert.deepEqual([stateOf(withExtras), stateOf(`${withExtras}#0`), stateOf(withExtras, bob)], ['valid', 'valid', 'invalid']);
  assert.deepEqual(selfCertifyingKey(withExtras), alice.jwk);
  assert.deepEqual([stateOf(didJwk(alice.jwk)), stateOf(alice.did)], ['untrusted', 'untrusted']);
});

test('the key of a self-certifying identifier decides the state only where it can be decoded', () => {
  // The example of the did:jwk method specification for a P-256 key.
  const example = 'did:jwk:eyJjcnYiOiJQLTI1NiIsImt0eSI6IkVDIiwieCI6ImFjYklRaXVNczNpOF91c3pFakoydHBUdFJNNEVVM3l6OTFQSDZDZEgyVjAiLCJ5IjoiX0tjeUxqOXZXTXB0bm1LdG00NkdxRHo4d2Y3NEk1TEtncmwyR3pIM25TRSJ9';
  assert.deepEqual(selfCertifyingKey(example), { crv: 'P-256', kty: 'EC', x: 'acbIQiuMs3i8_uszEjJ2tpTtRM4EU3yz91PH6CdH2V0', y: '_KcyLj9vWMptnmKtm46GqDz8wf74I5LKgrl2GzH3nSE' });

  const doc = signedDocument();
  const stateOf = (kid: string, alg = 'ES256'): string => statesWith(doc, signatureBy(doc, { kid, alg }))[0];
  const encoding = (text: string): string => `did:jwk:${Buffer.from(text, 'utf8').toString('base64url')}`;
  const { x, y } = TEST_SIGNERS.alice.jwk;
  const p256 = (members: Record<string, unknown>): string => encoding(JSON.stringify({ kty: 'EC', crv: 'P-256', x, y, ...members }));
  const { x: okp } = TEST_SIGNERS.edith.jwk;
  // A point of the curve whose x coordinate is 5, which a JWK has to pad to its full length.
  const smallX = { x: `${'A'.repeat(42)}U`, y: 'RZJDuapYGAb-kTvOmYF63hHKUDxk2aPFM0FcCDJI-8w' };
  assert.equal(stateOf(p256(smallX)), 'invalid');
  const text = JSON.stringify(TEST_SIGNERS.alice.jwk);
  const wholeGroups = encoding(text.padEnd(Math.ceil(text.length / 3) * 3));
  const undecodable = {
    'not base64url': `${wholeGroups}..`, 'a length that no octets have': `${wholeGroups}A`, 'not JSON': encoding('{'), 'a list': encoding('[]'), 'null': encoding('null'),
    'a member twice': encoding(`{"kty":"EC","crv":"P-256","x":"${x}","x":"${x}","y":"${y}"}`),
    'no y': p256({ y: undefined }), 'a number': p256({ y: 7 }), 'a short coordinate': p256({ ...smallX, x: 'BQ' }), 'padding': p256({ x: `${x.slice(1)}=` }),
    'a point that is not on the curve': p256({ x: y, y: x }), 'an unknown curve': p256({ crv: 'P-999' }), 'no curve': p256({ crv: undefined }),
    'an empty RSA key': encoding('{"kty":"RSA","n":"","e":"AQAB"}'), 'an RSA key that is not base64url': encoding('{"kty":"RSA","n":"!","e":"AQAB"}'),
    'a type that names a curve': encoding('{"kty":"EC P-256"}'), 'a type that is a list': p256({ kty: ['EC'] }), 'a curve that is a list': p256({ crv: ['P-256'] }),
    'octets that are not UTF-8': `did:jwk:${Buffer.concat([Buffer.from('{"a":"'), Buffer.from([0xff]), Buffer.from(`",${text.slice(1)}`)]).toString('base64url')}`,
    'a did:key whose point is not on the curve': 'did:key:zDnaeQRy3dcKsKa1zmKtVKsTy3m2HYoQnFnfKuxD6HfSTQgYg',
    'a did:key of a kind that the reader does not support': 'did:key:zQ3shokFTS3brHcDQrn82RUDfCZESWL1ZdCEJwekUDPQiYBme',
    'an inherited name': encoding('{"kty":"__proto__"}'), 'no type': encoding('{}'), 'a short Ed25519 key': encoding(JSON.stringify({ kty: 'OKP', crv: 'Ed25519', x: okp.slice(4) })),
  };
  for (const [name, kid] of Object.entries(undecodable)) assert.equal(stateOf(kid), 'unknown', name);
  for (const kid of [`${didJwk(TEST_SIGNERS.alice.jwk)}#`, `${didJwk(TEST_SIGNERS.alice.jwk)}?a`, 'did:jwk:', 'did:jwk::e30']) assert.equal(stateOf(kid), 'invalid', kid);

  const p384 = generateKeyPairSync('ec', { namedCurve: 'P-384' }).publicKey.export({ format: 'jwk' });
  const rsa = generateKeyPairSync('rsa', { modulusLength: 1024 }).publicKey.export({ format: 'jwk' });
  for (const [alg, jwk] of [['ES384', p384], ['EdDSA', TEST_SIGNERS.edith.jwk], ['PS256', rsa]] as const) {
    const kid = encoding(JSON.stringify(jwk));
    assert.deepEqual([stateOf(kid), stateOf(kid, alg), stateOf(p256({}), alg)], ['invalid', 'unknown', 'invalid'], alg);
  }
  assert.equal(stateOf(p256({}), 'ML-DSA-65'), 'invalid');
});

test('a signature that does not cover the manifest keeps its state in a document that is refused for it', () => {
  for (const [name, states] of [
    ['reject-frozen-signature-without-manifest', ['valid']],
    ['reject-published-signature-without-manifest', ['valid']],
    ['reject-frozen-second-signature-without-manifest', ['valid', 'valid']],
  ] as const) {
    const verdict = verdictOf(signedWith(name, {}));
    assert.deepEqual([statesOf(verdict), codesOf(verdict)], [states, ['CDX-E-SIGNATURE-PROJECTION-MISSING']], name);
  }
});

test('an entry of the wrong shape is an invalid signature', () => {
  const doc = signedDocument();
  const good = signatureBy(doc);
  assert.deepEqual(reported(verdictWith(doc, good)), [['valid'], []]);
  const { protected: _, ...noHeader } = good;
  const shapes = [null, 'x', {}, { ...good, scope: undefined }, { ...good, webauthn: {} }, { id: 's', scope: good.scope }, noHeader, { ...good, signature: 7 }, { ...good, signature: '!' }, { ...good, protected: 'e30' }, { ...good, protected: '!' }, signatureBy(doc, { sigT: '2025-13-01T10:00:00Z' })];
  for (const shape of shapes) assert.deepEqual(verdictWith(doc, shape).signatures.map((s) => s.state), ['invalid'], JSON.stringify(shape));
});

test('a layout that a scope attests has to be stored with its hash', () => {
  const doc = signedDocument();
  const attesting = (layouts: unknown): Record<string, unknown> => signatureBy(doc, {}, { layouts });
  const state = (layouts: unknown, checkFile: SignedDocument['checkFile'] = () => 'match'): string => verdictWith({ ...doc, checkFile }, attesting(layouts)).signatures[0].state;
  const layouts = { 'a.json': WRONG_HASH, 'b.json': WRONG_HASH };
  assert.equal(state(layouts), 'valid');
  assert.equal(state(layouts, (name) => (name === 'a.json' ? 'match' : 'mismatch')), 'invalid');
  assert.equal(state(layouts, (name) => (name === 'a.json' ? 'indeterminate' : 'match')), 'unknown');
  assert.equal(state(layouts, (name) => (name === 'a.json' ? 'indeterminate' : 'mismatch')), 'invalid');
  assert.equal(state({ 'a.json': 'sha256:0' }), 'invalid');
  const elsewhere = { ...doc, documentId: 'mismatch' as const, checkFile: () => 'indeterminate' as const };
  assert.equal(verdictWith(elsewhere, attesting(layouts)).signatures[0].state, 'invalid');
  const missigned = { ...attesting(layouts), signature: 'AAAA' };
  assert.equal(verdictWith({ ...doc, checkFile: () => 'indeterminate' }, missigned).signatures[0].state, 'invalid');
  assert.deepEqual(verdictWith({ ...doc, checkFile: () => 'indeterminate' }, attesting(layouts)).codes, []);
  for (const malformed of [['a.json'], [], null, 7]) assert.equal(state(malformed), 'invalid', JSON.stringify(malformed));
});

test('a document ID whose algorithm the reader does not have leaves the signatures unknown', () => {
  const [signed] = SIGNED_FIXTURES;
  const stored = JSON.parse(signed.recipe.entries[0].text as string) as Record<string, unknown>;
  // The BLAKE3 digest of the canonical form whose SHA-256 digest is the ID of the fixture.
  const doc = signedDocument({}, { ...stored, id: 'blake3:d9ddec027c4b3fe7a6a60aaa484198451065a7c86d029351215363c8edac025c' });
  const files: Record<string, string> = {
    'manifest.json': doc.manifestText,
    'security/signatures.json': JSON.stringify({ version: '0.1', signatures: [signatureBy(doc)] }),
  };
  const v = verdictOf(signed.recipe.entries.map((e) => ({ ...e, text: files[String(e.name)] ?? e.text })));
  assert.deepEqual(v.signatures?.map((s) => s.state), ['unknown']);
  assert.deepEqual(v.findings, []);
});

test('a reader without the security extension reports a locked document that has no signatures file', () => {
  // State Machine section 5.4.2, note 1.
  const edited = (edit: (m: Record<string, unknown>) => void, file: string | null | undefined, support = SUPPORT): string[] => {
    const manifest = JSON.parse(signedWith('positive-frozen-signed', {})[0].text as string) as Record<string, unknown>;
    manifest.extensions = [{ id: 'cdx.security', version: '0.1', required: false }];
    edit(manifest);
    const parts = signedWith('positive-frozen-signed', { 'manifest.json': JSON.stringify(manifest), ...(file === undefined ? {} : { 'security/signatures.json': file }) });
    const v = verdictOf(parts, support);
    assert.equal(v.signatures, undefined);
    return codesOf(v).filter((code) => code !== 'CDX-E-EXTENSION-OPTIONAL-UNSUPPORTED');
  };
  const nothing = (): void => {};
  assert.deepEqual(edited(nothing, undefined), []);
  assert.deepEqual(edited(nothing, '{"version":"0.1","signatures":[]}'), [], 'a file that the reader does not read');
  assert.deepEqual(edited(nothing, '{'), [], 'a file that the reader does not read');
  const later = (m: Record<string, unknown>): void => { m.extensions = [{ id: 'cdx.security', version: '1.0', required: false }]; };
  assert.deepEqual(edited(later, '{"version":"1.0","signatures":[]}', SIGNED_SUPPORT), [], 'a later major version in both places');
  const malformedPolicy = (m: Record<string, unknown>): void => { later(m); m.signaturePolicy = {}; };
  assert.deepEqual(edited(malformedPolicy, '{"version":"1.0","signatures":[]}', SIGNED_SUPPORT), [], 'a policy of a later major version');
  assert.deepEqual(edited(nothing, null), ['CDX-E-PART-MISSING-UNBOUND', NONE_VALID]);
  assert.deepEqual(edited((m) => { delete m.security; }, undefined), [NONE_VALID]);
  assert.deepEqual(edited((m) => { m.state = 'published'; delete m.security; }, null), [NONE_VALID]);
  assert.deepEqual(edited((m) => { delete m.extensions; delete m.security; }, null), [NONE_VALID]);
  assert.deepEqual(edited((m) => { m.state = 'review'; delete m.security; }, null), []);
});

test('a file that is not UTF-8, or that starts with a byte order mark, is not parsed', () => {
  const octets: Array<[number[], boolean]> = [
    [[0xff], true], [[0xc3], true], [[0xc0, 0xaf], true], [[0xed, 0xa0, 0x80], true], [[0xf4, 0x90, 0x80, 0x80], true],
    [[0xc3, 0xa9], false], [[0xef, 0xbf, 0xbd], false], [[0xf0, 0x9f, 0x98, 0x80], false],
  ];
  const [before, after] = ['{"version":"1.1","terms":{"title":"T', '","creator":"A. Author"}}'].map((text) => Buffer.from(text));
  const codes = (...file: Buffer[]): string[] => sorted(codesFor(anchorDoc([para('p1', 'x')]).map((e) =>
    (e.name === 'metadata/dublin-core.json' ? { name: e.name, base64: Buffer.concat(file).toString('base64') } : e))));
  for (const [middle, broken] of octets) {
    assert.deepEqual(codes(before, Buffer.from(middle), after), broken ? ['CDX-E-METADATA-PART-UNPARSEABLE'] : [], Buffer.from(middle).toString('hex'));
  }
  assert.deepEqual(codes(Buffer.from([0xef, 0xbb, 0xbf]), before, after), ['CDX-E-METADATA-PART-UNPARSEABLE']);
});

test('no file that a reader parses can have an octet that is not UTF-8', () => {
  const hash = `sha256:${createHash('sha256').update('{"n":"\xff"}', 'latin1').digest('hex')}`;
  const declared: Array<[string, string, Record<string, unknown>]> = [
    ['manifest.json', 'CDX-E-MANIFEST-UNPARSEABLE', {}],
    ['content/document.json', 'CDX-E-CONTENT-PART-UNPARSEABLE', {}],
    ['security/signatures.json', 'CDX-E-EXTENSION-DATA-PART-UNPARSEABLE', { security: { signatures: 'security/signatures.json' } }],
    ['semantic/bibliography.json', 'CDX-E-CONFIG-PART-MISSING', { semantic: { bibliography: { path: 'semantic/bibliography.json', hash } } }],
    ['presentation/a.json', 'CDX-E-PART-MISSING-BOUND', { presentation: [{ type: 'paginated', path: 'presentation/a.json', hash }] }],
    ['provenance/record.json', 'CDX-E-EXTENSION-DATA-PART-UNPARSEABLE', { provenance: 'provenance/record.json' }],
  ];
  for (const [name, code, members] of declared) {
    const entries = withManifest(anchorDoc([para('p1', 'x')]), (m) => Object.assign(m, members)).filter((e) => e.name !== name);
    const codes = codesFor([...entries, { name, base64: Buffer.from('{"n":"\xff"}', 'latin1').toString('base64') }], SIGNED_SUPPORT);
    assert.ok(codes.has(code), `${name}: ${[...codes].join(', ')}`);
  }
});

test('two signatures with one id keep their own states', () => {
  const doc = signedDocument();
  const [good, other] = [signatureBy(doc), signatureBy(doc, {}, {}, TEST_SIGNERS.mallory)];
  const DUPLICATE = 'CDX-E-SIGNATURE-ID-DUPLICATE';
  assert.deepEqual(reported(verdictWith(doc, good, other)), [['valid', 'untrusted'], [DUPLICATE]]);
  assert.deepEqual(reported(verdictWith(doc, good, { ...other, id: 't' }, { ...other, id: 's' })), [['valid', 'untrusted', 'untrusted'], [DUPLICATE]]);
  assert.deepEqual(reported(verdictWith(doc, good, { ...other, id: 'S' })), [['valid', 'untrusted'], []]);
  const draft = signedDocument({}, { state: 'draft', signaturePolicy: undefined });
  assert.deepEqual(verdictWith(draft, signatureBy(draft), signatureBy(draft)).codes, [DUPLICATE]);
  const unnamed = [undefined, undefined, null, null, 1, 1].map((id) => ({ ...other, id }));
  assert.deepEqual(verdictWith(doc, good, ...unnamed).codes, [], 'an id that is absent or not a string is not compared');
});

test('a scope that is nested too deeply is an invalid signature', () => {
  const doc = signedDocument();
  const { scope, ...good } = signatureBy(doc);
  const nested = JSON.parse('['.repeat(20000) + ']'.repeat(20000)) as unknown;
  for (const deep of [{ manifest: nested }, { layouts: { 'a.json': nested } }, { other: nested }]) {
    assert.deepEqual(statesWith(doc, { ...good, scope: { ...(scope as object), ...deep } }), ['invalid']);
  }
});

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
