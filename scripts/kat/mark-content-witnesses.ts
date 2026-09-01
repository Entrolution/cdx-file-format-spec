#!/usr/bin/env npx tsx

/**
 * Baseline witnesses for #121 PR 2 — the transforms reaching a mark's `content`.
 *
 * NOT a gate. A diagnostic: one document per consumer of the premise "canon does not reach
 * inside a text node's `marks`", each paired with the same payload in ordinary block content.
 * Run it before and after changing the transform; every row where `mark` and `block` disagree
 * is a consumer the change must move, and every row where they agree must stay agreeing.
 *
 * The first attempt at that change was reverted because three consumers were missed — the raw
 * merge model, the derived-field suppression, and the asset resolver — each producing a defect
 * no gate caught. Two more live in the Python oracle and were found only by enumeration.
 *
 *   npx tsx scripts/kat/mark-content-witnesses.ts
 */

import { canonicalContent, collectDefinedIds, collectStoredTextViolations, computeDocumentId, parseStrictJson } from '../lib/canonicalize.js';
import { buildZip, type ZipEntryRecipe } from '../lib/zip-writer.js';
import { readArchive } from '../lib/zip-reader.js';
import { documentVerdict, type ReaderSupport } from '../lib/document-verdict.js';
import { deriveContentVocabulary } from '../lib/content-classifier.js';
import { getValidator } from '../lib/part-schema.js';
import { createHash } from 'crypto';

const VOCAB = deriveContentVocabulary();
const SUPPORT: ReaderSupport = { major: 0, minor: 1, extensions: new Set<string>() };
const DC = '{"version":"1.1","terms":{"title":"T","creator":"C"}}';
const v = getValidator('content.schema.json');

const inFoot = (body: string) => `{"version":"0.1","blocks":[{"type":"paragraph","children":[{"type":"text","value":"see","marks":[{"type":"presentation:footnote","content":[${body}]}]}]}]}`;
const inBlock = (body: string) => `{"version":"0.1","blocks":[${body}]}`;

const verdictOf = (content: string) => {
  const hash = 'sha256:' + createHash('sha256').update(content, 'utf8').digest('hex');
  const entries: ZipEntryRecipe[] = [
    { name: 'manifest.json', text: JSON.stringify({ cdx: '0.1', id: 'pending', state: 'draft',
      created: '2025-01-10T08:00:00Z', modified: '2025-01-10T08:00:00Z',
      content: { path: 'content/document.json', hash },
      metadata: { dublinCore: 'metadata/dublin-core.json' } }) },
    { name: 'content/document.json', text: content },
    { name: 'metadata/dublin-core.json', text: DC }];
  const bytes = buildZip({ entries });
  const r = documentVerdict(bytes, readArchive(bytes), SUPPORT, VOCAB);
  return `${r.documentDisposition}${r.findings.length ? ' [' + [...new Set(r.findings.map((f) => f.code))].sort().join(',') + ']' : ''}`;
};

const row = (site: string, body: string) => {
  for (const [where, content] of [['mark ', inFoot(body)], ['block', inBlock(body)]] as const) {
    let canon: string;
    try { canonicalContent({ manifest: '{}', content, dublinCore: DC }); canon = 'accepts'; }
    catch (e) { canon = 'THROWS'; }
    const scan = collectStoredTextViolations(parseStrictJson(content))?.code ?? '—';
    const dup = collectDefinedIds(parseStrictJson(content), { rawInput: true }).duplicates;
    console.log(`  ${site.padEnd(34)} ${where}  schema=${v(parseStrictJson(content)) ? 'ok ' : 'BAD'} canon=${canon.padEnd(7)} scan=${scan.padEnd(28)} rawdup=${JSON.stringify(dup).padEnd(9)} verdict=${verdictOf(content)}`);
  }
};

console.log('SITE 1/5  merge model (walkContentNodes / _walk_content)');
row('dup anchor id on merged text', '{"type":"paragraph","children":[{"type":"text","value":"a","marks":[{"type":"anchor","id":"dup"}]},{"type":"text","value":"b","marks":[{"type":"anchor","id":"dup"}]}]}');
console.log('SITE 2/4/6  derived-field suppression (scan / oracle)');
row('crdt holding a non-NFC string', '{"type":"paragraph","crdt":{"s":"cafe\\u0301"},"children":[]}');
row('codeBlock tokens, non-NFC', '{"type":"codeBlock","children":[{"type":"text","value":"k"}],"tokens":[{"type":"keyword","value":"cafe\\u0301"}]}');
console.log('SITE 3/7  asset resolution (resolver / _asset_reference_findings)');
row('image src -> no such asset', '{"type":"image","src":"assets/images/GHOST.svg","alt":"x"}');
// SITE 9 is not an `inTextMarks` consumer — it is the `attributes` barrier, which must reach
// THROUGH the mark-content recursion once that exists. Without the flag threaded in, canon
// merges inside `attributes` and rejects the merged non-NFC string: a conformant document
// REJECTED, which is the defect this whole issue exists to remove, one position over.
console.log('SITE 9  the attributes barrier, through a mark');
{
  const c = '{"version":"0.1","blocks":[{"type":"paragraph","attributes":{"semantic":{"@type":"Q","children":[{"type":"text","value":"x","marks":[{"type":"presentation:footnote","content":[{"type":"text","value":"cafe"},{"type":"text","value":"\\u0301"}]}]}]}},"children":[]}]}';
  let canon: string;
  try { canonicalContent({ manifest: '{}', content: c, dublinCore: DC }); canon = 'accepts'; }
  catch { canon = 'THROWS'; }
  console.log(`  split run in a footnote UNDER attributes  mark   schema=${v(parseStrictJson(c)) ? 'ok ' : 'BAD'} canon=${canon.padEnd(7)} scan=${collectStoredTextViolations(parseStrictJson(c))?.code ?? '—'}`);
  console.log('  (must stay accepts/silent — a REJECT here means the barrier did not reach through the mark)');
}

console.log('SITE 8  _footnote_findings');
row('a footnote mark with no target', '{"type":"paragraph","children":[{"type":"text","value":"t","marks":[{"type":"footnote","number":1}]}]}');
