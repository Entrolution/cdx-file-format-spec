/**
 * Conformance fixtures for an invalid anchor position, a footnote key that is repeated or matches
 * nothing, and a text node whose `marks` is not an array.
 *
 * An expected verdict is transcribed from the section that its case cites, not read back from the
 * reader.
 */

import { hashBytes } from './canonicalize.js';
import type { Disposition } from './disposition.js';
import type { AuthoredCase } from './fixture-corpus.js';

type Json = Record<string, unknown>;

const DUBLIN_CORE = '{"version":"1.1","terms":{"title":"Content Rules","creator":"A. Author"}}';

/** A document with these blocks, a draft unless `manifest` says otherwise. */
function documentOf(blocks: Json[], manifest: Json): AuthoredCase['recipe'] {
  const content = JSON.stringify({ version: '0.1', blocks });
  return {
    entries: [
      {
        name: 'manifest.json',
        text: JSON.stringify({
          cdx: '0.1',
          id: 'pending',
          state: 'draft',
          created: '2025-01-10T08:00:00Z',
          modified: '2025-01-10T08:00:00Z',
          content: { path: 'content/document.json', hash: hashBytes('sha256', Buffer.from(content)) },
          metadata: { dublinCore: 'metadata/dublin-core.json' },
          ...manifest,
        }),
      },
      { name: 'content/document.json', text: content },
      { name: 'metadata/dublin-core.json', text: DUBLIN_CORE },
    ],
  };
}

/** A case that expects exactly `disposition`, with a finding of that disposition for each code. */
const expecting = (disposition: Disposition, codes: string[], clause: string, ...extensions: string[]) =>
  (name: string, description: string, blocks: Json[], manifest: Json = {}): AuthoredCase => ({
    name, description, layer: 'document', requires: ['container', 'document', ...extensions.map((e) => `ext:${e}`)], clause,
    recipe: documentOf(blocks, manifest),
    expect: {
      documentDisposition: { atLeast: disposition, atMost: disposition },
      findings: codes.map((code) => ({ code, atLeast: disposition, atMost: disposition })),
    },
  });

const text = (value: string, marks?: unknown): Json => ({ type: 'text', value, ...(marks === undefined ? {} : { marks }) });
const paragraph = (value: string, marks?: unknown): Json => ({ type: 'paragraph', children: [text(value, marks)] });
const link = (href: string): Json => paragraph('see', [{ type: 'link', href }]);
const P1: Json = { ...paragraph('Hello, world!'), id: 'p1' };

const POSITION_CLAUSE = 'Anchors and References sections 2.1, 7.2, 7.3; State Machine section 5.4.2';
const invalidLink = expecting('WARNING', ['CDX-E-ANCHOR-POSITION-INVALID'], POSITION_CLAUSE);

const FOOTNOTE_CLAUSE = 'Semantic Extension section 4.5.2; State Machine section 5.4.2';
const note = (keys: Json): Json => ({ type: 'semantic:footnote', ...keys, content: 'note' });
const repeatedKey = expecting('WARNING', ['CDX-E-FOOTNOTE-KEY-DUPLICATE'], FOOTNOTE_CLAUSE, 'semantic');

const MARKS_CLAUSE = 'Content Blocks sections 4, 5; Document Hashing section 4.3.1 item 3; State Machine section 5.4.2';
const badMarks = expecting('WARNING', ['CDX-E-BLOCK-MALFORMED', 'CDX-E-DOCUMENT-ID-UNCOMPUTABLE'], MARKS_CLAUSE);

export const CONTENT_RULE_FIXTURES: AuthoredCase[] = [
  invalidLink('warn-anchor-position-invalid-reversed', 'A link points to `#p1/4-2`, a range that ends before it starts.', [P1, link('#p1/4-2')]),
  invalidLink('warn-anchor-position-invalid-empty', 'A link points to `#p1/3-3`, a range that ends where it starts.', [P1, link('#p1/3-3')]),
  invalidLink('warn-anchor-position-invalid-not-a-number', 'A link points to `#p1/abc`. The block exists, and `abc` is neither an offset nor a range.', [P1, link('#p1/abc')]),
  invalidLink('warn-anchor-position-invalid-slash-only', 'A link points to `#p1/`, with nothing after the slash.', [P1, link('#p1/')]),
  invalidLink('warn-anchor-position-invalid-three-numbers', 'A link points to `#p1/1-2-3`, which is neither an offset nor a range.', [P1, link('#p1/1-2-3')]),
  invalidLink('warn-anchor-position-invalid-on-anchor-mark', 'A link points to offset 0 in an `anchor` mark, which has no positions.',
    [paragraph('Hello', [{ type: 'anchor', id: 'spot' }]), link('#spot/0')]),
  invalidLink('warn-anchor-position-invalid-on-container', 'A link points to offset 0 in a `blockquote`, which has no text of its own.',
    [{ type: 'blockquote', id: 'quote', children: [paragraph('Hello')] }, link('#quote/0')]),
  expecting('WARNING', ['CDX-E-ANCHOR-POSITION-INVALID'], POSITION_CLAUSE, 'academic')(
    'warn-anchor-position-invalid-on-equation-line', 'A link points to offset 0 in a line of an equation group. The line has an `id` and no text of its own.',
    [{ type: 'academic:equation-group', id: 'group', lines: [{ value: 'a=b', id: 'eq1' }] }, link('#eq1/0')]),
  expecting('WARNING', ['CDX-E-ANCHOR-DANGLING', 'CDX-E-ANCHOR-POSITION-INVALID'], POSITION_CLAUSE)(
    'warn-anchor-position-invalid-and-dangling', 'A link points to `#gone/4-2`. No block has that id, and the range ends before it starts.', [P1, link('#gone/4-2')]),
  expecting('WARNING', ['CDX-E-BLOCK-REFERENCE-POSITION-INVALID'], POSITION_CLAUSE, 'semantic')(
    'warn-block-reference-position-invalid', 'A `semantic:ref` block points to `#p1/4-2`, a range that ends before it starts.',
    [P1, { type: 'semantic:ref', target: '#p1/4-2' }]),
  expecting('WARNING', ['CDX-E-CROSS-REFERENCE-POSITION-INVALID'], POSITION_CLAUSE, 'academic')(
    'warn-cross-reference-position-invalid', 'A theorem reference points to offset 0 in a theorem, which has no text of its own.',
    [{ type: 'academic:theorem', id: 'main', variant: 'lemma', children: [paragraph('Statement')] },
      paragraph('see', [{ type: 'academic:theorem-ref', target: '#main/0' }])]),

  expecting('WARNING', ['CDX-E-FOOTNOTE-REFERENCE-DANGLING'], FOOTNOTE_CLAUSE, 'semantic')(
    'warn-footnote-id-dangling-number-matches', 'A footnote mark has an `id` that no footnote has. Its number is the number of a footnote, which a mark with an `id` does not resolve by.',
    [paragraph('a', [{ type: 'footnote', number: 1, id: 'gone' }]), note({ id: 'fn1', number: 1 })]),
  expecting('WARNING', ['CDX-E-FOOTNOTE-REFERENCE-DANGLING'], FOOTNOTE_CLAUSE, 'semantic')(
    'warn-footnote-id-of-a-paragraph', 'The `id` of a footnote mark is the `id` of a paragraph and of no footnote.',
    [{ ...paragraph('a', [{ type: 'footnote', number: 1, id: 'p1' }]), id: 'p1' }, note({ id: 'fn1', number: 1 })]),
  expecting('WARNING', ['CDX-E-FOOTNOTE-REFERENCE-AMBIGUOUS'], FOOTNOTE_CLAUSE, 'semantic')(
    'warn-footnote-reference-ambiguous-with-ids', 'Two footnotes have the number 1, and each has an `id`, so they may share it. A footnote mark has the number and no `id`, so it does not say which one it means.',
    [paragraph('a', [{ type: 'footnote', number: 1 }]), note({ id: 'fn1', number: 1 }), note({ id: 'fn2', number: 1 })]),
  repeatedKey('warn-footnote-number-repeated', 'Two footnotes without an `id` have the number 1, and no footnote mark in the document has that number.',
    [paragraph('a'), note({ number: 1 }), note({ number: 1 })]),
  repeatedKey('warn-footnote-number-repeated-one-id', 'Two footnotes have the number 1, and only one of them has an `id`. The footnote mark names that one by its `id`.',
    [paragraph('a', [{ type: 'footnote', number: 1, id: 'fn1' }]), note({ id: 'fn1', number: 1 }), note({ number: 1 })]),
  repeatedKey('warn-footnote-symbol-repeated', 'Two footnotes without an `id` have the symbol `dagger`, and no footnote mark in the document has that symbol.',
    [paragraph('a'), note({ symbol: 'dagger' }), note({ symbol: 'dagger' })]),
  expecting('IGNORE', ['CDX-E-BLOCK-TYPE-UNKNOWN-NAMESPACED'], 'Semantic Extension section 4.5.2; State Machine section 5.4.3', 'semantic')(
    'ignore-footnote-number-repeated-in-unrecognized-block', 'A footnote without an `id` has the number 1, and so has a footnote inside a block of an unrecognized namespaced type. A reader does not compare the two.',
    [note({ number: 1 }), { type: 'vendor:notes', children: [note({ number: 1 })] }]),

  badMarks('warn-text-marks-not-an-array', 'The `marks` of a text node is one `anchor` mark, not an array of marks. The content has no document ID, and the `id` in the manifest is not one.',
    [P1, paragraph('x', { type: 'anchor', id: 'spot' })], { id: `sha256:${'0'.repeat(64)}`, state: 'review' }),
  badMarks('warn-text-marks-null', 'The `marks` of a text node is `null`.', [paragraph('x', null)]),
  expecting('IGNORE', [], 'Content Blocks section 3.1; Document Hashing section 4.3.1 item 3')(
    'positive-attributes-marks-not-an-array', 'An object beneath `attributes` has the shape of a text node, and its `marks` is a string. It is data there, so nothing is wrong with the document.',
    [{ ...P1, attributes: { semantic: { '@type': 'Quotation', note: text('x', 'bold') } } }]),
];
