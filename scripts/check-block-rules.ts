#!/usr/bin/env npx tsx

/**
 * Gate: the reference reader and the document oracle judge blocks and marks alike.
 *
 * The reader derives its rules from the schemas and the oracle transcribes them, so a schema
 * change reaches one and not the other. Each field a type's own definition adds, taken from the
 * `positive-core-*` and `positive-extension-*` fixtures, is removed and replaced by each value in
 * a pool, and each object is given the oracle's other field names. The two must report the same
 * codes each time. They must also allow the same characters in an id.
 *
 * Run: `npm run check:block-rules`.
 */

import { spawnSync } from 'child_process';
import * as path from 'path';
import { loadSchema } from './lib/ajv-utils.js';
import { isAnchorId } from './lib/anchor-id.js';
import { nestedBlocks, type NodeRule } from './lib/block-rules.js';
import { CLASSIFIER_CODE, classifyContent, deriveContentVocabulary, supportedVocabulary, type ContentVocabulary } from './lib/content-classifier.js';
import { FIXTURE_CORPUS } from './lib/fixture-corpus.js';
import { isRecord } from './lib/structural-constraints.js';

type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
type Node = { [key: string]: Json };
type Path = ReadonlyArray<string | number>;

const ORACLE = path.resolve(__dirname, '..', 'conformance', 'oracles', 'document_oracle.py');
const VOCAB = deriveContentVocabulary();

/** Every judged type, named `<type> block` or `<type> mark`: `math` is both. */
const RULES: ReadonlyMap<string, NodeRule> = new Map([
  ...[...VOCAB.coreBlocks, ...VOCAB.extensionBlocks].map(([t, r]) => [`${t} block`, r] as const),
  ...[...VOCAB.coreMarks, ...VOCAB.extensionMarks].map(([t, r]) => [`${t} mark`, r] as const),
]);

interface Seed {
  kind: string;
  node: Node;
}

/** Every distinct extension block and mark in the seed fixtures, and every core one in the core fixtures. */
function collectSeeds(): Seed[] {
  const seeds = new Map<string, Seed>();
  for (const c of FIXTURE_CORPUS) {
    const core = c.name.startsWith('positive-core-');
    if (!core && !c.name.startsWith('positive-extension-')) continue;
    const visit = (value: unknown, inMarks: boolean): void => {
      if (Array.isArray(value)) value.forEach((v) => visit(v, inMarks));
      else if (isRecord(value)) {
        const kind = `${String(value.type)} ${inMarks ? 'mark' : 'block'}`;
        const rule = RULES.get(kind);
        if (rule && (core || rule.definition.stem !== 'content')) seeds.set(`${kind} ${JSON.stringify(value)}`, { kind, node: value as Node });
        for (const [k, v] of Object.entries(value)) visit(v, k === 'marks');
      }
    };
    const part = c.recipe.entries.find((e) => e.name === 'content/document.json');
    visit(JSON.parse(part?.text ?? 'null'), false);
  }
  return [...seeds.values()];
}

/** The one type whose seeds must carry the fields every block shares. */
const SHARED_FIELDS_ON = 'paragraph block';

/** Every path a type's own definition adds, list elements as `[]`, stopping at a nested block. */
function declaredPaths(kind: string): Set<string> {
  const out = new Set<string>();
  const { definition, nested: nestedAt } = RULES.get(kind)!;
  const nested = new Set(nestedAt.map((p) => p.join('.')));
  const visit = (schema: unknown, file: string, at: string[]): void => {
    if (!isRecord(schema) || nested.has(at.join('.')) || at[at.length - 1] === 'marks') return;
    if (typeof schema.$ref === 'string') {
      const [base, pointer] = schema.$ref.split('#/$defs/');
      const target = base === '' ? file : base.split('/').pop()!;
      if (pointer !== 'blockBase' || kind === SHARED_FIELDS_ON) visit((loadSchema(target) as { $defs: Node }).$defs[pointer], target, at);
    }
    for (const k of ['allOf', 'anyOf', 'oneOf']) for (const s of (schema[k] as unknown[] | undefined) ?? []) visit(s, file, at);
    for (const k of ['then', 'else']) visit(schema[k], file, at);
    for (const [k, s] of Object.entries((schema.properties ?? {}) as Node)) {
      out.add([...at, k].join('.'));
      visit(s, file, [...at, k]);
    }
    if (schema.items !== undefined) visit(schema.items, file, [...at, '[]']);
  };
  const file = `${definition.stem}.schema.json`;
  visit((loadSchema(file) as { $defs: Node }).$defs[definition.name], file, []);
  return out;
}

/** Every position in a seed, stopping at a nested block and at a text node's marks. */
function positions({ kind, node }: Seed): Path[] {
  const inner = new Set(nestedBlocks(node, RULES.get(kind)!).flatMap((n) => n.elements));
  const out: Path[] = [];
  const visit = (value: unknown, at: Path): void => {
    if (value === null || typeof value !== 'object' || inner.has(value) || at[at.length - 1] === 'marks') return;
    for (const k of Object.keys(value)) {
      const here = [...at, Array.isArray(value) ? Number(k) : k];
      out.push(here);
      visit((value as Node)[k], here);
    }
  };
  visit(node, []);
  return out.filter((p) => p.length > 1 || p[0] !== 'type');
}

const TEXT: Node = { type: 'text', value: 't' };

/** A document's blocks holding the node, under the parent the reader requires if there is one. */
function placed(kind: string, node: Node): Json[] {
  if (kind.endsWith(' mark')) return [{ type: 'paragraph', children: [{ ...TEXT, marks: [node] }] }];
  switch (node.type) {
    case 'tableRow':
      return [{ type: 'table', children: [node] }];
    case 'tableCell':
      return [{ type: 'table', children: [{ type: 'tableRow', children: [node] }] }];
    case 'figcaption':
      return [{ type: 'figure', children: [{ type: 'image', src: 's', alt: 'a' }, node] }];
    default:
      return [node];
  }
}

const generic = (at: Path): string => at.map((k) => (typeof k === 'number' ? '[]' : k)).join('.');

/** Positions this seed leaves out and another seed of its type fills, so that exclusive fields meet. */
function siblings(seed: Node, own: Path[], fields: ReadonlySet<string>): Path[] {
  const valueAt = (at: Path): unknown => at.reduce<unknown>((o, k) => (o as Node)[k as string], seed);
  return [[], ...own].filter((at) => isRecord(valueAt(at))).flatMap((at) => {
    const prefix = at.length === 0 ? '' : `${generic(at)}.`;
    return [...fields]
      .filter((f) => f.startsWith(prefix) && !/[.[]/.test(f.slice(prefix.length)) && !(f.slice(prefix.length) in (valueAt(at) as Node)))
      .map((f) => [...at, f.slice(prefix.length)]);
  });
}

/** Names judged on a core block whose own type does not declare them. */
const JUDGED_ON_ANY = new Set(['id', 'attributes', 'children', 'subfigures', 'marks', 'caption']);

/** `seed` with the names in `names` that its type leaves undeclared added to one of its objects. */
function strangers(seed: Node, own: Path[], fields: ReadonlySet<string>, names: string[]): Node[] {
  // Any typed rule the oracle has for a name refuses one of these.
  const values: Json[] = [null, 1.5, 'x'];
  return [[], ...own].flatMap((at) => {
    const prefix = at.length === 0 ? '' : `${generic(at)}.`;
    const undeclared = names.filter((n) => n !== 'type' && !fields.has(`${prefix}${n}`));
    const extended = (added: string[], value: Json): Node[] => {
      const copy = structuredClone(seed);
      const owner = at.reduce<Json>((o, k) => (o as Node)[k as string], copy);
      if (!isRecord(owner)) return [];
      for (const name of added) (owner as Node)[name] = value;
      return [copy];
    };
    // A name both sides judge is added alone: a defect in it would hide a name only one side judges.
    return [
      ...values.flatMap((value) => extended(undeclared.filter((n) => !JUDGED_ON_ANY.has(n)), value)),
      ...undeclared.filter((n) => JUDGED_ON_ANY.has(n)).flatMap((n) => [...values, [], [TEXT], [{ type: 'break' }]].flatMap((value) => extended([n], value))),
    ];
  });
}

/** Every string an `enum` or `const` in the schemas allows. */
function allowedStrings(node: unknown): string[] {
  if (Array.isArray(node)) return node.flatMap(allowedStrings);
  if (!isRecord(node)) return [];
  const own = [node.const, ...(Array.isArray(node.enum) ? node.enum : [])].filter((v): v is string => typeof v === 'string');
  return [...own, ...Object.values(node).flatMap(allowedStrings)];
}

/** Each numeric bound the schemas set, and the integers on either side of it. */
function bounds(node: unknown): number[] {
  if (Array.isArray(node)) return node.flatMap(bounds);
  if (!isRecord(node)) return [];
  const own = [node.minimum, node.maximum].filter((v): v is number => typeof v === 'number');
  return [...own.flatMap((n) => [n - 1, n, n + 1]), ...Object.values(node).flatMap(bounds)];
}

function valuePool(oracleStrings: string[]): Json[] {
  const files = [...new Set([...RULES.values()].map((r) => `${r.definition.stem}.schema.json`))];
  const schemas = files.map((f) => loadSchema(f));
  const paragraph: Json = { type: 'paragraph', children: [TEXT] };
  return [
    null, true, false, 1.5, '', 'x', 'a b', 'a:b', 'a.b_c-d', '#a', '#', '#a b', '#a:b', '#a.b_c-d', '#a/x', '#a\n', '#a/1\n', 'https://example.com/',
    [], [null], [1], ['x'], [[1]], [{}], [TEXT], [TEXT, TEXT], [{ ...TEXT, marks: [] }], [paragraph], [{ type: 'paragrph' }], [{ type: 'x:y' }], [{ type: 'tableRow', children: [] }],
    [{ type: 'text', value: 't', marks: ['itlaic', { type: 'glossary' }] }],
    {}, TEXT, paragraph, { type: 'paragrph' }, { type: 'x:y' },
    ...new Set([...schemas.flatMap(bounds), 0, 1, -1]),
    ...new Set([...schemas.flatMap(allowedStrings), ...oracleStrings]),
  ];
}

/** `seed` with the value at `at` replaced, or removed when `value` is undefined. */
function changed(seed: Node, at: Path, value: Json | undefined): Node {
  const copy = structuredClone(seed);
  const owner = at.slice(0, -1).reduce<Json>((o, k) => (o as Node)[k as string], copy) as Node;
  const key = at[at.length - 1] as string;
  if (value !== undefined) owner[key] = structuredClone(value);
  else if (Array.isArray(owner)) owner.splice(Number(key), 1);
  else delete owner[key];
  return copy;
}

function runOracle(mode: string[], input = ''): string {
  const run = spawnSync('python3', [ORACLE, ...mode], { input, encoding: 'utf8', maxBuffer: 1 << 28 });
  if (run.error) throw run.error;
  if (run.status !== 0) throw new Error(`document_oracle.py ${mode.join(' ')} exited with ${run.status ?? run.signal}: ${run.stderr}`);
  return run.stdout;
}

function main(): void {
  const problems: string[] = [];
  const rules = JSON.parse(runOracle(['rules'])) as Record<'blocks' | 'marks' | 'strings' | 'fields', string[]> & { refusedInId: number[] };
  const judged = new Set([...rules.blocks.map((t) => `${t} block`), ...rules.marks.map((t) => `${t} mark`)]);
  const oneSided = [
    ...[...RULES.keys()].filter((k) => !judged.has(k)).map((k) => `${k} (reader)`),
    ...[...judged].filter((k) => !RULES.has(k)).map((k) => `${k} (oracle)`),
  ];
  if (oneSided.length > 0) problems.push(`judged on one side only: ${oneSided.join(', ')}`);
  const refused = new Set(rules.refusedInId);
  const differing = Array.from({ length: 0x110000 }, (_, c) => c).filter((c) => isAnchorId(String.fromCodePoint(c)) === refused.has(c));
  if (differing.length > 0) problems.push(`allowed in an id on one side only: ${differing.slice(0, 10).map((c) => `U+${c.toString(16)}`).join(', ')}`);
  const seeds = collectSeeds();

  const absent = [...RULES.keys()].filter((k) => !seeds.some((s) => s.kind === k));
  if (absent.length > 0) problems.push(`no seed fixture holds: ${absent.join(', ')}`);
  const fieldsOf = new Map<string, Set<string>>();
  for (const seed of seeds) {
    const fields = fieldsOf.get(seed.kind) ?? new Set<string>();
    for (const p of positions(seed)) fields.add(generic(p));
    fieldsOf.set(seed.kind, fields);
  }
  for (const [kind, fields] of fieldsOf) {
    const missing = [...declaredPaths(kind)].filter((f) => f !== 'type' && !fields.has(f));
    if (missing.length > 0) problems.push(`no seed ${kind} carries: ${missing.join(', ')}`);
  }

  const pool = valuePool(rules.strings);
  const cases: Array<{ kind: string; blocks: Json[] }> = [];
  for (const { kind, node } of seeds) {
    const add = (changedNode: Node): void => void cases.push({ kind, blocks: placed(kind, changedNode) });
    const own = positions({ kind, node });
    add(node);
    for (const at of own) add(changed(node, at, undefined));
    for (const stranger of strangers(node, own, declaredPaths(kind), rules.fields)) add(stranger);
    for (const at of [...own, ...siblings(node, own, fieldsOf.get(kind)!)]) for (const value of pool) add(changed(node, at, value));
  }

  const outcomes = new Map([...RULES.keys()].map((k) => [k, new Set<boolean>()]));
  const malformed: string[] = [
    CLASSIFIER_CODE.BLOCK_MALFORMED,
    CLASSIFIER_CODE.EXTENSION_BLOCK_MALFORMED,
    CLASSIFIER_CODE.MARK_MALFORMED,
    CLASSIFIER_CODE.EXTENSION_MARK_MALFORMED,
  ];
  const compare = (sample: typeof cases, vocab: ContentVocabulary, mode: string[], seen: (kind: string, codes: string[]) => void): void => {
    const answers = runOracle(mode, `${sample.map((c) => JSON.stringify(c.blocks)).join('\n')}\n`).trimEnd().split('\n');
    if (answers.length !== sample.length) throw new Error(`document_oracle.py answered ${answers.length} of ${sample.length} cases`);
    let differing = 0;
    sample.forEach(({ kind, blocks }, i) => {
      const codes = [...new Set(classifyContent({ version: '0.1', blocks }, vocab).map((f) => f.code))].sort();
      seen(kind, codes);
      if (JSON.stringify(codes) === JSON.stringify(JSON.parse(answers[i]))) return;
      differing++;
      if (differing <= 10) problems.push(`${mode.join(' ')}: reader ${JSON.stringify(codes)}, oracle ${answers[i]}: ${JSON.stringify(blocks)}`);
    });
    if (differing > 10) problems.push(`… and ${differing - 10} more`);
  };
  compare(cases, VOCAB, ['classify'], (kind, codes) => outcomes.get(kind)?.add(codes.some((c) => malformed.includes(c))));
  // The rules are the same without the extensions, so a sample is enough to compare which of them apply.
  // A stride that divides the pool would try the same few values at every position.
  const stride = [7, 11, 13].find((n) => pool.length % n !== 0) ?? 1;
  const without = cases.filter((_, i) => i % stride === 0);
  compare(without, supportedVocabulary(VOCAB, new Set()), ['classify', 'core'], () => {});
  for (const [kind, seen] of outcomes) if (seen.size < 2) problems.push(`${kind}: every case has the same outcome, so nothing was compared`);

  if (problems.length > 0) {
    console.error('✗ block rules:');
    for (const p of problems) console.error(`  ${p}`);
    process.exit(1);
  }
  console.log(`✓ block rules: reader and oracle agree on ${cases.length} cases over ${RULES.size} types, and on ${without.length} of them without the extensions`);
}

main();
