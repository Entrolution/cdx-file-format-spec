#!/usr/bin/env npx tsx

/**
 * Gate: the reference reader and the document oracle judge extension blocks and marks alike.
 *
 * The reader derives its rules from the extension schemas and the oracle transcribes them, so a
 * schema change reaches one and not the other. Each field a type's own definition adds, taken
 * from the `positive-extension-*` fixtures, is removed and replaced by each value in a pool, and
 * each object is given the oracle's other field names. The two must report the same codes each time.
 *
 * Run: `npm run check:extension-rules`.
 */

import { spawnSync } from 'child_process';
import * as path from 'path';
import { loadSchema } from './lib/ajv-utils.js';
import { CLASSIFIER_CODE, classifyContent, deriveContentVocabulary } from './lib/content-classifier.js';
import { nestedBlocks } from './lib/extension-content.js';
import { FIXTURE_CORPUS } from './lib/fixture-corpus.js';
import { isRecord } from './lib/structural-constraints.js';

type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
type Node = { [key: string]: Json };
type Path = ReadonlyArray<string | number>;

const ORACLE = path.resolve(__dirname, '..', 'conformance', 'oracles', 'document_oracle.py');
const SEEDS = /^positive-extension-/;
const VOCAB = deriveContentVocabulary();
const TYPES = new Map([...VOCAB.extensionBlocks, ...VOCAB.extensionMarks]);

/** Every extension block and mark in the seed fixtures. */
function collectSeeds(): Node[] {
  const seeds: Node[] = [];
  const visit = (value: unknown): void => {
    if (Array.isArray(value)) value.forEach(visit);
    else if (isRecord(value)) {
      if (typeof value.type === 'string' && TYPES.has(value.type)) seeds.push(value as Node);
      Object.values(value).forEach(visit);
    }
  };
  for (const c of FIXTURE_CORPUS.filter((f) => SEEDS.test(f.name))) {
    const part = c.recipe.entries.find((e) => e.name === 'content/document.json');
    visit(JSON.parse(part?.text ?? 'null'));
  }
  return seeds;
}

/** Every path a type's own definition adds, list elements as `[]`, stopping at a nested block. */
function declaredPaths(type: string): Set<string> {
  const out = new Set<string>();
  const nested = new Set(TYPES.get(type)!.nested.map((p) => p.join('.')));
  const visit = (schema: unknown, file: string, at: string[]): void => {
    if (!isRecord(schema) || nested.has(at.join('.'))) return;
    if (typeof schema.$ref === 'string') {
      const [base, pointer] = schema.$ref.split('#/$defs/');
      const target = base === '' ? file : base.split('/').pop()!;
      if (pointer !== 'blockBase') visit((loadSchema(target) as { $defs: Node }).$defs[pointer], target, at);
    }
    for (const k of ['allOf', 'anyOf', 'oneOf']) for (const s of (schema[k] as unknown[] | undefined) ?? []) visit(s, file, at);
    for (const k of ['then', 'else']) visit(schema[k], file, at);
    for (const [k, s] of Object.entries((schema.properties ?? {}) as Node)) {
      out.add([...at, k].join('.'));
      visit(s, file, [...at, k]);
    }
    if (schema.items !== undefined) visit(schema.items, file, [...at, '[]']);
  };
  const file = `${TYPES.get(type)!.extension.slice('cdx.'.length)}.schema.json`;
  const defs = Object.values((loadSchema(file) as { $defs: Node }).$defs);
  const own = defs.find((d) => JSON.stringify(d).includes(`"type":{"const":"${type}"`));
  visit(own, file, []);
  return out;
}

/** Every position in a seed, stopping at a nested block. */
function positions(seed: Node): Path[] {
  const inner = new Set(nestedBlocks(seed, TYPES.get(seed.type as string)!).flatMap((n) => n.elements));
  const out: Path[] = [];
  const visit = (value: unknown, at: Path): void => {
    if (value === null || typeof value !== 'object' || inner.has(value)) return;
    for (const k of Object.keys(value)) {
      const here = [...at, Array.isArray(value) ? Number(k) : k];
      out.push(here);
      visit((value as Node)[k], here);
    }
  };
  visit(seed, []);
  return out.filter((p) => p.length > 1 || p[0] !== 'type');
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

/** `seed` with every name in `names` that its type leaves undeclared added to one of its objects. */
function strangers(seed: Node, own: Path[], fields: ReadonlySet<string>, names: string[]): Node[] {
  // Any typed rule the oracle has for a name refuses one of these.
  const values: Json[] = [null, 1.5, 'x'];
  return [[], ...own].flatMap((at) => {
    const prefix = at.length === 0 ? '' : `${generic(at)}.`;
    const undeclared = names.filter((n) => n !== 'type' && !fields.has(`${prefix}${n}`));
    return values.flatMap((value) => {
      const copy = structuredClone(seed);
      const owner = at.reduce<Json>((o, k) => (o as Node)[k as string], copy);
      if (!isRecord(owner)) return [];
      for (const name of undeclared) (owner as Node)[name] = value;
      return [copy];
    });
  });
}

/** Every string an `enum` or `const` in the extension schemas allows. */
function allowedStrings(node: unknown): string[] {
  if (Array.isArray(node)) return node.flatMap(allowedStrings);
  if (!isRecord(node)) return [];
  const own = [node.const, ...(Array.isArray(node.enum) ? node.enum : [])].filter((v): v is string => typeof v === 'string');
  return [...own, ...Object.values(node).flatMap(allowedStrings)];
}

/** Each numeric bound the extension schemas set, and the integer below it. */
function bounds(node: unknown): number[] {
  if (Array.isArray(node)) return node.flatMap(bounds);
  if (!isRecord(node)) return [];
  const own = [node.minimum, node.maximum].filter((v): v is number => typeof v === 'number');
  return [...own.flatMap((n) => [n, n - 1]), ...Object.values(node).flatMap(bounds)];
}

function valuePool(oracleStrings: string[]): Json[] {
  const files = [...new Set([...TYPES.values()].map((t) => `${t.extension.slice('cdx.'.length)}.schema.json`))];
  const schemas = files.map((f) => loadSchema(f));
  const text: Json = { type: 'text', value: 't' };
  const paragraph: Json = { type: 'paragraph', children: [text] };
  return [
    null, true, false, 1.5, '', 'x', 'a b', 'a:b', 'a.b_c-d', '#a', '#', '#a b', '#a:b', '#a.b_c-d', '#a/x', '#a\n', '#a/1\n', 'https://example.com/',
    [], [null], [1], ['x'], [[1]], [{}], [text], [paragraph], [{ type: 'paragrph' }], [{ type: 'x:y' }], [{ type: 'tableRow', children: [] }],
    [{ type: 'text', value: 't', marks: ['itlaic', { type: 'glossary' }] }],
    {}, text, paragraph, { type: 'paragrph' }, { type: 'x:y' },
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

function runOracle(mode: string, input = ''): string {
  const run = spawnSync('python3', [ORACLE, mode], { input, encoding: 'utf8', maxBuffer: 1 << 28 });
  if (run.error) throw run.error;
  if (run.status !== 0) throw new Error(`document_oracle.py ${mode} exited with ${run.status ?? run.signal}: ${run.stderr}`);
  return run.stdout;
}

function main(): void {
  const problems: string[] = [];
  const rules = JSON.parse(runOracle('rules')) as { types: string[]; strings: string[]; fields: string[] };
  const oneSided = [
    ...[...TYPES.keys()].filter((t) => !rules.types.includes(t)).map((t) => `${t} (reader)`),
    ...rules.types.filter((t) => !TYPES.has(t)).map((t) => `${t} (oracle)`),
  ];
  if (oneSided.length > 0) problems.push(`judged on one side only: ${oneSided.join(', ')}`);
  const seeds = collectSeeds();

  const absent = [...TYPES.keys()].filter((t) => !seeds.some((s) => s.type === t));
  if (absent.length > 0) problems.push(`no seed fixture holds: ${absent.join(', ')}`);
  const fieldsOf = new Map<string, Set<string>>();
  for (const seed of seeds) {
    const fields = fieldsOf.get(seed.type as string) ?? new Set<string>();
    for (const p of positions(seed)) fields.add(generic(p));
    fieldsOf.set(seed.type as string, fields);
  }
  for (const [type, fields] of fieldsOf) {
    const missing = [...declaredPaths(type)].filter((f) => f !== 'type' && !fields.has(f));
    if (missing.length > 0) problems.push(`no seed ${type} carries: ${missing.join(', ')}`);
  }

  const pool = valuePool(rules.strings);
  const cases: Json[][] = [];
  const add = (node: Node): void => {
    const isMark = VOCAB.extensionMarks.has(node.type as string);
    cases.push([isMark ? { type: 'paragraph', children: [{ type: 'text', value: 't', marks: [node] }] } : node]);
  };
  for (const seed of seeds) {
    const own = positions(seed);
    for (const at of own) add(changed(seed, at, undefined));
    for (const node of strangers(seed, own, declaredPaths(seed.type as string), rules.fields)) add(node);
    for (const at of [...own, ...siblings(seed, own, fieldsOf.get(seed.type as string)!)]) for (const value of pool) add(changed(seed, at, value));
  }

  const answers = runOracle('classify', cases.map((c) => JSON.stringify(c)).join('\n') + '\n').trimEnd().split('\n');
  if (answers.length !== cases.length) throw new Error(`the oracle answered ${answers.length} of ${cases.length} cases`);

  const outcomes = new Map([...TYPES.keys()].map((t) => [t, new Set<boolean>()]));
  const malformed: string[] = [CLASSIFIER_CODE.EXTENSION_BLOCK_MALFORMED, CLASSIFIER_CODE.EXTENSION_MARK_MALFORMED];
  let differing = 0;
  cases.forEach((blocks, i) => {
    const codes = [...new Set(classifyContent({ version: '0.1', blocks }, VOCAB).map((f) => f.code))].sort();
    const block = blocks[0] as Node;
    const type = TYPES.has(block.type as string) ? (block.type as string) : (((block.children as Node[])[0].marks as Node[])[0].type as string);
    outcomes.get(type)?.add(codes.some((c) => malformed.includes(c)));
    if (JSON.stringify(codes) === JSON.stringify(JSON.parse(answers[i]))) return;
    differing++;
    if (differing <= 10) problems.push(`reader ${JSON.stringify(codes)}, oracle ${answers[i]}: ${JSON.stringify(block)}`);
  });
  if (differing > 10) problems.push(`… and ${differing - 10} more`);
  for (const [type, seen] of outcomes) if (seen.size < 2) problems.push(`${type}: every case has the same outcome, so nothing was compared`);

  if (problems.length > 0) {
    console.error('✗ extension rules:');
    for (const p of problems) console.error(`  ${p}`);
    process.exit(1);
  }
  console.log(`✓ extension rules: reader and oracle agree on ${cases.length} cases over ${TYPES.size} types`);
}

main();
