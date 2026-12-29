#!/usr/bin/env npx tsx

/**
 * Gate: the transcribed block-content position sets match what the published schemas declare.
 *
 * WHY THIS EXISTS. §4.3.1 item 4 and §4.3.2 item 2 are scoped to block content
 * (`BLOCK_CONTENT_KEYS`), and BOTH implementations transcribe that set rather than deriving
 * it — the reference because it is a specification's canonicalizer and stays a pure function
 * of its inputs, the Python oracle because deriving from the same schema as the reference
 * would make the two share any error in it. The failure mode of transcription is a new block
 * type whose rich text array reaches the schema and neither set.
 *
 * Each transcription is compared against the SCHEMA, not against the other: two that agree
 * with one another and disagree with the schema is the case worth failing.
 *
 * Run: `npm run check:block-content-positions`.
 */

import * as fs from 'fs';
import * as path from 'path';
import { BLOCK_CONTENT_KEYS, CONTENT_BARRIER_KEY, ID_ARRAYS, SINGLE_BLOCK_KEYS, SUB_BLOCK_ID_ARRAYS } from './lib/canonicalize.js';
import { createAjv, loadSchema } from './lib/ajv-utils.js';

// Resolved from this file rather than from the cwd, so the gate reads the same schemas
// whichever directory `npm run` is invoked from.
const repoRoot = path.resolve(__dirname, '..');
const schemasDir = path.join(repoRoot, 'schemas');
const REFERENCE_LABEL = 'scripts/lib/canonicalize.ts';
const ORACLE_LABEL = 'conformance/oracles/document_oracle.py';
const CONTENT_ID = 'https://cdx.dev/schemas/content.schema.json';

type Node = Record<string, unknown>;

/** Schema file name to parsed schema. */
type Schemas = Map<string, Node>;

/**
 * The keys §4.3.1 item 4 names. Pinned by name because the derivation cannot report a key it
 * failed to see, and both transcriptions could have lost the same one.
 */
const TEXT_KEYS: ReadonlySet<string> = new Set(['blocks', 'caption', 'children', 'content', 'hints', 'preamble']);

/**
 * Arrays of blocks that no schema lets hold a text node. Neither rule can act on conformant
 * content there, so §4.3.1 item 4 does not name them; a new one still has to be classified.
 */
const BLOCK_ONLY_KEYS: ReadonlySet<string> = new Set(['exercises']);

/** The arrays of untyped sub-blocks §4.3.1 item 5 names. Pinned: an `id` alone does not make an item one. */
const SUB_BLOCK_KEYS: readonly string[] = ['lines', 'subfigures'];

const SINGLE = ['items', 'contains', 'unevaluatedItems', 'additionalProperties', 'unevaluatedProperties', 'if', 'then', 'else'] as const;
const LISTS = ['allOf', 'anyOf', 'oneOf', 'prefixItems'] as const;
const MAPS = ['properties', 'patternProperties', 'dependentSchemas', '$defs'] as const;

const isNode = (v: unknown): v is Node => v !== null && typeof v === 'object' && !Array.isArray(v);
const sorted = (s: Iterable<string>): string[] => [...s].sort();

interface Positions {
  /** Key to the definitions declaring it as an array some schema lets hold a text node. */
  text: Map<string, Set<string>>;
  /** Likewise, for arrays of blocks that exclude a text node. */
  blockOnly: Map<string, Set<string>>;
  /** Likewise, for a key holding one block. */
  single: Map<string, Set<string>>;
}

/** Reference resolution over a set of schemas. */
class SchemaGraph {
  private readonly byId = new Map<string, Node>();
  /** Absolute URI of every object in every schema, which is also what makes a local ref resolvable. */
  private readonly uri = new Map<Node, string>();
  private readonly textAdmission = new Map<Node, boolean>();
  private ajv: ReturnType<typeof createAjv> | null = null;
  private blockSchemas: Set<Node> | null = null;

  constructor(private readonly schemas: Schemas) {
    for (const [file, schema] of schemas) {
      if (typeof schema.$id !== 'string') throw new Error(`${file}: no $id, so its refs cannot be resolved`);
      this.byId.set(schema.$id, schema);
      this.index(schema, `${schema.$id}#`);
    }
  }

  private index(value: unknown, uri: string): void {
    if (value === null || typeof value !== 'object') return;
    if (isNode(value)) this.uri.set(value, uri);
    for (const [k, v] of Object.entries(value)) {
      this.index(v, `${uri}/${encodeURIComponent(k.replace(/~/g, '~0').replace(/\//g, '~1'))}`);
    }
  }

  uriOf(node: Node): string {
    return this.uri.get(node)!;
  }

  /** Throws on a ref that resolves to nothing: skipping it would hide whatever it declares. */
  resolve(ref: string, from: Node): Node {
    const [base, pointer = ''] = ref.split('#');
    if (pointer !== '' && !pointer.startsWith('/')) throw new Error(`${this.uriOf(from)}: unresolvable $ref ${ref}, which is not a JSON pointer`);
    let cur: unknown = this.byId.get(base === '' ? this.uriOf(from).split('#')[0] : base);
    for (const part of pointer.split('/').slice(1)) {
      const key = decodeURIComponent(part).replace(/~1/g, '/').replace(/~0/g, '~');
      cur = cur !== null && typeof cur === 'object' ? (cur as Node)[key] : undefined;
    }
    if (!isNode(cur)) throw new Error(`${this.uriOf(from)}: unresolvable $ref ${ref}`);
    return cur;
  }

  /** The schemas that apply to the SAME instance as `node`. `if` and `not` admit nothing, so neither is followed. */
  closure(node: unknown, out = new Set<Node>()): Set<Node> {
    if (!isNode(node) || out.has(node)) return out;
    out.add(node);
    if (typeof node.$ref === 'string') this.closure(this.resolve(node.$ref, node), out);
    for (const k of ['allOf', 'anyOf', 'oneOf'] as const) {
      for (const arm of (node[k] as unknown[] | undefined) ?? []) this.closure(arm, out);
    }
    for (const k of ['then', 'else'] as const) this.closure(node[k], out);
    return out;
  }

  /** The element schemas of the array `node` declares, if it declares one, through nested arrays. */
  elements(node: unknown, out = new Set<Node>()): Set<Node> {
    for (const arm of this.closure(node)) {
      const declared = [arm.items, arm.contains, arm.unevaluatedItems, ...((arm.prefixItems as unknown[] | undefined) ?? [])];
      for (const el of declared) {
        if (!isNode(el) || out.has(el)) continue;
        out.add(el);
        // An array nested directly in another is reached through the same field name.
        this.elements(el, out);
      }
    }
    return out;
  }

  /**
   * Whether `node` admits a text node AS a text node. An open object admits one too, along with
   * anything else, so a schema only counts if it refuses the same object under a bogus type.
   */
  admitsText(node: Node): boolean {
    const memo = this.textAdmission.get(node);
    if (memo !== undefined) return memo;
    const alias = typeof node.$ref === 'string' && Object.keys(node).every((k) => k === '$ref' || k === 'description');
    try {
      const admits = alias ? this.admitsText(this.resolve(node.$ref as string, node)) : this.probe(node);
      this.textAdmission.set(node, admits);
      return admits;
    } catch (e) {
      if (!(e instanceof RangeError)) throw e;
      throw new Error(`${this.uriOf(node)}: a $ref cycle that never descends into the value, so no validator can evaluate it`);
    }
  }

  private probe(node: Node): boolean {
    if (this.ajv === null) {
      this.ajv = createAjv();
      // Meta-validation: scripts/validate-schemas.ts.
      for (const schema of this.schemas.values()) this.ajv.addSchema(schema, undefined, false, false);
    }
    const validate = this.ajv.compile({ $ref: this.uriOf(node) });
    return validate({ type: 'text', value: 'a' }) === true && validate({ type: 'not-a-block', value: 'a' }) !== true;
  }

  /** Whether `node` declares one block, or an array and what that holds; null if neither. */
  holds(node: unknown): keyof Positions | null {
    if (isNode(node) && this.isBlock(node)) return 'single';
    const elements = [...this.elements(node)];
    if (elements.some((el) => this.admitsText(el))) return 'text';
    if (elements.some((el) => this.isBlock(el))) return 'blockOnly';
    // An inline text node that requires more than the probe carries.
    return elements.some((el) => [...this.closure(el)].some((n) => (n.properties as Record<string, Node> | undefined)?.type?.const === 'text')) ? 'text' : null;
  }

  /** Whether some object declares `key` as an array whose items declare an `id`. */
  declaresItemIds(key: string): boolean {
    return [...this.uri.keys()].some((owner) =>
      [...this.elements((owner.properties as Node | undefined)?.[key])].some((el) =>
        [...this.closure(el)].some((n) => isNode(n.properties) && n.properties.id !== undefined)));
  }

  private isBlock(node: Node): boolean {
    this.blockSchemas ??= this.closure((this.schemas.get('content.schema.json')!.$defs as Node).block);
    return [...this.closure(node)].some((n) => this.blockSchemas!.has(n));
  }

  /** Whether `node` admits only the properties it names: every alternative must, but one conjunct is enough. */
  isClosed(node: unknown, seen = new Set<Node>()): boolean {
    if (!isNode(node) || seen.has(node)) return false;
    const under = new Set(seen).add(node);
    const closed = (n: unknown): boolean => this.isClosed(n, under);
    const opens = (n: Node): boolean => n.patternProperties !== undefined || (n.additionalProperties !== undefined && n.additionalProperties !== false);
    if (isNode(node.properties) && node.additionalProperties === false && node.patternProperties === undefined) return true;
    // A name an adjacent subschema evaluates is not left for unevaluatedProperties to refuse.
    if (isNode(node.properties) && node.unevaluatedProperties === false && ![...this.closure(node)].some(opens)) return true;
    if (typeof node.$ref === 'string' && closed(this.resolve(node.$ref, node))) return true;
    if (((node.allOf as unknown[] | undefined) ?? []).some(closed)) return true;
    return (['anyOf', 'oneOf'] as const).some((k) => Array.isArray(node[k]) && (node[k] as unknown[]).every(closed));
  }

  /** Whether block content can sit at any depth beneath `node`. */
  containsBlocks(node: unknown, seen = new Set<Node>()): boolean {
    for (const arm of this.closure(node)) {
      if (seen.has(arm)) continue;
      seen.add(arm);
      if (this.holds(arm) !== null) return true;
      const children = [
        ...SINGLE.map((k) => arm[k]),
        ...LISTS.flatMap((k) => (arm[k] as unknown[] | undefined) ?? []),
        ...MAPS.filter((k) => k !== '$defs').flatMap((k) => Object.values((arm[k] ?? {}) as Node)),
      ];
      if (children.some((child) => this.containsBlocks(child, seen))) return true;
    }
    return false;
  }
}

function derivePositions(schemas: Schemas): Positions {
  const graph = new SchemaGraph(schemas);
  const found: Positions = { text: new Map(), blockOnly: new Map(), single: new Map() };

  const record = (key: string, raw: unknown, where: string): void => {
    const held = graph.holds(raw);
    if (held === null) return;
    const into = found[held];
    if (!into.has(key)) into.set(key, new Set());
    into.get(key)!.add(where);
  };

  // Every schema file is walked whole, so refs need no following here; a ref'd array is seen
  // through at the property that names it. `not` is skipped: it forbids what it describes.
  const walk = (node: unknown, where: string): void => {
    if (!isNode(node)) return;
    for (const [key, raw] of Object.entries((node.properties ?? {}) as Node)) record(key, raw, where);
    // No field name to compare, so such a position is reported rather than passed over.
    for (const k of ['additionalProperties', 'unevaluatedProperties'] as const) record(`<${k}>`, node[k], where);
    for (const [pattern, raw] of Object.entries((node.patternProperties ?? {}) as Node)) record(`</${pattern}/>`, raw, where);

    for (const k of SINGLE) walk(node[k], where);
    for (const k of LISTS) for (const n of (node[k] as unknown[] | undefined) ?? []) walk(n, where);
    for (const k of MAPS) {
      for (const [name, n] of Object.entries((node[k] ?? {}) as Node)) {
        walk(n, k === '$defs' ? `${where.split(':')[0]}:${name}` : where);
      }
    }
  };
  for (const [file, schema] of schemas) walk(schema, `${file.replace('.schema.json', '')}:<root>`);
  return found;
}

/**
 * Why `key` cannot be the barrier, or null. A barrier is only sound over a field the schema
 * closes to authored values (Content Blocks §3.1): barring any other hides content.
 */
function barrierDefect(schemas: Schemas, key: string, contentKeys: Iterable<string>): string | null {
  const graph = new SchemaGraph(schemas);
  const base = (schemas.get('content.schema.json')!.$defs as Node).blockBase as Node | undefined;
  const declared = ((base?.properties ?? {}) as Node)[key];
  if (declared === undefined) return 'is not a declared property of content.schema.json $defs/blockBase';
  if (!graph.isClosed(declared)) return 'is not declared as a closed object, so content could sit beneath it';
  if (graph.containsBlocks(declared)) return 'declares block content beneath it, which it would hide from both rules';
  const names = new Set([...graph.closure(declared)].flatMap((a) => Object.keys((a.properties ?? {}) as Node)));
  const content = sorted(contentKeys).filter((k) => names.has(k));
  return content.length > 0 ? `declares content key(s) ${content.join(', ')}, which it would hide from both rules` : null;
}

interface Transcription {
  label: string;
  keys: ReadonlySet<string>;
  idArrays: ReadonlySet<string>;
  subBlocks: ReadonlySet<string>;
  singles: ReadonlySet<string>;
  barrier: string;
}

function compare(label: string, actual: ReadonlySet<string>, expected: ReadonlySet<string>, missingMeans: string, extraMeans: string): string[] {
  const missing = sorted(expected).filter((k) => !actual.has(k));
  const extra = sorted(actual).filter((k) => !expected.has(k));
  const problems: string[] = [];
  if (missing.length > 0) problems.push(`${label}: MISSING ${missing.join(', ')} — ${missingMeans}`);
  if (extra.length > 0) problems.push(`${label}: EXTRA ${extra.join(', ')} — ${extraMeans}`);
  return problems;
}

function gateProblems(schemas: Schemas, transcriptions: Transcription[], derived: Positions): string[] {
  const text = new Set(derived.text.keys());
  const blockOnly = new Set([...derived.blockOnly.keys()].filter((k) => !text.has(k)));
  const problems = [
    ...compare('derived text positions', text, TEXT_KEYS,
      'no schema yields these any more: either the derivation broke or §4.3.1 item 4 names a position that is gone',
      'a schema admits a text node here and §4.3.1 item 4 does not name it'),
    ...compare('derived block-only positions', blockOnly, BLOCK_ONLY_KEYS,
      'no longer an array of blocks that excludes a text node',
      'an array of blocks that excludes a text node: classify it in BLOCK_ONLY_KEYS, or widen §4.3.1 item 4'),
  ];
  const graph = new SchemaGraph(schemas);
  for (const key of SUB_BLOCK_KEYS) {
    if (!graph.declaresItemIds(key)) problems.push(`SUB_BLOCK_KEYS \`${key}\`: no schema declares an array of this name whose items carry an id`);
  }
  for (const t of transcriptions) {
    problems.push(...compare(`${t.label} BLOCK_CONTENT_KEYS`, t.keys, text,
      'the schema declares these as block content, so both rules are silently out of scope there',
      'no schema declares these as text-bearing block content, so both rules reach material they do not govern'));
    problems.push(...compare(`${t.label} ID_ARRAYS`, t.idArrays, new Set([...text, ...blockOnly, ...SUB_BLOCK_KEYS]),
      'the schemas or §4.3.1 item 5 give these, so an id in one would not be relabeled',
      'neither the schemas nor §4.3.1 item 5 give these, so an id that is data would be relabeled'));
    problems.push(...compare(`${t.label} SUB_BLOCK_ID_ARRAYS`, t.subBlocks, new Set(SUB_BLOCK_KEYS),
      '§4.3.1 item 5 names these, so an untyped item\'s id would not be relabeled',
      '§4.3.1 item 5 does not name these, so an untyped item\'s id would be relabeled'));
    problems.push(...compare(`${t.label} SINGLE_BLOCK_KEYS`, t.singles, new Set(derived.single.keys()),
      'the schema declares one block here, so what an unrecognized one contains would be judged',
      'no schema declares one block here, so data would be taken for a block'));
    const defect = barrierDefect(schemas, t.barrier, text);
    if (defect !== null) problems.push(`${t.label} CONTENT_BARRIER_KEY \`${t.barrier}\` ${defect}`);
  }
  if (new Set(transcriptions.map((t) => t.barrier)).size > 1) {
    problems.push(`CONTENT_BARRIER_KEY differs: ${transcriptions.map((t) => `${t.label} \`${t.barrier}\``).join(', ')}`);
  }
  return problems;
}

/** The oracle's transcription, read from its source — it is a separate implementation. */
function oracleTranscription(): Transcription {
  const src = fs.readFileSync(path.join(repoRoot, ORACLE_LABEL), 'utf8');
  const keys = /^BLOCK_CONTENT_KEYS = \{([^}]*)\}/m.exec(src);
  if (keys === null) throw new Error('document_oracle.py: BLOCK_CONTENT_KEYS not found — did it move or get renamed?');
  const idArrays = /^ID_ARRAYS = \{([^}]*)\}/m.exec(src);
  if (idArrays === null) throw new Error('document_oracle.py: ID_ARRAYS not found — did it move or get renamed?');
  const subBlocks = /^SUB_BLOCK_ID_ARRAYS = \{([^}]*)\}/m.exec(src);
  if (subBlocks === null) throw new Error('document_oracle.py: SUB_BLOCK_ID_ARRAYS not found — did it move or get renamed?');
  const singles = /^SINGLE_BLOCK_KEYS = \{([^}]*)\}/m.exec(src);
  if (singles === null) throw new Error('document_oracle.py: SINGLE_BLOCK_KEYS not found — did it move or get renamed?');
  const barrier = /^CONTENT_BARRIER_KEY = "([^"]+)"/m.exec(src);
  if (barrier === null) throw new Error('document_oracle.py: CONTENT_BARRIER_KEY not found — did it move or get renamed?');
  const names = (list: string): Set<string> => new Set([...list.matchAll(/"([^"]+)"/g)].map((g) => g[1]));
  return {
    label: ORACLE_LABEL,
    keys: names(keys[1]),
    idArrays: names(idArrays[1]),
    subBlocks: names(subBlocks[1]),
    singles: names(singles[1]),
    barrier: barrier[1],
  };
}

// --- self-test: prove the gate has teeth -----------------------------------
function selfTest(published: Schemas, derived: Positions, compared: Transcription[]): string[] {
  const failures: string[] = [];
  const labels = compared.map((t) => t.label);
  for (const label of [REFERENCE_LABEL, ORACLE_LABEL]) {
    if (!labels.includes(label)) failures.push(`the published run did not compare ${label}`);
  }
  const idKeys = [...TEXT_KEYS, ...BLOCK_ONLY_KEYS, ...SUB_BLOCK_KEYS];
  const mutate = (edit: (defs: (file: string) => Record<string, any>) => void): Schemas => {
    const copy: Schemas = new Map([...published].map(([f, s]) => [f, structuredClone(s)]));
    edit((file) => copy.get(`${file}.schema.json`)!.$defs as Record<string, any>);
    return copy;
  };
  const both = (keys: Iterable<string>, barrier = 'attributes', idArrays: Iterable<string> = idKeys, subBlocks: Iterable<string> = SUB_BLOCK_KEYS, singles: Iterable<string> = [...derived.single.keys()]): Transcription[] =>
    ['reference', 'oracle'].map((label) => ({ label, keys: new Set(keys), idArrays: new Set(idArrays), subBlocks: new Set(subBlocks), singles: new Set(singles), barrier }));
  const expectReports = (label: string, problems: string[], ...fragments: string[]): void => {
    for (const fragment of fragments) {
      if (!problems.some((p) => p.includes(fragment))) {
        failures.push(`${label}: expected a problem containing "${fragment}", got ${JSON.stringify(problems)}`);
      }
    }
  };

  // --- derivation ---
  const array = (items: unknown): Node => ({ type: 'array', items });
  const block = { $ref: '#/$defs/block' };
  const object = (properties: Node, rest: Node = {}): Node => ({ type: 'object', properties, ...rest });
  const string = { type: 'string' };

  const textShapes: Record<string, unknown> = {
    zzAlias: array({ $ref: '#/$defs/zzAliasDef' }),
    zzRecursive: { $ref: '#/$defs/zzTree' },
    zzInline: array(object({ type: { const: 'text' }, value: string })),
    zzNested: array(array(block)),
    zzTuple: { type: 'array', prefixItems: [string, block] },
    zzContains: { type: 'array', contains: block },
    zzUnevaluated: { type: 'array', unevaluatedItems: block },
    zzEscaped: array({ $ref: '#/$defs/zz~1slash' }),
    zzInlineRequiring: array(object({ type: { const: 'text' }, value: string, marks: array(string) }, { required: ['type', 'value', 'marks'] })),
  };
  const blockOnlyShapes: Record<string, unknown> = {
    zzParagraphs: array({ $ref: '#/$defs/paragraph' }),
    zzNotText: array({ allOf: [block, { not: { properties: { type: { const: 'text' } } } }] }),
  };
  const singleShapes: Record<string, unknown> = {
    zzSingle: block,
    zzSingleAlias: { $ref: '#/$defs/zzAliasDef' },
    zzSingleParagraph: { $ref: '#/$defs/paragraph' },
  };
  const controls: Record<string, unknown> = {
    zzStrings: array(string),
    zzClosed: array(object({ value: string }, { additionalProperties: false })),
    zzFreeType: array(object({ type: string, value: string })),
    zzOpen: array({ type: 'object' }),
    zzObject: object({ value: string }),
  };
  // A position declared one level down, under each keyword the walk descends through.
  const beneath = (k: string): Node => object({ [`zzBeneath_${k}`]: array(block) });
  const holders: Record<string, unknown> = Object.fromEntries([
    ...SINGLE.map((k) => [`zzHolder_${k}`, { [k]: beneath(k) }]),
    ...LISTS.map((k) => [`zzHolder_${k}`, { [k]: [beneath(k)] }]),
    ...MAPS.map((k) => [`zzHolder_${k}`, { [k]: { zz: beneath(k) } }]),
  ]);
  const keywords = ['items', 'contains', 'unevaluatedItems', 'additionalProperties', 'unevaluatedProperties', 'if', 'then', 'else',
    'allOf', 'anyOf', 'oneOf', 'prefixItems', 'properties', 'patternProperties', 'dependentSchemas', '$defs'];
  const witness = mutate((defs) => {
    const content = defs('content');
    Object.assign(content, {
      zzAliasDef: block,
      zzTree: array({ anyOf: [block, { $ref: '#/$defs/zzTree' }] }),
      zzShared: array(block),
      'zz/slash': block,
      // Not under a block: AJV's strict mode refuses these fragments once a block reaches them.
      zzHolders: object(holders),
      zzUnnamed: { patternProperties: { '^zz': array(block) }, unevaluatedProperties: array(block) },
    });
    Object.assign(content.paragraph.allOf[1].properties, textShapes, blockOnlyShapes, singleShapes, controls);
    content.paragraph.allOf.push({
      if: { properties: { zzIf: array(block) } },
      then: { properties: { zzThen: array(block) } },
      else: { properties: { zzElse: array(block) } },
    });
    defs('academic').solution.properties.zzCrossFile = { $ref: `${CONTENT_ID}#/$defs/zzShared` };
    defs('academic').solution.additionalProperties = array({ $ref: `${CONTENT_ID}#/$defs/block` });
  });
  const seen = derivePositions(witness);
  for (const key of [...Object.keys(textShapes), ...keywords.map((k) => `zzBeneath_${k}`), 'zzIf', 'zzThen', 'zzElse', 'zzCrossFile',
    '<additionalProperties>', '<unevaluatedProperties>', '</^zz/>']) {
    if (!seen.text.has(key)) failures.push(`derivation: ${key} admits a text node and was not derived as a text position`);
  }
  for (const key of Object.keys(blockOnlyShapes)) {
    if (seen.text.has(key) || !seen.blockOnly.has(key)) failures.push(`derivation: ${key} admits only non-text blocks and was not derived as block-only`);
  }
  for (const key of Object.keys(singleShapes)) {
    if (seen.text.has(key) || seen.blockOnly.has(key) || !seen.single.has(key)) failures.push(`derivation: ${key} holds one block and was not derived as such`);
  }
  for (const key of Object.keys(controls)) {
    if (seen.text.has(key) || seen.blockOnly.has(key) || seen.single.has(key)) failures.push(`derivation: ${key} holds no block and was derived as if it did`);
  }

  const unusable: [string, unknown, string][] = [
    ['a dangling $ref', { $ref: '#/$defs/zzAbsent' }, 'zzAbsent'],
    ['a $ref by anchor', { $ref: '#zzAnchor' }, 'not a JSON pointer'],
    ['a $ref to itself', { $ref: '#/$defs/zzSelf' }, 'a $ref cycle'],
  ];
  for (const [label, items, expected] of unusable) {
    const schemas = mutate((defs) => {
      defs('content').zzSelf = { anyOf: [{ $ref: '#/$defs/zzSelf' }, block] };
      defs('content').zzUnusable = object({ zz: array(items) });
    });
    let message = 'nothing thrown';
    try {
      derivePositions(schemas);
    } catch (e) {
      message = (e as Error).message;
    }
    if (!message.includes(expected)) failures.push(`derivation: ${label} must fail with "${expected}", got: ${message}`);
  }

  // --- comparison: the transcriptions agree with each other throughout ---
  const positions = (text: string[], blockOnly: string[] = [...BLOCK_ONLY_KEYS]): Positions => {
    const at = (keys: string[]): Map<string, Set<string>> => new Map(keys.map((k) => [k, new Set(['self-test'])]));
    return { text: at(text), blockOnly: at(blockOnly), single: derived.single };
  };
  const all = [...TEXT_KEYS];
  for (const key of all) {
    const rest = all.filter((k) => k !== key);
    expectReports(`both transcriptions lacking ${key}`, gateProblems(published, both(rest), positions(all)),
      `reference BLOCK_CONTENT_KEYS: MISSING ${key}`, `oracle BLOCK_CONTENT_KEYS: MISSING ${key}`);
    expectReports(`the derivation and both transcriptions lacking ${key}`, gateProblems(published, both(rest), positions(rest)),
      `derived text positions: MISSING ${key}`);
  }
  expectReports('both transcriptions with a stray key', gateProblems(published, both([...all, 'zz']), positions(all)),
    'reference BLOCK_CONTENT_KEYS: EXTRA zz', 'oracle BLOCK_CONTENT_KEYS: EXTRA zz');
  expectReports('a new text position in the schemas and both transcriptions', gateProblems(published, both([...all, 'zz']), positions([...all, 'zz'])),
    'derived text positions: EXTRA zz');
  expectReports('a new block-only position', gateProblems(published, both(all), positions(all, [...BLOCK_ONLY_KEYS, 'zz'])),
    'derived block-only positions: EXTRA zz');

  for (const key of idKeys) {
    expectReports(`both id-array sets lacking ${key}`, gateProblems(published, both(all, 'attributes', idKeys.filter((k) => k !== key)), positions(all)),
      `reference ID_ARRAYS: MISSING ${key}`, `oracle ID_ARRAYS: MISSING ${key}`);
  }
  expectReports('both id-array sets with a stray key', gateProblems(published, both(all, 'attributes', [...idKeys, 'entries']), positions(all)),
    'reference ID_ARRAYS: EXTRA entries', 'oracle ID_ARRAYS: EXTRA entries');

  for (const key of SUB_BLOCK_KEYS) {
    expectReports(`both sub-block sets lacking ${key}`, gateProblems(published, both(all, 'attributes', idKeys, SUB_BLOCK_KEYS.filter((k) => k !== key)), positions(all)),
      `reference SUB_BLOCK_ID_ARRAYS: MISSING ${key}`, `oracle SUB_BLOCK_ID_ARRAYS: MISSING ${key}`);
  }
  expectReports('both sub-block sets with a stray key', gateProblems(published, both(all, 'attributes', idKeys, [...SUB_BLOCK_KEYS, 'zz']), positions(all)),
    'reference SUB_BLOCK_ID_ARRAYS: EXTRA zz', 'oracle SUB_BLOCK_ID_ARRAYS: EXTRA zz');
  expectReports('both single-block sets empty', gateProblems(published, both(all, 'attributes', idKeys, SUB_BLOCK_KEYS, []), derived),
    'reference SINGLE_BLOCK_KEYS: MISSING fallback', 'oracle SINGLE_BLOCK_KEYS: MISSING fallback');
  expectReports('both single-block sets with a stray key', gateProblems(published, both(all, 'attributes', idKeys, SUB_BLOCK_KEYS, ['fallback', 'zz']), derived),
    'reference SINGLE_BLOCK_KEYS: EXTRA zz', 'oracle SINGLE_BLOCK_KEYS: EXTRA zz');
  for (const [file, key] of [['academic', 'lines'], ['content', 'subfigures']] as const) {
    const rename = (node: unknown): void => {
      if (node === null || typeof node !== 'object') return;
      const properties = (node as Node).properties as Node | undefined;
      if (isNode(properties) && key in properties) {
        properties.zz = properties[key];
        delete properties[key];
      }
      Object.values(node).forEach(rename);
    };
    expectReports(`${key} renamed in the schemas`, gateProblems(mutate((defs) => rename(defs(file))), both(all), derived), `SUB_BLOCK_KEYS \`${key}\``);
  }

  // --- barrier ---
  for (const barrier of ['id', 'type', 'crdt', 'zz']) {
    expectReports(`both transcriptions barring ${barrier}`, gateProblems(published, both(all, barrier), derived),
      `reference CONTENT_BARRIER_KEY \`${barrier}\``, `oracle CONTENT_BARRIER_KEY \`${barrier}\``);
  }
  expectReports('barriers that differ', gateProblems(published, [both(all)[0], both(all, 'id')[1]], derived), 'CONTENT_BARRIER_KEY differs');
  const opened = mutate((defs) => { delete defs('content').blockAttributes.additionalProperties; });
  expectReports('attributes left open', gateProblems(opened, both(all), derived), 'is not declared as a closed object');
  const attributes = (edit: (content: Record<string, any>) => void): string[] =>
    gateProblems(mutate((defs) => edit(defs('content'))), both(all), derived);
  const closedAttributes = { $ref: '#/$defs/blockAttributes' };
  for (const [label, declared] of [
    ['one closed alternative beside an open one', { anyOf: [closedAttributes, { type: 'object' }] }],
    ['unevaluated properties refused beside a conjunct that opens them', object({}, { allOf: [{ additionalProperties: true }], unevaluatedProperties: false })],
    ['pattern-named properties', object({}, { patternProperties: { '^c': {} }, additionalProperties: false })],
  ] as const) {
    expectReports(`attributes with ${label}`, attributes((c) => { c.blockBase.properties.attributes = declared; }), 'is not declared as a closed object');
  }
  for (const [label, declared] of [
    ['closed by a conjunct', { allOf: [{ type: 'object' }, closedAttributes] }],
    ['closed in every alternative', { oneOf: [closedAttributes, object({}, { additionalProperties: false })] }],
    ['closed to unevaluated properties', object({ zz: string }, { unevaluatedProperties: false })],
  ] as const) {
    const problems = attributes((c) => { c.blockBase.properties.attributes = declared; });
    if (problems.length > 0) failures.push(`attributes ${label}: expected no problem, got ${JSON.stringify(problems)}`);
  }
  for (const [label, items] of [['blocks', block], ['textless blocks', { $ref: '#/$defs/horizontalRule' }]] as const) {
    expectReports(`attributes with an array of ${label} nested in a property`,
      attributes((c) => { c.blockAttributes.properties.zz = object({ children: array(items) }); }), 'declares block content beneath it');
  }
  expectReports('attributes with one block nested in a property',
    attributes((c) => { c.blockAttributes.properties.zz = object({ zz: block }); }), 'declares block content beneath it');
  const holding = mutate((defs) => { defs('content').blockAttributes.properties.children = string; });
  expectReports('attributes declaring a content key', gateProblems(holding, both(all), derived), 'declares content key(s) children');

  return failures;
}

// --- main ------------------------------------------------------------------
function main(): void {
  const schemas: Schemas = new Map(
    fs.readdirSync(schemasDir).filter((f) => f.endsWith('.schema.json')).sort().map((f) => [f, loadSchema(f) as Node]),
  );
  const derived = derivePositions(schemas);
  const transcriptions = [
    { label: REFERENCE_LABEL, keys: BLOCK_CONTENT_KEYS, idArrays: ID_ARRAYS, subBlocks: SUB_BLOCK_ID_ARRAYS, singles: SINGLE_BLOCK_KEYS, barrier: CONTENT_BARRIER_KEY },
    oracleTranscription(),
  ];
  const problems = gateProblems(schemas, transcriptions, derived);

  const show = (print: (line: string) => void): void => {
    for (const [title, positions] of [['admit a text node', derived.text], ['blocks only', derived.blockOnly], ['one block', derived.single]] as const) {
      print(`  ${title}:`);
      for (const key of sorted(positions.keys())) print(`    ${key.padEnd(10)} <- ${sorted(positions.get(key)!).join(', ')}`);
    }
  };

  if (problems.length > 0) {
    console.error('✗ block-content position sets disagree with the published schemas:\n');
    for (const p of problems) console.error(`  ${p}`);
    console.error('\nDerived from the schemas:');
    show(console.error);
  }
  // After the report above: the self-test edits named schema paths, and throws if one has moved.
  const selfTestFailures = selfTest(schemas, derived, transcriptions);
  if (selfTestFailures.length > 0) {
    console.error('\n✗ self-test failed (the gate is not enforcing):');
    for (const s of selfTestFailures) console.error(`  ${s}`);
  }
  if (problems.length > 0 || selfTestFailures.length > 0) process.exit(1);

  console.log(`✓ block-content positions: ${derived.text.size} keys, both implementations agree with the schemas; self-test passed`);
  show(console.log);
}

main();
