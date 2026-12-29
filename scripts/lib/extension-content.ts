/**
 * What the extension schemas say about each registered extension block and mark, reduced to
 * what a reader judges: required fields, value types, allowed values, and where blocks nest.
 * DD-029 records what is left out and why.
 */

import type Ajv2020 from 'ajv/dist/2020';
import { createAjv, loadSchema } from './ajv-utils.js';
import { isRecord } from './structural-constraints.js';

const SCHEMA_BASE = 'https://cdx.dev/schemas/';
const REF = /^(?:https:\/\/cdx\.dev\/schemas\/([a-z]+)\.schema\.json)?#\/\$defs\/(\w+)$/;

const CLOSING = new Set(['additionalProperties', 'unevaluatedProperties']);
const SCHEMA_KEYS = new Set(['items', 'additionalProperties', 'unevaluatedProperties', 'not', 'if', 'then', 'else']);
const SCHEMA_LISTS = new Set(['allOf', 'anyOf', 'oneOf']);
const SCHEMA_MAPS = new Set(['properties', '$defs']);
const BRANCHES = ['then', 'else'] as const;

type Schema = Record<string, unknown>;
type Definitions = Record<string, Schema>;

/** A path from a block or mark to a nested block; `EACH` stands for every element of an array. */
type NestedPath = readonly string[];
const EACH = '[]';

/** One registered extension block or mark type, as a reader that supports it judges it. */
export interface ExtensionType {
  /** The manifest id of the extension that defines it, e.g. `cdx.academic`. */
  extension: string;
  /** The first way the node is malformed, or null. */
  defect: (node: Record<string, unknown>) => string | null;
  nested: readonly NestedPath[];
}

export interface ExtensionTypes {
  blocks: ReadonlyMap<string, ExtensionType>;
  marks: ReadonlyMap<string, ExtensionType>;
}

/**
 * The shared definitions as this layer reads them. A link's scheme and the position half of an
 * anchor are not judged here (DD-029), and a nested block is judged as a block of its own.
 */
const CONTENT_DEFS: Definitions = {
  blockBase: {},
  block: { type: 'object' },
  textNode: typedAs('text'),
};
const ANCHOR_DEFS: Definitions = {
  safeUri: { type: 'string' },
  safeImageUri: { type: 'string' },
  contentAnchorUri: { type: 'string', pattern: '^#[A-Za-z0-9._-]+(?:/[\\s\\S]*)?$' },
};

function typedAs(type: string): Schema {
  return { type: 'object', required: ['type'], properties: { type: { const: type } } };
}

function parseRef(ref: unknown, from: string): { stem: string; name: string } | null {
  const m = typeof ref === 'string' ? REF.exec(ref) : null;
  return m ? { stem: m[1] ?? from, name: m[2] } : null;
}

/** The `type` a definition fixes, whether it states it directly or in an `allOf` branch. */
function typeConst(def: Schema | undefined): string | null {
  const branches = [def, ...(Array.isArray(def?.allOf) ? (def.allOf as Schema[]) : [])];
  for (const b of branches) {
    const value = (b?.properties as { type?: { const?: unknown } } | undefined)?.type?.const;
    if (typeof value === 'string') return value;
  }
  return null;
}

function isBlockDef(def: Schema | undefined): boolean {
  return Array.isArray(def?.allOf) && def.allOf.some((b) => parseRef((b as Schema).$ref, '')?.name === 'blockBase');
}

/** A schema without the rules this layer leaves to others. `defs` are its own file's. */
function relax(schema: unknown, stem: string, defs: Definitions): unknown {
  if (!isRecord(schema)) return schema;
  const ref = parseRef(schema.$ref, stem);
  if (ref?.stem === stem && isBlockDef(defs[ref.name])) {
    const { $ref: _, ...beside } = schema;
    return { allOf: [typedAs(typeConst(defs[ref.name]) as string), relax(beside, stem, defs)] };
  }
  const out: Schema = {};
  for (const [key, value] of Object.entries(schema)) {
    if (key === 'format' || (CLOSING.has(key) && value === false)) continue;
    if (SCHEMA_KEYS.has(key)) out[key] = relax(value, stem, defs);
    else if (SCHEMA_LISTS.has(key)) out[key] = (value as unknown[]).map((v) => relax(v, stem, defs));
    else if (SCHEMA_MAPS.has(key)) {
      out[key] = Object.fromEntries(Object.entries(value as Schema).map(([k, v]) => [k, relax(v, stem, defs)]));
    } else out[key] = value;
  }
  return out;
}

/** Whether a schema node can reach a nested block by any keyword, or a reference not followed here. */
function reachesBlock(node: unknown, stem: string, defs: Definitions, seen = new Set<string>()): boolean {
  return refsIn(node).some((r) => {
    const ref = parseRef(r, stem);
    if (seen.has(r)) return false;
    seen.add(r);
    if (ref === null) return true;
    if (ref.stem === 'content') return ref.name !== 'blockBase';
    if (ref.stem === 'anchor') return false;
    return ref.stem !== stem || isBlockDef(defs[ref.name]) || reachesBlock(defs[ref.name], stem, defs, seen);
  });
}

/** The paths a definition's `$ref` contributes, following references within its own file. */
function referredPaths(target: string, stem: string, defs: Definitions, path: NestedPath): NestedPath[] {
  const ref = parseRef(target, stem);
  if (ref?.stem === 'content') return ref.name === 'blockBase' ? [] : [path];
  if (ref?.stem === 'anchor') return [];
  if (ref?.stem !== stem) throw new Error(`extension-content: ${stem} refers to ${target}, whose blocks would not be walked`);
  return isBlockDef(defs[ref.name]) ? [path] : nestedPaths(defs[ref.name], stem, defs, path);
}

/** Every path at which a definition nests a block. */
function nestedPaths(schema: unknown, stem: string, defs: Definitions, path: NestedPath = []): NestedPath[] {
  if (!isRecord(schema)) return [];
  const within = [
    ...[...SCHEMA_LISTS].flatMap((k) => (Array.isArray(schema[k]) ? (schema[k] as unknown[]) : [])),
    ...BRANCHES.map((k) => schema[k]),
  ];
  const followed = new Set<string>([...SCHEMA_LISTS, ...BRANCHES, '$ref', 'properties', 'items']);
  const unfollowed = Object.keys(schema).filter((k) => !followed.has(k) && reachesBlock(schema[k], stem, defs));
  if (unfollowed.length > 0) throw new Error(`extension-content: ${stem} nests a block under ${unfollowed.join(', ')}, which is not walked`);
  return [
    ...(typeof schema.$ref === 'string' ? referredPaths(schema.$ref, stem, defs, path) : []),
    ...within.flatMap((s) => nestedPaths(s, stem, defs, path)),
    ...Object.entries((schema.properties ?? {}) as Schema).flatMap(([k, s]) => nestedPaths(s, stem, defs, [...path, k])),
    ...nestedPaths(schema.items, stem, defs, [...path, EACH]),
  ];
}

function buildType(ajv: Ajv2020, stem: string, name: string, defs: Definitions): ExtensionType {
  const validate = ajv.getSchema(`${SCHEMA_BASE}${stem}.schema.json#/$defs/${name}`);
  if (validate === undefined) throw new Error(`extension-content: ${stem} defines no ${name}`);
  return {
    extension: `cdx.${stem}`,
    defect: (node) => (validate(node) === true ? null : ajv.errorsText(validate.errors, { dataVar: '' })),
    nested: [...new Map(nestedPaths(defs[name], stem, defs).map((p) => [p.join('.'), p])).values()],
  };
}

/** Every `$ref` beneath a schema node, in document order. */
function refsIn(node: unknown): string[] {
  if (Array.isArray(node)) return node.flatMap(refsIn);
  if (!isRecord(node)) return [];
  return Object.entries(node).flatMap(([k, v]) => (k === '$ref' && typeof v === 'string' ? [v] : refsIn(v)));
}

/** The extension block and mark types content.schema.json dispatches to. */
export function deriveExtensionTypes(contentSchema: { $defs?: { block?: unknown; textNode?: unknown } }): ExtensionTypes {
  const collect = (node: unknown): Array<{ stem: string; name: string }> =>
    refsIn(node)
      .map((r) => parseRef(r, 'content'))
      .filter((r): r is { stem: string; name: string } => r !== null && r.stem !== 'content' && r.stem !== 'anchor');
  const blockRefs = collect(contentSchema.$defs?.block);
  const markRefs = collect(contentSchema.$defs?.textNode);

  // Collecting every error is quadratic in the errors, and content is untrusted.
  const ajv = createAjv({ allErrors: false });
  ajv.addSchema({ $id: `${SCHEMA_BASE}content.schema.json`, $defs: CONTENT_DEFS });
  const anchor = loadSchema('anchor.schema.json') as Schema;
  ajv.addSchema({ ...anchor, $defs: { ...(anchor.$defs as Definitions), ...ANCHOR_DEFS } });

  const files = new Map<string, Definitions>();
  for (const { stem } of [...blockRefs, ...markRefs]) {
    if (files.has(stem)) continue;
    const schema = loadSchema(`${stem}.schema.json`) as Schema;
    const defs = schema.$defs as Definitions;
    files.set(stem, defs);
    ajv.addSchema(relax(schema, stem, defs) as Schema);
  }

  const build = (refs: Array<{ stem: string; name: string }>): ReadonlyMap<string, ExtensionType> =>
    new Map(
      refs.map(({ stem, name }) => {
        const defs = files.get(stem) as Definitions;
        const type = typeConst(defs[name]);
        if (type === null) throw new Error(`extension-content: ${stem} ${name} fixes no type`);
        return [type, buildType(ajv, stem, name, defs)];
      }),
    );
  return { blocks: build(blockRefs), marks: build(markRefs) };
}

/** The block lists nested in a node, each with its path. A single nested block is a list of one. */
export function nestedBlocks(node: Record<string, unknown>, type: ExtensionType): Array<{ elements: unknown[]; where: string }> {
  const out: Array<{ elements: unknown[]; where: string }> = [];
  const visit = (value: unknown, path: NestedPath, where: string): void => {
    const [head, ...rest] = path;
    if (head === undefined) {
      if (isRecord(value)) out.push({ elements: [value], where });
    } else if (head === EACH) {
      if (!Array.isArray(value)) return;
      if (rest.length === 0) out.push({ elements: value, where });
      else value.forEach((v, i) => visit(v, rest, `${where}[${i}]`));
    } else if (isRecord(value) && Object.hasOwn(value, head)) {
      visit(value[head], rest, `${where}.${head}`);
    }
  };
  for (const path of type.nested) visit(node, path, '');
  return out;
}
