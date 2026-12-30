/**
 * What the content and extension schemas say about each known block and mark, reduced to what
 * a reader judges: required fields, value types, allowed values, and where blocks nest.
 * DD-029 and DD-030 record what is left out and why.
 */

import type Ajv2020 from 'ajv/dist/2020';
import { createAjv, loadSchema } from './ajv-utils.js';
import { isAnchorId } from './anchor-id.js';
import { isDerivedField } from './canonicalize.js';
import { isRecord } from './structural-constraints.js';

const SCHEMA_BASE = 'https://cdx.dev/schemas/';
const REF = /^(?:https:\/\/cdx\.dev\/schemas\/([a-z]+)\.schema\.json)?#\/\$defs\/(\w+)$/;

const CLOSING = new Set(['additionalProperties', 'unevaluatedProperties']);
const SCHEMA_KEYS = new Set(['items', 'additionalProperties', 'unevaluatedProperties', 'not', 'if', 'then', 'else']);
const SCHEMA_LISTS = new Set(['allOf', 'anyOf', 'oneOf']);
const SCHEMA_MAPS = new Set(['$defs']);
const BRANCHES = ['then', 'else'] as const;

type Schema = Record<string, unknown>;
type Definitions = Record<string, Schema>;
/** The `$defs` of each schema file, by stem. */
type Files = ReadonlyMap<string, Definitions>;

/** A path from a block or mark to a nested block; `EACH` stands for every element of an array. */
type NestedPath = readonly string[];
const EACH = '[]';

/** One known block or mark type, as a reader judges it. */
export interface NodeRule {
  definition: { stem: string; name: string };
  /** The first way the node is malformed, or null. */
  defect: (node: Record<string, unknown>) => string | null;
  nested: readonly NestedPath[];
  /** The fields of the type that an extension's schema defines. */
  extensionFields: readonly ExtensionField[];
}

/** A field that an extension defines on another schema's block, such as `float` on a figure. */
export interface ExtensionField {
  /** The manifest id of the extension that defines it, e.g. `cdx.presentation`. */
  extension: string;
  path: readonly string[];
  /** The first way the block's value for the field is malformed, or null. */
  defect: (node: Record<string, unknown>) => string | null;
}

/** A registered extension block or mark type. */
export interface ExtensionType extends NodeRule {
  /** The manifest id of the extension that defines it, e.g. `cdx.academic`. */
  extension: string;
}

export interface NodeRules {
  coreBlocks: ReadonlyMap<string, NodeRule>;
  coreMarks: ReadonlyMap<string, NodeRule>;
  extensionBlocks: ReadonlyMap<string, ExtensionType>;
  extensionMarks: ReadonlyMap<string, ExtensionType>;
}

/**
 * The shared definitions as this layer reads them. A link's scheme, a path's safety and the
 * position half of an anchor are not judged here (DD-029, DD-030).
 */
const ANCHOR_DEFS: Definitions = {
  safeUri: { type: 'string' },
  safeImageUri: { type: 'string' },
  relativePath: { type: 'string' },
  identifier: { type: 'string', format: 'identifier' },
  contentAnchorUri: { type: 'string', format: 'content-anchor-uri' },
};
const ANCHOR_FORMATS: Record<string, (value: string) => boolean> = {
  identifier: isAnchorId,
  'content-anchor-uri': (value) => value.startsWith('#') && isAnchorId(value.slice(1).split('/', 1)[0]),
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

function isExtension(stem: string): boolean {
  return stem !== 'content' && stem !== 'anchor';
}

/** The type a reference to a block fixes: null for any block, undefined when it refers to no block. */
function blockReferred(ref: { stem: string; name: string } | null, files: Files): string | null | undefined {
  if (ref === null) return undefined;
  if (ref.stem === 'content' && ref.name === 'block') return null;
  const def = files.get(ref.stem)?.[ref.name];
  return isBlockDef(def) ? typeConst(def) : undefined;
}

/** A schema without the rules this layer leaves to others. */
function relax(schema: unknown, stem: string, files: Files): unknown {
  if (!isRecord(schema)) return schema;
  const ref = parseRef(schema.$ref, stem);
  const block = blockReferred(ref, files);
  if (block !== undefined) {
    // A nested block is judged as a block of its own.
    const { $ref: _, ...beside } = schema;
    return { allOf: [block === null ? { type: 'object' } : typedAs(block), relax(beside, stem, files)] };
  }
  if (stem === 'content' && ref !== null && isExtension(ref.stem)) return {}; // see extensionFields
  const type = typeConst(schema);
  const hashed = (name: string): boolean => !isDerivedField({ type: type ?? '' }, name);
  const out: Schema = {};
  for (const [key, value] of Object.entries(schema)) {
    if (key === 'format' || (CLOSING.has(key) && value === false)) continue;
    if (SCHEMA_KEYS.has(key)) out[key] = relax(value, stem, files);
    else if (SCHEMA_LISTS.has(key)) out[key] = (value as unknown[]).map((v) => relax(v, stem, files));
    else if (key === 'required') out[key] = (value as string[]).filter(hashed);
    else if (key === 'properties') {
      out[key] = Object.fromEntries(
        Object.entries(value as Schema)
          .filter(([k]) => hashed(k))
          .map(([k, v]) => [k, relaxField(k, relax(v, stem, files), type)]),
      );
    } else if (SCHEMA_MAPS.has(key)) {
      out[key] = Object.fromEntries(Object.entries(value as Schema).map(([k, v]) => [k, relax(v, stem, files)]));
    } else out[key] = value;
  }
  return out;
}

function relaxField(name: string, schema: unknown, type: string | null): unknown {
  if (name === 'marks' && isRecord(schema)) {
    const { items: _, ...rest } = schema; // each mark is judged on its own
    return rest;
  }
  if (name === 'id' && type !== 'anchor' && isRecord(schema) && parseRef(schema.$ref, '')?.name === 'identifier') return { type: 'string' }; // DD-030
  return schema;
}

/** Whether a schema node can reach a nested block by any keyword, or a reference not followed here. */
function reachesBlock(node: unknown, stem: string, defs: Definitions, seen = new Set<string>()): boolean {
  return refsIn(node).some((r) => {
    const ref = parseRef(r, stem);
    if (seen.has(r)) return false;
    seen.add(r);
    if (ref === null) return true;
    if (ref.stem === 'content' && stem !== 'content') return ref.name !== 'blockBase';
    if (ref.stem === 'anchor') return false;
    return ref.stem !== stem || isBlockDef(defs[ref.name]) || reachesBlock(defs[ref.name], stem, defs, seen);
  });
}

/** The paths a definition's `$ref` contributes, following references within its own file. */
function referredPaths(target: string, stem: string, defs: Definitions, path: NestedPath): NestedPath[] {
  const ref = parseRef(target, stem);
  if (ref?.stem === 'content' && ref.name === 'block') return [path];
  if (ref?.stem === 'content' && ref.name === 'blockBase') return stem === 'content' ? nestedPaths(defs.blockBase, stem, defs, path) : [];
  if (ref?.stem === 'content' && stem !== 'content') return [path];
  if (ref?.stem === 'anchor' || (ref !== null && stem === 'content' && isExtension(ref.stem))) return [];
  if (ref?.stem !== stem) throw new Error(`block-rules: ${stem} refers to ${target}, whose blocks would not be walked`);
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
  if (unfollowed.length > 0) throw new Error(`block-rules: ${stem} nests a block under ${unfollowed.join(', ')}, which is not walked`);
  return [
    ...(typeof schema.$ref === 'string' ? referredPaths(schema.$ref, stem, defs, path) : []),
    ...within.flatMap((s) => nestedPaths(s, stem, defs, path)),
    ...Object.entries((schema.properties ?? {}) as Schema)
      .filter(([k]) => k !== 'marks')
      .flatMap(([k, s]) => nestedPaths(s, stem, defs, [...path, k])),
    ...nestedPaths(schema.items, stem, defs, [...path, EACH]),
  ];
}

/**
 * Each field an extension's schema defines on this definition, with the reference that does so.
 * `relax` drops every such reference, so one that is not collected here is refused.
 */
function borrowedFields(schema: unknown, stem: string, files: Files, path: string[] = []): Array<{ path: string[]; stem: string; name: string }> {
  if (!isRecord(schema)) return [];
  const { $ref, ...beside } = schema;
  const ref = parseRef($ref, stem);
  const refuse = (keywords: string[]): void => {
    if (keywords.length > 0) throw new Error(`block-rules: ${stem} uses an extension's definition with ${keywords.join(', ')}, which is not judged`);
  };
  if (ref !== null && ref.stem !== stem && isExtension(ref.stem)) {
    refuse(Object.keys(beside).filter((k) => k !== 'description'));
    return [{ path, ...ref }];
  }
  refuse(Object.keys(beside).filter((k) => k !== 'allOf' && k !== 'properties' && reachesExtension(beside[k], stem, files)));
  const local = ref !== null && ref.stem !== 'anchor' && blockReferred(ref, files) === undefined;
  return [
    ...(local ? borrowedFields(files.get(ref.stem)?.[ref.name], ref.stem, files, path) : []),
    ...((beside.allOf ?? []) as unknown[]).flatMap((s) => borrowedFields(s, stem, files, path)),
    ...Object.entries((beside.properties ?? {}) as Schema)
      .filter(([k]) => k !== 'marks')
      .flatMap(([k, s]) => borrowedFields(s, stem, files, [...path, k])),
  ];
}

/** Whether a schema node can reach an extension's definition by any keyword. */
function reachesExtension(node: unknown, stem: string, files: Files, seen = new Set<string>()): boolean {
  return refsIn(node).some((r) => {
    const ref = parseRef(r, stem);
    if (seen.has(r) || ref === null) return false;
    seen.add(r);
    if (ref.stem !== stem && isExtension(ref.stem)) return true;
    if (ref.stem === 'anchor' || blockReferred(ref, files) !== undefined) return false;
    return reachesExtension(files.get(ref.stem)?.[ref.name], ref.stem, files, seen);
  });
}

function buildRule(ajv: Ajv2020, stem: string, name: string, files: Files): NodeRule {
  const judgeOf = (at: { stem: string; name: string }, path = ''): ((value: unknown) => string | null) => {
    const validate = ajv.getSchema(`${SCHEMA_BASE}${at.stem}.schema.json#/$defs/${at.name}`);
    if (validate === undefined) throw new Error(`block-rules: ${at.stem} defines no ${at.name}`);
    return (value) => (validate(value) === true ? null : ajv.errorsText(validate.errors, { dataVar: path }));
  };
  const defs = files.get(stem) as Definitions;
  const nested = [...new Map(nestedPaths(defs[name], stem, defs).map((p) => [p.join('.'), p])).values()];
  // Content Blocks §4. The schema says a type takes no children only by closing the object, which `relax` drops.
  const childless = !isExtension(stem) && isBlockDef(defs[name]) && !nested.some(([field]) => field === 'children');
  const hasChildren = (node: Record<string, unknown>): boolean => Array.isArray(node.children) && node.children.length > 0;
  const judge = judgeOf({ stem, name });
  return {
    definition: { stem, name },
    defect: (node) => (childless && hasChildren(node) ? '/children must be empty' : judge(node)),
    nested,
    extensionFields: borrowedFields(defs[name], stem, files).map(({ path, ...ref }) => {
      const judgeField = judgeOf(ref, `/${path.join('/')}`);
      return {
        extension: `cdx.${ref.stem}`,
        path,
        defect: (node) => {
          let value: unknown = node;
          for (const key of path) {
            if (!isRecord(value) || !Object.hasOwn(value, key)) return null;
            value = value[key];
          }
          return judgeField(value);
        },
      };
    }),
  };
}

/** Every `$ref` beneath a schema node, in document order. */
function refsIn(node: unknown): string[] {
  if (Array.isArray(node)) return node.flatMap(refsIn);
  if (!isRecord(node)) return [];
  return Object.entries(node).flatMap(([k, v]) => (k === '$ref' && typeof v === 'string' ? [v] : refsIn(v)));
}

/** The rule for every block and mark type content.schema.json dispatches to. */
export function deriveNodeRules(contentSchema: Schema): NodeRules {
  const contentDefs = contentSchema.$defs as Definitions;
  const collect = (node: unknown): Array<{ stem: string; name: string }> =>
    refsIn(node)
      .map((r) => parseRef(r, 'content'))
      .filter((r): r is { stem: string; name: string } => r !== null && r.name !== 'blockBase');
  const blockRefs = collect(contentDefs.block).filter((r) => isExtension(r.stem) || isBlockDef(contentDefs[r.name]));
  const markRefs = collect(contentDefs.textNode).filter((r) => isExtension(r.stem) || typeConst(contentDefs[r.name]) !== null);

  const schemas = new Map<string, Schema>([['content', contentSchema]]);
  for (const { stem } of [...blockRefs, ...markRefs]) {
    if (!schemas.has(stem)) schemas.set(stem, loadSchema(`${stem}.schema.json`) as Schema);
  }
  const files: Files = new Map([...schemas].map(([stem, schema]) => [stem, schema.$defs as Definitions]));

  // Collecting every error is quadratic in the errors, and content is untrusted.
  const ajv = createAjv({ allErrors: false });
  for (const [name, validate] of Object.entries(ANCHOR_FORMATS)) ajv.addFormat(name, validate);
  const anchor = loadSchema('anchor.schema.json') as Schema;
  ajv.addSchema({ ...anchor, $defs: { ...(anchor.$defs as Definitions), ...ANCHOR_DEFS } });
  for (const [stem, schema] of schemas) ajv.addSchema(relax(schema, stem, files) as Schema);

  const build = (refs: Array<{ stem: string; name: string }>): Array<[string, NodeRule]> =>
    refs.map(({ stem, name }) => {
      const type = typeConst(files.get(stem)?.[name]);
      if (type === null) throw new Error(`block-rules: ${stem} ${name} fixes no type`);
      return [type, buildRule(ajv, stem, name, files)];
    });
  const core = (rules: Array<[string, NodeRule]>): Map<string, NodeRule> => new Map(rules.filter(([, r]) => !isExtension(r.definition.stem)));
  const extension = (rules: Array<[string, NodeRule]>): Map<string, ExtensionType> =>
    new Map(
      rules
        .filter(([, r]) => isExtension(r.definition.stem))
        .map(([type, r]) => [type, { ...r, extension: `cdx.${r.definition.stem}` }]),
    );
  const blocks = build(blockRefs);
  const marks = build(markRefs);
  return { coreBlocks: core(blocks), coreMarks: core(marks), extensionBlocks: extension(blocks), extensionMarks: extension(marks) };
}

/** The block lists nested in a node, each with its path. A single nested block is a list of one. */
export function nestedBlocks(node: Record<string, unknown>, type: NodeRule): Array<{ elements: unknown[]; where: string }> {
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
