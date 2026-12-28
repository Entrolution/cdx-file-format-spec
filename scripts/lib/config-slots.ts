/**
 * Single source of truth for the manifest's extension-config slots.
 *
 * The manifest leaves each extension's config slot (`legal`, `academic`,
 * `semantic`, `collaboration`) an open `{type: object}` BY DESIGN, so the core
 * manifest schema carries no dependency on extension schemas. That decoupling
 * means a malformed config would otherwise pass the manifest schema unchecked,
 * and the `{path, hash}` file references inside a slot would go hash-unverified.
 * The gates that close those gaps share this list, and so does the signed manifest
 * projection: adding or removing a slot changes what a signature covers (Security
 * Extension §9.7). `check-enumeration-coverage.ts` pins it to the manifest schema.
 *
 * legal/academic/semantic use their SCHEMA ROOT as the manifest-config shape
 * (e.g. legal's root is `{citationStyle, jurisdiction}`, additionalProperties:false);
 * collaboration uses a dedicated `manifestConfig` $def (its root describes a
 * comments/changes FILE, not the manifest slot).
 */

export interface ConfigSlot {
  schema: string;
  ref?: string;
}

export const CONFIG_SLOTS: Record<string, ConfigSlot> = {
  academic: { schema: 'academic.schema.json' },
  semantic: { schema: 'semantic.schema.json' },
  legal: { schema: 'legal.schema.json' },
  collaboration: { schema: 'collaboration.schema.json', ref: '#/$defs/manifestConfig' },
};
