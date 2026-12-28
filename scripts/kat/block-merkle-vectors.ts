/**
 * Known-answer vectors for the cdx-bmt-1 block-level Merkle construction
 * (core 09 §4.2–4.3, §5.1–5.2) — a typed loader over
 * `conformance/vectors/block-merkle-*.json`.
 *
 * The JSON is the source of truth for the loaded vectors, which the loader
 * schema-validates on every read. This module contributes types, the named
 * constants the gate reads directly, and `CANONICAL_LEAF_SET`, written inline.
 *
 * Oracle discipline (recorded in each file's `oracle` field): every expected
 * value was computed by an INDEPENDENT Python oracle (hashlib over tagged
 * concatenation — leaf = H(0x00 ‖ JCS(block)), internal = H(0x01 ‖ left ‖
 * right), odd node promoted unchanged), not by the library under test, so a
 * folding bug is caught rather than snapshotted.
 *
 * The loaded vectors pin the tagged construction across tree sizes
 * (including single-leaf identity and the §4.3 promotion rule); inclusion-proof
 * verification including position sensitivity and the promoted-level
 * no-sibling shape; the REJECTION of the legacy untagged duplicate-odd root
 * (the CVE-2012-2459 pattern the tags close); and the §5.2/§6.5 decoupling —
 * an untagged fold value must NOT verify as a cdx-bmt-1 root.
 */

import type { BlockEntry } from '../lib/block-merkle.js';
import type { DocumentParts } from '../lib/canonicalize.js';
import { loadVectors } from '../lib/conformance-vectors.js';

export interface RootVector {
  name: string;
  description: string;
  leaves: string[];
  root: string;
}

export interface InclusionVector {
  name: string;
  description: string;
  leaf: string;
  path: Array<{ position: 'left' | 'right'; hash: string }>;
  root: string;
  expected: boolean;
}

export interface LeafVector {
  name: string;
  description: string;
  block: unknown;
  jcs: string;
  hash: string;
}

export const rootVectors: RootVector[] = loadVectors<RootVector>('block-merkle-root');
export const inclusionVectors: InclusionVector[] = loadVectors<InclusionVector>('block-merkle-inclusion');

const leafVectors = loadVectors<LeafVector>('block-merkle-leaf');
const leafVector = leafVectors[0];

/** A simple content block, its JCS form, and its tagged leaf hash. */
export const LEAF_BLOCK = leafVector.block;
export const LEAF_BLOCK_JCS = leafVector.jcs;
export const LEAF_BLOCK_HASH = leafVector.hash;

/** Fixed-pattern leaves the trees are built from. */
export const LEAF_A = 'sha256:' + '11'.repeat(32);
export const LEAF_C = 'sha256:' + '33'.repeat(32);

/** The two-leaf root, reused as an inclusion-path sibling. */
export const ROOT_TWO = rootVectors.find((v) => v.leaves.length === 2)!.root;
/** The three-leaf root (one promotion). */
export const ROOT_THREE = rootVectors.find((v) => v.leaves.length === 3)!.root;

/**
 * The untagged fold of C's inclusion path in the three-leaf tree — what the
 * §6.5 aggregated fold produces from the SAME proof inputs. Asserted to differ
 * from ROOT_THREE, which is the §5.2/§6.5 decoupling.
 */
export const UNTAGGED_FOLD_C = inclusionVectors.find((v) => v.name === 'untagged-fold-value-must-not-verify-as-a-cdx-bmt-1-root')!.root;

/**
 * A document whose adjacent root-level text nodes merge, so its stored and
 * canonical top-level blocks differ in number (§4.2).
 * Hashes come from the same independent Python oracle, over hand-written
 * canonical bytes.
 */
export const CANONICAL_LEAF_SET: { parts: DocumentParts; entries: BlockEntry[]; root: string; sha512Leaves: string[] } = {
  parts: {
    manifest: '{}',
    dublinCore: '{"terms":{}}',
    content: JSON.stringify({
      version: '0.1',
      blocks: [
        { type: 'text', value: 'ab' },
        { type: 'text', value: 'cd' },
        { type: 'text', id: 'note', value: 'ef' },
        { type: 'paragraph', id: 'intro', children: [{ type: 'text', value: 'ok' }] },
        { type: 'paragraph', children: [{ type: 'text', value: 'end' }] },
      ],
    }),
  },
  entries: [
    // {"type":"text","value":"abcd"}
    { hash: 'sha256:b1b7cd45aa3311ed3037c4429b6aa31e7b80dfd20af0d30d8d753a8096064c55', index: 0 },
    // {"id":"note","type":"text","value":"ef"}
    { id: 'note', hash: 'sha256:f93c9f691c8aec3d682a3c51f08fbd292a3e614db1148efda451344aa31d678e', index: 1 },
    // {"children":[{"type":"text","value":"ok"}],"id":"b0","type":"paragraph"}
    { id: 'intro', hash: 'sha256:443ea6f9235ec8a42a185af0be00c7a4fa716a6a3475cffa36a186c0ff9c9ad4', index: 2 },
    // {"children":[{"type":"text","value":"end"}],"type":"paragraph"}
    { hash: 'sha256:f3805355f642d1cf5a05ae153b7e33b1948027a57013600a141e64da06f4b7db', index: 3 },
  ],
  root: 'sha256:5b78dc491c0c9ff551ff4af321c36acf0a7b54e0062b6f137e85ac9e9bafbae5',
  sha512Leaves: [
    'sha512:55f858e012eb53661fd3fbaa78305460b19bd843ffff9fc23f29c0f76388f5caf431072d597e530e093ae28a81e8d32cc0a6df9bc2c8df4403e2a1663408214b',
    'sha512:84d8926b56aec45efd70c3587a361754e356451a943a79eb7735a9c533a0e9f03e75a5d92627ce48d633ff2c6e6b8b04ad785993695a1a7721a2220eb5ff525f',
    'sha512:8f984160bb49154735dd3af715124461a37bc75732fd83c11ac1d71ef2815fcfd9e7845ba249567fc9ff086fbcaf68710c91d20d4f0487504e91d1de8a2afe00',
    'sha512:b1cb9b205bb093983282348e9ebde076c105543cba810f98c6cf975379e40ef6ed1610f162332d84e97221e107af1b86428d526ea2105a4f8edb5f3434ee363f',
  ],
};
