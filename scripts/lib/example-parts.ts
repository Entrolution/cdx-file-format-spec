/** The document parts of an unpacked example directory, as `DocumentParts` text. */

import * as fs from 'fs';
import * as path from 'path';
import type { DocumentParts } from './canonicalize.js';

export function loadExampleParts(dir: string): DocumentParts {
  const read = (rel: unknown, declaredBy: string): string => {
    if (typeof rel !== 'string') throw new Error(`manifest declares no ${declaredBy}`);
    return fs.readFileSync(path.join(dir, rel), 'utf8');
  };
  const manifestText = fs.readFileSync(path.join(dir, 'manifest.json'), 'utf8');
  const manifest = JSON.parse(manifestText);
  return {
    manifest: manifestText,
    content: read(manifest.content?.path, 'content.path'),
    dublinCore: read(manifest.metadata?.dublinCore, 'metadata.dublinCore'),
    assetIndexes: Object.fromEntries(
      Object.entries<{ index?: unknown }>(manifest.assets ?? {}).map(([category, a]) => [category, read(a?.index, `assets.${category}.index`)]),
    ),
  };
}
