/** The document parts of an unpacked example directory, as `DocumentParts` text. */

import * as fs from 'fs';
import * as path from 'path';
import { strictUtf8, type DocumentParts } from './canonicalize.js';

export function loadExampleParts(dir: string): DocumentParts {
  const read = (rel: unknown, declaredBy: string): string => {
    if (typeof rel !== 'string') throw new Error(`manifest declares no ${declaredBy}`);
    return strictUtf8(fs.readFileSync(path.join(dir, rel)));
  };
  const manifestText = strictUtf8(fs.readFileSync(path.join(dir, 'manifest.json')));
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
