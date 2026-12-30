/** Whether a file is of its declared MIME type (05 §11.3). */

/** Allocates nothing: a scan calls it at every byte of a file of any size. */
function holds(file: Buffer, at: number, text: string): boolean {
  for (let i = 0; i < text.length; i++) if (file[at + i] !== text.charCodeAt(i)) return false;
  return true;
}

const startsWith =
  (...signatures: string[]) =>
  (file: Buffer): boolean =>
    signatures.some((s) => holds(file, 0, s));

const TRUETYPE = '\x00\x01\x00\x00';

const CHECKS: ReadonlyMap<string, (file: Buffer) => boolean> = new Map([
  ['image/avif', isAvif],
  ['image/webp', (file: Buffer) => holds(file, 0, 'RIFF') && holds(file, 8, 'WEBP')],
  ['image/png', startsWith('\x89PNG\r\n\x1a\n')],
  ['image/jpeg', startsWith('\xff\xd8\xff')],
  ['image/svg+xml', isSvg],
  ['font/woff2', startsWith('wOF2')],
  ['font/woff', startsWith('wOFF')],
  ['font/ttf', startsWith(TRUETYPE)],
  ['font/otf', startsWith(TRUETYPE, 'OTTO')],
]);

/** True as well for a type that 05 §11.3 does not list, which a reader does not check. */
export function isOfDeclaredType(type: string, file: Buffer): boolean {
  return CHECKS.get(type.toLowerCase())?.(file) ?? true;
}

function isAvif(file: Buffer): boolean {
  if (!holds(file, 4, 'ftyp')) return false;
  const isBrand = (at: number): boolean => holds(file, at, 'avif') || holds(file, at, 'avis');
  if (isBrand(8)) return true;
  // The four bytes after the major brand are its version.
  const end = Math.min(file.readUInt32BE(0), file.length);
  for (let at = 16; at + 4 <= end; at += 4) if (isBrand(at)) return true;
  return false;
}

/** Whether the first element is `svg`. The file need not be well-formed XML. */
function isSvg(file: Buffer): boolean {
  const xml = asciiMarkup(file);
  const at = firstElement(xml);
  if (xml[at] !== 0x3c) return false;
  let end = at + 1;
  while (end < xml.length && !' \t\r\n/>'.includes(String.fromCharCode(xml[end]))) end++;
  if (end === xml.length) return false;
  const name = xml.subarray(at + 1, end);
  const colon = name.indexOf(':');
  const local = name.subarray(colon > 0 ? colon + 1 : 0);
  return local.length === 3 && holds(local, 0, 'svg');
}

/** The file without its byte order mark, UTF-16 narrowed to one byte per unit: exact for ASCII. */
function asciiMarkup(file: Buffer): Buffer {
  if (holds(file, 0, '\xef\xbb\xbf')) return file.subarray(3);
  const littleEndian = holds(file, 0, '\xff\xfe');
  if (!littleEndian && !holds(file, 0, '\xfe\xff')) return file;
  const out = Buffer.alloc(Math.floor(file.length / 2) - 1);
  for (let i = 0; i < out.length; i++) {
    const unit = littleEndian ? file.readUInt16LE(2 * i + 2) : file.readUInt16BE(2 * i + 2);
    out[i] = Math.min(unit, 0xff);
  }
  return out;
}

/** The offset past everything that XML allows before the first element. */
function firstElement(xml: Buffer): number {
  let at = 0;
  for (;;) {
    const c = String.fromCharCode(xml[at]);
    if (c === ' ' || c === '\t' || c === '\r' || c === '\n') at++;
    else if (holds(xml, at, '<!DOCTYPE')) at = pastDoctype(xml, at);
    else {
      const past = pastCommentOrInstruction(xml, at);
      if (past === at) return at;
      at = past;
    }
  }
}

function pastDoctype(xml: Buffer, start: number): number {
  let inSubset = false;
  let at = start + 1;
  while (at < xml.length) {
    const c = String.fromCharCode(xml[at]);
    if (c === '>' && !inSubset) return at + 1;
    if (c === '[') inSubset = true;
    if (c === ']') inSubset = false;
    if (c === '"' || c === "'") at = pastNext(xml, at + 1, c);
    else at = Math.max(at + 1, pastCommentOrInstruction(xml, at));
  }
  return xml.length;
}

function pastCommentOrInstruction(xml: Buffer, at: number): number {
  if (holds(xml, at, '<?')) return pastNext(xml, at + 2, '?>');
  if (holds(xml, at, '<!--')) return pastNext(xml, at + 4, '-->');
  return at;
}

function pastNext(xml: Buffer, from: number, end: string): number {
  let at = from;
  while (at < xml.length && !holds(xml, at, end)) at++;
  return at + end.length;
}
