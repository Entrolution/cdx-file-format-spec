/**
 * A reader for DER (ITU-T X.690), for certificates.
 *
 * It decodes one level at a time, so nesting in hostile input costs no stack.
 */

export class DerError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'DerError';
  }
}

export const TAG = {
  BOOLEAN: 0x01,
  INTEGER: 0x02,
  BIT_STRING: 0x03,
  OCTET_STRING: 0x04,
  OID: 0x06,
  UTC_TIME: 0x17,
  GENERALIZED_TIME: 0x18,
  SEQUENCE: 0x30,
  SET: 0x31,
} as const;

/** The identifier octet of a constructed context-specific element. */
export const contextTag = (n: number): number => 0xa0 | n;

export interface DerElement {
  /** The identifier octet. */
  tag: number;
  content: Buffer;
  /** The whole element, identifier and length included. */
  raw: Buffer;
}

function elementAt(bytes: Buffer, start: number): DerElement {
  if (bytes.length - start < 2) throw new DerError('truncated element');
  const tag = bytes[start];
  if ((tag & 0x1f) === 0x1f) throw new DerError('tag number above 30');
  let length = bytes[start + 1];
  let at = start + 2;
  if (length >= 0x80) {
    const octets = length & 0x7f;
    if (octets === 0 || octets > 4 || bytes.length - at < octets) throw new DerError('indefinite, oversized or truncated length');
    length = bytes.readUIntBE(at, octets);
    at += octets;
    if (length < 0x80 || length < 2 ** (8 * (octets - 1))) throw new DerError('length that is not minimal');
  }
  if (bytes.length - at < length) throw new DerError('truncated content');
  return { tag, content: bytes.subarray(at, at + length), raw: bytes.subarray(start, at + length) };
}

/** The elements that `bytes` is a sequence of. */
export function elements(bytes: Buffer): DerElement[] {
  const found: DerElement[] = [];
  for (let at = 0; at < bytes.length; at += found[found.length - 1].raw.length) found.push(elementAt(bytes, at));
  return found;
}

/** The one element that `bytes` is, of the given tag. */
export function decode(bytes: Buffer, tag: number): DerElement {
  const element = elementAt(bytes, 0);
  if (element.raw.length !== bytes.length) throw new DerError('octets after the element');
  return expect(element, tag);
}

export function expect(element: DerElement | undefined, tag: number): DerElement {
  if (element?.tag !== tag) throw new DerError(`expected tag ${tag.toString(16)}, got ${element?.tag.toString(16) ?? 'nothing'}`);
  return element;
}

/** Takes the elements of a structure in order. */
export class DerFields {
  private readonly rest: DerElement[];
  constructor(structure: DerElement) {
    this.rest = elements(structure.content);
  }
  take(tag: number): DerElement {
    return expect(this.rest.shift(), tag);
  }
  takeAny(): DerElement {
    const element = this.rest.shift();
    if (element === undefined) throw new DerError('missing element');
    return element;
  }
  optional(tag: number): DerElement | undefined {
    return this.rest[0]?.tag === tag ? this.rest.shift() : undefined;
  }
  end(): void {
    if (this.rest.length > 0) throw new DerError('unexpected element');
  }
}

/** The content octets of an OBJECT IDENTIFIER in hexadecimal, which names it as well as the dotted form does. */
export const oidOf = (element: DerElement): string => expect(element, TAG.OID).content.toString('hex');

/** The content octets of a minimally encoded INTEGER. */
export function integerOctets(element: DerElement): Buffer {
  const { content } = expect(element, TAG.INTEGER);
  if (content.length === 0) throw new DerError('empty integer');
  if (content.length > 1 && ((content[0] === 0 && content[1] < 0x80) || (content[0] === 0xff && content[1] >= 0x80))) {
    throw new DerError('integer that is not minimal');
  }
  return content;
}

/** A small INTEGER that is not negative. */
export function smallInteger(element: DerElement): number {
  const content = integerOctets(element);
  if (content[0] >= 0x80 || content.length > 4) throw new DerError('integer out of range');
  return content.readUIntBE(0, content.length);
}

export function booleanOf(element: DerElement): boolean {
  const { content } = expect(element, TAG.BOOLEAN);
  if (content.length !== 1 || (content[0] !== 0 && content[0] !== 0xff)) throw new DerError('malformed boolean');
  return content[0] === 0xff;
}

/** The octets of a BIT STRING and the number of bits at their end that it does not use, which DER sets to zero. */
function bitString(element: DerElement): { octets: Buffer; unused: number } {
  const { content } = expect(element, TAG.BIT_STRING);
  if (content.length === 0 || content[0] > 7) throw new DerError('malformed bit string');
  const [unused, octets] = [content[0], content.subarray(1)];
  if (unused > 0 && (octets.length === 0 || (octets[octets.length - 1] & ((1 << unused) - 1)) !== 0)) throw new DerError('unused bits that are set');
  return { octets, unused };
}

/** The octets of a BIT STRING whose length in bits is a multiple of eight. */
export function bitStringOctets(element: DerElement): Buffer {
  const { octets, unused } = bitString(element);
  if (unused !== 0) throw new DerError('bit string that is not whole octets');
  return octets;
}

/** Whether bit `n` of a BIT STRING of named bits is set. */
export function namedBit(element: DerElement, n: number): boolean {
  return ((bitString(element).octets[n >> 3] ?? 0) & (0x80 >> (n & 7))) !== 0;
}

/** A UTCTime or GeneralizedTime in whole seconds and UTC (RFC 5280 section 4.1.2.5), in milliseconds of Unix time. */
export function timeOf(element: DerElement): number {
  const text = element.content.toString('latin1');
  let match: RegExpExecArray | null = null;
  let century = '';
  if (element.tag === TAG.UTC_TIME) {
    match = /^(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)Z$/.exec(text);
    century = Number(match?.[1]) >= 50 ? '19' : '20';
  } else if (element.tag === TAG.GENERALIZED_TIME) {
    match = /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)Z$/.exec(text);
  }
  if (match === null) throw new DerError('malformed time');
  const [, year, month, day, hour, minute, second] = match;
  const iso = `${century}${year}-${month}-${day}T${hour}:${minute}:${second}`;
  const time = new Date(`${iso}.000Z`);
  // `Date` moves a day that does not exist, such as 30 February, into the next month.
  if (Number.isNaN(time.getTime()) || !time.toISOString().startsWith(iso)) throw new DerError('time that does not exist');
  return time.getTime();
}
