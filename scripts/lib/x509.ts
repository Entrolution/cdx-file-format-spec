/**
 * X.509 certificates, as far as the path check of Security Extension section 3.9 needs them (RFC 5280 section 4).
 */

import * as crypto from 'crypto';
import { keyKind } from './keyid-resolution.js';
import { DerError, DerFields, TAG, bitStringOctets, booleanOf, contextTag, decode, elements, expect, integerOctets, namedBit, oidOf, smallInteger, timeOf, type DerElement } from './der.js';

/** Object identifiers, in the form of `oidOf`. */
export const OID = {
  ECDSA_WITH_SHA256: '2a8648ce3d040302',
  BASIC_CONSTRAINTS: '551d13',
  KEY_USAGE: '551d0f',
  NAME_CONSTRAINTS: '551d1e',
  SUBJECT_ALTERNATIVE_NAME: '551d11',
  CERTIFICATE_POLICIES: '551d20',
  POLICY_MAPPINGS: '551d21',
  POLICY_CONSTRAINTS: '551d24',
  CRL_DISTRIBUTION_POINTS: '551d1f',
  EXTENDED_KEY_USAGE: '551d25',
  INHIBIT_ANY_POLICY: '551d36',
} as const;

const PROCESSED: ReadonlySet<string> = new Set([OID.BASIC_CONSTRAINTS, OID.KEY_USAGE, OID.NAME_CONSTRAINTS]);
/** What RFC 5280 section 4.2 asks a reader to recognize or to support, and this one does not evaluate. */
const RECOGNIZED: ReadonlySet<string> = new Set([
  OID.SUBJECT_ALTERNATIVE_NAME, OID.CERTIFICATE_POLICIES, OID.POLICY_MAPPINGS, OID.POLICY_CONSTRAINTS, OID.CRL_DISTRIBUTION_POINTS, OID.EXTENDED_KEY_USAGE, OID.INHIBIT_ANY_POLICY,
]);

const KEY_CERT_SIGN = 5;

/** Content, algorithm and signature (RFC 5280 section 4.1.1). */
export interface SignedStructure {
  content: Buffer;
  algorithm: string;
  signature: Buffer;
}

export interface Certificate {
  /** The whole certificate in hexadecimal: two certificates are the same if their `id` is. */
  id: string;
  /** The names in hexadecimal. Comparing them is stricter than RFC 5280 section 7.1, which folds case and spaces. */
  issuer: string;
  subject: string;
  serialNumber: string;
  notBefore: number;
  notAfter: number;
  publicKey: crypto.KeyObject;
  /** Whether it may issue certificates: RFC 5280 section 6.1.4, steps (k) and (n). */
  authority: boolean;
  /** The path length of RFC 5280 section 4.2.1.9. */
  pathLength: number;
  /** Whether it limits the names in the certificates below it. This reader does not evaluate such a limit. */
  limitsNames: boolean;
  /** Whether this reader processes each of its critical extensions: false if it does not know one, undefined if it only recognizes one. */
  processed: boolean | undefined;
  signed: SignedStructure;
}

/** The parts of a `SEQUENCE { content, AlgorithmIdentifier, BIT STRING }`, where the content repeats the algorithm. */
export function signedStructure(der: Buffer): { signed: SignedStructure; fields: DerFields; checkAlgorithm(repeated: Buffer): void } {
  const outer = new DerFields(decode(der, TAG.SEQUENCE));
  const content = outer.take(TAG.SEQUENCE);
  const algorithm = outer.take(TAG.SEQUENCE);
  const signature = bitStringOctets(outer.take(TAG.BIT_STRING));
  outer.end();
  return {
    signed: { content: content.raw, algorithm: oidOf(new DerFields(algorithm).takeAny()), signature },
    fields: new DerFields(content),
    checkAlgorithm(repeated) {
      if (!repeated.equals(algorithm.raw)) throw new DerError('two signature algorithms');
    },
  };
}

/** Whether `key` made the signature, or undefined for an algorithm or a key that this reader does not support. */
export function structureVerifies({ content, algorithm, signature }: SignedStructure, key: crypto.KeyObject): boolean | undefined {
  if (algorithm !== OID.ECDSA_WITH_SHA256 || key.asymmetricKeyDetails?.namedCurve !== 'prime256v1') return undefined;
  return crypto.verify('sha256', content, key, signature);
}

export interface Extension {
  critical: boolean;
  value: Buffer;
}

/** The `Extensions` in the explicit tag around them, by identifier (RFC 5280 section 4.2). */
export function readExtensions(wrapper: Buffer): Map<string, Extension> {
  const found = new Map<string, Extension>();
  for (const element of elements(decode(wrapper, TAG.SEQUENCE).content)) {
    const fields = new DerFields(expect(element, TAG.SEQUENCE));
    const id = oidOf(fields.takeAny());
    const flag = fields.optional(TAG.BOOLEAN);
    const value = fields.take(TAG.OCTET_STRING).content;
    fields.end();
    if (found.has(id)) throw new DerError('an extension twice');
    found.set(id, { critical: flag !== undefined && booleanOf(flag), value });
  }
  return found;
}

/** RFC 5280 section 4.2.1.9. */
function basicConstraints(extension: Extension | undefined): { ca: boolean; pathLength: number } {
  if (extension === undefined) return { ca: false, pathLength: Infinity };
  const fields = new DerFields(decode(extension.value, TAG.SEQUENCE));
  const flag = fields.optional(TAG.BOOLEAN);
  const limit = fields.optional(TAG.INTEGER);
  fields.end();
  return { ca: flag !== undefined && booleanOf(flag), pathLength: limit === undefined ? Infinity : smallInteger(limit) };
}

/** A `SubjectPublicKeyInfo` (RFC 5280 section 4.1.2.7). */
function publicKey(info: DerElement): crypto.KeyObject {
  const fields = new DerFields(info);
  fields.take(TAG.SEQUENCE);
  bitStringOctets(fields.take(TAG.BIT_STRING)); // Node does not check the count of its unused bits.
  fields.end();
  try {
    return crypto.createPublicKey({ key: info.raw, format: 'der', type: 'spki' });
  } catch (err) {
    throw new DerError(`unusable public key: ${err instanceof Error ? err.message : String(err)}`);
  }
}

/** The `keyKind` of a public key, or undefined for one that has no JWK. */
export function kindOf(key: crypto.KeyObject): string | undefined {
  try {
    return keyKind(key.export({ format: 'jwk' }) as Record<string, unknown>);
  } catch {
    return undefined;
  }
}

/** The octets of a canonical base64 text, or undefined for anything else. */
export function certificateOctets(text: unknown): Buffer | undefined {
  if (typeof text !== 'string') return undefined;
  const octets = Buffer.from(text, 'base64');
  return octets.toString('base64') === text ? octets : undefined;
}

/** Throws a `DerError` for a certificate that this reader cannot read. */
export function readCertificate(der: Buffer): Certificate {
  const { signed, fields, checkAlgorithm } = signedStructure(der);
  const version = fields.optional(contextTag(0));
  const VERSION_3 = 2;
  const number = version === undefined ? 0 : smallInteger(decode(version.content, TAG.INTEGER));
  if (number > VERSION_3) throw new DerError('unknown certificate version');
  const serialNumber = integerOctets(fields.takeAny()).toString('hex');
  checkAlgorithm(fields.take(TAG.SEQUENCE).raw);
  const issuer = fields.take(TAG.SEQUENCE).raw.toString('hex');
  const validity = new DerFields(fields.take(TAG.SEQUENCE));
  const [notBefore, notAfter] = [timeOf(validity.takeAny()), timeOf(validity.takeAny())];
  validity.end();
  const subject = fields.take(TAG.SEQUENCE).raw.toString('hex');
  const key = publicKey(fields.take(TAG.SEQUENCE));
  const ISSUER_UNIQUE_ID = 0x81;
  const SUBJECT_UNIQUE_ID = 0x82;
  fields.optional(ISSUER_UNIQUE_ID);
  fields.optional(SUBJECT_UNIQUE_ID);
  const wrapper = fields.optional(contextTag(3));
  fields.end();

  const extensions = wrapper === undefined ? new Map<string, Extension>() : readExtensions(wrapper.content);
  const { ca, pathLength } = basicConstraints(extensions.get(OID.BASIC_CONSTRAINTS));
  const usage = extensions.get(OID.KEY_USAGE);
  const unprocessed = [...extensions].filter(([id, { critical }]) => critical && !PROCESSED.has(id)).map(([id]) => id);
  return {
    id: der.toString('hex'),
    issuer,
    subject,
    serialNumber,
    notBefore,
    notAfter,
    publicKey: key,
    authority: number === VERSION_3 && ca && (usage === undefined || namedBit(decode(usage.value, TAG.BIT_STRING), KEY_CERT_SIGN)),
    pathLength,
    limitsNames: extensions.has(OID.NAME_CONSTRAINTS),
    processed: unprocessed.length === 0 || (unprocessed.every((id) => RECOGNIZED.has(id)) ? undefined : false),
    signed,
  };
}
