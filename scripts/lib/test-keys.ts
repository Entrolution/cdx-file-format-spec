/**
 * The test signers of the conformance fixtures.
 *
 * Every private key here is derived from a public label, so anyone can sign with it. Never trust one
 * outside the suite (conformance/trust/README.md).
 *
 * Signing is deterministic (RFC 6979), because a fixture archive must have the same bytes on every build.
 */

import * as crypto from 'crypto';

/** The order of the P-256 group (NIST SP 800-186; SEC 2 section 2.4.2). */
const ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;

const mod = (a: bigint): bigint => ((a % ORDER) + ORDER) % ORDER;

function inverse(a: bigint): bigint {
  let [r0, r1, s0, s1] = [ORDER, mod(a), 0n, 1n];
  while (r1 !== 0n) {
    const q = r0 / r1;
    [r0, r1] = [r1, r0 - q * r1];
    [s0, s1] = [s1, s0 - q * s1];
  }
  return mod(s0);
}

const octets = (value: bigint): Buffer => Buffer.from(value.toString(16).padStart(64, '0'), 'hex');
const integer = (bytes: Buffer): bigint => BigInt('0x' + bytes.toString('hex'));
const sha256 = (data: Buffer | string): Buffer => crypto.createHash('sha256').update(data).digest();

/** The uncompressed point `scalar * G`. */
function point(scalar: bigint): Buffer {
  const ecdh = crypto.createECDH('prime256v1');
  ecdh.setPrivateKey(octets(scalar));
  return ecdh.getPublicKey();
}

/** ES256 with the nonce of RFC 6979 section 3.2, as the `R || S` octets of RFC 7518 section 3.4. */
export function signEs256(privateKey: bigint, message: Buffer): Buffer {
  const z = integer(sha256(message));
  const hmac = (key: Buffer, ...data: Buffer[]): Buffer =>
    crypto.createHmac('sha256', key).update(Buffer.concat(data)).digest();
  const seed = Buffer.concat([octets(privateKey), octets(mod(z))]);
  let v: Buffer = Buffer.alloc(32, 1);
  let k: Buffer = Buffer.alloc(32, 0);
  for (const step of [0, 1]) {
    k = hmac(k, v, Buffer.from([step]), seed);
    v = hmac(k, v);
  }
  for (;;) {
    v = hmac(k, v);
    const nonce = integer(v);
    if (nonce > 0n && nonce < ORDER) {
      const r = mod(integer(point(nonce).subarray(1, 33)));
      const s = mod(inverse(nonce) * (z + r * privateKey));
      if (r !== 0n && s !== 0n) return Buffer.concat([octets(r), octets(s)]);
    }
    k = hmac(k, v, Buffer.from([0]));
    v = hmac(k, v);
  }
}

/** The ASN.1 DER form of an `R || S` signature, which JWS does not use. */
export function derSignature(signature: Buffer): Buffer {
  const integerElement = (value: Buffer): Buffer => {
    let start = 0;
    while (start < value.length - 1 && value[start] === 0) start++;
    const digits = value.subarray(start);
    const body = digits[0] & 0x80 ? Buffer.concat([Buffer.from([0]), digits]) : digits;
    return Buffer.concat([Buffer.from([0x02, body.length]), body]);
  };
  const body = Buffer.concat([integerElement(signature.subarray(0, 32)), integerElement(signature.subarray(32))]);
  return Buffer.concat([Buffer.from([0x30, body.length]), body]);
}

const BASE58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

/** The `did:key` of a public key whose multicodec prefix is not zero, so base58 needs no leading `1`. */
function didKey(prefix: string, publicKey: Buffer): string {
  let value = integer(Buffer.concat([Buffer.from(prefix, 'hex'), publicKey]));
  let text = '';
  while (value > 0n) {
    text = BASE58[Number(value % 58n)] + text;
    value /= 58n;
  }
  return 'did:key:z' + text;
}

export interface TestSigner {
  /** The `did:key` identifier, for `kid`. */
  readonly did: string;
  /** The public key as a JWK. */
  readonly jwk: Readonly<Record<string, string>>;
  sign(message: string | Buffer): Buffer;
}

const octetsOf = (message: string | Buffer): Buffer => (typeof message === 'string' ? Buffer.from(message, 'utf8') : message);

const labelled = (name: string): Buffer => sha256(`CDX conformance test key ${name}: public, never trust`);

export function es256Signer(name: string): TestSigner {
  const privateKey = mod(integer(labelled(name)));
  const publicKey = point(privateKey);
  const [x, y] = [publicKey.subarray(1, 33), publicKey.subarray(33)];
  return {
    did: didKey('8024', Buffer.concat([Buffer.from([2 + (y[31] & 1)]), x])),
    jwk: { crv: 'P-256', kty: 'EC', x: x.toString('base64url'), y: y.toString('base64url') },
    sign: (message) => signEs256(privateKey, octetsOf(message)),
  };
}

export function ed25519Signer(name: string): TestSigner {
  // The PKCS #8 wrapping of a raw Ed25519 seed (RFC 8410 section 7).
  const der = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), labelled(name)]);
  const privateKey = crypto.createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
  const x = crypto.createPublicKey(privateKey).export({ format: 'jwk' }).x as string;
  return {
    did: didKey('ed01', Buffer.from(x, 'base64url')),
    jwk: { crv: 'Ed25519', kty: 'OKP', x },
    sign: (message) => crypto.sign(null, octetsOf(message), privateKey),
  };
}

/** The signers. conformance/trust/README.md describes them. */
export const TEST_SIGNERS = {
  alice: es256Signer('alice'),
  bob: es256Signer('bob'),
  /** Trusted, and of a kind that no ES256 header may name. */
  edith: ed25519Signer('edith'),
  /** Not trusted. */
  mallory: es256Signer('mallory'),
} as const;

/** The `did:jwk` identifier of a public key: the base64url of its JSON (the did:jwk method). */
export const didJwk = (jwk: Readonly<Record<string, string>>): string =>
  'did:jwk:' + Buffer.from(JSON.stringify(jwk), 'utf8').toString('base64url');
