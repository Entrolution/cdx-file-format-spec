# Test Keys and Certificates of the Conformance Suite

> **NON-NORMATIVE.** Never trust a key or a certificate in this directory outside
> the conformance suite. Its private key is public, so anyone can sign with it, and
> anyone can issue certificates with the key of an authority.

`pins.json` lists the identifiers that an implementation trusts while it runs the
suite, and `stores.json` the certificates. `../ADAPTER.md` ("Level 2 — Trusted
keys") says how an adapter uses them. `pins.schema.json` and `stores.schema.json`
are their schemas.

## The keys

A private key is derived from a public label, so no key file is stored:

```
SHA-256("CDX conformance test key <name>: public, never trust")
```

For P-256 the digest is reduced modulo the order of the group. For Ed25519 it is
the seed.

| Name | Key | In `pins.json` |
|------|-----|----------------|
| `alice` | P-256 | yes |
| `bob` | P-256 | yes |
| `edith` | Ed25519 | yes |
| `mallory` | P-256 | no |

`check:fixtures` derives the keys again and compares them with `pins.json`.
`scripts/lib/test-keys.ts` holds the derivation and signs the fixtures with the
nonce of RFC 6979, so that a rebuild gives the same bytes.

## The certificates

`scripts/lib/test-pki.ts` makes them from keys that are derived in the same way,
with fixed serial numbers and dates, so that a rebuild gives the same bytes. Each
name starts with `CDX Test` and ends with `never trust`.

| Certificate | What it is for | In `stores.json` |
|-------------|----------------|------------------|
| `Root` | An authority at the end of a path | yes |
| `Listed Intermediate` | An authority that is trusted itself. Its issuer is not. | yes |
| `Listed Intermediate With A Limit` | The same. Its path length is 0. | yes |
| `Listed Intermediate For One Name` | The same. It limits the names below it to one subtree. | yes |
| `Listed Future Intermediate` | The same, not valid before 2030 | yes |
| `Listed Intermediate With An Unknown Extension` | The same, with a critical extension that no reader knows | yes |
| `Listed Version 1 Root` | A root with a version 1 certificate, which may not issue | yes |
| `Dave` | A signer that is trusted itself. Its issuer is not. | yes |
| `Early` | The same, not valid before 2030 | yes |
| `Signer With An Unknown Extension` | The same, with a critical extension that no reader knows | yes |
| `Other Root` | An authority at the end of a path that is not trusted | no |

The other certificates come with the documents that need them. `npm run
build:fixtures` writes `stores.json` and the documents, and `check:fixtures`
compares both with what the script makes.

`check:certificates` checks that the certificates that the script makes are the
ones that OpenSSL was asked about. After a change to them, run:

```sh
npx tsx scripts/check-certificates.ts --openssl
```
