# Test Keys of the Conformance Suite

> **NON-NORMATIVE.** Never trust a key in this directory outside the conformance
> suite. Its private key is public, so anyone can sign with it.

`pins.json` lists the identifiers that an implementation trusts while it runs the
suite. `../ADAPTER.md` ("Level 2 — Trusted keys") says how an adapter uses it.
`pins.schema.json` is its schema.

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
