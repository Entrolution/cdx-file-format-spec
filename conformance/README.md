# CDX Conformance Artifacts

> **NON-NORMATIVE.** Nothing in this directory is part of the CDX specification.
> The specification lives in `spec/` and the published schemas in `schemas/`;
> both are normative. This directory holds testing artifacts that *reference*
> the specification and never extend it. Where anything here appears to
> disagree with `spec/`, the specification governs.

## What is here

| File | Purpose |
|------|---------|
| `suite.json` | The suite manifest: binds a suite version to the specification version its expectations were derived against, defines the adapter levels, and states what a passing run does and does not certify. Start here. |
| `ADAPTER.md` | How to write an adapter for your implementation — the tiered levels, the file-based protocol, the per-kind report contract, capability scoping, and what a PASS means. |
| `capabilities.json` | The catalogue of capability keys an adapter declares support for. `core` is mandatory; optional capabilities scope the cases that require them. |
| `vectors/` | Portable known-answer vectors (`vectors/*.json`), validated by `vectors/vectors.schema.json`. The source of truth for the Level-0 track. |
| `report.schema.json` | Schema for the JSON an adapter writes to stdout under the file-based protocol. |
| `oracles/` | Independent oracle tools that derive vector expectations without this repository's own libraries, so the vectors cannot silently snapshot the code under test. `oracles/canonicalize_oracle.py` (Python stdlib only) generates and re-verifies the `canonicalize` vectors' JCS bytes and digests; `check:canonicalize-oracle` runs it in CI. `oracles/archive_oracle.py` and `oracles/document_oracle.py` confirm that each fixture has the defect it claims. `oracles/signature_oracle.py` verifies the signatures of the signed fixtures; `check:signature-oracle` runs it over the published vectors for the manifest projection, the signature scope, the JWS signing input and multibase keys, and over `oracles/es256-known-answers.json`. |
| `fixtures/` | Whole-document archives, each with a `case.json` that says what a reader has to report. Built by `scripts/build-fixtures.ts`. |
| `trust/` | The test keys that the suite trusts. Their private keys are public; see `trust/README.md`. |
| `errors.json` | The defect-code vocabulary — stable identifiers for defect classes, each carrying the specification clause it comes from and the load-time disposition the specification assigns. |
| `errors.schema.json` | Schema for `errors.json`, enforced by `check:enumeration-coverage`. Lives here rather than in `schemas/` because everything in `schemas/` describes normative CDX structures. |

The reference adapter and the enforcing harness are repo-internal test
infrastructure: `scripts/conformance-reference-adapter.ts` (the worked example
that wraps this repository's libraries) and `scripts/check-conformance.ts` (the
`check:conformance` gate that self-tests the verdict engine and runs the
reference adapter end-to-end over every published vector and fixture).

`suite.json` records the status of each level.

## The Level-0 vector track

The vectors are deterministic input → deterministic output: no archive, no
clock, no trust store, no network. An adapter loads them, runs the
implementation, and reports the actuals; the suite owns every assertion. See
`ADAPTER.md` for the full contract and the smallest working adapter.

## The defect-code vocabulary

Known-answer vectors used to assert on substrings of English error messages,
which no third-party implementation can be held to. `errors.json` replaces that
with stable codes such as `CDX-E-MANIFEST-STATE-UNKNOWN`.

**A code is a diagnostic, not a requirement.** The specification mandates
*dispositions* (State Machine section 5.4) and *lineage outcomes* (Provenance
and Lineage section 3.3) — never error identifiers. An implementation is free to
use whatever internal errors it likes and map them to these codes **in its
conformance adapter**; it never has to adopt this vocabulary internally. The
normative half of each entry is its `disposition`, which is taken from the
specification and cites the row it was taken from. An entry can also have a
`frozenDisposition`, which is more severe and applies in a `frozen` or
`published` document.

### A null disposition is not permission to ignore

Most of the manifest defect classes carry `"disposition": null`. That records an
honest fact about the specification, not a licence: section 5.4.2 tabulates
dispositions for a specific list of failure classes, and several defects this
implementation fails closed on — a duplicate extension id, a presentation type
outside the enum, conflicting hashes for one declared path, a malformed
required-signer policy — are simply not on that list. Rather than stretch the
generic "missing or mistyping a required field" row to cover them (section 5.4.2
gives the `state` enum its *own* row, which would be redundant if that generic
row reached enum violations), the entry states that no row applies and names it
as a specification gap. The vocabulary never invents normativity it cannot cite.

### Two vocabularies that look alike

The lineage entries carry both an `outcome` and a `disposition`, and these are
**different axes**:

- **Outcome** (`VERIFIED` / `INCOMPLETE` / `REJECTED`) — the result of the
  lineage walk, Provenance and Lineage section 3.3.
- **Disposition** (`IGNORE` / `WARNING` / `INTEGRITY-ERROR` / `REJECT`) — what a
  reader does about it, State Machine section 5.4.

A lineage outcome of **REJECTED is not the disposition REJECT.** A proven-forged
lineage is a **WARNING**: the claimed ancestry must not be presented as
authenticated, but the document's content identity is unaffected and it is *not*
blocked on lineage grounds (State Machine section 5.4.2). Reading `REJECTED` as
"refuse to load" would violate the specification.

### Compatibility

Codes are **append-only and permanently stable**. A published code is never
re-pointed at a different defect; if a meaning must change, a new code is added
and the old one is deprecated (`deprecated: true`, plus `supersededBy` where
applicable) and kept forever. `version` is the vocabulary's own semantic version
and bumps on any addition, any deprecation, and any erratum-driven change to a
published entry; `specVersion` is the specification version the `clause`
citations resolve against.

**What an erratum may change.** Amending the specification is the one case the
original rules did not contemplate, so `errors.json` states it explicitly. A
`clause` or `dispositionClause` is **re-synced** when an erratum amends the text
it quotes — a stale quotation is a false statement about the specification, and
re-quoting reclassifies nothing. A null `disposition` may become **concrete**
when an erratum closes the gap that made it null; the reverse is never permitted,
and a concrete disposition is never changed to a different concrete one. The same
holds for a `frozenDisposition`. A `summary` may be **narrowed** when an erratum moves one of its enumerated arms to
a new code, provided both entries record the move. It is never re-pointed. A
`note` may be rewritten at any time.

**Below 1.0, a `summary` may be widened** to cover a further defect of the same
section 5.4.2 row, which leaves every disposition unchanged. From 1.0 a further
defect class takes a new code.

**Rows are cited by quoting them, never by number.** Section 5.4.2's numbering
shifts whenever a row is inserted, so a numeric citation rots silently — one did.

`check:enumeration-coverage` enforces the registry against reality: every code
emitted by the reference implementation must be registered, every registered
code must still be emitted (or explicitly deprecated), and every entry must
carry a summary, a clause, and a disposition. `check:dispositions` reads the
table in section 5.4.2 and fails if a code has another severity than the row it
quotes.
