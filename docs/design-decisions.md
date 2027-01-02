# Design Decisions

This document records key design decisions made during the CDX format specification development.

## DD-001: ZIP Container Format

**Decision**: Use ZIP archive as the container format.

**Alternatives Considered**:
1. Custom binary format
2. Single JSON file
3. Tar archive
4. SQLite database

**Rationale**:
- ZIP is universally supported across platforms
- Enables random access to individual files
- Familiar tooling for debugging and inspection
- Built-in compression support
- EPUB, DOCX, ODF all use ZIP successfully

**Consequences**:
- Slight overhead compared to custom format
- Must handle ZIP-specific edge cases (path traversal, etc.)

---

## DD-002: JSON as Primary Data Format

**Decision**: Use JSON for all structured data (manifest, content, metadata).

**Alternatives Considered**:
1. XML
2. YAML
3. Protocol Buffers
4. MessagePack/CBOR

**Rationale**:
- JSON is human-readable for debugging
- Universal parser support across languages
- Easy to version control (text diffs work)
- JSON Schema provides validation
- JCS (RFC 8785) enables deterministic hashing

**Consequences**:
- Larger file sizes than binary formats
- Some types require conventions (dates as ISO 8601 strings)
- Deep nesting can be verbose

---

## DD-003: Semantic-First Content Model

**Decision**: Store content as semantic blocks, not visual instructions.

**Alternatives Considered**:
1. PDF-style drawing operators
2. HTML-like tag soup
3. Markdown with extensions

**Rationale**:
- Separates meaning from presentation
- Enables multiple output formats from single source
- Machine extraction works reliably
- Accessibility is natural, not bolted on
- Aligns with modern editor architectures (ProseMirror, Slate)

**Consequences**:
- Requires presentation layer for visual rendering
- Some legacy documents harder to convert
- More complex than flat text

---

## DD-004: Content-Addressable Document Identity

**Decision**: Document ID is the hash of its canonical content.

**Alternatives Considered**:
1. UUID assigned at creation
2. Sequential version numbers
3. Timestamp-based IDs
4. No formal ID (filename only)

**Rationale**:
- Hash = identity enables integrity verification
- No central authority needed for ID assignment
- Identical content produces identical IDs (deduplication)
- Enables distributed storage and caching
- Git uses this model successfully

**Consequences**:
- Draft documents need special handling (pending ID)
- Hash must be recomputed on content change
- Canonical form must be precisely defined

---

## DD-005: Explicit Document State Machine

**Decision**: Documents have explicit states (draft, review, frozen, published).

**Alternatives Considered**:
1. Implicit state from signatures (PDF model)
2. No state concept
3. Continuous versioning only

**Rationale**:
- PDF's implicit model has proven confusing and exploitable
- Clear states communicate author intent
- Enables proper enforcement (frozen = no edits)
- Supports workflow integration

**Consequences**:
- State transitions must be validated
- Implementations must respect state semantics
- Adds complexity over simple version numbers

---

## DD-006: SHA-256 as Default Hash Algorithm

**Decision**: Use SHA-256 as the default hashing algorithm, with algorithm agility.

**Alternatives Considered**:
1. SHA-1 (legacy compatibility)
2. SHA-3 only (newest)
3. BLAKE3 (fastest)
4. Multiple required algorithms

**Rationale**:
- SHA-256 has excellent security margin
- Universally implemented
- Matches common certificate standards
- Algorithm agility allows future migration
- SHA-3 and BLAKE3 as options for those who want them

**Consequences**:
- Must specify algorithm in hash string
- Implementations must support migration path

---

## DD-007: ES256 as Required Signature Algorithm

**Decision**: ECDSA with P-256 (ES256) is the minimum required signature algorithm.

**Alternatives Considered**:
1. RSA only (legacy)
2. Ed25519 only (modern)
3. Multiple required algorithms

**Rationale**:
- ES256 balances security, performance, and compatibility
- Required by WebAuthn, widely deployed
- Ed25519 recommended but not required (support still growing)
- RSA optional for legacy integration

**Consequences**:
- Must support at least one ECDSA implementation
- Post-quantum algorithms as optional extension

---

## DD-008: Optional Presentation Layers

**Decision**: Presentation layers are optional; default rendering from semantics.

**Alternatives Considered**:
1. Required presentation layer
2. No presentation concept (pure semantic)
3. Inline styling only

**Rationale**:
- Simple documents don't need complex layouts
- Semantic content can be rendered with defaults
- Presentation is an optimization, not requirement
- Enables progressive enhancement

**Consequences**:
- Implementations must provide default styles
- Rendering may vary slightly across implementations
- Complex layouts require explicit presentation

---

## DD-009: Modular Extension Architecture

**Decision**: Core specification is minimal; features added via extensions.

**Alternatives Considered**:
1. Monolithic specification
2. Profiles (subsets)
3. Completely open extension model

**Rationale**:
- Keeps core simple and implementable
- Extensions can evolve independently
- Implementations can support what they need
- Prevents specification bloat

**Consequences**:
- Must define extension registration mechanism
- Required vs optional extensions need clear semantics
- Interoperability requires common extension support

---

## DD-010: No Scripting in Core

**Decision**: Core specification does not support executable content.

**Alternatives Considered**:
1. JavaScript support (like PDF)
2. Sandboxed scripting
3. Declarative interactivity only

**Rationale**:
- Security risks outweigh benefits
- PDF JavaScript is a major attack vector
- Interactivity can be achieved through forms extension
- Static documents are easier to preserve

**Consequences**:
- Some PDF features not directly portable
- Interactive features require extension or viewer support
- Clearer security model

---

## DD-011: Dublin Core as Required Metadata

**Decision**: Dublin Core metadata is required for all documents.

**Alternatives Considered**:
1. Custom metadata schema
2. XMP (Adobe)
3. No required metadata
4. Schema.org only

**Rationale**:
- Dublin Core is an established standard (ISO 15836)
- Minimal required set (title, creator)
- Extensible for domain-specific needs
- Compatible with library and archive systems

**Consequences**:
- All documents have basic discoverability
- Additional schemas as extensions
- Slight overhead for very simple documents

---

## DD-012: Annotation Layer Separate from Content

**Decision**: Annotations on frozen documents are stored separately, not affecting content hash.

**Alternatives Considered**:
1. Annotations as content (changes hash)
2. No annotations on frozen documents
3. Annotation versioning separate from content

**Rationale**:
- Frozen means content unchanged
- Annotations are commentary, not content
- Enables review workflows on final documents
- Maintains signature validity

**Consequences**:
- Annotations may not be portable
- Need clear boundary between content and annotation
- Annotation integrity separate concern

---

## DD-013: Hash Chain Lineage with Merkle Trees

**Decision**: Documents form a hash chain via parent references, with block-level Merkle trees for granular proofs.

**Alternatives Considered**:
1. External version control only (Git, etc.)
2. Simple parent pointer without Merkle trees
3. Full blockchain with consensus mechanism
4. Centralized version registry

**Rationale**:
- Documents themselves become the chain — no external infrastructure required
- Content-addressable identity (hash = ID) makes forgery computationally infeasible
- Merkle trees enable block-level proofs without revealing entire document
- Supports selective disclosure and redaction proofs
- Compatible with external timestamping (RFC 3161, blockchain anchoring)
- Git has proven this model works at scale
- Decentralized verification — anyone with the documents can verify the chain

**Consequences**:
- Slightly larger documents (block index adds ~50-100 bytes per block)
- Hash algorithm becomes critical dependency (algorithm agility required)
- Chain verification requires access to ancestor documents (or trust in chain)
- Merkle proofs add complexity for implementers

**Key Insight**: The "blockchain-like" property comes from the hash chain structure, not from consensus mechanisms or distributed networks. The documents ARE the chain.

---

## DD-014: Timestamp Anchoring Options

**Decision**: Support multiple timestamp anchoring methods: RFC 3161 TSAs, blockchain anchoring, and aggregated timestamps.

**Alternatives Considered**:
1. RFC 3161 only (traditional)
2. Blockchain only (decentralized)
3. No timestamp support (signatures only)
4. Proprietary timestamp service

**Rationale**:
- RFC 3161 is established standard, widely supported
- Blockchain anchoring provides decentralized, censorship-resistant timestamps
- Aggregated timestamps (OpenTimestamps-style) provide efficiency for high-volume use
- Different use cases have different trust requirements
- Legal contexts may require specific timestamp authorities
- Academic/archival contexts may prefer decentralized proofs

**Consequences**:
- Multiple code paths for timestamp verification
- Trust model varies by timestamp type
- Blockchain timestamps have latency (Bitcoin: ~10 min, Ethereum: ~12 sec)
- RFC 3161 requires trust in TSA; blockchain requires trust in chain security

---

## DD-015: State-Aware Progressive Enhancement Presentation

**Decision**: Presentation precision evolves with document maturity — reactive presentation for drafts, with precise layout snapshots required for FROZEN and PUBLISHED documents **that assert page-precise fidelity** (e.g. citable pagination or print/legal use), and recommended otherwise.

**Alternatives Considered**:
1. Always require precise layouts (PDF model)
2. Never require precise layouts (pure semantic)
3. Optional precise layouts regardless of state
4. External rendering only (no stored layouts)

**Rationale**:
- **Rendering fidelity** — When a frozen document asserts page-precise fidelity, a precise layout is required (recommended otherwise); the document ID covers semantic content only. A precise layout declared in `presentation[]` is bound into the signed manifest projection, so its appearance is attested by a manifest-covering signature (see Security Extension; DD-018).
- **Legal/academic needs** — Citations reference "page 7, line 23" with confidence
- **Lifecycle alignment** — Precision emerges naturally as documents mature
- **No capability loss** — Semantic content always present for accessibility/search
- **Stable cross-references** — Internal refs ("see page 7") guaranteed stable once frozen
- Draft documents are fluid; layout doesn't matter yet
- Review documents can preview approximate pagination
- Frozen/published documents become immutable records with exact appearance

**Presentation Types**:
| Type | Purpose | When Required |
|------|---------|---------------|
| Reactive (paginated, continuous, responsive) | Hints and styles for renderers | Optional always |
| Precise (layouts/) | Exact coordinates for pixel-perfect reproduction | Required for FROZEN/PUBLISHED when page-precise fidelity is asserted; recommended otherwise |

**Precise Layout Features**:
- Exact element coordinates (x, y, width, height)
- Content hash for staleness detection
- Page continuation markers for multi-page blocks
- Optional line-level precision for legal documents
- Font metrics for exact text reproduction

**Consequences**:
- FROZEN/PUBLISHED validation must check for a precise layout when the document asserts page-precise fidelity
- Layout content hash must match current content (staleness check; DD-055 says which hash)
- State transition to FROZEN may fail if a fidelity-asserting document has no precise layout
- Layout generation is external tooling responsibility
- Increases document size for frozen documents (layout data)

**Key Insight**: Just as document content becomes immutable when frozen, so does its visual appearance. The precise layout is part of the immutable record, but the document ID covers semantic content only. Scoped signatures (DD-018) allow separate attestation of appearance when required.

---

## DD-016: Unified Anchor System

**Decision**: Define a single anchor addressing system (Content Anchor URIs and ContentAnchor objects) in the core specification, consumed by all extensions.

**Alternatives Considered**:
1. Per-extension addressing (each extension defines its own `blockRef` + `range`)
2. Only named anchors (no offset-based addressing)
3. XPath-style addressing
4. Character offsets only (no block-level anchors)

**Rationale**:
- **Consistency** — All extensions (collaboration, phantoms, presentation, semantic) use the same addressing model
- **Reduces duplication** — One schema definition, one validation rule set, one offset computation algorithm
- **Named anchors as stable alternative** — Offset-based anchors are fragile under edits; named anchor marks provide a stable alternative that moves with content
- **State-dependent validation** — Broken anchors are warnings in DRAFT/REVIEW (content is fluid) but errors in FROZEN/PUBLISHED (content is immutable)
- **Link mark integration** — Internal links use the same URI syntax (`#blockId`) as external links use URLs, keeping the mark model simple

**Consequences**:
- Block IDs are now SHOULD (upgraded from MAY) for all blocks
- Block IDs are MUST when any referencing extension is active
- Named anchor IDs share the namespace with block IDs (uniqueness constraint)
- Implementations need offset adjustment logic for mutable documents

---

## DD-017: Phantom Layer

**Decision**: Provide an off-page annotation layer (phantoms) that is outside the hashing boundary and mutable in all states.

**Alternatives Considered**:
1. Extend the collaboration extension with spatial annotations
2. Use the core annotation layer for all annotation types
3. Embed annotations inline in content blocks
4. No spatial annotation support

**Rationale**:
- **Orthogonal to inline annotations** — Phantoms are spatially organized clusters, not inline comments. They serve a different purpose (research notes, marginalia, mind-maps)
- **Outside hashing boundary** — Phantoms are commentary, not content. Adding a margin note should never change document identity or invalidate signatures
- **Mutable in all states** — Even frozen/published documents benefit from annotation. This follows the PDF model where annotations don't affect the document
- **Scope control** — Private, shared, and role-based visibility allows personal notes alongside team annotations
- **Fork behavior** — Shared phantoms travel with the document; private ones stay with their author

**Consequences**:
- New `phantoms/` directory in the archive
- Phantom block IDs are in a separate namespace from document content
- Applications must decide how to render clusters spatially (margin, sidebar, overlay)
- Fork operations must handle per-scope phantom copying

---

## DD-018: Scoped Signatures for Appearance Attestation

**Decision**: Add optional `scope` field to signatures, enabling per-signature attestation of content plus layout.

**Alternatives Considered**:
1. Include layout in the content hash (makes layout part of document identity)
2. Separate signature files for content vs. appearance
3. Always sign appearance (all signatures cover layout)
4. No appearance attestation (content-only signatures always)

**Rationale**:
- **Content identity vs. appearance attestation** — The document ID should represent semantic identity (what it says), not visual appearance (how it looks). But legal/notarial use cases need to attest that a specific rendering was certified
- **Backward compatible** — Existing signatures (no `scope`) continue to work unchanged as content-only attestation
- **Flexible** — Different signers can attest to different things. A notary signs content + letter layout; a reviewer signs content only
- **Extensible** — The `scope` object can be extended with additional fields (metadata, assets) without breaking existing signatures
- **JCS for determinism** — Using JCS serialization of the scope object provides deterministic bytes for signing

**Consequences**:
- Verification algorithm has two paths (legacy vs. scoped)
- Scoped signatures are larger (include scope object)
- Layout file hashes must be computed and included in scope
- Applications must expose the scope distinction in signature UI

---

## DD-019: Declarative Forms Validation Only

**Decision**: Form validation rules must be purely declarative JSON. No executable expressions (JavaScript or otherwise) are permitted.

**Alternatives Considered**:
1. JavaScript expression strings (like PDF form scripts)
2. Sandboxed expression language
3. WebAssembly-based validators
4. No custom validation (built-in validators only)

**Rationale**:
- **Consistent with DD-010** — The core specification explicitly excludes executable content. PDF JavaScript is cited as a cautionary tale in DD-010, and allowing it in form validation would undermine that decision
- **Security** — Expression evaluation opens injection attack vectors. Even "sandboxed" JavaScript has a long history of sandbox escapes
- **Declarative sufficiency** — The built-in validators (`required`, `minLength`, `maxLength`, `min`, `max`, `pattern`, `email`, `url`, `containsUppercase`, `containsLowercase`, `containsDigit`, `containsSpecial`, `matchesField`) cover the vast majority of form validation needs
- **Pattern validator as escape hatch** — The `pattern` validator accepts regular expressions, providing complex string matching without executable code
- **Implementer simplicity** — Declarative rules can be validated by any JSON processor without requiring a JavaScript runtime

**Consequences**:
- Field-dependent validation is still expressible declaratively through the `conditionalValidation` construct: a `when` condition on another field (`equals`, `notEquals`, `isEmpty`, `isNotEmpty`) gates a `then` set of validators — for example, "field B is required only when field A is non-empty". What remains out of scope is validation requiring arbitrary computed predicates, such as the numeric comparison "field A > 10", since evaluating those would need an expression evaluator; that logic belongs in the application layer, not the document format
- The `pattern` validator inherits regex complexity concerns, but regex is well-understood and does not enable arbitrary code execution

---

## DD-020: Tagged Block Merkle Construction (cdx-bmt-1)

**Decision**: The block-level Merkle tree (core 09 §4) uses RFC 6962-style tagged hashing — leaf = `H(0x00 ‖ JCS(block))` over each top-level block of the canonical content, internal = `H(0x01 ‖ left ‖ right)` — and promotes an unpaired odd node unchanged to the next level. The construction carries a wire identifier (`cdx-bmt-1`) in the block index, the manifest `content` reference, and the provenance `merkle` summary. The §5.2 block-proof fold is thereby **decoupled** from the §6.5 aggregated-timestamp fold, which remains untagged raw concatenation.

**Alternatives Considered**:
1. Keep the disclosed-but-open construction (untagged, duplicate-odd) — the prior status quo
2. RFC 6962 Merkle Tree Hash exactly (split at the largest power of two below n)
3. Reject odd node counts outright (require padding at the data layer)
4. Tagged hashing with odd-node promotion (chosen)

**Rationale**:
- **Pre-ossification window** — no code, fixture, or implementation had yet computed a block-level root, so the construction could be hardened with zero migration cost; domain-separation tags are exactly the kind of change that cannot be retrofitted compatibly once roots circulate
- **Closes both disclosed defects** — duplicate-odd lets two distinct block sets share one root (the CVE-2012-2459 pattern); untagged nodes let an internal value be replayed as a leaf. Tags plus promotion close both, and promotion is collision-safe precisely *because* of the tags (a promoted value can never be reinterpreted at the other role)
- **Promotion over the 6962 split** — promotion keeps the §4.3 pairing algorithm a three-line loop and yields the same security properties under tagging; the 6962 split changes tree shape for no additional guarantee here
- **Why §6.5 stays untagged** — the aggregated-anchor proof shape is fixed by external aggregators (OpenTimestamps); CDX tags cannot be imposed on it. The two folds were previously pinned identical in prose; they are now defined as deliberately distinct, and `check:block-merkle` regression-pins the divergence in both directions
- **Wire-detectable evolution** — the `construction` identifier means any future change produces a detectably different declaration instead of silently altering what a stored root means
- **Canonical leaves under the same identifier** — core 09 §4.2 originally did not say whether a leaf is a block as stored or as canonicalized, and the shipped example used stored blocks. Fixing the canonical form settles that ambiguity and leaves the tags, pairing and promotion rule as they were, so the identifier stays `cdx-bmt-1`. The cost is that an index built from stored blocks fails verification wherever the two forms differ, with nothing in its declaration to say why

**Consequences**:
- The block-level root remains **advisory** in this version: it is bound by neither the document ID nor the manifest projection (`construction`, like `merkleRoot`/`blockCount`, is dropped from the projection — pinned by a manifest-projection KAT vector). Binding the root, and with it trusted redaction/inclusion proofs, is deferred future work
- `scripts/lib/block-merkle.ts` is the executable reference (independent-oracle KATs, corpus grounding of the shipped block index); `check:block-merkle` gates it in CI
- An implementation that applied the §6.5 untagged fold to block proofs (or vice versa) now fails verification instead of silently interoperating with the wrong construction

---

## DD-021: Review-State Projection Binding Considered and Rejected

**Decision**: Signatures on `draft`/`review` documents remain permitted to be content-only (`scope.documentId` alone); the manifest-projection coverage requirement stays scoped to `frozen`/`published` (security extension section 9.8). The lifecycle-downgrade residual is instead *argued minimal* — the section 9.8 reduction note decomposes every downgraded presentation into reuse of an honestly-made content-only signature, a fresh content-only attestation under a pinned credential (the minting party's own identity over genuine content), or unsigned content; in no case is tampered content presented as signed or an honest non-signer impersonated.

**Alternatives Considered**:
1. Require `scope.manifest` on every signature once the document ID is computed (review state included)
2. Add a minimal signed `scope.state` field short of the full projection
3. Keep content-only review signatures and document the reduction (chosen)

**Rationale**:
- **The hardening buys little** — requiring review-state projection coverage narrows the residual only from "replay an honest review-era artifact with a spoofable manifest" to "replay the exact review-era artifact"; the replay itself — the substantive attack — remains, because freshness is unsolvable inside a self-contained file (the provenance chain's no-external-infrastructure principle names the transparency-log alternative a deliberate non-goal, core 09 §2.1)
- **And costs real workflow** — a review document's manifest legitimately churns (presentation layers added, lineage notes edited, extensions declared); binding the projection would invalidate every signature on each such edit, precisely at the lifecycle stage where signatures are optional advisory attestations rather than the frozen contract
- **A signed `scope.state` alone (alternative 2)** inherits the same churn problem for state transitions while authenticating too little to close anything the full projection would not
- **Fail-honest posture preserved** — the verifier obligations stand: state is never represented as authenticated on a content-only signature, and a content-only presentation draws a warning (section 9.8)

**Consequences**:
- Content-only signatures remain available below `frozen`, preserving signature survival across review-stage manifest churn
- The lifecycle-downgrade disclosure is upgraded from "known limitation" to "disclosed residual with a minimality argument" (section 9.8 reduction note; State Machine section 5.4.2 note 3)
- Closing the replay case, if ever required, is external-infrastructure work (a transparency log or verifier-side expected-ID pinning), not a signature-scope change

---

## DD-022: Extension-Namespace Block Ids Left as Authored

**Decision**: A `semantic:term` and a `semantic:footnote` block keep their own `id` as authored through canonicalization (Document Hashing section 4.3.1 item 5). The id stays a full member of the shared identifier namespace — it occupies the uniqueness space, a duplicate is a canonicalization error, and a Content Anchor URI resolves against it — and only the *relabeling* skips it. Because it is left as authored it MUST NOT spell a canonical name (`b` followed by digits), and the `b<n>` sequence compacts over it rather than reserving an index.

**The problem**: These two blocks are the *defining* side of references that address separate namespaces and are themselves never relabeled — a `glossary` mark's `ref` and a `semantic:term` `see` resolve against a term block's `id` (Semantic Extension section 8.3 rule 2), and a `footnote` mark against a `semantic:footnote` block (section 4.5.2). Relabeling only the definition left both rules unsatisfiable on the canonical form: the block became `b0` while the reference still named `term-algorithm`. Resolution therefore had to run over raw stored content for the rules to have any effect at all.

**Alternatives Considered**:
1. Relabel the `glossary` `ref` and `see` into the canonical namespace instead, so both sides move together
2. Remove these ids from the shared namespace entirely, making them a private extension namespace
3. Leave the ids as authored while keeping them in the shared namespace (chosen)

**Rationale**:
- **Alternative 1 only works when no external glossary is declared.** Section 8.3 makes an external `semantic/glossary.json` authoritative when present, and a `ref` then resolves against the *file's* term ids, not the in-document blocks'. Relabeling the `ref` would make the document ID depend on whether a glossary file happens to be attached — the same content hashing to two different ids according to a side file that is not itself in the document hash.
- **Alternative 2 breaks anchor resolution and collision detection.** `definedId` is the single membership test, shared by the renamer and by the conformance reference resolver. Removing these ids from it would silently make `#term-id` links dangle and stop reporting a duplicate term id, trading one unsatisfiable rule for two broken ones.
- **Both rules were already correct** and merely unsatisfiable post-canonicalization. That neither needed rewording under the chosen option — verified against section 8.3 rule 2 and section 4.5.2 directly — is the evidence that the defect was in the relabeling, not in the prose.

**Consequences**:
- **An explicit exception to id-label purity.** A document differing only in a term or footnote id label no longer shares a document ID. Item 5's opening promise ("two documents differing only in their id *labels* produce the same document ID") now holds for every namespace member except these two.
- **Membership is keyed on block `type`**, departing from item 5's stated "membership is keyed on WHERE an id sits" principle. This is a necessity rather than an oversight: a term block's id sits directly on the block, exactly where any other block id sits, so position cannot distinguish it. Recorded in the spec text so a future reader does not read it as an inconsistency.
- **A new canonicalization error carries the weight.** Duplicate detection compares *authored* ids, so an authored `b0` on a preserved block does not collide with the `b0` generated for another block; without the prohibition both reach the canonical output under one identifier and a `#b0` reference binds to whichever the reader meets first. This is the one place a subtle bug would survive otherwise-green gates.
- **Index compaction is stated, not implied.** Reserving an index for a preserved occurrence is equally implementable and yields a different document ID for identical content, which would fork two conformant implementations.
- **Document ids change** for any document carrying a term or footnote block id.

---

## DD-023: Array Items Relabeled by Field Name

**Decision**: Whether the `id` of an array item is in the shared identifier namespace is decided by the array's field name (Document Hashing section 4.3.1 item 5). The id of an item of an extension block's own data array is outside it and is left as authored.

**The problem**: Item 5 put the `id` of every block in the namespace and also excluded an extension block's own data array "even when shaped like a namespace member". A CSL entry carries a `type`, so it is shaped like a block, and the two sentences disagree about it. Relabeling it gives two documents with different citation keys one document ID.

**Alternatives Considered**:
1. Exclude ids on singular fields too, as a literal reading of the text allows
2. Keep the ids in the namespace but leave them as authored, as for `attributes`
3. Recognize a block by its `type` vocabulary
4. Relabel by the array's field name (chosen)

**Rationale**:
- **Alternative 1 loses real blocks.** A form control's `fallback` is a block on a singular field, and a link to it would stop resolving.
- **Alternative 2 rejects ordinary documents.** Two bibliographies citing the same work would be a duplicate-id error.
- **Alternative 3 does not separate the two.** A CSL `type` can be spelled like a core block type: `figure` is both.
- **The field name already decides item 4**, for the same reason.

**Consequences**:
- **An extension that holds real blocks in an array of its own naming loses relabeling there.** Their labels become content, and a Content Anchor to one does not resolve. Using a name item 5 gives restores both.
- **Data in an array that has a listed name is still relabeled**, as is a typed object on a singular field.
- **The duplicate-id error does not cover a repeated `semantic:footnote` id there.** A reader warns about it instead (DD-052).

---

## DD-024: Field, Asset and Mark Rules Stop at `attributes`

**Decision**: Field stripping, asset-reference resolution and mark normalization (Document Hashing section 4.3.1 items 1, 2 and 3) do not apply beneath `attributes`.

**The problem**: The three items were keyed on the shape of an object. A JSON-LD annotation holding an object shaped like a text node or an image had its asset paths resolved, so a conformant document naming an unregistered path in one had no document ID. Two annotations differing in the order of such an object's `marks`, or only in a `crdt`, `display` or `tokens` field, shared one.

**Alternatives Considered**:
1. Leave the items keyed on shape
2. Stop item 2 only
3. Apply the items only in a block-content array
4. Stop items 2 and 3 there, and still strip `crdt`
5. Stop all three at `attributes` (chosen)

**Rationale**:
- **`attributes` is closed to authored values** (Content Blocks section 3.1). Item 4 already stops there, and item 5 leaves ids there as authored.
- **Alternative 2 keeps the collision** in mark order, and alternative 4 keeps it in `crdt`.
- **Alternative 3 unbinds assets.** An image an extension block carries in its own field would no longer bind the asset's bytes to the document ID.

**Consequences**:
- **An asset named only beneath `attributes` is not bound to the document ID.** Its bytes can change and the ID does not.
- **Two identical `anchor` marks there are a duplicate id.** Item 3 no longer removes the second.
- **A `crdt`, `display` or `tokens` field there is hashed content.** Its strings are held to section 4.3.2, and its ids to item 5.
- **Data in an extension block's own fields is still reached by shape**, with the results described above.

---

## DD-025: References Beneath `attributes` Are Rewritten but Not Resolved

**Decision**: A reader does not resolve a reference beneath `attributes` (State Machine section 5.4.3), and an object there defines no footnote, term or bibliography entry. Canonicalization still applies to such a reference (Document Hashing section 4.3.1 item 5).

**The problem**: An annotation holding an object shaped like a `link` mark or a `semantic:ref` block was held to the reference rules. If its target did not exist the document had a dangling reference, which is an integrity error once frozen when the object is a `link` mark.

**Alternatives Considered**:
1. Keep resolving them
2. Neither resolve nor rewrite them
3. Rewrite them but do not resolve them (chosen)

**Rationale**:
- **`attributes` is closed to authored values** (Content Blocks section 3.1), and the rules in DD-024 already stop there.
- **Alternative 2 lets two documents share an ID.** Swap the ids of two blocks, and an annotation left as authored names the other block while the canonical form stays the same.
- **Rewriting requires the canonical-name prohibition.** Without it an authored `#b0` could not be told from a rewritten one.

**Consequences**:
- **A broken reference in an annotation is not reported.**
- **A reference there that spells an unresolved canonical name still leaves the document without an ID.**
- **Which ids there are in the shared namespace is unchanged** (Document Hashing section 4.3.1 item 5).

---

## DD-026: JSON-LD Identifiers Are Not Rewritten

**Decision**: Canonicalization keeps a JSON-LD `@id` beneath `attributes` as authored, and the specification discloses that two documents whose annotations name different blocks can share a document ID (Semantic Extension section 11). The reference fields DD-025 covers are still rewritten.

**The problem**: Swap the ids of two paragraphs, and an annotation whose `@id` is `#x` names the other block while the document ID stays the same.

**Alternatives Considered**:
1. Rewrite an `@id` that names a block, as the listed reference fields are rewritten
2. Leave it as authored and disclose the limit (chosen)

**Rationale**:
- **An `@id` of the form `#name` need not be a block.** The Semantic Extension's own example uses one for a citation.
- **A rule for `@id` is not enough.** JSON-LD can name a node through a relative IRI in another property, or through a context that aliases `@id`.
- **Alternative 1 changes existing document IDs.**

**Consequences**:
- **An annotation can be made to name a different block without changing the document ID.**

---

## DD-027: What an Unrecognized Block Contains Is Not Judged

**Decision**: A reader does not resolve a reference inside a block or mark of a namespaced type it does not recognize, and a definition there resolves a reference from elsewhere without making it ambiguous (State Machine section 5.4.3). An asset reference there is still resolved. This settles the question formerly recorded as OQ-010.

**The problem**: A reader ignores a `vendor:widget` block as unknown, yet reported what it found inside. A footnote-shaped object there made a unique footnote elsewhere look ambiguous, and a dangling `link` there is an integrity error once the document is frozen.

**Alternatives Considered**:
1. Resolve references there as in any other block
2. Treat the inside as absent, so nothing there can be the target of a footnote, citation or glossary reference
3. Keep the definitions there, and judge no internal reference by what is inside (chosen)

**Rationale**:
- **The reader cannot tell what the material is.** An object there may have the shape of a footnote and be something else.
- **Alternative 2 reports a missing target that a reader which recognizes the block would find.**
- **An asset reference is different because the document ID depends on it.** Canonicalization fails when the asset is missing.

**Consequences**:
- **An internal reference that is broken inside an unrecognized block is not reported.**
- **Which ids exist is unchanged.** An id inside one can be the target of an anchor, and a repeated id is still a collision.

---

## DD-028: `semantic:ref` Is Not a Character-Offset Target

**Decision**: A `semantic:ref` block is not text-bearing (Anchors and References section 3), so an anchor can target the block but not a position within its text. This settles the question formerly recorded as OQ-012.

**The problem**: Section 3 defines a text-bearing block as one whose `children` are text nodes, which describes `semantic:ref`. Its displayed text can come from `format` and the resolved target instead, with `children` as a fallback (Semantic Extension section 7.1).

**Alternatives Considered**:
1. Count offsets in the authored `children`
2. Exclude the block (chosen)

**Rationale**:
- **An offset into the fallback text need not match what is displayed.**

**Consequences**:
- **A comment or link that points into the text of a cross-reference has to target the whole block.**

---

## DD-029: A Reader Checks the Extensions It Supports

**Decision**: A reader checks a registered extension block or mark against its definition only if it supports the extension (Content Blocks sections 5 and 5.1). The conformance suite checks required fields, value types, allowed values and nested blocks.

**The problem**: Content Blocks (section 5.1) said a registered extension mark is validated strictly, and the content schema said the same of a known block type. The Legal Extension (section 2) said a reader without the extension ignores its blocks as unknown. The reference reader followed neither: it recognized the type and never looked inside, so a misspelled block type in a theorem went unreported.

**Alternatives Considered**:
1. Every reader checks every registered type
2. Only a reader that supports the extension checks its types (chosen)

**Rationale**:
- **An extension is optional.** Alternative 1 would oblige every reader to implement every registered extension's rules.

**What the suite does not check**:
- **An unrecognized field.** A reader ignores additions from a later minor version (Extensions overview, "Reader behavior on version skew").
- **A link's scheme.** That is a rule for renderers (Renderer Safety section 2.1).
- **The position in an anchor.** It is checked with every other anchor position (Anchors and References section 7.3).
- **The form of a date or email string.** JSON Schema does not require a validator to enforce `format`.

**Consequences**:
- **A conformance case that depends on an extension requires that extension's capability.** An adapter that does not declare it skips the case.
- **An extension declared at a later major version is an unsupported one** (Extensions overview, "Reader behavior on version skew"), so its blocks and marks are not checked.

---

## DD-030: A Reader Checks the Fields of Core Blocks

**Decision**: A reader checks each core block and mark against its definition: required fields, value types and allowed values (Content Blocks section 7.1). It does not report a field that is stripped before hashing, or the characters of any `id` but an anchor mark's.

**The problem**: A heading with no `level` went unreported.

**Alternatives Considered**:
1. Check every field the content schema defines
2. Check a field stripped before hashing, but only ever as a warning
3. Check the hashed fields (chosen)

**Rationale**:
- **A malformed block is an integrity error once a document is frozen** (State Machine section 5.4.2). Under alternative 1, a malformed `display` would raise one on a validly signed document, over a field a renderer must not treat as authoritative (Renderer Safety section 6).
- **The document ID does not cover these fields.** Under alternative 1, documents with the same ID would get different verdicts.
- **Alternative 2 needs a severity row and a code of its own.**
- **A block's `id` SHOULD match the id grammar** (Content Blocks section 3.2). An anchor mark's `id` MUST (Anchors and References section 4), so that one is checked.

**What the suite does not check**: what DD-029 lists, and the safety of an image's `fallback` path.

**Consequences**:
- **A list can start at 0.** The schema required at least 1, and the prose set no minimum. Markdown allows a list that starts at 0.
- **A field that an extension adds to a block it does not define follows DD-029.** Only a reader that supports the extension checks it.
- **Children of a block that takes none are reported.** Signed text in an `image` could otherwise go unshown and unnoticed. An empty `children` array is not reported.

---

## DD-031: A Newer Data File Does Not Decide Whether an Extension Is Supported

**Decision**: The version the manifest declares decides whether a reader supports an extension. A reader does not use a data file of a later major version than it supports, and warns (Extensions overview, "Reader behavior on version skew").

**The problem**: A reader had to apply the higher of the two versions to the whole extension. With a later major version in one data file, it had to refuse a document that requires the extension, or ignore every block of an optional one.

**Alternatives Considered**:
1. Keep the rule
2. Keep it for a file the manifest pins by hash, and set any other file aside
3. Set only the newer file aside (chosen)

**Rationale**:
- **Some data files are bound by no signature** (Extensions overview, "Integrity Status of Extension Data"). Under alternative 1, an edit to form data could get a signed document refused.
- **The manifest's declaration is signed on a frozen or published document**, and it describes the blocks in the content.
- **Alternative 2 is two rules**, and a reader can use the rest of the extension in either case.

**Consequences**:
- **A reference into the file is not judged**, as when the file cannot be loaded.
- **A signature in the file does not count as present** for a reader that supports the extension (DD-040 has the other case). The rows for a missing signature still apply, so a changed version cannot lower an integrity error to a warning.
- **An encrypted document is not reported as missing its parts** when the reader does not use the encryption metadata (State Machine §5.4.2, note 5).
- **The suite has one code for both cases**, a WARNING in every state.

---

## DD-032: Ids Are Not Limited to ASCII

**Decision**: An id can hold any character except `/`, `#`, `%`, white space, control characters and invisible characters (Anchors and References section 2.1).

**The problem**: The grammar allowed ASCII letters, digits, `-`, `_` and `.`. Converters make an id from the text of a heading, so a document in French or Chinese broke the rule, and so did an id such as `sec:intro`.

**Alternatives Considered**:
1. Keep the ASCII rule, and have converters rename ids
2. Allow any string
3. Allow any visible character that a link does not need for itself (chosen)

**Rationale**:
- **Alternative 1 changes the author's ids** for no gain to a reader, which compares ids byte for byte (Anchors and References section 7.1).
- **Under alternative 2, a link could not name every id.** `/` starts a position, and `#` starts the URI.
- **`%` is left out** because software that percent-encodes a link would make it ambiguous.
- **Two ids that look the same but differ in an invisible character** would send a reader to the wrong place.

**Consequences**:
- **A renderer escapes an id** (Renderer Safety section 3.5), since it can now hold a quotation mark or `<`.
- **Ids that look alike in different scripts are still allowed.**
- **A word spelt with a zero-width joiner or non-joiner**, as some are in Persian and Sinhala, cannot be an id as it stands.
- **The pattern in the schema is looser than the rule.** Some regular expression engines cannot compile a class that names characters above U+FFFF, so the pattern allows the invisible ones there.

---

## DD-033: A Reader Recognizes a File's Type from Its Contents

**Decision**: A reader checks that every file an asset index lists is of its declared type, and warns if it is not (Asset Embedding section 11.3). A small table says how to recognize each of the image and font types that the specification supports.

**The problem**: Asset Embedding section 11.1 required the declared type to match the file, but did not say how to tell. No reader could be held to it.

**Alternatives Considered**:
1. Refer to the WHATWG MIME Sniffing standard
2. Require a reader to decode each file
3. State one condition for each type (chosen)

**Rationale**:
- **The WHATWG standard recognizes neither AVIF nor SVG.** AVIF is the format that this specification recommends for photographs.
- **Under alternative 2, a reader needs a decoder for every format**, and decoders differ in what they accept.
- **An SVG file is judged by its first element.** An HTML page can contain an `svg` element too, further on.
- **Every listed file is checked, not only those that content refers to.** Fonts are not referred to by content.

**Consequences**:
- **A variant is of the same type as its asset.** The index has no field for a variant's type, and a reader may show the variant instead of the asset.
- **A type outside the table is not checked**, such as that of an attached spreadsheet.
- **A wrong size is a warning in every state.** The hash already covers the bytes.

---

## DD-034: A Citation Is Matched Against All Tables of Authorities Together

**Decision**: A reader warns about a `legal:cite` only if no Table of Authorities in the document lists its category (Legal Extension section 5). A table without `categories` lists every category. A category that is listed but not cited is not a defect.

**The problem**: The rule was written for a document with one table. It did not say what a second table, or a table without `categories`, changes. It also made a listed category that nothing cites a warning.

**Alternatives Considered**:
1. Match a citation against each table separately
2. Match it against all the tables together (chosen)

**Rationale**:
- **Alternative 1 warns about a normal document.** With one table for cases and one for statutes, every citation is missing from one of them.
- **A template lists categories that a document may not use.** A warning about each would hide the ones that matter.

**Consequences**:
- **A document without a Table of Authorities gets no warning.** There is nothing for the citation to be missing from.
- **A table inside a block of an unrecognized type can list a category, but is no reason to report one**, as for the definitions in DD-027.
- **A `categories` field that is not an array, or has an entry without a string `key`, counts as listing every category.** Which category was meant is not known.

---

## DD-035: A Defect in an Extension Cross-Reference Is a Warning in Every State

**Decision**: An extension cross-reference that is dangling, or whose position is past the end of its target's text, is a WARNING in every state (State Machine section 5.4.2). This holds for a mark and for a field of an extension block, such as the `target` of a `semantic:ref`. This settles the question formerly recorded as OQ-011.

**The problem**: Anchors and References section 7.2 made both defects an error on a frozen document, whatever carried the reference. The State Machine, the Academic Extension and the Semantic Extension made some dangling extension references a warning, and did not say which rule holds for a position.

**Alternatives Considered**:
1. Decide by the defect: both are errors on a frozen document
2. Decide by the kind of reference (chosen)

**Rationale**:
- **An extension cross-reference is resolved when the document is displayed.** A broken one affects only the display.
- **The signed bytes are intact.** A broken cross-reference is not a sign that the document was altered.

**Consequences**:
- **A `link` mark still escalates.** It is a core anchor reference.
- **A signed document can contain a broken `semantic:ref`**, and a reader reports only a warning.

---

## DD-036: One Valid Signature Is Enough for a Frozen Document

**Decision**: A frozen or published document needs one signature in the state `valid`. Another signature in a different state is not by itself a failure of the document (State Machine section 5.4.2). A required signer without a `valid` signature still causes the document to be rejected.

**The problem**: Section 6.2 required at least one valid signature, but section 5.4.2 made any invalid signature an integrity error.

**Alternatives Considered**:
1. Treat any signature that is not `valid` as an integrity error
2. Require one `valid` signature (chosen)

**Rationale**:
- **A document that is signed again keeps its expired signature** (State Machine section 9.4). Under alternative 1, it would still be an integrity error.
- **An author who needs every signature can say so**, by naming the signers in `signaturePolicy`.

**Consequences**:
- **A reader reports the state of each signature**, so a false one is visible.
- **A signature that does not cover the manifest still causes rejection** (Security Extension section 9.8), whatever the other signatures are.

---

## DD-037: An Unsatisfied Required Signer Is a Warning Before Freezing

**Decision**: In a draft or review document, a required signer without a `valid` signature is a WARNING (State Machine section 5.4.2, Security Extension section 3.7).

**The problem**: Security Extension section 3.7 made it a warning, but the table in the State Machine said that the policy does not apply below `frozen`.

**Alternatives Considered**:
1. Report nothing before the document is frozen
2. Warn (chosen)

**Rationale**:
- **The signature set is not yet final**, so a missing signature is not a sign of an attack.
- **The author named the signers**, so a reader can say which are missing.

**Consequences**:
- **A draft that names a signer and has no signature warns.**

---

## DD-038: A Signer Policy Applies Without a Signature That Covers It

**Decision**: A reader applies the `signaturePolicy` that the manifest declares, whether or not a signature covers the manifest (Security Extension section 3.7).

**The problem**: Security Extension section 3.7 took the policy from the signed manifest projection, and section 3.12 took it from the manifest.

**Alternatives Considered**:
1. Apply the policy only if a signature covers it
2. Apply the policy that the manifest declares (chosen)

**Rationale**:
- **Under alternative 1, removing every signature has a milder result than removing one.**

**Consequences**:
- **A frozen document that names a signer and has no signature is rejected.**
- **A person who removes every signature can also remove the policy.** The frozen document is then an integrity error, because no signature is `valid`.

---

## DD-039: A Signature That the Reader Cannot Check Is Not a Failure

**Decision**: If a reader cannot recompute the document ID, or cannot hash a layout file that a signature attests, because it does not have the key, the compression method or the hash algorithm, that signature in the state `unknown` is not a failure of the document. The reader reports the document integrity-indeterminate (State Machine section 5.4.2, note 1).

**The problem**: Security Extension section 3.12 rejected a document with an unsatisfied required signer. For a reader without the key, section 4.7 reported the same document integrity-indeterminate.

**Alternatives Considered**:
1. Reject the document
2. Report it integrity-indeterminate (chosen)

**Rationale**:
- **The document can be sound.** Under alternative 1, a reader without the key refuses every encrypted frozen document that names a signer.

**Consequences**:
- **A document with no signature is still a failure**, as is one whose signatures are all `invalid`.
- **A signer that the reader does not trust is still `untrusted`.** Otherwise a document could avoid the failure by naming a hash algorithm that the reader does not have.

---

## DD-040: Any Reader Reports a Frozen Document Without Signatures

**Decision**: A reader that does not support the security extension, or not at the major version that the manifest declares, reports an integrity error for a `frozen` or `published` document that names no signatures file, or names one that the archive does not hold. If the file is there, the reader reports the document integrity-indeterminate (State Machine section 5.4.2, note 1).

**The problem**: A reader ignores an optional extension that it does not support. A person could remove every signature, declare a later major version of the security extension, and get a frozen document without an error.

**Alternatives Considered**:
1. Ignore the extension, as any other
2. Report an integrity error in both cases
3. Report an integrity error if there is no signatures file (chosen)

**Rationale**:
- **A reader needs no support for the extension to see that the file is not there.** The manifest names it in a core field.
- **Under alternative 2, a document signed under a later version is an integrity error** in a reader that cannot read the signatures.

**Consequences**:
- **A signatures file that the reader cannot read is never reported as verified**, whatever is in it.

---

## DD-041: A Pending ID After Draft Is a Document-ID Mismatch

**Decision**: A reader treats an `id` that is still `pending` in a `review`, `frozen` or `published` document as a document-ID mismatch: a warning in `review`, an integrity error once the document is frozen (State Machine section 5.4.2).

**The problem**: Document Hashing section 7.2 forbids such a document, and the pseudo-code in section 11.3 of the same document accepted it.

**Alternatives Considered**:
1. Reject the document, as one with a malformed required field
2. Treat it as a wrong ID (chosen)

**Rationale**:
- **`pending` is a well-formed value.** The manifest can be read, and so can the content.
- **The two defects tell a reader the same thing.** The ID does not identify the content.

**Consequences**:
- **A frozen document with a `pending` ID also has no valid signature**, because verification requires the manifest's ID to equal the computed one.
- **It cannot be forked** (State Machine section 4.1). A fork records its parent's ID, and nobody has vouched for the ID of this document.

---

## DD-042: Only the Signatures File That the Manifest Names Counts

**Decision**: A reader does not use the signatures in a file that the manifest does not name, even at `security/signatures.json` (Security Extension section 3.3).

**The problem**: The extension gives the file a fixed location, and the manifest also names it. No text said which of the two a reader follows.

**Alternatives Considered**:
1. Look at the fixed location too
2. Use only the named file (chosen)

**Rationale**:
- **Anyone can add a file to an archive.** Under alternative 1, that changes what a reader reports about the document's signatures.

**Consequences**:
- **A frozen document whose manifest names no signatures file has no signature**, which is an integrity error.

---

## DD-043: A Wrong Copy of the Document ID Is a Warning

**Decision**: A top-level `documentId` in the signatures file that differs from the document ID is a warning in every state (State Machine section 5.4.2). It changes no signature's state (Security Extension section 9.5).

**The problem**: Security Extension sections 3.7 and 9.5 require the copy to match and call it advisory. Section 9.5 went on to say that "a mismatch" makes the signature `invalid`, and did not say whether it meant this copy.

**Alternatives Considered**:
1. Make every signature `invalid`
2. Report a warning (chosen)

**Rationale**:
- **No signature covers the copy.** Under alternative 1, a person who changes one unsigned field turns off every signature in the document.

---

## DD-044: A Missing Image Variant Is a Warning

**Decision**: An image variant that the asset index lists and that is not in the archive is a warning in every state (State Machine section 5.4.2).

**The problem**: Asset Embedding section 4.3 tells a reader to use the full-resolution image and to warn. The table in State Machine section 5.4.2 could be read as making the missing file an integrity error in a frozen document, because the signed manifest binds the index that lists it.

**Alternatives Considered**:
1. Make it an integrity error in a frozen or published document
2. Report a warning (chosen)

**Rationale**:
- **The reader still has the image.** The full-resolution file has a hash of its own, which the reader checks.

---

## DD-045: A Key Identifier That Cannot Be Decoded Makes a Signature `unknown`

**Decision**: A signature whose `did:key` or `did:jwk` cannot be decoded into a key is `unknown`, not `invalid` (Security Extension section 3.7). A key of a kind that the reader does not support counts as one that it cannot decode (section 3.11).

**The problem**: Security Extension section 3.11 said `unknown`. The header check in section 3.7 could be read as making the signature `invalid`.

**Alternatives Considered**:
1. Make the signature `invalid`
2. Make it `unknown` (chosen)

**Rationale**:
- **No check has failed.** `invalid` says that one did. Without a key, the reader cannot check the signature. A `did:web` key that cannot be fetched is `unknown` for the same reason.

**Consequences**:
- **An `unknown` signature is not a valid one.**
- **Two readers can disagree.** Where one reports `unknown` for a key of a kind that it does not support, a reader that supports the kind can report another state.

---

## DD-046: An Unsafe Path in an Asset Index Rejects the Document

**Decision**: A reader rejects a document, in every state, where the index of a declared asset category has a `path`, of an asset or an image variant, with an empty, `.` or `..` segment, or a backslash (Asset Embedding section 3.2, State Machine section 5.4.2). This holds also where the path stays inside the archive.

**The problem**: The rule for unsafe paths covered the paths in the manifest. An asset index could name `../../logo.svg`, and the specification did not say what a reader does with it.

**Alternatives Considered**:
1. Normalize the path, and accept it where it stays inside the archive
2. Report a missing file
3. Reject the document (chosen)

**Rationale**:
- **The rule for paths in the manifest forbids the same segments.** It limits the characters as well.
- **No writer needs such a path.** Each file of a category is in the directory of that category.

**Consequences**:
- **A space or an accent in the path is not a defect of this kind.** The specification names no disposition for it.

---

## DD-047: Two Signatures With One `id` Are a Warning

**Decision**: Where two signatures in the signatures file have the same `id`, a reader warns in every state, and each signature keeps the state that it has (Security Extension section 3.4, State Machine section 5.4.2).

**The problem**: The specification called the `id` unique, and did not say what a reader does where it is not.

**Alternatives Considered**:
1. Reject the document
2. Ignore the second signature
3. Report a warning (chosen)

**Rationale**:
- **No signature covers the `id`.** Anyone can change it in a signed document. If a duplicate changed the state of a signature, that person could make a valid signature fail.

---

## DD-048: The List of Hash Algorithms Is Fixed Within a Major Version

**Decision**: A hash uses an algorithm from the list in Document Hashing section 3.2, also in a document of a later minor version. A new algorithm needs a new major version.

**The problem**: A reader must not reject a document because its minor version is higher (Manifest section 4.1). The specification did not say what a reader does with a hash in that document whose algorithm it does not list.

**Alternatives Considered**:
1. Accept the document, and report that the hash could not be checked
2. Treat the hash as malformed (chosen)

**Rationale**:
- **The hash is what identifies the document.** A reader that does not know the algorithm cannot confirm what the document contains.

---

## DD-049: A Malformed Lineage Is a Warning

**Decision**: A reader warns in every state where an ID in `manifest.lineage` is not a content hash, where `ancestors` or `mergedFrom` is not an array, or where `lineage` is neither an object nor `null` (State Machine section 5.4.2).

**The problem**: The manifest schema forbids such a `lineage`, and the specification did not say what a reader does with it.

**Alternatives Considered**:
1. Reject the document, as for a malformed `id` of the document itself
2. Report nothing
3. Report a warning (chosen)

**Rationale**:
- **The content of the document is intact.** For the same reason, a lineage that is proved to be false does not reject the document (State Machine section 5.4.3).

---

## DD-050: A Manifest That Contradicts Itself Is Rejected

**Decision**: A reader rejects, in every state, a manifest that declares one extension or one layout twice, that gives one path two different hashes, or whose `presentation`, `extensions` or `signaturePolicy` is malformed. A layout of a `type` that Manifest section 4.7 does not list is a warning, and an integrity error in a frozen or published document. More than one default layout, and a `hash` in an extension config slot that binds nothing, are a warning in every state (State Machine section 5.4.2).

**The problem**: State Machine section 5.4.2 had no row for these manifests.

**Alternatives Considered**:
1. A warning for all of them, and an integrity error in a frozen or published document
2. Reject all of them
3. Reject the ones in which two readers can take different values from one manifest, or in which a required declaration cannot be read, and warn about the others (chosen)

**Rationale**:
- **Which entry a reader takes changes what it does.** With two entries for one extension, one reader refuses a document that another one opens. With two hashes for one path, one reader calls a file intact and another one calls it changed. The rule also covers a SHA-256 and a SHA-512 hash that are both right, so that one path has one hash and a reader does not need the file to judge the manifest.
- **A signer policy that cannot be read protects nothing.** A reader that ignores it treats the document as one without a policy. An unknown member, such as a `threshold`, would suggest a rule that no reader applies.
- **A reader can show a document without the layout.** An unknown layout type and a second default change only how the document looks. A manifest with an unknown layout type has no projection, so in a frozen document no signature covers it (Security Extension section 9.7).
- **A `hash` that binds nothing harms no other part.** The author probably expected protection that the file does not have, so a reader says so.

**What it does not cover**: A reader that does not support the security extension does not judge a `signaturePolicy` (State Machine section 5.4.2, note 1). A misspelled `hash` in an extension config slot is not reported, because a reader cannot tell it from other configuration.

---

## DD-051: An Invalid Position Is Treated Like One Past the End

**Decision**: An invalid position, such as the one in `#p1/4-2` or `#p1/abc`, has the disposition of a position past the end of the target's text. For a `link` that is a warning, and an integrity error in a frozen or published document. For an extension cross-reference and for an anchor in an annotation layer it is a warning in every state (State Machine section 5.4.2). Anchors and References section 7.3 defines an invalid position.

**The problem**: Anchors and References forbade such a position, and for a position in hashed content State Machine section 5.4.2 had no row.

**Alternatives Considered**:
1. Reject the document
2. Report a warning in every state
3. Use the disposition of a position past the end of the text (chosen)

**Rationale**:
- **The effect is the same.** In both cases a reader cannot find the text that the reference means.
- **A `link` is part of the signed content**, so in a frozen document the defect is more than a warning, as it is for a missing target (Anchors and References section 7.2).
- **The rest of the document is intact.** A rejection would keep it from the person who reads it.

**Consequences**:
- **The schema is stricter than this rule.** It forbids a position such as `abc` in an extension cross-reference, and a reader that applies the schema does not call that reference malformed (Anchors and References section 7.3). Otherwise it would be an integrity error in a frozen document.

---

## DD-052: A Footnote Mark With an `id` Resolves by It Alone

**Decision**: A `footnote` mark with an `id` resolves to the footnote with that `id`, and by no other key. A reader warns in every state about a mark that resolves to no footnote, and about two footnotes that share a number or a symbol they may not share, whether or not a mark uses it. It also warns about two that share an `id`, where that is not a canonicalization error (Semantic Extension section 4.5.2).

**The problem**: The text allowed two readings of a mark whose `id` matches no footnote and whose number matches one: the mark is dangling, or it resolves by its number. It also forbade a repeated key, and State Machine section 5.4.2 had no row for two footnotes with one key that no mark uses.

**Alternatives Considered**:
1. Let a mark whose `id` matches nothing resolve by its number or symbol
2. Report a repeated key only where a mark uses it
3. Let the `id` decide alone, and report every repeated key (chosen)

**Rationale**:
- **An author writes an `id` because the number is not enough.** Where numbers repeat, a mark that falls back to its number can show the wrong note, and nobody is told.
- **The two footnotes break the rule, not the mark.** A mark that is added later would be ambiguous.

**What it does not cover**: A footnote inside a block or mark of an unrecognized type does not count, because a reader does not interpret what is in it (State Machine section 5.4.3).

---

## DD-053: `marks` That Is Not an Array Is a Canonicalization Error

**Decision**: Content in which the `marks` of a text node is not an array has no document ID (Document Hashing section 4.3.1 item 3). A reader warns about it, and reports an integrity error in a frozen or published document.

**The problem**: The content schema requires an array, and Document Hashing did not say what canonicalization does with another value. Two implementations could compute two document IDs for one document.

**Alternatives Considered**:
1. Keep the value as authored
2. Treat a single mark as an array of one mark
3. Give no content a document ID that the content schema does not accept
4. Make only this value a canonicalization error (chosen)

**Rationale**:
- **Alternatives 1 and 2 need more rules.** Alternative 1 has to say whether an `id` in the value is relabeled and whether an asset path in it is replaced, and alternative 2 what to do with a value that is not a mark.
- **Alternative 3 makes the document ID depend on the whole schema.** A reader that does not check every field could not compute it.

**What it covers**: every object that item 3 applies to, including an extension block's own data in the shape of a text node. It does not cover `marks` beneath `attributes`, in the other data of a mark, or on a node that is not a text node.

---

## DD-054: Members of the Manifest With the Wrong Type

**Decision**: A reader rejects a manifest in which a member that holds references is not an object, a file path is not a string, or the `config` of an extension is not an object. State Machine section 5.4.2 names these members and paths. It also rejects a `phantoms` without `clusters`. A file that is not of the type that its `presentation` entry says is a warning, and an integrity error in a frozen or published document. So is an asset index with an asset whose `variants` is not an array. A `size` that is missing or is not a number is a warning in every state. A reader need not check the members that Manifest section 5.1 exempts, such as `count` in an asset category and `profile`.

**The problem**: Manifest section 5.1 says that field types match the specification, and the table in State Machine section 5.4.2 gave most of these defects no row. A reader could load a document and use less of it than the manifest declares, without a report.

**Alternatives Considered**:
1. Treat a member of the wrong type as absent
2. Report each as a warning
3. Reject a document for each of them
4. Give each the disposition of the nearest defect that the table already has (chosen)

**Rationale**:
- **Such a member or path is a reference that nobody can follow**, like a `content` without a path. That one is already a rejection, and a member read as absent can hide a hash that a signature should cover.
- **A layout of the wrong type and an unusable `variants` are defects of a file that a hash binds.** The manifest and the other files are sound, so the result is the one for a file with the wrong hash.
- **A `size` is not what proves a file intact.** The hash does that, and a wrong `size` was already a warning in every state.
- **The members that a reader need not check do not point to a file.** `count` and `totalSize` repeat what the asset index says, a `default` that is not `true` is no default, and the algorithm of a document ID is in its prefix.

**`null`**: `"security": null`, and `null` for a member of `security`, count as absent. So does `"lineage": null` (Manifest section 4.13). In the other members and paths that the rule covers, `null` is a value of the wrong type.

**The path of an asset index**: It has one correct spelling (Asset Embedding section 3.1). A comparison after normalization accepted a path that the manifest projection refuses, so a document could load and have no valid signature.

---

## DD-055: The `contentHash` of a Precise Layout Is the Document ID

**Decision**: The `contentHash` of a precise layout is the document ID for which the layout was generated. The layout is stale when that value is missing, is not a hash or is not the `id` in the manifest. A stale layout that a frozen or published document declares is an integrity error, and a reader does not render it. In a draft a stale layout is not reported, and in a review document a reader may warn. The other required fields of a presentation file that Presentation Layers section 13.3 does not name need no check by a reader.

**The problem**: Presentation Layers sections 3.4 and 12.6 called the value the "current content hash". That could be the document ID or the hash of the content file, and the examples used both. The table in State Machine section 5.4.2 had no row for a stale layout.

**Alternatives Considered**:
1. Compare with the hash of the content file
2. Report a stale layout as a warning in every state
3. Treat a layout without a `contentHash` as one that cannot be checked
4. Compare with the document ID, and report an integrity error once the document is frozen (chosen)

**Rationale**:
- **The document ID is the identity of the content.** The hash of the content file depends on how that file is written, for example on its white space.
- **A frozen document promises that its layouts fit its content** (Presentation Layers sections 3.4 and 12.7). A signature over the hash of a layout file shows that the file is the one that was signed, not that it was generated for this content.
- **A layout without a `contentHash` makes no such statement**, so it gets the same result as one for another document.

---

## DD-056: The Value of `sigT` Does Not Make a Signature Invalid

**Decision**: A verifier checks that `sigT` is well-formed and compares it with no time to decide the state of a signature (Security Extension sections 3.7 and 3.8). It may warn about a `sigT` that is later than its own clock. This settles the question formerly recorded as OQ-013.

**The problem**: Security Extension section 3.7 required a `sigT` that is "not after the reference time". With a validated timestamp, a later `sigT` therefore made the signature `invalid`. Without one, the reference time was `sigT` itself, so the rule had no effect.

**Alternatives Considered**:
1. Make a signature `invalid` if `sigT` is later than a validated timestamp
2. Also make it `invalid` if `sigT` is later than the clock of the verifier
3. Never decide the state by the value of `sigT` (chosen)

**Rationale**:
- **`sigT` proves nothing.** The signer states it, and section 3.8 already ignores a `sigT` outside the validity of the certificate.
- **The clocks of a signer and a timestamp service can differ.** Under alternative 1, a clock that is a few seconds fast makes a good signature `invalid`.
- **Under alternative 2, the state of a signature with a `did:key` depends on the clock of the verifier.**

---

## DD-057: A Certificate in the Trust Store Is Not Checked for Revocation

**Decision**: A certificate that the verifier has configured as trusted is not checked for revocation, whether it is a root, a signing certificate or the certificate of a timestamp service (Security Extension sections 3.6, 3.9 and 7.4). Stored proof of its revocation has no effect. Its validity period still counts if it is the signing certificate or the certificate of the timestamp service.

**The problem**: The text required every signing certificate and every timestamp certificate to be shown not revoked. The specification does not say how to store such proof for a timestamp certificate (section 7.5), so a timestamp could not count offline.

**Alternatives Considered**:
1. Check every certificate, and accept that no timestamp counts offline
2. Add a place for proof about the timestamp certificate
3. Let the trust store decide (chosen)

**Rationale**:
- **The trust store is how a verifier says whom it trusts.** To revoke a certificate in it, the verifier removes the certificate. Pinned keys work the same way (section 3.11).
- **Alternative 2 is part of archive timestamps**, which are left to a later version (section 7.5).

**Consequences**:
- **A verifier that lists a certificate has to follow news about it.** No document can tell it that the certificate was revoked.
- **A timestamp certificate below a listed root still needs an online check.**

---

## DD-058: Every Certificate Below the Trust Anchor Counts

**Decision**: The validity period and the revocation status of each certificate of the path below the trust anchor decide the state of a signature (Security Extension section 7.4).

**The problem**: Section 7.4 named only "the certificate". A signature under a revoked or an expired intermediate authority could be `valid`. Without a validated timestamp, no rule covered a certificate that is not yet valid.

**Alternatives Considered**:
1. Check the signing certificate only
2. Make a path with an expired or a revoked authority `untrusted`
3. Apply the same rules to each certificate below the anchor (chosen)

**Rationale**:
- **Whoever holds the key of a revoked authority can issue certificates in any name.**
- **An authority and its signers often expire together.** Under alternative 2, such a signature is `untrusted` and not `expired`.
- **A certificate that is not yet valid is not an expired one.** Nothing makes it good at the time of verification.

---

## DD-059: What Stored Revocation Material Shows

**Decision**: Stored proof that a certificate is revoked makes a signature `revoked` with or without a validated timestamp. Stored proof that a certificate is good needs one. A revocation that is dated after a validated timestamp does not count against the signature (Security Extension sections 7.4 and 7.5). Stored proof that a certificate is good counts only if the certificate of its signer was valid at the time of the timestamp, and if the certificates below the trust anchor in the path of that signer, other than that of an OCSP responder, are shown not revoked too. An OCSP response without `nextUpdate` speaks only for the time of its `thisUpdate`. The answer to an online check has to meet the same conditions at the time of the check.

**The problem**: Without a validated timestamp, section 7.4 treated all stored material as `unknown`, also proof of a revocation. The text did not say what a later revocation means that an online check reports, at what time the certificate of the signer of a response has to be valid, or what a response without `nextUpdate` shows.

**Alternatives Considered**:
1. Ignore all stored material without a validated timestamp
2. Count every revocation, whenever it took place
3. Distinguish proof of a revocation from proof that a certificate is good (chosen)

**Rationale**:
- **Old proof that a certificate is good says nothing about today.** Proof of a revocation does not become outdated in this way.
- **A validated timestamp shows that the signature existed before the revocation.** Long-term validation exists to preserve that (section 7.5).
- **Whoever steals the key of an expired responder can write any date into a response.** The time of the timestamp is the only one that they cannot choose.
- **An authority can have several certificates.** Whoever steals the key of a revoked one can sign a revocation list that leaves out another revoked certificate.
- **A service that leaves out `nextUpdate` says that newer information is always available** (RFC 6960 section 4.2.2.1).

**Consequences**:
- **A later revocation does not replace proof that the certificate was good.** Without such proof for the time of the timestamp, the signature is `unknown`.
- **After a certificate expired, an online check does not show that it was good at the time of the timestamp.** An authority can take such a certificate off its list (RFC 5280 section 3.3). Without a timestamp, such a check can still lead to `expired`.

---

## DD-060: A Wrong Certificate Path Is `untrusted`, an Unreadable Certificate Is `unknown`

**Decision**: If there is no valid path, a complete one that fails the path check makes a signature `untrusted`. A signing certificate that a verifier cannot read makes it `unknown`. A trust anchor that issued a certificate is held to the limits in its own certificate: whether it may issue certificates, how many authorities may follow it, and for which names (Security Extension section 3.9).

**The problem**: Section 3.9 named the states for a self-signed certificate, an untrusted root and a missing intermediate. It did not name them for a certificate with a wrong signature, for an issuer that is not an authority or for a certificate that cannot be read. RFC 5280 does not check the trust anchor.

**Alternatives Considered**:
1. Make a signature with a wrong path `invalid`
2. Make both `unknown`
3. Distinguish a path that is wrong from one that cannot be judged (chosen)

**Rationale**:
- **A wrong path says nothing against the signature itself.** The signature verifies under the key of its certificate, and only the trust in that certificate is missing.
- **A verifier can support a kind of certificate that another one does not.** `unknown` is the state for what a verifier cannot judge, as for a key identifier that cannot be decoded (DD-045).
- **A verifier can list a signing certificate.** Without a check of the anchor, its holder could issue certificates in any name, and an authority with limits would lose them when a verifier lists it.

---

## DD-061: A Timestamp Certificate Has To Be One for Timestamps Only

**Decision**: A timestamp counts only if the certificate of the timestamp service has timestamping as its only key purpose, marked critical (Security Extension section 3.6). This also holds for a certificate that is itself in the trust store for timestamps.

**The problem**: RFC 3161 section 2.3 requires this purpose, and the Security Extension did not mention it. A verifier that trusts an authority for timestamps could accept a timestamp signed with any certificate of that authority.

**Alternatives Considered**:
1. Leave the check to the verifier
2. Require it only for a certificate that is not itself in the trust store
3. Require it for every timestamp certificate (chosen)

**Rationale**:
- **Without the check, the holder of an ordinary certificate can backdate a signature.**
- **One rule is simpler**, and every timestamp service that follows RFC 3161 satisfies it.

---

## DD-062: One Valid Certificate Path Is Enough

**Decision**: If several certificate paths are valid, a signature is `valid` if any of them makes it `valid` (Security Extension section 3.9). If none does, a verifier may report the state that any of them gives.

**The problem**: An authority that renews its certificate has two certificates with one name and one key. Both give a valid path, and one of them can have expired or be revoked. The text did not say which path decides.

**Alternatives Considered**:
1. Let the least favorable path decide
2. Let the verifier choose
3. Let one path that gives `valid` decide (chosen)

**Rationale**:
- **Under alternative 1, anyone can break a signature.** They add an old certificate to `ltv.certificates`, which no signature covers.
- **Under alternative 2, one verifier says `valid` and another does not.**

---

## Open Questions

### OQ-001: Binary Variant

Should there be an optimized binary serialization (CBOR/MessagePack)?

**Status**: Deferred to v1.x
**Considerations**: Performance vs complexity tradeoff

### OQ-002: Streaming Support

How should very large documents support streaming/chunked access?

**Status**: Under investigation
**Considerations**: ZIP supports range requests; content chunking TBD

### OQ-003: Collaborative Editing Protocol

Should the spec define a sync protocol or just data structures?

**Status**: Extension territory
**Considerations**: Many existing protocols; don't reinvent

### OQ-004: Digital Rights Management

Should the format support DRM?

**Status**: Explicitly out of scope
**Considerations**: Opens governance issues; encryption provides confidentiality

---

### OQ-005: Authenticated Annotations

Should there be an annotation-signature construction — a signature over an annotation's bytes plus the document ID — so approvals, sign-offs, and review decisions can be authenticated without re-freezing the document?

**Status**: Open; disclosed as out of scope for this version (security extension §3.10)
**Considerations**: Today every annotation, comment, and workflow status is advisory; authenticating a decision requires signed content or a required-signer policy, both of which force a new frozen version per approval. The collaboration and legal use cases will likely demand this first. Design tension: annotations live outside the hash boundary precisely so they never disturb document identity — an authenticated-annotation layer must preserve that while binding annotation bytes to a credential.

### OQ-006: Counter-Signatures and Signing-Order Binding

Should signatures be able to bind *over* other signatures ("notarized after signing"), establishing verifiable order?

**Status**: Open; disclosed as a residual limitation (security extension §3.12)
**Considerations**: The required-signer set declares which signers, never in what order; a signature-timestamp bounds when a signature existed but establishes no inter-signature order. A counter-signature scope (covering another signature's bytes) is the classic mechanism, but it breaks the current "independent, unordered set" model and its re-signing ergonomics. Relevant to the legal profile's notarization narrative (security extension §9.6).

## Strategic Insights

This section captures key strategic insights from early design discussions that inform the specification's direction and adoption approach. Full discussion notes are archived in `docs/archive/`.

### SI-001: Technical Merit vs Adoption

**Insight**: Technical problems are real and documented, but technical merit is approximately 20% of what determines format success. The other 80% is ecosystem, timing, and adoption strategy.

**Evidence**:
- PDF signature vulnerabilities proven in published security research (21 of 22 desktop viewers vulnerable)
- View/edit divide creates universal workflow friction
- Multi-billion dollar AI extraction industry exists because PDF structure is unreliable

**Implication**: Technical case is necessary but not sufficient. A spec without robust tooling is just documentation.

---

### SI-002: Beachhead Strategy — Academia First

**Insight**: Academia is the optimal initial adoption target, with legal/enterprise as a secondary market.

**Why Academia**:
- Lower switching costs (no enterprise contracts, IT approval chains)
- Cultural alignment with open standards
- Acute pain points: citations as flat text, figures as inaccessible blobs, unreliable text extraction
- LaTeX users prove academics tolerate complexity for better output
- Natural integration points: Overleaf, Zotero, Pandoc, Jupyter
- Long-term pipeline: grad student → professor → journal editor → department mandate (10-15 year arc)

**Why Legal Secondary**:
- High pain point but high friction (entrenched tooling, tech-averse users)
- Better play: become "killer feature" for tooling vendor entering legal market
- "If lawyers trust it for contracts" provides powerful social proof

---

### SI-003: Development Philosophy

**Insight**: Start solo, design for OSS. Empty repos don't attract contributors; working code does.

**Approach**:
1. Begin implementation alone to move fast and establish patterns
2. Design for OSS from day one (clear architecture, good docs, contribution points)
3. Open implementation once there's something functional to contribute to
4. The spec is already open — that's the legitimacy part

**Rationale**: Speed now, community later. Avoid "design by committee" early.

---

### SI-004: Implementation Priorities

**Insight**: Pandoc integration is the highest-leverage early move.

**Build Order**:
1. **cdx-core** (Rust library) — Foundation everything else builds on
2. **cdx-cli** — Dogfoods the core library, essential for tooling development
3. **Pandoc writer** — Markdown → CDX (the academia unlock)
4. **Web viewer** — cdx-core compiled to WASM (zero-install demonstration)

**Why Pandoc**: Academics don't adopt new editors, they adopt new export targets. A Pandoc writer fits existing workflows with zero friction for authors.

---

### SI-005: Spec Evolution Principles

**Insight**: Specs accumulate ad-hoc solutions. Catching inconsistencies early (pre-v1.0) and unifying is much cheaper than fixing later.

**Lessons Learned**:
- "Where does this live?" is the critical question for new features (inside vs outside hashing boundary)
- Contradictions hide in prose — normative algorithms trump aspirational text
- Each fix pulls on connected threads — changes are individually clean but interdependent

**Example**: Three extensions independently invented sub-block addressing. Unifying into the anchor system prevented fragmentation.
