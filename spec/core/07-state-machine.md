# State Machine

**Section**: Core Specification
**Version**: 0.1
**Maturity**: Hardened

## 1. Overview

CDX documents have explicit lifecycle states that govern their mutability and signature requirements. This state machine addresses a fundamental limitation of PDF and other formats: the lack of clear semantics around document finalization.

## 2. Design Goals

### 2.1 Clear Freeze Semantics

When a document is signed, it should be clear:

- What content is covered by the signature
- Whether the document can still be modified
- What modifications (if any) are permitted

### 2.2 State as Contract

The document state is a contract between author and reader:

| State | Author's Intent | Reader's Expectation |
|-------|-----------------|---------------------|
| draft | "Work in progress" | "Content may change" |
| review | "Ready for feedback" | "Seeking input" |
| frozen | "This is final" | "Content is fixed" |
| published | "This is authoritative" | "Official version" |

## 3. Document States

### 3.1 State Definitions

```
┌─────────────────────────────────────────────────────────────────┐
│                       STATE MACHINE                             │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│   ┌─────────┐    review     ┌─────────┐    sign    ┌─────────┐ │
│   │  DRAFT  │ ───────────▶  │ REVIEW  │ ────────▶  │ FROZEN  │ │
│   └─────────┘               └─────────┘            └─────────┘ │
│        │                         │                      │       │
│        │                         │                      │       │
│        │         fork            │        fork          │       │
│        ◀─────────────────────────┴──────────────────────┘       │
│                                                                 │
│                                        publish                  │
│                              ┌─────────┐    │    ┌───────────┐  │
│                              │ FROZEN  │ ───┴──▶ │ PUBLISHED │  │
│                              └─────────┘         └───────────┘  │
│                                                                 │
└─────────────────────────────────────────────────────────────────┘
```

The diagram is illustrative; the transition table (section 4.1) is authoritative for the complete set of transitions, including `revertToDraft()` (REVIEW → DRAFT) and `fork()` from any state carrying a computed `id`.

### 3.2 DRAFT

The initial state for new documents.

**Characteristics:**
- Fully editable
- No signature required
- Document ID may be "pending"
- Content hash may be outdated

**Permitted Operations:**
- Edit content
- Add/remove assets
- Modify presentation
- Modify metadata
- Add/edit/remove phantom clusters
- Transition to REVIEW

### 3.3 REVIEW

Documents ready for feedback and approval.

**Characteristics:**
- Content editable (with tracking)
- Document ID computed
- Comments/annotations encouraged
- Signature optional

**Permitted Operations:**
- Edit content (changes tracked)
- Add comments/annotations
- Add/edit/remove phantom clusters
- Transition to FROZEN (with signature)
- Transition back to DRAFT (if unsigned)
- Fork to new DRAFT

### 3.4 FROZEN

Documents that have been signed and locked.

**Characteristics:**
- Content immutable
- At least one valid signature required
- Document ID is final
- Hash verified on load

**Permitted Operations:**
- Add annotation layer (separate from content)
- Add/edit/resolve collaboration data — comments, suggestions, replies, tracked-change acceptance (`collaboration/*.json`, outside the hashing boundary)
- Add additional signatures
- Add/edit/remove phantom clusters (outside hashing boundary)
- Fill and submit forms (`forms/data.json`, outside the hashing boundary)
- Transition to PUBLISHED
- Fork to new DRAFT

The mutable layers on a frozen document are exactly the out-of-hash layers — core annotations, collaboration data, phantom clusters, and form data — each bound by neither the document hash nor the manifest projection, so operating on them never changes the document ID or invalidates a signature. The failure dispositions for these layers are correspondingly WARNING in every state (section 5.4.2).

**Prohibited Operations:**
- Edit content
- Modify presentation layer
- Change metadata (except security metadata)

### 3.5 PUBLISHED

Documents officially released for distribution.

**Characteristics:**
- All FROZEN characteristics
- Indicates official/authoritative status
- May have distribution metadata

**Permitted Operations:**
- Same as FROZEN (including phantom cluster operations)
- Fork to new DRAFT

## 4. State Transitions

### 4.1 Transition Rules

| From | To | Trigger | Requirements |
|------|-----|---------|--------------|
| DRAFT | REVIEW | `submitForReview()` | None |
| REVIEW | DRAFT | `revertToDraft()` | No signatures; `id` reset to `pending` |
| REVIEW | FROZEN | `sign()` | Valid signature; the requirements of Presentation Layers section 3.4 |
| FROZEN | PUBLISHED | `publish()` | Re-sign over the published projection (see note); the requirements of Presentation Layers section 3.4 |
| REVIEW / FROZEN / PUBLISHED | DRAFT (new) | `fork()` | Parent `id` MUST be a computed content hash (not `pending`); creates new document |

> **Note**: `fork()` records the parent's document ID as `lineage.parent`, which MUST be a computed content hash resolvable by `resolve()` (Provenance and Lineage, section 3). A document whose `id` is still `pending` — every `draft`, and any `review` document reverted by `revertToDraft()` before its next `draft → review` transition — therefore MUST NOT be forked; compute its ID first (via `draft → review`, section 4.2). This is why the DRAFT state (section 3.2) does not list `fork()` among its permitted operations while REVIEW, FROZEN, and PUBLISHED do. A `frozen` or `published` document whose `id` is still `pending` (section 5.4.2) MUST NOT be forked either; its content can be reused only in a new document that names no parent.

> **Note**: `revertToDraft()` MUST reset `id` to `pending`. A reverted draft is fully editable, so any previously computed ID is stale and MUST be recomputed on the next `draft → review` transition (see Document Hashing, section 7.2) — this prevents a stale ID from surviving edits into a signed, frozen document.

> **Note**: `publish()` changes `state` from `frozen` to `published`. Because the manifest projection binds `state` and every `frozen`/`published` signature MUST cover the projection (Security Extension section 9.8), the pre-existing frozen signatures no longer match the published projection and MUST be regenerated over it — otherwise their stored `scope.manifest` no longer equals the recomputed projection, and each such signature is `invalid`, with the consequence for the document that section 5.4.2 gives. The document ID is unchanged (content is unchanged), so this is a re-signature over the new projection, not a re-hash.

### 4.2 Submit for Review

```json
{
  "state": "draft",
  "id": "pending"
}
```

Becomes:

```json
{
  "state": "review",
  "id": "sha256:computed..."
}
```

Actions:
1. Compute document ID (hash canonical content)
2. Update state to "review"
3. Update modified timestamp

### 4.3 Sign (Review → Frozen)

```json
{
  "state": "review",
  "id": "sha256:abc123...",
  "security": null
}
```

Becomes:

```json
{
  "state": "frozen",
  "id": "sha256:abc123...",
  "security": {
    "signatures": "security/signatures.json"
  }
}
```

Actions:
1. Verify document ID matches current content
2. Check the requirements of Presentation Layers section 3.4
3. Create signature over the scope — the document ID plus the manifest projection, since the target state `frozen` requires manifest coverage (Security Extension section 9.8)
4. Store signature in security layer
5. Update state to "frozen"

### 4.4 Fork

Forking creates a new document derived from the current one:

```json
// Original (frozen)
{
  "state": "frozen",
  "id": "sha256:original..."
}
```

Produces new document:

```json
{
  "state": "draft",
  "id": "pending",
  "lineage": {
    "parent": "sha256:original...",
    "version": 2,
    "note": "Forked for revisions"
  }
}
```

The fork operation:
1. Copies content, assets, and metadata
2. Removes security layer
3. Sets state to "draft"
4. Records lineage to parent

## 5. State Enforcement

### 5.1 Reader Enforcement

Implementations MUST enforce state semantics when reading:

| State | Enforcement |
|-------|-------------|
| draft | Allow editing UI |
| review | Allow editing, show tracking |
| frozen | Read-only content, verify signatures |
| published | Read-only content, verify signatures |

### 5.2 Writer Enforcement

Implementations MUST enforce when saving:

| State | Enforcement |
|-------|-------------|
| draft | Allow content changes |
| review | Track content changes |
| frozen | Reject content changes |
| published | Reject content changes |

### 5.3 Validation on Load

When loading a frozen/published document:

1. Verify document state is "frozen" or "published"
2. Verify at least one signature exists
3. Verify at least one signature is valid
4. Recompute the document ID from the canonical content and verify it matches `manifest.id` (this is distinct from the raw file hash in `content.hash`)
5. If any verification fails, apply the disposition of section 5.4

### 5.4 Failure Dispositions

Validation can fail in many ways. This section defines, normatively and in one place, what a conformant reader does for each failure class, keyed by document state. It is the canonical reconciliation of the per-class rules stated throughout the specification (Container Format sections 3.1, 3.5, 4.2, 5.3, 6.1, 9.1 and 9.3, Manifest sections 4.2, 4.7 to 4.13, 4.15 and 4.17, Content Blocks sections 2.2, 5, 5.1, 7.1 and 8.1, Document Hashing sections 4.3.1, 4.3.2, 6.3 and 7.2, Anchors and References sections 3, 7.2 and 7.3, Presentation Layers sections 12.6, 13.3 and 13.4, Asset Embedding sections 3.1, 3.2, 4.3, 8 and 11.1, Provenance and Lineage sections 3.3 and 6.7, and the Security Extension sections 3.4, 3.7, 3.12, 9.4, 9.7, 9.8 and 9.9); where a referenced section describes the *mechanism* of a check it remains authoritative for that mechanism, while the *disposition* — what the reader does when the check fails — is defined here.

#### 5.4.1 Disposition Vocabulary

A reader's response to a failure is exactly one of the following, in increasing severity:

- **IGNORE** — silently skip the unrecognized element and continue. Reserved for forward compatibility: material that a future version or an unsupported extension may legitimately add. The document remains valid; its editability is governed by document state (sections 5.1–5.2).
- **WARNING** — surface the issue to the user and/or log it, but otherwise process the document normally. The document remains valid and a warning never blocks loading; editability is governed by document state (sections 5.1–5.2).
- **INTEGRITY-ERROR** — the document parses, but an integrity claim cannot be confirmed. The reader MUST surface the failure, MUST NOT present the document as valid or authentic, and MUST NOT permit it to be edited in place (continuing work requires a new draft, which `fork()` creates where section 4.1 permits it; see section 4.4). The reader MAY render the content read-only behind a prominent, persistent integrity warning, and MAY instead refuse to render it (for example under a strict security policy). INTEGRITY-ERROR is the **minimum** obligation for an integrity failure: a reader MAY escalate any INTEGRITY-ERROR to a refusal, but MUST NOT downgrade one to a mere WARNING on a frozen or published document.
- **REJECT** — the document cannot be coherently or safely loaded at all; the reader MUST refuse to process it. Reserved for failures that leave the document unparseable, ambiguous, or unsupportable.

The line between INTEGRITY-ERROR and REJECT is whether the document can be meaningfully interpreted: a parseable document whose integrity is in doubt is an INTEGRITY-ERROR (the reader MAY show it, never as valid); a document that cannot be parsed, or whose identity cannot be established, is a REJECT.

**Integrity-indeterminate is not a disposition.** The four values above are responses to a *detected failure*. A reader may also be unable to establish whether a failure exists at all — because material is encrypted and it holds no key (note 5), compressed with a permitted method it has not implemented (note 6), or hashed with an optional algorithm it has not implemented (Document Hashing section 3.2). That outcome is reported as **integrity-indeterminate**: it asserts neither success nor failure, and it is not one of the four dispositions and does not compose with them. A reader MUST NOT collapse it to IGNORE, which would present unverified material as checked.

#### 5.4.2 Disposition by Failure Class

The disposition depends on document state because state is a contract (section 2.2): `draft` and `review` documents are works in progress whose content is expected to change, so most defects are warnings; `frozen` and `published` documents assert fixed, integrity-checked content, so the same defect is an integrity failure.

A second axis is **integrity-binding**. A defect in material bound to the document's identity or integrity — the content tree, a hash-pinned part (`content`, a `presentation` layer), or the Dublin Core metadata whose projection enters the document ID — escalates to INTEGRITY-ERROR on a frozen or published document, because the document asserts that material is fixed. A defect confined to an **out-of-hash layer** — core annotations, collaboration data, phantom clusters, form data, and other tier-three extension data bound by neither the document hash nor the manifest projection (see the extensions overview, Integrity Status of Extension Data) — is a WARNING in *every* state: its bytes are not part of the authenticated document, so its failure cannot signal tampering, exactly as a dangling presentation reference does not (below). This out-of-hash WARNING covers the *internal validity* of those mutable annotation layers; it does not license rendering an **undeclared** presentation or precise-layout file as authoritative appearance. Such a file is bound by neither the hash nor the projection, so on a frozen or published document it is unauthenticated and MUST NOT be presented as the document's appearance (Presentation Layers section 12) — an injected layout is an attempt to alter signed content, not a benign out-of-hash annotation. Such a file has its own row below rather than falling under the out-of-hash WARNING. This axis also separates two kinds of reference. A **core anchor reference** — a `link` mark `href` beginning `#`, an `anchor` mark, or a structured Content Anchor — is part of the document's addressing layer, so in hashed content one that is dangling, or whose position is invalid or past the end of its target's text, is an internal-consistency failure of signed content. An **extension cross-reference** — a citation, footnote, glossary, or academic/legal reference mark, or a cross-reference that an extension block carries in a field, such as the `target` of a `semantic:ref` — is resolved at render time; the same defects in one degrade rendering only (the signed bytes remain intact and hash-verified) and are a WARNING in every state.

| Failure class | DRAFT / REVIEW | FROZEN / PUBLISHED |
|---------------|----------------|--------------------|
| Archive unreadable, or an unsafe entry name or symlink — see the full rejection set in Container Format sections 9.1 and 9.3 (`..`, an absolute or drive/UNC/colon-bearing name, a backslash, a reserved device name, or a symlink or path component whose resolved target escapes the extraction root) | REJECT | REJECT |
| Duplicate JSON keys in any part (Document Hashing section 4.3.2) | REJECT | REJECT |
| Duplicate archive entry path (including a case-only collision), or local-header/central-directory entry-set disagreement (Container Format section 3.5) | REJECT | REJECT |
| ZIP CRC-32 mismatch for an archive entry — the stored checksum does not match the entry's actual bytes (Container Format section 6.1). A container-layer physical-corruption check that applies regardless of the entry's logical layer, unlike a semantic out-of-hash defect (below) | REJECT | REJECT |
| ZIP-level encryption present, or a multi-volume archive — both forbidden by Container Format section 3.1, and neither can be coherently loaded | REJECT | REJECT |
| An archive entry declaring a compression method outside the set Container Format section 3.2 permits (Store, Deflate, Zstandard) — the entry's bytes cannot be obtained, so neither its CRC-32 nor any hash computed over it can be verified (see note 6 for a *permitted* method the reader does not implement) | REJECT | REJECT |
| An archive entry whose data cannot be decoded under its declared, *permitted* compression method — corrupt or truncated bytes, so no CRC-32 can be computed for it at all (Container Format sections 3.2, 6.1). A container-layer physical-corruption check, applying regardless of the entry's logical layer, exactly as the CRC-32 row above | REJECT | REJECT |
| The first archive entry is not `manifest.json` (Container Format section 4.2) — the archive is fully readable and the manifest resolvable by name, so only the streaming/quick-validation optimization is lost | WARNING | WARNING |
| A hashed number that is non-finite, or an integer of magnitude > 2^53 - 1 (Document Hashing section 4.3.2) | REJECT | REJECT |
| A hashed object key or string value that is not well-formed Unicode — it carries an unpaired surrogate code point (Document Hashing section 4.3.2), and so has no UTF-8 encoding at all. RFC 8259 parsers disagree on such an escape exactly as they disagree on a duplicate key: one preserves the lone surrogate, another substitutes U+FFFD, a third refuses the input — so two conformant readers derive different canonical bytes, and therefore different document IDs, from one archive, and each can find the other's signature invalid. This is a split-view substitution, not a producer slip | REJECT | REJECT |
| A hashed object key or string value that is not in Normalization Form C, whether individually or in the concatenated text content of a run of adjacent text nodes within a block-content array — a combining sequence split across text-node boundaries is the same defect (Document Hashing section 4.3.2). Section 4.3.2 makes NFC a property of the stored bytes and forbids normalizing at hash time, so a reader has no repair available: normalizing would change the very bytes the document is identified by. Character offsets are defined over NFC text (Anchors and References section 3), so non-NFC text leaves every anchor, range, and annotation addressing it pointing into text the document does not contain — a split view of the addressing layer, distinct from the parse-level split view above | REJECT | REJECT |
| Manifest absent, unparseable, or missing or mistyping a required field, or with an `id` that Manifest section 4.2 forbids | REJECT | REJECT |
| A `content`, an entry of `presentation`, a category of `assets` or a non-null `security.accessControl` in the manifest that is not an object, or that has no string `path` (`index` in a category of `assets`) or no well-formed `hash`; an entry of `presentation` that has no string `type`; a `presentation` that is not an array; or an `assets` that is not an object | REJECT | REJECT |
| In the manifest, a `metadata.custom`, `phantoms`, `academic`, `semantic`, `legal`, `collaboration`, `academic.numbering`, `semantic.bibliography` or `semantic.glossary` that is not an object; a `security` that is neither an object nor `null`; or a value in `metadata.custom`, or a path that the unsafe-path row below lists, that is not a string. A `security.signatures` or `security.encryption` of `null` counts as absent | REJECT | REJECT |
| An `extensions` in the manifest that is not an array, or an entry of it that is not an object with a string `id`, a string `version` and a boolean `required`, or whose `config` is not an object | REJECT | REJECT |
| Two entries of `extensions` in the manifest with the same `id`, or two entries of `presentation` with the same `type`, `path` and `hash` | REJECT | REJECT |
| One path that the manifest declares with two different `hash` values, of one algorithm or of two, among `content`, `presentation`, `assets`, `security.accessControl` and the `{path, hash}` references in the extension config slots | REJECT | REJECT |
| A `signaturePolicy` in the manifest that is not well-formed (Security Extension section 3.12; note 1) | REJECT | REJECT |
| An entry of `presentation` in the manifest with a string `type` that Manifest section 4.7 does not list | WARNING | INTEGRITY-ERROR |
| A file that an entry of `presentation` in the manifest names and that is not of the entry's `type`, or that does not have the structure of its type (Presentation Layers section 13.3) | WARNING | INTEGRITY-ERROR |
| A precise layout that the manifest declares and whose file has no `contentHash`, or one that is `pending` or is not the `id` in the manifest (Presentation Layers section 12.6) | — (a reader MAY warn about a `review` document) | INTEGRITY-ERROR |
| More than one entry of `presentation` in the manifest with `default: true` (Manifest section 4.7) | WARNING | WARNING |
| An object in an extension config slot of the manifest with a `hash` that binds nothing: neither the object nor the value of its `hash` is a `{path, hash}` reference (Security Extension section 9.7) | WARNING | WARNING |
| An unsafe path declared in the manifest. The paths this row governs are `content.path`, each `presentation[].path`, `metadata.dublinCore`, `metadata.jsonld`, `provenance`, `phantoms.clusters`, `collaboration.comments`, `collaboration.changes`, `security.signatures`, `security.encryption`, `security.accessControl.path`, `semantic.bibliography.path`, `semantic.glossary.path`, `academic.numbering.path`, and the `path` of any other `{path, hash}` reference in an extension config slot. Each MUST be one or more `/`-separated segments of ASCII letters, digits, `.`, `_` and `-`, with no segment empty, `.` or `..` | REJECT | REJECT |
| An unsafe `path`, of an asset or of an image variant, in the index of an asset category that the manifest declares (Asset Embedding section 3.2) | REJECT | REJECT |
| A declared `manifest.assets.<category>.index` that does not equal the derived location `assets/<category>/index.json`, character for character. Asset Embedding section 3.1 states the equality as a MUST, and a divergence leaves the document ambiguous: a reader honouring the declaration and one honouring the derivation would load different bytes as the index, and so resolve the category's assets differently | REJECT | REJECT |
| A `state` value outside the defined lifecycle enum — `draft`/`review`/`frozen`/`published` (section 3.1; Manifest section 4.3) — so the mutability-and-signature contract cannot be established | REJECT | REJECT |
| Unsupported **major** version (Manifest) | REJECT | REJECT |
| Unsupported **minor** version (Manifest section 4.1) | WARNING — process known fields, IGNORE unknown additions | WARNING |
| Unsupported **required** extension (`required: true`) | REJECT | REJECT |
| Unsupported **optional** extension (Manifest section 4.10) | IGNORE — degrade; SHOULD surface | IGNORE (see note 1 for the security extension) |
| Unrecognized file or directory in the archive (Container Format) — except an undeclared presentation or precise-layout file, which the dedicated row below governs | IGNORE | IGNORE |
| Unknown **namespaced** block or mark type (Content Blocks sections 5, 5.1) | IGNORE — render a fallback (block) or the unmarked text (mark) | IGNORE |
| Unknown **bare**, non-namespaced block or mark type, other than an unprefixed mark of an unsupported extension (Content Blocks section 5.1) | REJECT | REJECT |
| Missing the required `content` part (see note 5 for encrypted parts) | REJECT | REJECT |
| The `content` part is present and parses, but violates the content **root envelope** — the parsed value is not a JSON object, or `version` or `blocks` is absent or of the wrong JSON type (Content Blocks section 2.2 makes both Required, section 8.1 makes validating the root a load step, and section 7.1 item 5 states the rejection as a MUST). The part's absence and its unparseability are disposed of elsewhere (the row above; section 5.4.1); this row covers the case between them. A mistyped `blocks` is not cosmetic: every content-level row in this table is reached by walking `blocks`, so a `blocks` that is not an array silently withdraws all of them — the unknown-bare-type REJECT above included — turning a document this table rejects into one nothing reports. Nor is absent the same as empty: an absent `blocks` and `blocks: []` canonicalize to different bytes (Document Hashing section 4.3.1 item 6 preserves absence and never materializes a default), so reading the former as an empty document would give one rendered document two identities | REJECT | REJECT |
| Missing required metadata at the PART level — the Dublin Core part is referenced but absent or unparseable, or a required term is missing. An absent or mistyped `metadata` or `metadata.dublinCore` *field* is not this row: the manifest is then missing a required field, which the manifest row above rejects | WARNING | INTEGRITY-ERROR |
| Missing or unparseable referenced part bound by the document hash or manifest projection, other than the `content` part, whose absence the row above rejects and whose unparseability section 5.4.1 rejects — e.g. a declared `presentation` layer, the access-control file, or a `{path, hash}` side file an extension config slot declares. An image variant is not in this class: the row below governs it. A part whose bytes the reader could not obtain at all is not *unparseable* for this row: see notes 5 and 6 | WARNING | INTEGRITY-ERROR |
| An image variant that an asset category's index lists and that is not in the archive (Asset Embedding section 4.3) | WARNING | WARNING |
| Missing a referenced part outside the document hash and manifest projection — e.g. the `provenance` record (Security Extension section 9.8) | WARNING | WARNING |
| Structurally malformed block or mark of a **known** type. An invalid position in a reference is not this row (Anchors and References section 7.3) | WARNING | INTEGRITY-ERROR |
| Dangling **core anchor** reference in hashed content — a `link`/`anchor` Content Anchor (Anchors and References section 7.2), or one whose position is invalid or past the end of its target's text (Anchors and References section 7.3) | WARNING | INTEGRITY-ERROR |
| Dangling asset reference — a canonicalization error once the ID is computed (Document Hashing section 4.3.1) | WARNING | INTEGRITY-ERROR |
| Dangling presentation reference — a `blockId`, `blockRefs`, or `blockIds` targeting a non-existent content block (Presentation Layers section 13.4) | WARNING | WARNING |
| A presentation or precise-layout file present in the archive but not declared in `manifest.presentation[]`, so no hash binds it and no manifest-covering signature attests it (Presentation Layers sections 3.4 and 12). Membership is decided by the file's own discriminator, not by its location: a precise layout carries `presentationType`, a reactive presentation a `type` of `paginated`, `continuous`, or `responsive` (section 13.3). A `.json` file under `presentation/` that cannot be parsed and that the manifest does not name takes this row too. Any other file under `presentation/` is unrecognized and takes the IGNORE row above. This row, not the out-of-hash WARNING, governs such a file: an injected layout is an attempt to alter signed content, not a benign out-of-hash annotation | WARNING | INTEGRITY-ERROR |
| Dangling **extension cross-reference** resolved at render time — a citation, glossary, footnote, or academic/legal cross-reference mark whose target does not resolve, or a cross-reference that an extension block carries in a field, such as the `target` of a `semantic:ref`, whose target does not resolve | WARNING | WARNING |
| **Extension cross-reference**, in a mark or in a field of an extension block, whose position is invalid or past the end of its target's text (Anchors and References section 7.3) | WARNING | WARNING |
| Dangling anchor originating in an **out-of-hash annotation layer** — a collaboration comment/change anchor or a phantom cluster anchor pointing into content, or one whose position is invalid or past the end of its target's text (Anchors and References section 7.3) | WARNING | WARNING |
| A `footnote` mark without an `id` whose `number` or `symbol` more than one `semantic:footnote` block has, or two `semantic:footnote` blocks that have the same `number` or the same `symbol` where one of them has no `id`, or two that have the same `id` where Document Hashing section 4.3.1 item 5 does not make that a canonicalization error (Semantic Extension section 4.5.2) | WARNING | WARNING |
| Missing or unparseable **out-of-hash extension data** part — a collaboration, phantom, or form data file, or a path-only side file the manifest references without a hash, such as `metadata.jsonld`. A semantic bibliography or glossary and an academic numbering configuration are *not* in this class: each is declared as a `{path, hash}` pair that the manifest projection binds, so the hash-bound row above governs them | WARNING | WARNING |
| A data file of an extension the reader supports, whose `version` differs from the version the manifest declares for the extension or has a major version later than the reader supports (Extensions overview, "Reader behavior on version skew") | WARNING | WARNING |
| File `hash` or document-ID mismatch (Document Hashing section 6.3), or an `id` that is still `pending` in a `review`, `frozen` or `published` document (Document Hashing section 7.2) | WARNING | INTEGRITY-ERROR |
| Content that has no document ID, because the `marks` of a text node in it is not an array (Document Hashing section 4.3.1 item 3), or because an identifier or a reference in it spells a canonical name where Document Hashing section 4.3.1 item 5 forbids it | WARNING | INTEGRITY-ERROR |
| The `content` part or the Dublin Core part is nested more deeply than the reader's bound (Container Format section 5.3) | REJECT | REJECT |
| Asset hash mismatch (Asset Embedding section 8) | WARNING | INTEGRITY-ERROR |
| Asset or image variant that is not of its declared MIME type (Asset Embedding section 11.3) | WARNING (see note 4) | WARNING (see note 4) |
| Asset or image variant whose `size` in the index is missing or is not a number, or is not the size of its file (Asset Embedding section 11.1) | WARNING | WARNING |
| No signature in the state `valid` on a frozen or published document, which section 6.2 requires (Security Extension section 3.8) | see note 1 | INTEGRITY-ERROR (see note 1) |
| Stripped or downgraded signature set — a required signer that no signature in the state `valid` satisfies (Security Extension sections 3.7, 3.12) | WARNING | REJECT (see notes 1 and 2) |
| A signature whose `scope` has no `manifest` member, so that it does not cover the manifest projection (Security Extension section 9.8) | not a failure; the reader MUST surface the limitation | REJECT |
| A frozen or published document that declares no `signaturePolicy` (Security Extension section 3.12) | — | WARNING |
| A signatures file whose top-level `documentId` differs from the document ID in the manifest (Security Extension section 9.4) | WARNING | WARNING |
| Two signatures in the signatures file with the same `id` (Security Extension section 3.4) | WARNING | WARNING |
| Unverifiable **timestamp** (Provenance and Lineage section 6.7; Security Extension section 3.6) | the timestamp is reported *unverified*; the document is unaffected | same |
| A `lineage` in the manifest that is neither an object nor `null`, whose `ancestors` or `mergedFrom` is not an array, or that has an ID that Manifest section 4.13 forbids | WARNING | WARNING |
| **INCOMPLETE** lineage — a link unresolvable, or the traversal bound reached (Provenance and Lineage section 3.3) | WARNING — the chain is not contradicted but cannot be fully walked; no ancestor beyond the break is presented as verified | WARNING |
| A **divergent claimed `depth` or `version`** (Provenance and Lineage sections 3.3–3.4) | WARNING — advisory: the verifier recomputes depth from the resolved walk and cross-checks the claim, never enforcing it (legitimate branching diverges); it does not affect the VERIFIED/INCOMPLETE/REJECTED outcome | WARNING |
| **REJECTED** lineage — a *proven* inconsistency: a cycle, a forged `ancestors` tail, or a root declaring ancestors (Provenance and Lineage section 3.3) | WARNING (forged-lineage) — the lineage MUST be treated as forged: a verifier MUST NOT present *any* of the claimed ancestry as authenticated and MUST surface the proven inconsistency, distinct from a merely unverifiable chain. The document's content identity is unaffected, so it is not blocked on lineage grounds | same |

*Note 1*: a `draft` requires no signature and a `review` document's signature is optional (section 6.2), so a missing signature is not a failure below `frozen`. A signature that is *present* in any state still receives a per-signature state (Security Extension section 3.8). A reader cannot check the scope of a signature if, for a reason that section 5.4.1 gives for an integrity-indeterminate document, it cannot recompute the document ID or cannot hash a file that the signature's `scope.layouts` names. For such a signature it reports `unknown` where Security Extension section 3.8 gives `valid`, and every other state unchanged. The row does not apply while such a signature is in the state `unknown`, and the required-signer row does not apply to a required signer that one in that state matches (Security Extension section 3.12). If the reader cannot decompress the signatures file (note 6), neither row applies. A reader that does not support the security extension, or not at the major version that the manifest declares, does not read the signatures file, and applies none of the rows for a required signer and for a `signaturePolicy`. For such a reader the no-valid-signature row applies only if the manifest names no signatures file, or names one that the archive does not hold. A frozen or published document to which neither row applies for one of these reasons is integrity-indeterminate.

*Note 2*: a stripped or downgraded signature set is an actively detected attack on an author-declared policy, which the Security Extension requires rejecting (sections 3.7, 3.12) — stricter than the INTEGRITY-ERROR baseline because the author named exactly who must sign. Below `frozen`, an unsatisfied required signer is a WARNING (Security Extension section 3.7). In every state the row applies to the policy that the manifest declares, whether or not a signature covers the manifest. On a frozen or published document that has a signature in the state `valid`, another signature in a different state is not by itself a failure of the document. The reader reports the state of each signature (Security Extension section 3.8).

*Note 3 (lifecycle downgrade)*: the projection-coverage and required-signer rows above key off the document's *own* `state`. Below `frozen`, a signature need not cover the projection, and an unsatisfied required signer does not reject the document. An attacker can therefore take a `frozen`/`published` document, rewrite `manifest.state` to `draft`/`review`, and present only a content-only signature over the unchanged content — escaping frozen-load validation and required-signer enforcement. This is the lifecycle-downgrade limitation disclosed in Security Extension section 9.8: a verifier MUST NOT represent a document's `state`, or any manifest field, as authenticated on the strength of a content-only signature, and SHOULD warn when a document is presented this way. Authenticating the state against a content-only downgrade is out of scope for this version. The residual is minimal: because every frozen-era signature covers the projection, a downgraded presentation reduces to reusing an honestly-made content-only signature, a fresh content-only attestation under a credential the verifier pins (the minting party's own authenticated identity over genuine content), or unsigned content — in every case tampered content is never presented as signed and no honest party is impersonated (Security Extension section 9.8, the reduction note).

*Note 4 (declared type is advisory)*: the declared MIME type of an asset is not part of the document ID — Document Hashing section 4.3.1 resolves the reference to its bytes only — so two documents with the same ID may declare different types for the same bytes. A reader that dispatches a decoder on the declared type can be steered into a decoder the author never chose; a reader SHOULD therefore determine an asset's handling from its verified content and treat the declared type as advisory. On a frozen or published document the type still rides in the hash-pinned asset index (Asset Embedding section 3.1), so a post-signature edit of the declared type is separately caught as an index-hash mismatch.

*Note 5 (encrypted parts are present, not missing)*: a referenced part whose logical path is mapped by the security extension's encryption metadata to a stored `.enc` entry satisfies the part's existence requirement — the missing-or-unparseable-part rows above MUST NOT fire for it (Security Extension section 4.7). Its hash verification is deferred to post-decryption; a consumer without the decryption key reports the document integrity-indeterminate rather than missing-part-rejected. An encrypted document declares `cdx.security` as `required: true` (Security Extension section 4.7), so a consumer without security-extension support rejects it through the ordinary unsupported-required-extension row rather than misreading the archive. A reader that does not use the encryption metadata because of its `version` (Extensions overview, "Reader behavior on version skew") MUST NOT apply those rows to a referenced part whose path plus `.enc` names a stored entry, and reports the document integrity-indeterminate.

*Note 6 (an unimplemented but permitted compression method is not a defect)*: Container Format section 3.2 makes Deflate mandatory to implement and Zstandard RECOMMENDED, so a reader that cannot decompress a Zstandard entry is still conformant and the ARCHIVE is not defective. Such an entry is reported **integrity-indeterminate** — its CRC-32 and any hash over its bytes are neither verified nor failed. This is a carve-out from section 6.1's otherwise unconditional requirement to verify every entry's CRC-32: that requirement presumes the bytes can be obtained, and a reader MUST NOT manufacture a verdict from bytes it never decoded. A reader MUST NOT report such an entry as verified, and MUST NOT silently treat it as clean: an unobtainable entry whose integrity was never established is the one case where reporting nothing would misrepresent what was checked. Two consequences follow, both mirroring note 5, which governs the identical situation for an encrypted part. First, **the missing-or-unparseable-part rows above MUST NOT fire for such an entry**: it is present and intact, and reporting it missing would blame the document for the reader's capability envelope — on a frozen or published document that would escalate to an INTEGRITY-ERROR against an archive that is not damaged. Second, where the entry carries a REQUIRED part or one bound by the document hash or manifest projection, the reader cannot establish the document's identity or integrity at all, and MUST report the **document** integrity-indeterminate rather than valid — exactly as note 5 requires of a consumer without a decryption key. Only where the entry carries no required and no hash-bound content is the document genuinely unaffected, which is the case the timestamp row's precedent covers (section 5.4.3: an unverifiable proof never rejects the document, because the disposition attaches to the proof rather than the document). This note applies only to a method the specification permits; a method outside section 3.2's set is a REJECT row above, because the container itself is non-conformant.

#### 5.4.3 State-Invariant Rules

The following rules do **not** vary by state and override the table above:

- **Duplicate keys always REJECT.** Any part containing an object with duplicate keys MUST be rejected before hashing or verification, in *every* state (Document Hashing section 4.3.2); an unrejected duplicate permits a split-view substitution.
- **Duplicate archive entries always REJECT.** An archive with a duplicate entry path (including a case-only collision), or whose local-file-header and central-directory views disagree on the entry set, MUST be rejected in *every* state (Container Format section 3.5); like a duplicate JSON key, an unrejected duplicate permits a split-view substitution.
- **An unsafe archive path or symlink always REJECTs.** An entry name that fails the section 9.1 safety checks, or a symbolic-link entry in an untrusted archive (section 9.3), MUST cause the archive to be rejected in *every* state — a zip-slip is a security defect regardless of lifecycle.
- **An unsafe path declared in the manifest always REJECTs.** A manifest that declares a path the unsafe-path row of section 5.4.2 forbids MUST be rejected in *every* state, whether or not the archive holds an entry of that name.
- **An unsafe path in an asset index always REJECTs.** A document in which the index of a declared asset category has a path that Asset Embedding section 3.2 forbids MUST be rejected in *every* state.
- **A non-representable hashed number always REJECTs.** A hashed number that is non-finite, or an integer whose magnitude exceeds 2^53 - 1, MUST be rejected in *every* state (Document Hashing section 4.3.2); the IEEE-754 double the canonicalizer hashes would differ from the value the author wrote, so it is not a value a signature can attest.
- **A stored-byte Unicode violation always REJECTs.** A hashed object key or string value that is not well-formed Unicode (an unpaired surrogate code point), or that is not in Normalization Form C — individually or across the concatenated text content of a run of adjacent text nodes within a block-content array — MUST be rejected in *every* state (Document Hashing section 4.3.2). Section 4.3.2 forbids normalizing at hash time, so neither defect can be repaired without changing the document's identity: an ill-formed string leaves two conformant readers computing different document IDs from one archive, and non-NFC text leaves every character offset into it (Anchors and References section 3) addressing text the document does not contain. Neither is a producer slip a consumer can absorb.
- **A reference beneath `attributes` is not resolved.** A reader MUST NOT report a dangling, ambiguous or out-of-range reference, or an invalid anchor position, for a reference carried beneath a block's `attributes`. Canonicalization still applies to it (Document Hashing section 4.3.1 item 5).
- **A reference inside an unrecognized block or mark is not resolved.** A reader MUST NOT report a dangling, ambiguous or out-of-range reference, or an invalid anchor position, for a reference that a block or mark of a namespaced type it does not recognize carries or contains. For a reference elsewhere that targets such a block, or anything inside such a block or mark, a reader MUST NOT report that the position does not fit the target. A footnote, term, bibliography entry or Table of Authorities category defined inside one can be what a reference elsewhere resolves to, but it does not make that reference ambiguous or dangling. A reader MUST NOT report that a footnote defined inside one shares a key with another footnote (Semantic Extension section 4.5.2). This rule does not apply to an asset reference. Canonicalization still applies to the material (Document Hashing section 4.3.1).
- **An unverifiable proof never rejects the document.** A verifier that cannot complete a timestamp or lineage proof (an INCOMPLETE outcome) MUST report *that proof* as unverified and MUST NOT, on those grounds, reject or downgrade the document itself (Provenance and Lineage sections 3.3 and 6.7). The disposition attaches to the proof, not to the document. This covers the *unverifiable* case: a *proven-false* lineage (REJECTED — a cycle, forged tail, or root with ancestors) is not merely unverified but repudiated — the verifier MUST NOT present the claimed ancestry as authenticated (the row above) — though the document's content identity is still unaffected, so it too is not blocked on lineage grounds.
- **An out-of-hash layer's internal validity is a load disposition, not an integrity failure.** A defect confined to the internal graph of an out-of-hash layer — for example a broken phantom-to-phantom `connection` target, or a duplicate phantom id (Phantoms section 4.7) — MAY stop that layer from loading or rendering coherently, but because the layer is bound by neither the document hash nor the manifest projection it MUST NOT escalate to an INTEGRITY-ERROR or downgrade the document, in *any* state. Such load "errors" are layer-validity dispositions distinct from this table's integrity axis.

## 6. Signatures and State

### 6.1 Signature Binding

A signature covers an explicit, signed **scope** — always the document ID (the content hash), and on a `frozen` or `published` document the **manifest projection** as well, which binds `state`, the presentation and asset-index hashes, the required-extension set, the required-signer policy, and the lineage (Security Extension sections 9.5–9.8). The signature is computed over the canonical bytes of that scope, not over the document ID alone:

```
Signature = Sign(PrivateKey, JCS(scope))     // scope = { documentId, [manifest], [layouts] }
```

(Simplified: the detached-JWS signing input is `BASE64URL(protected) + "." + JCS(scope)`, so the protected header — `alg`, `b64:false`, `crit` — is bound too; see Security Extension section 9.5.)

This means:
- A change to the document ID invalidates all signatures
- On a `frozen` or `published` document a change to a manifest field that the projection binds also invalidates every manifest-covering signature; such coverage is REQUIRED there, so a document with a signature that omits the projection is rejected (section 5.4.2; Security Extension section 9.8)
- Multiple parties can sign the same scope

### 6.2 Signature Requirements by State

| State | Signature Requirement |
|-------|----------------------|
| draft | None |
| review | Optional |
| frozen | At least one valid signature |
| published | At least one valid signature |

### 6.3 Additional Signatures

Frozen documents can accumulate signatures without changing content:

```json
{
  "signatures": [
    {
      "id": "sig-1",
      "protected": "eyJhbGci...",
      "signature": "MEUCIQ...",
      "scope": {
        "documentId": "sha256:abc123...",
        "manifest": { "cdx": "0.1", "state": "frozen", "content": { "path": "content/document.json", "hash": "sha256:def456..." } }
      }
    },
    {
      "id": "sig-2",
      "protected": "eyJhbGci...",
      "signature": "MGQCMA...",
      "scope": {
        "documentId": "sha256:abc123...",
        "manifest": { "cdx": "0.1", "state": "frozen", "content": { "path": "content/document.json", "hash": "sha256:def456..." } }
      }
    }
  ]
}
```

All signatures cover the same scope — the shared document ID plus, on this frozen document, the manifest projection (Security Extension section 9.8; the projection is abbreviated here — see section 9.7 for its full form). See the Security Extension §3.3 for the signature envelope.

## 7. Annotation Layer

### 7.1 Annotations vs. Content

Frozen documents distinguish between:

| Type | Mutability | Part of Hash |
|------|------------|--------------|
| Content | Immutable | Yes |
| Annotations | Mutable | No |

### 7.2 Permitted Annotations

On frozen documents:

- Comments on specific content blocks
- Highlights
- Sticky notes
- Reactions/approvals

### 7.3 Annotation Storage

Annotations are stored separately:

```
security/
├── signatures.json    # Document signatures
└── annotations.json   # User annotations
```

Annotations do NOT affect the document ID or signatures.

### 7.4 Annotation Structure

```json
{
  "annotations": [
    {
      "id": "annot-1",
      "type": "comment",
      "anchor": { "blockId": "block-456" },
      "author": "Jane Doe",
      "created": "2025-01-15T10:00:00Z",
      "content": "This section needs a citation."
    }
  ]
}
```

The `anchor` field uses a ContentAnchor object from the Anchors and References specification. For range-specific annotations, include `start` and `end`:

```json
{
  "anchor": { "blockId": "block-456", "start": 10, "end": 25 }
}
```

### 7.5 Annotation Layer Relationships

There are three annotation storage locations, each serving a different purpose:

| Layer | Location | Purpose | Extension Required |
|-------|----------|---------|--------------------|
| Core annotations | `security/annotations.json` | Minimal annotation support for frozen/published documents. Lightweight format for implementations that don't support extensions. | No (core) |
| Collaboration | `collaboration/comments.json` | Full-featured comments, suggestions, change tracking, presence. Supersedes core annotations when active. | `cdx.collaboration` |
| Phantoms | `phantoms/clusters.json` | Spatially-organized off-page annotation clusters. Orthogonal to inline annotations. | `cdx.phantoms` |

When the collaboration extension is active, implementations SHOULD use `collaboration/comments.json` rather than `security/annotations.json` for new annotations. Core annotations exist as a fallback for minimal implementations.

Phantoms are a separate concept from inline annotations — they provide spatially-organized, off-page content that is anchored to document content but rendered outside the page plane.

## 8. State Persistence

### 8.1 In Manifest

The state is stored in the manifest:

```json
{
  "cdx": "0.1",
  "state": "frozen",
  "id": "sha256:..."
}
```

### 8.2 State History

Optionally, state transitions can be logged:

```json
{
  "stateHistory": [
    { "state": "draft", "at": "2025-01-10T08:00:00Z" },
    { "state": "review", "at": "2025-01-12T14:00:00Z" },
    { "state": "frozen", "at": "2025-01-15T10:00:00Z", "signature": "sig-1" }
  ]
}
```

## 9. Edge Cases

The cases below are worked instances of the failure dispositions in section 5.4: sections 9.1 and 9.2 describe a document whose disposition is INTEGRITY-ERROR — surfaced, never presented as valid, and never editable in place. They do not describe a document that section 5.4.2 rejects, for example because a required signer is unsatisfied, or one that is integrity-indeterminate (section 5.4.2, note 1).

### 9.1 Invalid Signature on Frozen Document

If a frozen document has signatures, but none in the state `valid`:

1. Warn user: "Document integrity cannot be verified"
2. Offer options: View anyway, Reject, Report
3. Do NOT allow editing (state is still frozen)
4. Log the verification failure

### 9.2 Missing Signature on Frozen Document

If a frozen document has no signatures:

1. Treat as integrity violation
2. Same handling as invalid signature
3. This indicates tampering (state changed without signature)

### 9.3 Conflicting Forks

When multiple forks exist from the same parent:

- Each fork is a separate document
- Lineage shows common parent
- No automatic merge (out of scope)

### 9.4 Re-signing After Expiration

If signatures expire (based on certificate validity):

1. Document remains frozen
2. Signature marked as expired
3. New signature can be added if content unchanged
4. Original signature retained for audit trail

## 10. Implementation Notes

### 10.1 State Transition Logging

Implementations SHOULD log state transitions for audit:

```json
{
  "transition": "review->frozen",
  "at": "2025-01-15T10:00:00Z",
  "actor": "alice@example.com",
  "signature": "sig-1"
}
```

### 10.2 UI Indicators

Implementations SHOULD clearly indicate document state:

| State | Suggested Indicator |
|-------|---------------------|
| draft | Yellow/amber badge, "Draft" label |
| review | Blue badge, "In Review" label |
| frozen | Green badge + lock icon, "Signed" label |
| published | Green badge + globe icon, "Published" label |

### 10.3 Preventing Accidental State Changes

For frozen documents:

- Disable edit controls
- Show "View Only" mode
- Require explicit "Fork" action to enable editing

## 11. Examples

### 11.1 Draft Document Manifest

```json
{
  "cdx": "0.1",
  "id": "pending",
  "state": "draft",
  "created": "2025-01-10T08:00:00Z",
  "modified": "2025-01-14T16:30:00Z",
  "content": {
    "path": "content/document.json",
    "hash": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  },
  "metadata": {
    "dublinCore": "metadata/dublin-core.json"
  }
}
```

### 11.2 Frozen Document Manifest

```json
{
  "cdx": "0.1",
  "id": "sha256:3a7bd3e2360a3d29eea436fcfb7e44c735d117c42d1c1835420b6b9942dd4f1b",
  "state": "frozen",
  "created": "2025-01-10T08:00:00Z",
  "modified": "2025-01-15T10:00:00Z",
  "content": {
    "path": "content/document.json",
    "hash": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  },
  "security": {
    "signatures": "security/signatures.json"
  },
  "extensions": [
    { "id": "cdx.security", "version": "0.1", "required": true }
  ],
  "metadata": {
    "dublinCore": "metadata/dublin-core.json"
  },
  "lineage": {
    "parent": null,
    "version": 1
  }
}
```

### 11.3 Forked Document

```json
{
  "cdx": "0.1",
  "id": "pending",
  "state": "draft",
  "created": "2025-01-16T09:00:00Z",
  "modified": "2025-01-16T09:00:00Z",
  "content": {
    "path": "content/document.json",
    "hash": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
  },
  "metadata": {
    "dublinCore": "metadata/dublin-core.json"
  },
  "lineage": {
    "parent": "sha256:3a7bd3e2360a3d29eea436fcfb7e44c735d117c42d1c1835420b6b9942dd4f1b",
    "version": 2,
    "branch": "main",
    "note": "Forked for Q2 updates"
  }
}
```
