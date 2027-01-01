# Container Format

**Section**: Core Specification
**Version**: 0.1
**Maturity**: Draft

## 1. Overview

A CDX document is packaged as a ZIP archive with the file extension `.cdx`. This approach provides:

- Familiar tooling and broad platform support
- Built-in compression at the container level
- Random access to individual components
- Easy inspection and debugging

## 2. File Extension and MIME Type

### 2.1 File Extension

CDX documents MUST use the file extension `.cdx`.

### 2.2 MIME Types

| Form | MIME Type | Use |
|------|-----------|-----|
| Canonical (JSON) | `application/vnd.cdx+json` | Primary format |
| Binary | `application/vnd.cdx` | Future optimization |

Implementations SHOULD register these MIME types with the operating system for proper file association.

## 3. ZIP Archive Structure

### 3.1 ZIP Format Requirements

CDX documents MUST be valid ZIP archives conforming to [APPNOTE.TXT](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT) version 6.3.3 or later.

The following ZIP features are REQUIRED:

- ZIP64 extensions for documents larger than 4GB
- UTF-8 encoding for all file names (section 3.4)

Entry names MUST be encoded as UTF-8. The general-purpose **Language Encoding Flag** (bit 11) SHOULD be set on every entry to advertise this, but a reader MUST interpret entry names as UTF-8 whether or not the flag is set — common archivers omit it for names within the ASCII subset, so relying on the flag would reject otherwise-conformant archives. A reader MUST NOT treat an unset flag as licence to decode names in any other character set.

The following ZIP features MUST NOT be used:

- ZIP encryption (use CDX security extension instead)
- Multi-volume archives

A reader MUST reject an archive that uses either (State Machine section 5.4.2): a ZIP-encrypted entry cannot be read without a key CDX does not carry (encryption is the security extension's concern, not the container's), and a multi-volume archive is incomplete on its own.

### 3.2 Compression Methods

Individual files within the archive MAY use the following compression methods:

| Method | Code | Use Case |
|--------|------|----------|
| Store | 0 | Pre-compressed assets (AVIF, WebP) |
| Deflate | 8 | General content, wide compatibility |
| Zstandard | 93 | Optimized compression (recommended) |

Implementations MUST support Deflate (method 8). Support for Zstandard (method 93) is RECOMMENDED.

The table in this section is the **complete permitted set**. An entry declaring any other method makes the container non-conformant, and its bytes cannot be obtained — so neither its CRC-32 (section 6.1) nor any hash computed over it can be verified. A reader MUST reject such an archive (State Machine section 5.4.2) and MUST NOT infer a method from the data: in particular it MUST NOT treat an unrecognized method as Deflate, which would either fail confusingly or, worse, appear to succeed on bytes it did not actually decode.

An entry using a **permitted** method the reader does not implement — Zstandard, for a reader that supports only the mandatory Deflate — is a different case and is not a defect. The reader MUST report that entry **integrity-indeterminate** rather than verified or clean (State Machine section 5.4.2, note 6).

### 3.3 Directory Structure

The archive MUST contain the following structure:

```
/
├── manifest.json           # REQUIRED
├── content/
│   └── document.json       # REQUIRED
├── presentation/           # OPTIONAL
│   ├── paginated.json
│   └── continuous.json
├── assets/                 # OPTIONAL
│   ├── images/
│   ├── fonts/
│   └── embeds/
├── security/               # OPTIONAL
│   └── signatures.json
└── metadata/
    └── dublin-core.json    # REQUIRED
```

#### 3.3.1 Required Files

| Path | Description |
|------|-------------|
| `/manifest.json` | Document manifest with version, state, and structure |
| `/content/document.json` | Semantic content blocks |
| `/metadata/dublin-core.json` | Dublin Core metadata |

#### 3.3.2 Optional Directories

| Path | Description |
|------|-------------|
| `/presentation/` | Presentation layer files |
| `/assets/` | Embedded resources |
| `/security/` | Signatures and encryption metadata |
| `/phantoms/` | Off-page annotation clusters (Phantom Extension) |

### 3.4 File Naming

All file and directory names within the archive:

- MUST be encoded as UTF-8
- MUST use forward slash (`/`) as path separator
- MUST NOT contain backslash (`\`)
- MUST NOT begin with `/` (paths are relative to archive root)
- SHOULD use lowercase for standard paths
- SHOULD use URL-safe characters for asset names

### 3.5 Unique Entry Paths

Each path MUST appear at most once in the archive, in every document state. An archive MUST NOT contain two entries that resolve to the same path (compared after the section 3.4 normalization: UTF-8 and forward-slash separators). A reader MUST reject such an archive rather than pick a view. The comparison is case-sensitive, but a reader MUST **additionally** reject two entries whose paths differ only in case: they collide when extracted onto a case-insensitive filesystem (the default on macOS and Windows), reintroducing the ambiguity this rule removes.

The **central directory is the authoritative index**: a reader MAY resolve every part directly from it by byte-exact name, and to keep the hashed view and the rendered view identical it SHOULD do so rather than extract-then-read through a case-folding filesystem lookup. A reader that also performs a sequential/local scan MUST find, for every local file header, exactly one central-directory record with the same name, and MUST reject an archive whose local-header and central-directory views disagree on the entry set or that places file data outside the entries the central directory enumerates.

ZIP permits duplicate entry names, and permits the local file headers to disagree with the central directory; libraries resolve the ambiguity differently (first-wins, last-wins, or central-directory-wins). This is the container-level counterpart of the duplicate-JSON-key rejection in Document Hashing (section 4.3.2): both close a **split-view substitution**, in which a signer's tooling hashes one set of bytes for `content/document.json` into the document ID while a victim's reader materializes a different entry of the same name — under one still-valid signature.

## 4. Archive-Level Metadata

### 4.1 ZIP Comment

The archive MAY include a ZIP comment containing:

```
CDX v0.1
```

This enables format identification without extracting content.

### 4.2 First File Requirement

The first file in the archive MUST be `manifest.json`. This enables:

- Quick format validation
- Streaming access to document metadata
- Efficient partial loading

A reader MUST verify that the first entry is `manifest.json`. The archive is fully readable and the manifest resolvable by name even when this ordering is violated, so a reader still loads the document, surfacing the violation as a warning rather than refusing it (State Machine section 5.4.2).

## 5. Size Limits

### 5.1 Recommended Limits

| Component | Recommended Limit | Rationale |
|-----------|-------------------|-----------|
| Total archive size | 2 GB | Practical processing |
| Individual file size | 500 MB | Memory efficiency |
| Number of files | 10,000 | File system compatibility |
| Path length | 255 characters | Cross-platform compatibility |

Implementations MAY support larger documents but SHOULD warn users about potential compatibility issues.

### 5.2 Minimum Support

Conforming implementations MUST support:

- Archives up to 100 MB
- Individual files up to 50 MB
- At least 1,000 files
- Paths up to 200 characters

### 5.3 Mandatory Bounds

The section 5.1 figures are RECOMMENDED baselines, and section 5.2 is a support *floor*, not a cap. Neither obliges an implementation to enforce any *upper* limit — so a conformant reader could omit every bound and be driven to exhaust memory, CPU, or the native stack by a small crafted document.

A conforming implementation MUST therefore enforce a finite upper bound on every attacker-controlled dimension of a document, and MUST fail closed when a bound is exceeded — rejecting the document, or (for an out-of-hash layer) declining to load that layer, with a catchable error, never crashing, hanging, or overflowing the stack. The specific values are implementation-defined (the section 5.1 figures are a reasonable default); the *existence and enforcement* of a bound is the requirement. The dimensions that MUST be bounded include at least:

- **Container:** total archive size, entry count, per-entry compressed and decompressed size, the decompression ratio (section 9.2), and path length.
- **Content tree:** block-tree nesting depth, total node count, and the size of any single string field. Because document-ID computation is itself a depth-first recursion over the content (Document Hashing section 4.3), an unbounded tree can stop a reader from even computing the ID needed to reject the document; the bound MUST make canonicalization fail with a catchable error rather than a native stack overflow.
- **Out-of-hash collections:** the cardinality and nesting of every out-of-hash, path-only collection — core annotations; collaboration comments, changes, and replies; phantom clusters, phantoms, connections, and embedded phantom content; form values; and the provenance record's `timestamps`, `derivedFrom`, and proof arrays with each embedded token. These sit outside the document hash and every signature scope, so a **valid signature does not bound them** (Security Extension section 9.8): a party — not necessarily the author — can inflate them without changing the document ID or invalidating any signature, so a reader that trusts the signature and then loads the layer unboundedly is DoS-able beneath a "signature valid" indicator. A reader MUST bound these independently of signature status and fail the affected layer closed (a layer-load disposition, State Machine section 5.4.3).
- **Per-entry work:** where validating an entry does real work — a timestamp obliges CMS/ASN.1 parsing, TSA-chain or blockchain validation, and possibly a network fetch (Provenance and Lineage section 6) — the bound MUST cap the *total* such work, not merely each entry's size, so an uncapped array cannot amplify CPU or steer network requests.

## 6. Integrity

### 6.1 ZIP CRC-32

Standard ZIP CRC-32 checksums MUST be present for all files in the archive, and MUST match each entry's actual bytes. A reader MUST verify each entry's CRC-32 and MUST reject the archive as corrupt on a mismatch (State Machine section 5.4.2). This is a **container-layer** integrity check, evaluated below the semantic document hash and below the hash/out-of-hash distinction: a physically corrupt entry is rejected regardless of which logical layer it belongs to, because its bytes cannot be trusted to decompress to the content they claim — in contrast to a *semantic* defect in an out-of-hash part, which is a warning (State Machine sections 5.4.2, 5.4.3). Container CRC integrity is independent of the semantic-level document hash (section 6.2), which verifies content addressing rather than byte-level storage.

### 6.2 Document Hash

The document's content-addressable hash (see Document Hashing specification) provides integrity verification at the semantic level, independent of container-level checksums.

## 7. Extension Points

### 7.1 Custom Directories

Extensions MAY define additional directories under the root. Custom directories:

- MUST NOT conflict with standard paths
- SHOULD use a namespace prefix (e.g., `/x-myextension/`)
- MUST be documented in the manifest

### 7.2 Forward Compatibility

Implementations MUST ignore unrecognized files and directories, with one exception: a presentation or precise-layout file that the manifest does not declare is *recognized* — it carries a presentation discriminator, or is a `.json` file under `presentation/` that cannot be parsed — and is dispositioned by State Machine section 5.4.2 rather than ignored, because a renderer could mistake it for the document's authoritative appearance (Presentation Layers section 12). This enables:

- Future specification extensions
- Application-specific metadata
- Gradual migration between versions

### 7.3 Closed by Default Within Files

While unrecognized *files and directories* are ignored (section 7.2), the JSON inside a part file is validated **closed by default**: every object rejects properties the schema does not define, and every enumerated value set rejects values it does not list. An unknown property or enum value is a validation failure, dispositioned by document state (State Machine section 5.4) — never silently accepted.

Forward compatibility *within* a file is provided only at these enumerated extension points, each deliberately open:

- **Extension block types** — an unrecognized block whose `type` is namespaced (`namespace:type`) passes unchecked; a bare unrecognized type is rejected (Content Blocks section 5).
- **Extension mark types** — the same rule for marks within a text node (Content Blocks section 5.1).
- **Extension configuration** — the manifest's per-extension configuration objects and each extension's `config` are open (Manifest sections 4.10, 4.17).
- **Asset metadata** — an asset entry's `metadata` object is open, its shape being asset-type-specific (Asset Embedding).
- **Renderer defaults** — a presentation file's free-form style bags — the root `defaults`, each named style's `base` overrides, and a section's `attributes` — are open, carrying renderer- and theme-specific keys (Presentation Layers).

Everything else — manifest fields, Dublin Core terms, presentation modes, asset-index fields, signature structures — is closed: an unknown name there is a defect, not a forward-compatibility signal. An extension adds new structured data under one of the points above, or in a namespaced file or directory (section 7.1) — never by introducing unknown keys into a closed object.

## 8. Implementation Notes

### 8.1 Creating Archives

When creating a CDX document:

1. Write `manifest.json` as the first entry
2. Add required content and metadata files
3. Add presentation layers (if any)
4. Add assets (if any)
5. Add security files (if any)
6. Use Zstandard compression where supported, Deflate otherwise
7. Store pre-compressed images without additional compression

### 8.2 Reading Archives

When reading a CDX document:

1. Verify the archive is a valid ZIP
2. Read `manifest.json` first to determine version and structure
3. Validate required files exist
4. Load content lazily where possible (especially assets)

### 8.3 Streaming Support

For large documents, implementations SHOULD support:

- Streaming extraction without loading entire archive
- Random access to specific files via ZIP central directory
- Progressive loading of content blocks

## 9. Security Considerations

### 9.1 Path Traversal

A ZIP entry name is attacker-controlled, so an implementation that extracts entries to disk MUST validate every **actual archive entry name** — not merely the paths declared inside JSON parts — and MUST reject the archive, in every document state, if any entry name:

- contains a `..` path segment (`../`, `..\`, a trailing `/..`, or a bare `..`),
- begins with `/` or `\` (a POSIX or UNC-style absolute path),
- contains a backslash (`\`) — forbidden as a separator by section 3.4, and treated as a path separator on Windows,
- contains a colon (`:`) — this subsumes a leading Windows drive letter (`C:…`) and blocks an NTFS alternate-data-stream suffix (`file:stream`); no CDX path defined in section 3.3 contains one,
- has a segment that is a reserved Windows device name (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`, compared case-insensitively and ignoring any extension), or a segment with a trailing dot or space (which Windows strips, folding it onto another entry), or
- is not well-formed, shortest-form UTF-8 (an overlong encoding can smuggle a `..` past a byte comparison).

Rejecting `..` alone is insufficient: on Windows `..\..\evil` and an absolute `/etc/cron.d/x` both escape an extraction directory that screens only for `..`, and a colon, a device name, or a trailing-dot fold redirects a write *within* the tree without ever traversing out of it. Beyond the per-segment checks above — which are a fast-fail layer — an implementation MUST resolve each entry's target against the extraction root and MUST confirm the **canonicalized real path** (resolving any symbolic-link components as they exist at write time) remains inside that root before writing; a purely lexical containment check can be defeated by a symlink component (section 9.3). This resolved-containment check is the authoritative defence.

These are **consumer** obligations, evaluated over the *entire* entry set, and they take precedence over the ignore-unrecognized rule (section 7.2): an entry in an unknown namespace directory is still subject to name-safety and uniqueness. The section 3.4 rules constrain a well-behaved writer, but a malicious archive ignores them, so a reader MUST NOT rely on producer-side path form having been enforced.

### 9.2 Decompression Bombs

Implementations MUST impose a finite limit on each of the following, and MUST fail closed (reject the archive) when one is exceeded rather than decompress unboundedly (section 5.3):

- Compression ratio (reject suspiciously high ratios)
- Decompressed size, absolute and relative to compressed size
- Total extraction size

The specific thresholds are implementation-defined (section 5.1 gives reasonable defaults); a reader MUST NOT decompress a Deflate or Zstandard stream — including the mandatory-supported Deflate method — without such a bound in force.

### 9.3 Symbolic Links

ZIP archives MAY carry entries that encode symbolic links (a Unix mode with the symlink bit set). CDX defines no legitimate use for one (section 3.3), and a symlink is a second path-traversal vector: a link entry whose target is absolute or contains `..` can redirect a later write — or a read — outside the extraction directory even when every entry *name* passed section 9.1, and a link left in place can defeat a purely lexical containment check on a subsequent entry.

An implementation MUST NOT follow a symbolic link that points outside the extraction directory, and when extracting an untrusted archive to disk it MUST NOT materialize a symbolic-link entry at all. The section 9.1 resolved-containment check is therefore evaluated against a real path that contains no archive-created links.
