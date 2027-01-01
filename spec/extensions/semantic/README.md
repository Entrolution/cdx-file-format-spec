# Semantic Extension

**Extension ID**: `cdx.semantic`
**Version**: 0.1
**Status**: Draft
**Maturity**: Draft

## 1. Overview

The Semantic Extension enhances documents with rich semantic markup:

- JSON-LD embedding for knowledge graph integration
- Citation and bibliography management
- Structured data annotations
- Entity linking

## 2. Extension Declaration

```json
{
  "extensions": [
    {
      "id": "cdx.semantic",
      "version": "0.1",
      "required": false
    }
  ]
}
```

## 3. JSON-LD Integration

### 3.1 Document-Level Metadata

Location: `metadata/jsonld.json`

```json
{
  "@context": {
    "@vocab": "https://schema.org/",
    "dcterms": "http://purl.org/dc/terms/"
  },
  "@type": "ScholarlyArticle",
  "name": "A Study on Document Formats",
  "author": {
    "@type": "Person",
    "name": "Jane Doe",
    "affiliation": {
      "@type": "Organization",
      "name": "University Research Lab"
    }
  },
  "datePublished": "2025-01-15",
  "keywords": ["document formats", "semantic web", "digital documents"]
}
```

### 3.2 Block-Level Annotations

```json
{
  "type": "paragraph",
  "id": "definition-1",
  "attributes": {
    "semantic": {
      "@type": "DefinedTerm",
      "name": "Semantic Document",
      "description": "A document with machine-readable meaning"
    }
  },
  "children": [...]
}
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `@context` | string, object, array or null | No | JSON-LD context |
| `@type` | string or array of strings | No | Type or types of the block's content |
| `@id` | string | No | Identifier of the block's content |

An annotation can have any other member.

### 3.3 Conformance

JSON-LD is an OPTIONAL processing layer. A conformant consumer MAY extract and process the embedded JSON-LD — the document-level metadata (`metadata/jsonld.json`, section 3.1) and block-level `attributes.semantic` annotations (section 3.2) — or MAY ignore it entirely; processing JSON-LD is not required for a conformant rendering of the document (Introduction section 1.3). Because two consumers that make opposite choices both conform, authors MUST NOT place meaning essential to the document only in the JSON-LD layer.

A consumer that does expand JSON-LD MUST NOT dereference a remote `@context` from an untrusted document by default; it MUST resolve the context offline or from an operator allowlist (Renderer Safety section 5). Remote `@context` resolution is therefore never required for a conformant rendering.

## 4. Citations

### 4.1 Citation Mark

```json
{
  "type": "text",
  "value": "according to recent research",
  "marks": [
    {
      "type": "citation",
      "refs": ["smith2024", "jones2023"],
      "locator": "42-45",
      "prefix": "see",
      "suffix": "for details"
    }
  ]
}
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `type` | string | Yes | Always `"citation"` |
| `refs` | array | Yes | Bibliography entry IDs to cite (at least one) |
| `locator` | string | No | Page, chapter, section, or other location reference (CSL-compatible) |
| `locatorType` | string | No | Type of locator (CSL-compatible, open vocabulary). Defaults to `"page"` if omitted. Recommended values: `page`, `chapter`, `section`, `paragraph`, `line`, `verse`, `volume`, `issue`, `part`, `book`, `figure`, `table`, `note`, `opus`, `sub-verbo`. Any other CSL or custom value is preserved and treated as opaque, not rejected (open-world principle, Content Blocks section 5.1). |
| `prefix` | string | No | Text to display before the citation (e.g., "see", "cf.") |
| `suffix` | string | No | Text to display after the citation |
| `suppressAuthor` | boolean | No | If true, omit the author name from the rendered citation |

**Note:** The `pages` field is deprecated in favor of `locator`, which supports a wider range of locator types per CSL specifications. Implementations SHOULD accept both for backwards compatibility.

### 4.2 Bibliography Entry

Bibliography entries follow the [CSL JSON schema](https://citeproc-js.readthedocs.io/en/latest/csl-json/markup.html) for entry types, fields, and formatting conventions.

Location: `semantic/bibliography.json`

```json
{
  "version": "0.1",
  "entries": [
    {
      "id": "smith2024",
      "type": "article-journal",
      "title": "Advances in Document Processing",
      "author": [
        { "family": "Smith", "given": "John" },
        { "family": "Johnson", "given": "Emily" }
      ],
      "issued": { "year": 2024 },
      "container-title": "Journal of Digital Documents",
      "volume": 15,
      "issue": 3,
      "page": "234-256",
      "DOI": "10.1234/jdd.2024.001"
    }
  ]
}
```

Entries follow CSL JSON, so any CSL field is permitted — including `ISSN`, `publisher-place`, an `issued` object with `day` (alongside `month`/`year`), and author objects that use `literal` for organizational names. An entry's `id` MUST be a string.

### 4.3 Citation Styles

Supported styles:
- APA (7th edition)
- MLA (9th edition)
- Chicago (17th edition)
- IEEE
- Harvard
- Vancouver

### 4.4 Bibliography Block

The bibliography block renders citations. It can reference an external bibliography file or include inline entries.

**External reference (recommended for reuse):**

```json
{
  "type": "semantic:bibliography",
  "style": "apa",
  "title": "References",
  "filter": null
}
```

**Inline entries (self-contained documents):**

```json
{
  "type": "semantic:bibliography",
  "style": "apa",
  "title": "References",
  "entries": [
    {
      "id": "smith2024",
      "type": "article-journal",
      "title": "Advances in Document Processing",
      "author": [
        { "family": "Smith", "given": "John" }
      ],
      "issued": { "date-parts": [[2024]] },
      "container-title": "Journal of Digital Documents",
      "volume": 15,
      "page": "234-256",
      "DOI": "10.1234/jdd.2024.001",
      "renderedText": "Smith, J. (2024). Advances in Document Processing. <i>Journal of Digital Documents</i>, 15, 234-256."
    }
  ]
}
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `type` | string | Yes | Always `"semantic:bibliography"` |
| `style` | string | No | Citation style (apa, mla, chicago, ieee, harvard, vancouver) |
| `title` | string | No | Section heading for the bibliography |
| `filter` | string\|null | No | Reserved filter expression for selective bibliography; its grammar is not defined by this specification (see note) |
| `entries` | array | No | Inline CSL JSON entries (alternative to external file) |

**Note on `filter`.** This specification does not define a grammar for the `filter` expression, so a non-null `filter` is **non-portable** — its meaning is implementation-defined. A reader that does not recognize a `filter` MUST render the full bibliography rather than fail, and authors targeting interoperable rendering SHOULD leave `filter` `null`.

When `entries` is provided, each entry MAY include a `renderedText` field containing pre-rendered citation markup from citeproc. This enables accurate display without requiring a CSL processor in the reader. Because it is author-controlled markup that a reader interprets as HTML, a renderer MUST sanitize `renderedText` against an inline-formatting allowlist before rendering it (Renderer Safety section 3.5).

**Note:** Both CSL date formats are supported for the `issued` field: the short form (`{ "year": 2023 }`) and the standard form (`{ "date-parts": [[2023, 3, 15]] }`). Implementations MUST accept both formats.

**Resolution.** A `citation` mark's `refs` (section 4.1) resolve against the document's authoritative bibliography source: the external `semantic/bibliography.json` when the manifest declares `semantic.bibliography` (section 10.1); otherwise the inline `entries` of the document's `semantic:bibliography` block. When an external bibliography is declared it is the single authoritative source and inline `entries` are not consulted, so the two cannot diverge. A `ref` that resolves against neither is a rendering-degradation WARNING in all states (State Machine section 5.4), never an integrity failure (section 11).

### 4.5 Footnotes

Footnotes provide numbered references to supplementary content. The semantic extension defines the footnote content; the presentation extension (section 10) controls footnote styling and positioning.

> **Cross-Extension Note:** The semantic extension provides the canonical footnote model — the bare `footnote` mark with `semantic:footnote` blocks. When both the semantic and presentation extensions are active, the presentation extension's footnote styling applies to these semantic footnote blocks. The presentation extension's distinct `presentation:footnote` mark carries inline footnote content and is a simplified alternative for documents that do not use the semantic extension. See the Presentation extension for details.

#### 4.5.1 Footnote Mark

Use a footnote mark on text to create a footnote reference:

```json
{
  "type": "text",
  "value": "important claim",
  "marks": [
    {
      "type": "footnote",
      "number": 1,
      "id": "fn1"
    }
  ]
}
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `type` | string | Yes | Always `"footnote"` |
| `number` | integer | No | Sequential footnote number, minimum 1 (required if `symbol` not used) |
| `symbol` | string | No | Symbol-based footnote marker (required if `number` not used) |
| `id` | string | No | Unique footnote identifier for cross-referencing |

Either `number` or `symbol` MUST be provided, but not both.

#### 4.5.1a Symbol Footnotes

For author footnotes on title pages and special contexts, symbol-based footnotes provide a non-numeric sequence:

```json
{
  "type": "text",
  "value": "Corresponding author",
  "marks": [
    {
      "type": "footnote",
      "symbol": "dagger",
      "id": "fn-corresponding"
    }
  ]
}
```

| Symbol Value | Display | Typical Use |
|--------------|---------|-------------|
| `asterisk` | * | First author note |
| `dagger` | † | Corresponding author, second note |
| `ddagger` | ‡ | Third note |
| `section` | § | Fourth note |
| `parallel` | ‖ | Fifth note |
| `paragraph` | ¶ | Sixth note |

Symbol footnotes are commonly used for:
- Author affiliations and correspondence information
- Acknowledgments and funding sources
- Equal contribution statements
- Disclaimers and conflicts of interest

The `symbol` field selects one of the six named symbols above; it has no seventh value. For a page with more than six symbol footnotes, a renderer MAY reuse the set with a doubled glyph as a **display convention** — a seventh note shown as `**`, an eighth as `††`, and so on. The doubling is applied by the renderer at display time and is not a stored value: the footnote's `symbol` remains one of the six enumerated names (or, past the sixth note, the author uses numbered footnotes instead).

#### 4.5.2 Footnote Block

Footnote content is stored as a block, typically at the end of a section or document:

```json
{
  "type": "semantic:footnote",
  "number": 1,
  "id": "fn1",
  "children": [
    {
      "type": "paragraph",
      "children": [
        { "type": "text", "value": "Source: Annual Report 2024, p. 42. See also " },
        {
          "type": "text",
          "value": "Smith (2023)",
          "marks": [{ "type": "citation", "refs": ["smith2023"] }]
        },
        { "type": "text", "value": " for additional context." }
      ]
    }
  ]
}
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `type` | string | Yes | Always `"semantic:footnote"` |
| `number` | integer | Conditional | Footnote number, minimum 1 (must match mark). Required unless `symbol` is provided. |
| `symbol` | string | Conditional | Symbol-based footnote marker (must match mark). Required unless `number` is provided. |
| `id` | string | No | Unique identifier (must match mark if present) |
| `children` | array | Conditional | Footnote content (paragraph blocks); required unless `content` is provided (see below) |

Footnote blocks support full rich text content including citations, links, and formatting. For simple text-only footnotes, a shorthand form is available:

```json
{
  "type": "semantic:footnote",
  "number": 1,
  "content": "Source: Annual Report 2024, p. 42."
}
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `content` | string | No | Simple text content (alternative to `children`) |

Implementations MUST support either `children` (rich content) or `content` (plain text), but not both on the same footnote.

**Mark-to-block resolution.** A footnote `mark` (section 4.5.1) resolves to its `semantic:footnote` block by a single key. A mark with an `id` resolves to the block with the equal `id`, and by no other key. A mark without an `id` resolves by its marker value: a `number` mark to the block with the equal `number`, a `symbol` mark to the block with the equal `symbol`. The resolution key MUST be unique across the document: no two `semantic:footnote` blocks may share an `id`, and no two may share a `number` or a `symbol` unless each has an `id`. Because a bare `number` or `symbol` can legitimately repeat (for example, per-section footnote numbering, or symbol reuse past the sixth note, section 4.5.1a), an author who repeats a marker MUST give each footnote a unique `id` and reference it by `id`, so resolution stays deterministic. A reader that finds a marker resolving to more than one block treats it as a rendering-degradation WARNING (section 11) and resolves to the first block in document order; a footnote mark that resolves to no block is likewise a WARNING, never an integrity failure. Two blocks that share a key they may not share are a WARNING too, whether or not a mark uses that key (State Machine section 5.4.2). A repeated `id` that Document Hashing section 4.3.1 item 5 makes a canonicalization error is only that error.

## 5. Entity Linking

### 5.1 Entity Annotation

```json
{
  "type": "text",
  "value": "Albert Einstein",
  "marks": [
    {
      "type": "entity",
      "uri": "https://www.wikidata.org/wiki/Q937",
      "entityType": "Person",
      "source": "wikidata"
    }
  ]
}
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `type` | string | Yes | Always `"entity"` |
| `uri` | string | Yes | URI identifying the entity in a knowledge graph |
| `entityType` | string | No | Schema.org type of the entity |
| `source` | string | No | Knowledge graph origin (e.g., "wikidata", "dbpedia", "geonames") |

### 5.2 Entity Types

`entityType` accepts any [Schema.org](https://schema.org/) type as an open vocabulary. The following values are commonly used and RECOMMENDED:
- `Person`
- `Organization`
- `Place`
- `Event`
- `Product`
- `CreativeWork`

Implementations MAY use any other Schema.org type or custom type string. An unrecognized value is preserved and treated as opaque, not rejected (in keeping with the open-world principle in Content Blocks section 5.1).

## 6. Structured Data

### 6.1 Data Tables

```json
{
  "type": "table",
  "attributes": {
    "semantic": {
      "@type": "Dataset",
      "name": "Quarterly Revenue",
      "description": "Revenue data for Q1-Q4 2024"
    }
  },
  "children": [...]
}
```

### 6.2 Measurements

The semantic extension provides `semantic:measurement` for measurements with linked data integration:

```json
{
  "type": "semantic:measurement",
  "value": 42.5,
  "unit": "kg",
  "schema": {
    "@type": "QuantitativeValue",
    "value": 42.5,
    "unitCode": "KGM"
  }
}
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `type` | string | Yes | Always `"semantic:measurement"` |
| `value` | number | Yes | Numeric measurement value |
| `unit` | string | Yes | Unit of measurement |
| `schema` | object | No | Schema.org QuantitativeValue for linked data |

The `schema` object follows Schema.org QuantitativeValue, using `unitCode` (UN/CEFACT code) and an optional `unitText` for the human-readable unit.

#### 6.2.1 Core vs Semantic Measurements

The CDX format defines two measurement types for different use cases:

| Type | Location | Purpose |
|------|----------|---------|
| `measurement` | Core (content.schema.json) | Metrology/scientific data with uncertainty notation |
| `semantic:measurement` | Semantic extension | General measurements with linked data integration |

**Core `measurement`** is designed for scientific and metrology documents requiring:
- Measurement uncertainty (e.g., `7.677(9)`)
- Uncertainty notation styles (parenthetical, plusminus, range, percent)
- Scientific notation with exponents
- Required display string for accessibility

**Semantic `semantic:measurement`** is designed for:
- Schema.org integration via QuantitativeValue
- Machine-readable linked data
- E-commerce and general web content

For documents requiring both uncertainty notation AND linked data, use the core `measurement` block and add a `semantic` annotation with the JSON-LD representation.

## 7. Cross-References

### 7.1 Internal References

Internal references use Content Anchor URI syntax (see core Anchors and References specification) for the `target` field. Values beginning with `#` are internal document references:

```json
{
  "type": "semantic:ref",
  "target": "#section-3",
  "format": "Section {number}",
  "children": [{ "type": "text", "value": "Section 3" }]
}
```

**Placeholder resolution.** A `semantic:ref` MAY carry a `format` string with `{number}` and `{title}` placeholders. A reader fills each placeholder from the resolved target at render time — `{number}` from the target's displayed number, `{title}` from its title or heading text — and a value resolved from the target takes precedence over any disagreeing authored `children`. The authored `children` are a **fallback**. Because the core content model gives most blocks no intrinsic number — a core `heading` in particular is unnumbered — `{number}` is fillable only for a target that a numbering scheme numbers: a `semantic:footnote`, or, when the academic extension is active, a theorem, equation, or algorithm (academic section 9). When a placeholder cannot be filled, or the `target` is unresolvable, the reader renders the authored `children`, otherwise the bare target id, and never emits an empty string or the literal `{number}`/`{title}` token. A `target` that is dangling, or whose position is invalid or past the end of the text it addresses, is a rendering-degradation WARNING in all states (State Machine section 5.4.2), never an integrity failure.

### 7.2 External References

```json
{
  "type": "semantic:ref",
  "target": "https://example.com/doc#section",
  "external": true,
  "children": [{ "type": "text", "value": "external document" }]
}
```

An external reference MUST set `external: true`. An internal reference (the default — `external` false or absent) MUST give `target` as a Content Anchor URI (a `#`-prefixed reference, section 7.1); an absolute or external URL written without `external: true` is rejected as a malformed internal reference, so set the flag whenever `target` leaves the document.

> **Renderer safety.** An entity `uri`, a cross-reference `target`, and a bibliography entry's `URL` and `DOI` are constrained to safe schemes (Renderer Safety section 2.1); fragment and relative references remain permitted, but dangerous schemes such as `javascript:` are rejected. A bibliography `renderedText` is author markup a renderer MUST sanitize before rendering (Renderer Safety section 3.5), and an author `identifier` (ORCID/DID/URL) a renderer MUST route through the safe-URI allowlist before linkifying (section 2.1). A JSON-LD `@context` (section 3) MUST NOT be dereferenced from an untrusted document by default — a processor MUST resolve it offline or from an operator allowlist (Renderer Safety section 5).

## 8. Glossary

### 8.1 Term Definition

```json
{
  "type": "semantic:term",
  "id": "term-crdt",
  "term": "CRDT",
  "definition": "Conflict-free Replicated Data Type - a data structure that can be replicated across multiple computers and updated independently without coordination",
  "see": ["term-eventual-consistency"]
}
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `type` | string | Yes | Always `"semantic:term"` |
| `id` | string | No | Unique term identifier for cross-referencing |
| `term` | string | Yes | The term being defined |
| `definition` | string | Yes | Plain-text definition of the term |
| `see` | array | No | Related term IDs for cross-references |

The `definition` field is intentionally a plain string for simplicity, portability, and use in search, indexing, and accessibility contexts. For definitions requiring rich formatting, place formatted content (e.g., paragraph blocks with inline marks) following the `semantic:term` block, with the `definition` field serving as a plain-text summary.

### 8.2 Term Usage

```json
{
  "type": "text",
  "value": "CRDT",
  "marks": [
    { "type": "glossary", "ref": "term-crdt" }
  ]
}
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `type` | string | Yes | Always `"glossary"` |
| `ref` | string | Yes | Reference to the term definition `id` (section 8.1) |

### 8.3 Glossary Block

The `semantic:glossary` block renders a collected glossary. Its entries, and the targets of `glossary` marks (section 8.2) and `semantic:term` `see` references, are drawn from a single authoritative source, resolved as follows:

1. When the manifest declares an external glossary (`semantic.glossary` → `semantic/glossary.json`, section 10.1), that file is authoritative: the block aggregates the file's terms, and a `glossary` `ref` (or a `see`) resolves against the file's term `id`s.
2. Otherwise, the in-document `semantic:term` blocks are the source: the block aggregates every `semantic:term` block in the content, and a `glossary` `ref` (or a `see`) resolves against their `id`s.

In-document `semantic:term` blocks remain valid content when an external glossary is declared, but they do not contribute to the aggregated glossary in that case — the file is the single source, so the two cannot diverge or duplicate. A `glossary` `ref` or `see` that resolves against neither the authoritative source is a rendering-degradation WARNING in all states (State Machine section 5.4), never an integrity failure (section 11).

```json
{
  "type": "semantic:glossary",
  "title": "Glossary of Terms",
  "sort": "alphabetical"
}
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `type` | string | Yes | Always `"semantic:glossary"` |
| `title` | string | No | Section heading for the glossary |
| `sort` | string | No | Sort order for terms (open vocabulary). Defaults to implementation-defined behavior. Recommended values: `alphabetical` (sort by term name, A-Z), `appearance` (document order), `none` (no sorting applied). An unrecognized value is preserved; a consumer that does not recognize it applies its default ordering, not a rejection (open-world principle, Content Blocks section 5.1). |

## 9. Provenance

### 9.1 Source Attribution

```json
{
  "type": "blockquote",
  "attributes": {
    "semantic": {
      "source": {
        "@type": "Book",
        "name": "The Art of Computer Programming",
        "author": "Donald Knuth",
        "datePublished": "1968"
      },
      "page": "42"
    }
  },
  "children": [...]
}
```

### 9.2 Data Provenance

```json
{
  "type": "table",
  "attributes": {
    "semantic": {
      "provenance": {
        "source": "https://data.example.org/dataset/123",
        "retrieved": "2025-01-10",
        "license": "CC BY 4.0"
      }
    }
  },
  "children": [...]
}
```

## 10. Examples

### 10.1 Academic Paper

```json
{
  "metadata": {
    "jsonld": "metadata/jsonld.json"
  },
  "semantic": {
    "bibliography": { "path": "semantic/bibliography.json", "hash": "sha256:<bibliography-hash>" },
    "glossary": { "path": "semantic/glossary.json", "hash": "sha256:<glossary-hash>" }
  }
}
```

Each side file is declared as a `{path, hash}` reference; the hash binds the file's content through the manifest projection (section 11).

With JSON-LD:

```json
{
  "@context": "https://schema.org/",
  "@type": "ScholarlyArticle",
  "name": "A New Document Format for the Semantic Web",
  "author": [
    { "@type": "Person", "name": "Jane Doe", "identifier": "https://orcid.org/0000-0001-2345-6789" }
  ],
  "abstract": "This paper presents a new document format...",
  "datePublished": "2025-01-15",
  "publisher": {
    "@type": "Organization",
    "name": "ACM"
  },
  "citation": [
    { "@type": "ScholarlyArticle", "@id": "#smith2024" }
  ]
}
```

## 11. Integrity Status

The semantic extension stores some constructs in the document and others in side files; only the former are covered by the document hash (see the extensions overview, Integrity Status of Extension Data).

**In the document hash.** A block-level `semantic` annotation (the JSON-LD object carried on a content block, section 3.2), the citation, footnote, glossary, entity, and reference marks, and the `semantic:*` blocks are part of the content tree, so their bytes are bound by the document ID. A block-level `semantic` annotation is hashed as opaque JSON through the core canonicalization (Document Hashing specification, section 4.3): object key order does not matter (JCS sorts keys), but JSON-LD's own equivalences beyond key order are NOT honored. Two semantically equivalent graphs that serialize differently — a compacted form versus an expanded one, a different `@context` phrasing, or a different array ordering of the members of an unordered `@set` — produce different document IDs. Authors who need a stable ID across equivalent graphs MUST serialize the annotation consistently.

A JSON-LD identifier in a block-level annotation, such as an `@id` of `#intro`, is kept as authored even when it names a block. Two documents whose annotations name different blocks can have the same document ID.

**Outside the document hash.** The bibliography (`semantic/bibliography.json`), the glossary (`semantic/glossary.json`), and the document-level JSON-LD (`metadata/jsonld.json`) are stored in side files, none of them in the document hash. The bibliography and glossary, however, are declared in the manifest as `{path, hash}` references, so their content **is** bound by the manifest projection (security extension, section 9.7): a manifest-covering signature attests `bibliography.json` and `glossary.json`, and an archive writer who rewrites a citation's author, year, title, or DOI, or a term's definition, changes the file's hash and breaks that signature. This binding requires a manifest-covering signature; a reader that verifies only the document ID still sees the file unauthenticated. The document-level JSON-LD (`metadata/jsonld.json`) is referenced by path only, with no hash, and the metadata projection keeps only the five Dublin Core terms — so it is in neither the document hash nor the projection, and a JSON-LD author, ORCID, publisher, or citation edge stays advisory and mutable on a `frozen` or `published` document.

**Reference resolution.** A citation `refs`, a glossary `ref`, a `semantic:term` `see`, and an entity `uri` are recorded as authored — they are not relabeled into the canonical id namespace (Document Hashing specification, section 4.3). So is the id that two of them — a `glossary` `ref` and a `semantic:term` `see` — resolve against when no external glossary is declared (rule 2 of section 8.3): a `semantic:term` block keeps its own `id` as authored (Document Hashing specification section 4.3.1 item 5). A `semantic:footnote` block keeps its `id` for the same reason, though the reference into it is not in the list above: it is the `footnote` mark's own `id` (section 4.5.2), which was already left as authored. Both sides being preserved is what makes rule 2 of section 8.3 and the footnote id-match of section 4.5.2 hold on the canonical form and not merely on the stored form — relabeling only the defining side left a `ref` naming `term-algorithm` pointing at a block that had become `b0`. Those block ids nonetheless stay in the shared uniqueness-and-anchor namespace: a duplicate is still a canonicalization error, and a Content Anchor `#id` still resolves to one. These are extension cross-references resolved at render time, so a dangling one is a rendering-degradation WARNING in all states (State Machine specification, section 5.4) — never an integrity failure, unlike a dangling core Content Anchor `#id` reference. Whether the resolved text is authenticated depends on its source: when the bibliography or glossary is bound as a `{path, hash}` reference and the manifest is signed, the resolved citation or definition cannot change without breaking the signature; but an inline source, a path-only declaration, an unsigned manifest, or an external `entity` `uri` leaves the resolved text outside the document ID, so a single unchanged, signed reference can still render a forged citation or definition. A consumer MUST NOT treat a rendered citation, definition, or entity claim as authenticated unless its source file is hash-bound and the manifest signature verifies, and SHOULD prefer in-content data where the value is integrity-significant.

An object beneath a block's `attributes` is not a `semantic:footnote`, `semantic:term` or `semantic:bibliography` block, whatever its `type`. A `footnote`, `citation` or `glossary` mark, or a `see`, does not resolve against one. State Machine section 5.4.3 covers a reference or a definition inside a block or mark the reader does not recognize.
