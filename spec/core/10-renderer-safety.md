# Renderer Safety

**Section**: Core Specification
**Version**: 0.1
**Maturity**: Draft

## 1. Overview

A CDX document is authored data that is ultimately handed to a renderer — a
browser, a PDF engine, a math typesetter, a native viewer. Much of that data is
author-controlled: link targets, form actions, entity URIs, avatar images,
mathematical source, style values, and embedded markup. A renderer that treats
this data as trusted exposes its host to cross-site scripting, content
injection, server-side request forgery, and denial of service.

Two properties of the format make renderer safety a normative concern rather
than an implementation detail:

- **Signing does not make content safe.** A signature attests *who authored*
  the content and that it has *not been altered* — never that it is *safe to
  render*. A `javascript:` URI carried in signed content is a *signed*
  code-execution primitive: the signature makes it more trustworthy to a naive
  renderer, not less dangerous. Integrity and safety are orthogonal.

- **Schema validation is an authoring guardrail, not a security boundary.** The
  schema-level constraints in this specification (the `safeUri` and
  `safeImageUri` definitions) reject the most common dangerous inputs at
  authoring time, but a renderer MUST NOT rely on a document having been
  validated. A renderer MUST enforce the rules below on every document it
  renders, validated or not (Section 2.3).

This section defines the renderer's obligations. It uses MUST/SHOULD/MAY per
RFC 2119. The obligations apply to *any* component that materializes
author-controlled data into an executable or rendered context; "renderer" below
means any such component.

## 2. Safe URIs

A *safe URI* is an author-controlled URI that a renderer may resolve as a link,
navigation, or action. The format constrains the relevant fields with a
shared, default-deny allowlist; renderers impose the same allowlist
independently.

### 2.1 Navigational and action URIs

Fields whose value is rendered as a hyperlink, a navigation target, or a
submitted action — core `link` mark `href`, the forms extension's form
`action`, the semantic extension's entity `uri`, cross-reference `target`, and
bibliography entry `URL` and `DOI`, and the presentation extension's
cross-reference `target` — are constrained by the shared `safeUri` definition
(`anchor.schema.json#/$defs/safeUri`).

The allowlist is also a **render-time** obligation. A person `identifier` (an
author's ORCID, DID, or URL — academic extension section 12) is one value the
schema cannot pin to `safeUri`, because it legitimately holds a `did:` value,
which is not a `safeUri` scheme; a renderer MUST NOT emit such an identifier as a
raw link `href`, and any identifier it does turn into a hyperlink MUST pass the
`safeUri` allowlist first. A renderer MUST apply the same allowlist to a `DOI` it
linkifies even though the schema already constrains it — the renderer is the
security boundary (Section 2.3). A `javascript:` identifier MUST be shown as inert
text, never promoted to a navigation target.

The same render-time allowlist governs the out-of-hash metadata URLs the schema leaves
unconstrained — a Dublin Core `source`, `relation`, or `identifier`, a `rights` object's
`licenseUrl`, and an asset `license.url`: these are advisory strings a renderer often
turns into a hyperlink, so a renderer MUST pass any such value through the `safeUri`
allowlist before linkifying it, and a `javascript:` licence or source link is shown as
inert text rather than a navigation target.

`safeUri` is an **allowlist**. It permits:

- `https:` and `http:` URLs (scheme matched case-insensitively),
- `mailto:` URLs,
- fragment references (`#blockId`, `#blockId/offset`),
- relative references (no scheme), including protocol-relative `//host` forms.

Every other scheme is rejected, including `javascript:`, `data:`, `file:`,
`blob:`, `vbscript:`, `tel:`, `ftp:`, and `ws:`. A renderer MUST reject (decline
to navigate to or execute) any value outside this allowlist, and MUST apply the
allowlist *after* performing whatever normalization it would apply before
navigation (trimming leading and embedded control characters and whitespace,
case-folding the scheme). A naive substring check is insufficient: an attacker
can split a dangerous scheme with a tab or newline (`java&#9;script:`) that the
renderer's URL parser will later strip. The renderer MUST normalize first, then
test the scheme against the allowlist.

The allowlist deliberately rejects schemes that are legitimate in some contexts
(`tel:`, `ftp:`, custom application schemes). A profile or application that
requires such a scheme MUST opt in explicitly and accept responsibility for the
resulting navigation; the default-deny posture is the conformant baseline.

### 2.2 Image sources

Fields whose value is rendered as an image source — the collaboration
extension's author `avatar`, the presentation extension's style
`backgroundImage`, and any extension image reference that mirrors the core image
block — are constrained by the shared `safeImageUri` definition
(`anchor.schema.json#/$defs/safeImageUri`).

`safeImageUri` permits the `https:`/`http:` URLs and relative references (no
scheme) that `safeUri` permits, and additionally permits `data:image/<subtype>`
payloads so that legitimate inline raster images (`data:image/png`,
`data:image/jpeg`, `data:image/webp`, `data:image/gif`) are not rejected. It
does not add the `mailto:` scheme. It does **not** permit any `data:image` SVG
subtype (such as `data:image/svg+xml`): an inline SVG is active content that can
carry script, so SVG delivered as a `data:` payload is excluded at the schema
level. A renderer MUST treat any SVG it renders —
external, `data:`, or inline — as untrusted markup and sanitize or sandbox it
per Section 3.1, regardless of how it arrived.

### 2.3 Validation is not a security boundary

A renderer MUST NOT treat schema validation as having sanitized a document. The
`safeUri`/`safeImageUri` constraints exist to catch dangerous values at
authoring time and to document intent; they are a regular expression over a
string and cannot anticipate every renderer-specific normalization. The
renderer is the security boundary: it MUST enforce the safe-scheme allowlist and
the sanitization rules of Section 3 on every document, including documents that
arrive without ever having been validated.

## 3. Sanitizing rendered untrusted strings

Several fields carry strings that are materialized into a rendering context that
can execute or reinterpret them. A renderer MUST sanitize or sandbox each of the
following before rendering.

### 3.1 Inline SVG and vector markup

SVG is active content: it can contain `<script>`, event-handler attributes
(`onload`, `onclick`, …), `<foreignObject>`, and external references. A renderer
that renders author-supplied SVG MUST either sanitize it (removing script
elements, event-handler attributes, `<foreignObject>`, and external fetches) or
render it in a sandbox that cannot execute script or reach the network. This
applies to SVG from any source — an external file, a `data:` payload, or markup
embedded in the document.

### 3.2 Mathematical notation

Mathematical source is untrusted author data wherever it appears, and the core
content model carries the largest surface: the core `math` mark and `math` block
(`content.schema.json`, `format: latex | mathml`). The academic extension adds
equation lines, algorithm lines, and an equation-line `tag` or reference `format`
template a renderer may route through the math engine (Section 3.5). This section
governs all of them; it is **not** scoped to the academic extension.

**LaTeX** (`format: latex`, core or academic) is rendered by a typesetting engine
such as KaTeX, MathJax, or a full TeX system, and untrusted LaTeX is a
code-execution and denial-of-service surface. A renderer MUST:

- disable file-access and shell-escape constructs (`\input`, `\include`,
  `\write18`, `\openin`, and equivalents) — a full-TeX engine MUST NOT be
  invoked on untrusted source with these enabled,
- disable or sanitize link- and HTML-emitting macros (`\href`, `\url`,
  `\htmlClass`, and equivalents) so math source cannot inject navigation or
  markup that bypasses Section 2,
- bound macro expansion (expansion depth and output size) so a small input
  cannot expand into an unbounded document.

A renderer SHOULD prefer a restricted, non-Turing-complete math renderer
(KaTeX-class) over a full TeX system for untrusted input.

**MathML** (`format: mathml`, core `math` mark or block) is not LaTeX but
untrusted **markup**, and is a historical XSS surface (`<maction>`, event-handler
attributes, `href`/`xlink:href` values, and markup-reentering elements). A renderer
MUST sanitize author-supplied MathML — removing script elements and event-handler
attributes, rejecting `href`/`xlink:href` values that fall outside the Section 2.1
`safeUri` allowlist, and removing or neutralizing active or markup-reentering
elements such as `<maction>` and `<annotation-xml encoding="text/html">` (which
re-parses its contents as HTML, like SVG's `<foreignObject>`) — or render it in a
sandbox that cannot execute script or reach the network, with the same rigor it
applies to SVG (Section 3.1). MathML is never exempt from sanitization by virtue of
a valid signature.

### 3.3 Style and color values

The collaboration extension carries a CSS `color` value for cursor and
highlight display; other extensions may carry style strings. A renderer MUST NOT
inject an author-supplied style or color string into a stylesheet or a `style`
attribute without validating it against the expected grammar (for `color`, a CSS
color value) or escaping it. An unvalidated value can break out of the intended
property and inject additional declarations, including `url()`, `expression()`,
or `@import` constructs that fetch remote resources or alter layout. This applies to
every author-supplied style value across the extensions, including a phantom
cluster's `metadata.color` and any other extension-chrome color or style string; a
phantom cluster's `label` (rendered as its display chrome) is author text and MUST be
escaped as inert text (Section 3.4), never injected as markup.

### 3.4 Contact and identity strings

Identity and contact strings — the legal extension's signer name, address,
telephone, and fax fields; party and notary names; and equivalent
advisory-identity fields across extensions — are author-asserted text. A
renderer MUST render them as inert text, escaping any markup, and MUST NOT
auto-linkify or otherwise promote them to a navigation target except through the
safe-URI allowlist of Section 2. (Their *authority* status is governed
separately by the Security Extension section 3.10.)

### 3.5 Pre-rendered and interpolated markup

Some fields carry author-controlled markup, or template text a renderer
interpolates into a markup context:

- **Pre-rendered citations.** The semantic extension's bibliography entry
  `renderedText` carries pre-rendered citation markup — its purpose is to display
  a formatted reference without running a CSL processor — so a renderer that
  honours it interprets it as HTML, and it is author-controlled (an inline entry,
  or an external `bibliography.json`). A renderer MUST sanitize
  `renderedText` against an allowlist of inline formatting elements (emphasis,
  superscript/subscript, and equivalents), removing script, event-handler
  attributes, and any active or external-fetching content, with the same rigor it
  applies to SVG (Section 3.1). A signature over the citation bytes attests who
  wrote them, never that they are safe to inject.

- **Interpolated labels and templates.** Author strings interpolated into
  rendered output — an academic equation-line `tag` (`*`, `\dagger`) or `number`,
  and a reference mark's display `format` template (`Theorem {number}`) or `line`
  label — MUST be escaped as inert text (Section 3.4) before they are emitted into
  a markup context, so a template carrying `<…>` cannot inject markup. A `tag` a
  renderer instead routes through the math engine (a `\dagger` typeset as a
  symbol) is untrusted math source and is subject to the Section 3.2 hardening.

- **Identifiers.** The `id` of a block, mark or sub-block is author text. A
  renderer MUST escape it for the context it is emitted into, such as an attribute
  value, a URL fragment or a CSS selector.

### 3.6 Bidirectional and invisible control characters

Rendered author text may carry Unicode bidirectional-override controls (`U+202A`–
`U+202E`, `U+2066`–`U+2069`) or zero-width and invisible characters that reorder or
hide displayed glyphs without changing the hashed bytes — a "Trojan Source" attack,
in which code, a citation, or a licence string reads differently to a human than the
bytes that were signed. Because these characters are inside the content hash, a
signature attests them faithfully; the risk is that the *human* is shown a different
string than the one that was signed. A renderer SHOULD detect and visibly flag (or
strip) bidirectional-control and invisible characters in text it displays, and MUST
NOT let them silently reorder a security-relevant string (a URL, a signer name, a
code span) into something other than its logical byte order.

## 4. Client-side validation patterns

The forms extension lets a field declare a validation `pattern` (a regular
expression) and other client-side validation hints. These are an authoring and
user-experience convenience; they are **not** a trust boundary. Two obligations
follow:

- **The receiving endpoint MUST re-validate.** Client-side validation can be
  bypassed trivially (the data files that carry submitted form values sit
  outside the content hash and any signature). A server or processor that acts
  on submitted values MUST re-validate them independently and MUST NOT treat the
  presence of a client-side `pattern` as having constrained the input.

- **Pattern evaluation is a denial-of-service surface.** An author-supplied
  regular expression can exhibit catastrophic backtracking (ReDoS). A renderer
  that evaluates a `pattern` SHOULD use a linear-time matching engine
  (RE2-class) or otherwise bound evaluation time and input length, and MUST NOT
  let a single pattern evaluation stall the rendering context.

## 5. External reference resolution

Some fields name resources a processor might fetch — most notably the semantic
extension's JSON-LD `@context`, which a JSON-LD processor may dereference. A
processor MUST NOT fetch remote resources named by an untrusted document by
default: doing so is a server-side request forgery surface (the document can
point the processor at internal hosts) and a privacy and availability surface. A
processor MUST default to offline resolution — a bundled or allowlisted context
set — and MAY fetch a remote reference only when an operator has explicitly
allowed that specific origin. The same rule applies to any other author-named
external reference a processor would resolve at render time.

## 6. Active and embedded content

An extension MAY embed a block model inside its own data — most notably the
phantom extension, whose clusters carry an embedded content model and whose
assets are an unverified channel (Phantom Extension section 5.1). A renderer
MUST render embedded and phantom content with the *same* safe-URI allowlist and
sanitization rules it applies to primary content: embedded link targets, image
sources, SVG, math, pre-rendered markup, and style values are no more trustworthy
than their top-level counterparts, and an embedded or out-of-hash channel is frequently
*less* trustworthy. A renderer MUST treat such content as untrusted regardless
of the integrity status of the surrounding document, and MUST NOT grant it any
capability (script execution, navigation, network access) it would deny to
primary content.

**Active content is forbidden in the out-of-hash annotation layers.** A phantom
cluster's content and a collaboration change snapshot are out-of-hash — outside
every signature scope and the manifest projection (Security Extension section 9.8) —
yet they render adjacent to the anchored block (Phantom Extension section 4.9).
Interactive/active content there is a credential-phishing surface presented inside
a validly-signed frame, so the phantom content model **excludes `forms:*` blocks**
(Phantom Extension schema), and a renderer MUST NOT present — or grant submit or
credential-input capability to — a form or active control that originates from a
phantom cluster, a collaboration change snapshot, or any other out-of-hash channel,
*even though* it grants that capability to primary content. This is a case where an
out-of-hash channel gets *less* capability than primary content, not the same.

**The unauthenticated layer MUST be visually demarcated.** Because phantom and
annotation content is unauthenticated and forgeable yet is shown adjacent to signed
content, a renderer that displays it MUST visually distinguish it from the document's
authenticated (signed) content, so a reader cannot mistake an out-of-hash overlay — a
"corrected figure", a revised liability amount — for signed content carrying the same
valid-signature indicator. Machine-trust disclosure (integrity status) does not
discharge this obligation on its own: the masquerade defense the human relies on is
visual distinguishability.

**External and out-of-hash asset content is not integrity-bound.** An image whose
`src` is `external`, an `image.fallback`, and any asset a signature does not
transitively bind (an asset outside a declared, hash-pinned category index —
Security Extension section 9.8) is fetched or resolved at render time and is not
covered by the document hash. A renderer MUST NOT present such content as
integrity-bound: on a signed document it MUST either omit it, or visually
distinguish it from the hash-covered content so a reader cannot mistake an
attacker-substitutable external image for signed content carrying the same
valid-signature indicator.

**Out-of-hash derived fields MUST be regenerated, not trusted.** Some content blocks
carry a derived, out-of-hash convenience copy of hashed data: a `measurement`'s
human-readable `display` string, whose authoritative quantity is the hashed
`value`/`unit`; and a `codeBlock`'s pre-tokenized `tokens`, whose authoritative code
is the hashed `children` text. Both are stripped before hashing (Document Hashing
section 4.3.1), so the document ID does not cover them. Under a signature that covers
only the document ID, a tampered copy can present a different quantity or different
code than the signed source *while the signature stays valid* — a hashed `value` of
`7.677` beneath an out-of-hash `display` of `"9999 mm"`, or benign `children` beneath
a `tokens` array that reads `curl … | sh` for the sighted reader. A signature that also
covers the manifest projection (Security Extension section 9.7) binds the stored bytes
of these fields, but does not show that they agree with the hashed source. Whatever the
signature covers, a renderer MUST derive what it presents from the hashed
source: it MUST regenerate the measurement display from the hashed fields, and MUST
take the displayed code characters from `children` (using `tokens` only as a styling
overlay, and only after confirming the tokens reconstruct `children`). It MUST NOT
present a stored `display` or `tokens` as authoritative — the same principle as the
out-of-hash annotation layers above: an out-of-hash channel is never presented as
signed content (Content Blocks sections 4.7 and 4.16).

## 7. Relationship to identity authority

Renderer safety is concerned with what a renderer may *execute or fetch* from
author-controlled data. It is complementary to, and distinct from, the question
of what a renderer may *present as authoritative*, which is governed by the
Security Extension section 3.10 (Identity Authority) and the integrity-status
discipline of the extension overview. A value can be integrity-protected and
still unsafe to render (a signed `javascript:` link); a value can be safe to
render and still carry no authority (an unauthenticated signer name). A
conformant renderer MUST satisfy both disciplines independently.
