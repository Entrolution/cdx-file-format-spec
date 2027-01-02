#!/usr/bin/env python3
"""
Independent defect-presence oracle for the Level-1 DOCUMENT (part-layer) fixtures.

NON-NORMATIVE testing artifact, the part-layer analogue of archive_oracle.py. It
keeps the document fixtures HONEST under the suite's oracle discipline: a malformed
fixture's defect must actually be PRESENT in the committed `case.cdx` bytes,
confirmed by an implementation that shares no code with the TypeScript part loader
under test (scripts/lib/part-loader.ts, scripts/lib/document-verdict.ts,
scripts/lib/manifest-projection.ts).

Python + standard library only. It hand-parses the ZIP central directory with
`struct` to reach a part's stored bytes (the document fixtures are all Store /
method 0), then re-derives each part-layer anomaly independently:

  * duplicate keys are confirmed with `json.loads(..., object_pairs_hook=...)`,
    which surfaces every key/value pair the parser saw (a naive `json.loads` would
    collapse the duplicate and hide it);
  * the manifest-field checks (state enum, version shape, content reference,
    content hash) re-implement the §4/§5.4.2 rules in Python;
  * version/extension support re-encodes the reference's own support envelope
    (SUPPORTED_MAJOR, SUPPORTED_MINOR, SUPPORTED_EXTENSIONS), which is the definition of
    "unsupported".

For a clean case (no findings) it confirms the archive is a readable ZIP whose
manifest and referenced content part both parse as JSON and carry no duplicate key
— so a "reject-everything" reader could not pass it.

Usage: document_oracle.py check | classify [core] | rules | types
"""

import ast
import base64
import hashlib
import io
import json
import math
import os
import re
import struct
import sys
import time
import unicodedata
import zipfile
from unittest import mock

import signature_oracle

CONFORMANCE = os.path.join(os.path.dirname(__file__), "..")
FIXTURES = os.path.join(CONFORMANCE, "fixtures", "document")

SIG_LFH = 0x04034B50
SIG_CD = 0x02014B50
SIG_EOCD = 0x06054B50

MANIFEST_STATES = ("draft", "review", "frozen", "published")
VERSION_RE = re.compile(r"^\d+\.\d+$")
# Independent re-encoding of the reference's support envelope (its declared
# capabilities).
SUPPORTED_MAJOR = 0
SUPPORTED_MINOR = 1
# Each extension with the highest major version supported.
SUPPORTED_EXTENSIONS = {"cdx.security": 0, "cdx.semantic": 0, "cdx.academic": 0, "cdx.forms": 0,
                        "cdx.legal": 0, "cdx.presentation": 0}
# Digest lengths mirror canonicalize.ts KNOWN_ALGORITHMS, re-encoded here.
HEX_LEN = {"sha256": 64, "sha384": 96, "sha512": 128, "sha3-256": 64, "sha3-512": 128, "blake3": 64}


class OracleUnsupported(Exception):
    """Raised when a fixture is richer than this oracle models. It is a loud signal to EXTEND
    the oracle, never a silent pass."""


def _blake3(raw):
    """The hexadecimal BLAKE3 digest of an input of at most one chunk."""
    if len(raw) > 1024:
        raise OracleUnsupported("BLAKE3 of more than one chunk")
    iv = (0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19)
    chunk_start, chunk_end, root = 1, 2, 8

    def rotated(word, bits):
        return (word >> bits | word << 32 - bits) % 2 ** 32

    def compress(chain, m, length, flags):
        v = [*chain, *iv[:4], 0, 0, length, flags]

        def mix(a, b, c, d, x, y):
            for word, first, second in ((x, 16, 12), (y, 8, 7)):
                v[a] = (v[a] + v[b] + word) % 2 ** 32
                v[d] = rotated(v[d] ^ v[a], first)
                v[c] = (v[c] + v[d]) % 2 ** 32
                v[b] = rotated(v[b] ^ v[c], second)
        for _ in range(7):
            for i in range(4):
                mix(i, 4 + i, 8 + i, 12 + i, m[2 * i], m[2 * i + 1])
            for i in range(4):
                mix(i, 4 + (i + 1) % 4, 8 + (i + 2) % 4, 12 + (i + 3) % 4, m[8 + 2 * i], m[9 + 2 * i])
            m = [m[i] for i in (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)]
        return [v[i] ^ v[i + 8] for i in range(8)]

    blocks, chain = [raw[i:i + 64] for i in range(0, len(raw), 64)] or [b""], iv
    for i, block in enumerate(blocks):
        flags = chunk_start * (i == 0) | (chunk_end | root) * (i == len(blocks) - 1)
        chain = compress(chain, struct.unpack("<16I", block.ljust(64, b"\0")), len(block), flags)
    return struct.pack("<8I", *chain).hex()


# The algorithms with which this oracle checks the hash of a file.
HASHLIB = {"sha256": hashlib.sha256, "sha384": hashlib.sha384, "sha512": hashlib.sha512,
           "sha3-256": hashlib.sha3_256, "sha3-512": hashlib.sha3_512}

# --- B1b-2 content block/mark classifier: independently RE-ENCODED vocabulary ---
# The recognized sets are transcribed from content.schema.json (the $defs/block open
# escape, $defs/knownMarkTypes, and the core string-mark enum), NOT imported from the
# TypeScript classifier under test (content-classifier.ts) — the same shared-nothing
# re-encoding used for the version/extension support envelope above. A registered
# namespaced identifier (academic:theorem, legal:cite, …) is in the known set, so it
# is neither an unknown-namespaced nor an unknown-bare defect.
# SYNC: the deliberate cost of the shared-nothing design — a change to the block/mark
# enums in schemas/content.schema.json requires a manual update of the three sets
# below. A stale set diverges from the TS on any fixture exercising the changed type,
# so the adapter/oracle fixture agreement catches it.
BLOCK_TYPES = {
    "text", "paragraph", "heading", "list", "listItem", "blockquote",
    "codeBlock", "image", "table", "tableRow", "tableCell", "math",
    "definitionList", "definitionItem", "definitionTerm", "definitionDescription",
    "measurement", "signature", "svg", "barcode", "figure", "figcaption",
    "horizontalRule", "break", "admonition",
    "academic:abstract", "academic:theorem", "academic:proof", "academic:algorithm",
    "academic:equation-group", "academic:exercise-set", "academic:exercise",
    "semantic:footnote", "semantic:bibliography", "semantic:term", "semantic:ref",
    "semantic:glossary", "semantic:measurement",
    "legal:caption", "legal:signatureBlock", "legal:tableOfAuthorities",
    "forms:form", "forms:textInput", "forms:textArea", "forms:checkbox",
    "forms:radioGroup", "forms:dropdown", "forms:datePicker", "forms:signature",
    "forms:submit", "presentation:reference",
}
# Every recognized mark identifier (7 core string marks + 13 structured marks).
KNOWN_MARKS = {
    "bold", "italic", "underline", "strikethrough", "code", "superscript", "subscript",
    "link", "anchor", "math", "citation", "footnote", "entity", "glossary",
    "academic:theorem-ref", "academic:equation-ref", "academic:algorithm-ref",
    "presentation:index", "presentation:footnote", "legal:cite",
}
# The core marks valid as a bare string.
STRING_MARKS = {"bold", "italic", "underline", "strikethrough", "code", "superscript", "subscript"}

# The block-content arrays' field names, Document Hashing section 4.3.1 item 4. Checked
# against the published schemas by scripts/check-block-content-positions.ts.
#
# Document Hashing section 4.3.1 item 4 merges "adjacent sibling text nodes" and section
# 4.3.2 item 2 binds "each maximal run of adjacent text nodes within a BLOCK-CONTENT ARRAY";
# item 4 enumerates those arrays, reached by field name rather than by owner type. Both
# rules are therefore properties of WHERE a node sits. Keyed on element SHAPE instead, they
# reach any array whose members resemble text nodes and REJECT conformant documents.
#
# Transcribed rather than derived, like BLOCK_TYPES above and for the same reason: this
# oracle is an INDEPENDENT implementation, and reading the same schema as the reference
# would make the two share any error in it. Divergence is caught by the corpus, which
# carries a fixture at each position class.
BLOCK_CONTENT_KEYS = {"blocks", "caption", "children", "content", "hints", "preamble"}

# Content Blocks section 3.1 makes `attributes` a CLOSED set of authored values, so an
# object there shaped like a text node is data. The barrier STICKS:
# `attributes.semantic` is a JSON-LD annotation with additionalProperties true, so a member
# named `children` may legitimately sit at any depth beneath it.
CONTENT_BARRIER_KEY = "attributes"
# Blocks whose parent is structurally constrained (structural-constraints.ts REQUIRED_PARENT).
REQUIRED_PARENT = {"figcaption": "figure", "tableCell": "tableRow", "tableRow": "table"}
# The schema's extension-type form: a non-empty prefix, a colon, a non-empty suffix.
NS_RE = re.compile(r"[A-Za-z0-9_-]+:[A-Za-z0-9._:-]+")
ROOT_DOCUMENT = " root-document"
ROOT_EXCERPT = " root-excerpt"
# Recursion bound (canonicalize.ts MAX_CANONICALIZATION_DEPTH, re-encoded); the walk
# stops descending past it, symmetric with the TS classifier.
MAX_CONTENT_DEPTH = 256


def find_eocd(data):
    lo = max(0, len(data) - (0xFFFF + 22))
    for i in range(len(data) - 22, lo - 1, -1):
        if i < 0:
            break
        if struct.unpack_from("<I", data, i)[0] == SIG_EOCD:
            comment_len = struct.unpack_from("<H", data, i + 20)[0]
            if i + 22 + comment_len == len(data):
                cd_size = struct.unpack_from("<I", data, i + 12)[0]
                cd_offset = struct.unpack_from("<I", data, i + 16)[0]
                cd_count = struct.unpack_from("<H", data, i + 10)[0]
                return (cd_offset, cd_size, cd_count, i)
    return None


def parse_cd(data):
    eocd = find_eocd(data)
    if eocd is None:
        return []
    cd_offset, cd_size, cd_count, eocd_pos = eocd
    start = eocd_pos - cd_size
    stub_delta = start - cd_offset
    out = []
    p = start
    for _ in range(cd_count):
        if p + 46 > len(data) or struct.unpack_from("<I", data, p)[0] != SIG_CD:
            break
        (_ver_made, _need, _flags, method, _t, _d, _crc, comp, _uncomp,
         namelen, extralen, commentlen, _disk, _iattr, _extattr, local_off) = struct.unpack_from(
            "<HHHHHHIIIHHHHHII", data, p + 4)
        name_bytes = data[p + 46: p + 46 + namelen]
        out.append({
            "name": name_bytes.decode("utf-8", "replace"),
            "method": method, "comp": comp,
            "local_offset": local_off + stub_delta,
        })
        p += 46 + namelen + extralen + commentlen
    return out


def store_bytes(data, e):
    if e["method"] != 0:
        return None
    off = e["local_offset"]
    if off < 0 or off + 30 > len(data) or struct.unpack_from("<I", data, off)[0] != SIG_LFH:
        return None
    namelen = struct.unpack_from("<H", data, off + 26)[0]
    extralen = struct.unpack_from("<H", data, off + 28)[0]
    start = off + 30 + namelen + extralen
    return data[start: start + e["comp"]]


def cd_map(cd):
    return {e["name"]: e for e in cd}


def part_text(data, cdm, name):
    """The text of a stored part, or None if there is none. A part that is not UTF-8 gives the
    empty string, which is not JSON either."""
    e = cdm.get(name)
    if e is None:
        return None
    b = store_bytes(data, e)
    try:
        return None if b is None else b.decode("utf-8")
    except UnicodeDecodeError:
        return ""


def manifest_text(data, cd):
    return part_text(data, cd_map(cd), "manifest.json")


def manifest_obj(data, cd):
    """The parsed manifest dict, or None if absent / unparseable / not an object."""
    text = manifest_text(data, cd)
    if text is None:
        return None
    try:
        val = _loads(text)
    except Exception:  # noqa: BLE001
        return None
    return val if isinstance(val, dict) else None


# --- independent structural predicates -------------------------------------

def _loads(text, **options):
    """`json.loads`, which by itself accepts `NaN` and `Infinity`."""
    def refuse(name):
        raise json.JSONDecodeError(f"{name} is not JSON", text, text.find(name))
    return json.loads(text, parse_constant=refuse, **options)


def has_duplicate_key(text):
    found = [False]

    def hook(pairs):
        keys = [k for k, _ in pairs]
        if len(keys) != len(set(keys)):
            found[0] = True
        return dict(pairs)

    try:
        _loads(text, object_pairs_hook=hook)
    except Exception:  # noqa: BLE001
        return False
    return found[0]


_ABSENT = object()


def _path_values(m):
    """What the manifest gives for each path of `_manifest_paths`, of whatever type."""
    def member(v, key):
        return v.get(key, _ABSENT) if isinstance(v, dict) else _ABSENT
    semantic = m.get("semantic")
    presentation = m.get("presentation")
    refs = [member(m, "provenance"), member(m.get("phantoms"), "clusters"),
            member(member(m.get("security"), "accessControl"), "path"),
            member(member(m.get("academic"), "numbering"), "path"),
            member(member(semantic, "bibliography"), "path"),
            member(member(semantic, "glossary"), "path")]
    refs += [member(m.get("metadata"), k) for k in ("dublinCore", "jsonld")]
    refs += [member(m.get("collaboration"), k) for k in ("comments", "changes")]
    refs += [r for r in (member(m.get("security"), k) for k in ("signatures", "encryption"))
             if r is not None]  # a `null` counts as absent (Manifest section 4.9)
    refs += [member(e, "path") for e in presentation] if isinstance(presentation, list) else []
    return [r for r in refs if r is not _ABSENT]


def _manifest_paths(m):
    """The manifest paths section 5.4.2 requires to be archive-relative, except `content`
    and the config-slot references."""
    return [r for r in _path_values(m) if isinstance(r, str)]


def manifest_member_mistyped(data, cd):
    """Whether a member that section 5.4.2's `metadata.custom` row names has the wrong type."""
    m = manifest_obj(data, cd)
    if m is None:
        return False
    if m.get("security") is not None and not isinstance(m["security"], dict):
        return True
    if not all(isinstance(m.get(name, {}), dict) for name in ("phantoms", "academic", "semantic", "legal", "collaboration")):
        return True
    side_files = [(m.get("semantic"), "bibliography"), (m.get("semantic"), "glossary"), (m.get("academic"), "numbering")]
    if any(slot and name in slot and not isinstance(slot[name], dict) for slot, name in side_files):
        return True
    custom = m["metadata"].get("custom", {}) if isinstance(m.get("metadata"), dict) else {}
    return not isinstance(custom, dict) or not all(isinstance(path, str) for path in [*custom.values(), *_path_values(m)])


def manifest_path_unsafe(data, cd):
    """An unsafe path section 5.4.2 names, a config slot's `{path, hash}` references apart."""
    m = manifest_obj(data, cd) or {}
    c = m.get("content")
    refs = _manifest_paths(m)
    if isinstance(c, dict) and isinstance(c.get("path"), str):
        refs.append(c["path"])
    return any(not _is_archive_relative_path(r) for r in refs)


def _declared_part_paths(data, cd):
    """The parts to sweep for duplicate keys, `content` and an asset index apart. A part is not obliged to be called `.json`
    (the relative-path form permits any name), so an extension-only sweep would let a
    declared part's duplicate keys escape the state-invariant REJECT."""
    m = manifest_obj(data, cd) or {}
    meta = m.get("metadata") if isinstance(m.get("metadata"), dict) else {}
    custom = list(meta.get("custom").values()) if isinstance(meta.get("custom"), dict) else []
    refs = [*_manifest_paths(m), *custom, *_config_slot_scan(data, cd)[0]]
    return {r for r in refs if isinstance(r, str)}


def any_part_has_duplicate_key(data, cd):
    declared = _declared_part_paths(data, cd)
    for e in cd:
        if (e["name"].endswith(".json") or e["name"] in declared) and e["method"] == 0:
            text = part_text(data, {e["name"]: e}, e["name"])
            if text is not None and has_duplicate_key(text):
                return True
    return False


def walk_non_representable(v, at=None, blocked=False):
    """True when a HASHED number in the content part breaks section 4.3.2 item 1's rule. A
    field canonicalization deletes is not hashed."""
    if isinstance(v, bool):
        return False  # bool is an int subclass; not a number here
    if isinstance(v, int):
        return abs(v) > (2 ** 53 - 1)
    if isinstance(v, float):
        # Non-finite, or an integer-valued float beyond the safe-integer range
        # (e.g. 9007199254740993.0) — which the TS reader also rejects.
        return not math.isfinite(v) or (v.is_integer() and abs(v) > (2 ** 53 - 1))
    if isinstance(v, list):
        return any(walk_non_representable(x, _element_at(at), blocked) for x in v)
    if isinstance(v, dict):
        return any(walk_non_representable(x, _member_at(v, k, at), blocked or k == CONTENT_BARRIER_KEY)
                   for k, x in v.items() if not _is_stripped(v, k, at, blocked))
    return False


def content_has_non_representable_number(data, cd):
    # Scoped to the CONTENT part only, matching the reader: the content part is the
    # sole free-form hashed surface (projectMetadata hashes string terms only, §4.6),
    # so a non-representable number outside it is not a hashed number. Scanning every
    # part here would "confirm" a defect the reader correctly does not reject.
    m = manifest_obj(data, cd)
    if m is None:
        return False
    c = m.get("content")
    path = c.get("path") if isinstance(c, dict) else None
    if not isinstance(path, str):
        return False
    text = part_text(data, cd_map(cd), path)
    if text is None:
        return False
    try:
        val = _loads(text)
    except json.JSONDecodeError:
        return False
    return walk_non_representable(val)


def content_unparseable(data, cd):
    # The content part is present but not valid JSON (and not a duplicate-key defect,
    # which has its own code). Independent confirmation that the injected content is
    # genuinely unparseable in the committed bytes.
    m = manifest_obj(data, cd)
    if m is None:
        return False
    c = m.get("content")
    path = c.get("path") if isinstance(c, dict) else None
    if not isinstance(path, str):
        return False
    text = part_text(data, cd_map(cd), path)
    if text is None:
        return False  # missing is a different code
    if has_duplicate_key(text):
        return False  # a duplicate-key defect is its own code
    try:
        _loads(text)
        return False  # parses fine -> not unparseable
    except json.JSONDecodeError:
        return True


def is_valid_content_hash(h):
    if not isinstance(h, str) or ":" not in h:
        return False
    alg, _, dig = h.partition(":")
    return alg in HEX_LEN and len(dig) == HEX_LEN[alg] and all(c in "0123456789abcdef" for c in dig)


def content_part_missing(data, cd):
    cdm = cd_map(cd)
    m = manifest_obj(data, cd)
    if m is None:
        return False
    path = (m.get("content") or {}).get("path") if isinstance(m.get("content"), dict) else None
    return not (isinstance(path, str) and path in cdm)


def manifest_unparseable(data, cd):
    text = manifest_text(data, cd)
    if text is None:
        return False  # absent is a different code
    try:
        val = _loads(text)
    except json.JSONDecodeError:
        # Only a JSON parse error, so that an extraction or byte-read bug crashes the oracle
        # rather than false-confirming. A duplicate-key manifest does NOT reach this
        # branch — Python's json.loads accepts duplicate keys — so it is reported under
        # its own code (CDX-E-PART-DUPLICATE-KEYS), not this one.
        return True
    return not isinstance(val, dict)  # valid JSON but not a manifest object


def state_unknown(data, cd):
    m = manifest_obj(data, cd)
    return m is not None and m.get("state") not in MANIFEST_STATES


def version_malformed(data, cd):
    m = manifest_obj(data, cd)
    return m is not None and not (isinstance(m.get("cdx"), str) and VERSION_RE.match(m["cdx"]))


def _metadata_reference_malformed(data, cd):
    """`metadata` present but not an object, or `metadata.dublinCore` present but not a
    string. Both are required manifest fields, so a MISTYPED one is the section 5.4.2
    manifest-required-field REJECT, distinct from the referenced-but-absent case's metadata WARNING (an absent FIELD is itself REJECT, via manifest_field_missing)."""
    m = manifest_obj(data, cd)
    if m is None:
        return False
    if "metadata" not in m:
        return False
    meta = m["metadata"]
    if not isinstance(meta, dict):
        return True
    return "dublinCore" in meta and not isinstance(meta["dublinCore"], str)


def _access_control(data, cd):
    """`manifest.security.accessControl`, or None where the manifest has none."""
    security = (manifest_obj(data, cd) or {}).get("security")
    return security.get("accessControl") if isinstance(security, dict) else None


def _bound_reference_defects(data, cd):
    """The defects of the content, layout, access-control and asset index references: 'shape' where one is not an
    object or its path or type is not a string, or where `assets` or `presentation` has the wrong type, and 'hash'
    where only the hash is wrong."""
    m = manifest_obj(data, cd)
    if m is None:
        return set()
    layouts = m.get("presentation")
    required = [(m.get("content"), {"path"})]
    required += [(layout, {"type", "path"}) for layout in layouts] if isinstance(layouts, list) else []
    if _access_control(data, cd) is not None:
        required.append((_access_control(data, cd), {"path"}))
    required += [(category, {"index"}) for category in _asset_categories(data, cd).values()]
    wrong_type = not isinstance(m.get("assets", {}), dict) or not isinstance(m.get("presentation", []), list)
    out = {"shape"} if wrong_type else set()
    for ref, members in required:
        if not isinstance(ref, dict) or not all(isinstance(ref.get(k), str) for k in members):
            out.add("shape")
        elif not is_valid_content_hash(ref.get("hash")):
            out.add("hash")
    return out


def _repeats(values):
    return len(set(values)) != len(values)


def _declaration_defects(data, cd):
    """What State Machine section 5.4.2 says of `extensions` and `presentation` as a whole: 'extension' where one is
    malformed, 'extension-repeat', 'layout-repeat', 'layout-type' where a type is unknown, and 'layout-default'."""
    layouts = _presentation_entries(data, cd)
    extensions = (manifest_obj(data, cd) or {}).get("extensions", [])
    entries = extensions if isinstance(extensions, list) else [None]
    named = [e for e in entries if isinstance(e, dict) and isinstance(e.get("id"), str)]
    complete = [e for e in named if isinstance(e.get("version"), str) and isinstance(e.get("required"), bool)
                and isinstance(e.get("config", {}), dict)]
    sound = [(e["type"], e["path"], e["hash"]) for e in layouts
             if isinstance(e.get("type"), str) and isinstance(e.get("path"), str) and is_valid_content_hash(e.get("hash"))]
    types = {e["type"] for e in layouts if isinstance(e.get("type"), str)}
    found = {
        "extension": len(complete) < len(entries),
        "extension-repeat": _repeats([e["id"] for e in named]),
        "layout-repeat": _repeats(sound),
        "layout-type": not types <= {"paginated", "continuous", "responsive", "precise"},
        "layout-default": [e.get("default") is True for e in layouts].count(True) > 1,
    }
    return {defect for defect, present in found.items() if present}


def hash_conflict(data, cd):
    """Whether the manifest declares one path with two different hashes."""
    m = manifest_obj(data, cd) or {}
    declared = {(path, h) for path, hashes in _config_slot_scan(data, cd)[0].items() for h in hashes}
    references = [(ref, "path") for ref in (m.get("content"), *_presentation_entries(data, cd), _access_control(data, cd))]
    references += [(category, "index") for category in _asset_categories(data, cd).values()]
    for ref, member in references:
        path, declared_hash = (ref.get(member), ref.get("hash")) if isinstance(ref, dict) else (None, None)
        if isinstance(path, str) and _is_archive_relative_path(path) and is_valid_content_hash(declared_hash):
            declared.add((path, declared_hash))
    return _repeats([path for path, _ in declared])


def _policy_defect(data, cd):
    """Why the `signaturePolicy` is not well-formed (Security Extension section 3.12), for a reader that supports the extension."""
    m = manifest_obj(data, cd) or {}
    if "signaturePolicy" not in m or "cdx.security" not in _supported_extensions(m):
        return None
    return signature_oracle.policy_defect(m["signaturePolicy"])


def lineage_malformed(data, cd):
    """A `lineage` that Manifest section 4.13 forbids, as far as its IDs go."""
    lineage = (manifest_obj(data, cd) or {}).get("lineage")
    if lineage is None:
        return False
    if not isinstance(lineage, dict):
        return True
    ids = [] if lineage.get("parent") is None else [lineage["parent"]]
    for key in ("ancestors", "mergedFrom"):
        listed = lineage.get(key, [])
        if not isinstance(listed, list):
            return True
        ids += listed
    return not all(is_valid_content_hash(i) for i in ids)


def _major_minor(m):
    cdx = m.get("cdx")
    if not (isinstance(cdx, str) and VERSION_RE.match(cdx)):
        return None
    a, b = cdx.split(".")
    return int(a), int(b)


def major_unsupported(data, cd):
    m = manifest_obj(data, cd)
    mm = _major_minor(m) if m else None
    return mm is not None and mm[0] != SUPPORTED_MAJOR


def minor_unsupported(data, cd):
    m = manifest_obj(data, cd)
    mm = _major_minor(m) if m else None
    return mm is not None and mm[0] == SUPPORTED_MAJOR and mm[1] > SUPPORTED_MINOR


def _major(version):
    """The major version `version` starts with, or None if it starts with none."""
    major = version.split(".")[0] if isinstance(version, str) else ""
    # int() refuses a very long number, and its first digits are enough to compare it.
    return int(major.lstrip("0")[:9] or "0") if re.fullmatch("[0-9]+", major) else None


def _supported_extensions(m):
    """The supported extensions, less any `m` declares at a later major version or at none (extensions
    overview, "Reader behavior on version skew")."""
    out = set(SUPPORTED_EXTENSIONS)
    exts = m.get("extensions") if m else None
    for e in exts if isinstance(exts, list) else []:
        if isinstance(e, dict) and isinstance(e.get("id"), str) and isinstance(e.get("version"), str):
            major = _major(e["version"])
            if major is None or major > SUPPORTED_EXTENSIONS.get(e["id"], major):
                out.discard(e["id"])
    return out


# (extension, where the manifest names a data file of it)
_NAMED_DATA_FILES = (
    ("cdx.semantic", ("semantic", "bibliography", "path")),
    ("cdx.semantic", ("semantic", "glossary", "path")),
    ("cdx.academic", ("academic", "numbering", "path")),
    ("cdx.collaboration", ("collaboration", "comments")),
    ("cdx.collaboration", ("collaboration", "changes")),
    ("cdx.phantoms", ("phantoms", "clusters")),
    ("cdx.security", ("security", "signatures")),
    ("cdx.security", ("security", "encryption")),
    ("cdx.security", ("security", "accessControl", "path")),
)


def _data_file_versions(data, cd):
    """(extension, path, version) of each extension data file that has a version."""
    m = manifest_obj(data, cd) or {}
    files = set()
    for extension, members in _NAMED_DATA_FILES:
        path = m
        for member in members:
            path = path.get(member) if isinstance(path, dict) else None
        if isinstance(path, str):
            files.add((extension, path))
    content = m.get("content")
    content_path = content.get("path") if isinstance(content, dict) else None
    named = {path for path in (content_path, *_manifest_paths(m)) if isinstance(path, str)}
    for name in {e["name"] for e in cd} - named:
        # An index of phantom assets has a version of its own kind.
        if name.endswith(".json") and name.startswith(_OUT_OF_HASH_DIRS) and not name.startswith("phantoms/assets/"):
            files.add(("cdx." + name.split("/")[0], name))
    cdm = cd_map(cd)
    out = []
    for extension, path in sorted(files):
        text = part_text(data, cdm, path)
        if text is None or has_duplicate_key(text):
            continue
        try:
            value = _loads(text, parse_int=float)  # int() refuses a very long number
        except ValueError:
            continue
        if isinstance(value, dict) and isinstance(value.get("version"), str):
            out.append((extension, path, value["version"]))
    return out


def _version_unsupported(extension, version):
    return (_major(version) or 0) > SUPPORTED_EXTENSIONS.get(extension, 0)


def _set_aside(data, cd):
    """The data files whose own version is of a later major version than this reader reads
    (extensions overview, "Reader behavior on version skew")."""
    return {path for extension, path, version in _data_file_versions(data, cd) if _version_unsupported(extension, version)}


def extension_data_version_mismatch(data, cd):
    m = manifest_obj(data, cd) or {}
    supported = _supported_extensions(m)
    entries = [e for e in m.get("extensions") or [] if isinstance(e, dict)] if isinstance(m.get("extensions"), list) else []
    for extension, _path, version in _data_file_versions(data, cd):
        declared = [e["version"] for e in entries if e.get("id") == extension and isinstance(e.get("version"), str)]
        if extension in supported and (_version_unsupported(extension, version) or (declared and version not in declared)):
            return True
    return False


def _types_outside(supported):
    """The registered block and mark types a reader of these extensions does not know."""
    owner = lambda t: "cdx." + (t.split(":")[0] if ":" in t else "semantic")
    return frozenset(t for t in (*EXTENSION_BLOCK_RULES, *EXTENSION_MARK_RULES) if owner(t) not in supported)


def _unsupported_types(data, cd):
    """The registered block and mark types a reader does not know in this document."""
    return _types_outside(_supported_extensions(manifest_obj(data, cd)))


def _unsupported_extension(m, required):
    exts = m.get("extensions") if m else None
    if not isinstance(exts, list):
        return False
    supported = _supported_extensions(m)
    for e in exts:
        if isinstance(e, dict) and isinstance(e.get("id"), str) and e["id"] not in supported:
            # Fail-closed, matching the TS mapper: an entry is required unless
            # `required` is explicitly false (a missing/non-boolean value is required).
            is_required = e.get("required") is not False
            if is_required is required:
                return True
    return False


def required_extension_unsupported(data, cd):
    m = manifest_obj(data, cd)
    return m is not None and _unsupported_extension(m, required=True)


def optional_extension_unsupported(data, cd):
    m = manifest_obj(data, cd)
    return m is not None and _unsupported_extension(m, required=False)


# --- B1b-2 content block/mark classifier: independent re-derivation ----------
# A from-scratch reimplementation of content-classifier.ts, sharing no code with it.
# It walks the parsed content value and records which classifier defect classes are
# present; each confirmer below reports one class. Positive cases must record none.

def _content_value(data, cd):
    """The parsed content value referenced by the manifest, or None."""
    m = manifest_obj(data, cd)
    if m is None:
        return None
    c = m.get("content")
    path = c.get("path") if isinstance(c, dict) else None
    if not isinstance(path, str):
        return None
    text = part_text(data, cd_map(cd), path)
    if text is None:
        return None
    try:
        return _loads(text)  # duplicate keys / big numbers are other codes' concern
    except json.JSONDecodeError:
        return None


# --- the interior of a registered extension block or mark (Content Blocks section 5) ---
# Transcribed from each extension's field tables and schema, not derived, like the vocabulary
# above. An unrecognized field, a link's scheme and a string's date or email form are not
# judged (DD-029).

def _string(v):
    return isinstance(v, str)


def _boolean(v):
    return isinstance(v, bool)


def _number(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool) and (isinstance(v, int) or math.isfinite(v))


def _integer(least=None, most=None):
    """A JSON integer: `1.0` is one."""
    return lambda v: (_number(v) and (isinstance(v, int) or v.is_integer())
                      and (least is None or v >= least) and (most is None or v <= most))


ALLOWED_STRINGS = set()  # every string some rule below allows by name
FIELD_NAMES = set()  # every field some rule below reads


def _one_of(*allowed):
    ALLOWED_STRINGS.update(allowed)
    return lambda v: isinstance(v, str) and v in allowed


def _either(*rules):
    return lambda v: any(rule(v) for rule in rules)


def _null(v):
    return v is None


def _true(v):
    return v is True


def _list_of(rule, least=0):
    return lambda v: isinstance(v, list) and len(v) >= least and all(rule(x) for x in v)


def _record(required, fields, also=None):
    """An object holding every name in `required`, whose members named in `fields` obey them."""
    FIELD_NAMES.update(required.split(), fields)
    def check(v):
        return (isinstance(v, dict) and all(name in v for name in required.split())
                and all(rule(v[name]) for name, rule in fields.items() if name in v)
                and (also is None or also(v)))
    return check


def _exactly_one(*names):
    return lambda v: sum(name in v for name in names) == 1


# Unicode's Default_Ignorable_Code_Point property, which `unicodedata` does not have.
_INVISIBLE = ((0xAD, 0xAD), (0x34F, 0x34F), (0x61C, 0x61C), (0x115F, 0x1160), (0x17B4, 0x17B5), (0x180B, 0x180F),
              (0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x206F), (0x3164, 0x3164), (0xFE00, 0xFE0F), (0xFEFF, 0xFEFF),
              (0xFFA0, 0xFFA0), (0xFFF0, 0xFFF8), (0x1BCA0, 0x1BCA3), (0x1D173, 0x1D17A), (0xE0000, 0xE0FFF))


def _refused_in_id(c):
    """Anchors and References section 2.1."""
    return c in "/#%" or c.isspace() or unicodedata.category(c) == "Cc" or any(a <= ord(c) <= b for a, b in _INVISIBLE)


def _identifier(v):
    return isinstance(v, str) and v != "" and not any(map(_refused_in_id, v))


def _anchor_uri(v):
    """The id half of a Content Anchor URI; _uri_position has the other."""
    return isinstance(v, str) and v.startswith("#") and _identifier(v[1:].split("/")[0])


def _node(v):
    return isinstance(v, dict)


def _node_of(t):
    return lambda v: isinstance(v, dict) and v.get("type") == t


_BLOCKS = _list_of(_node)
_FOOTNOTE_SYMBOL = _one_of("asterisk", "dagger", "ddagger", "section", "parallel", "paragraph")
_SOLUTION = _record("children", {
    "visibility": _one_of("visible", "hidden", "spoiler", "instructor-only"),
    "revealAfter": _string, "children": _BLOCKS,
})
_ALGORITHM_PARAMETER = _record("name", {"name": _string, "description": _string})
_VALIDATION = _record("", {
    **dict.fromkeys(("required", "email", "url", "containsUppercase", "containsLowercase",
                     "containsDigit", "containsSpecial"), _boolean),
    "minLength": _integer(0), "maxLength": _integer(0), "min": _number, "max": _number,
    "pattern": _string, "matchesField": _string, "message": _string,
})
_FIELD = {
    "name": _string, "label": _string, "placeholder": _string, "required": _boolean,
    "disabled": _boolean, "validation": _VALIDATION, "fallback": _node,
    "conditionalValidation": _record("when then", {
        "when": _record("field", {"field": _string, "isEmpty": _true, "isNotEmpty": _true}),
        "then": _VALIDATION,
    }),
}
_OPTIONS = _list_of(_record("value label", {"value": _string, "label": _string, "disabled": _boolean}), 1)
_CROSS_REFERENCE = _record("target", {"target": _anchor_uri, "format": _string})
_PARTY = _either(_string, _record("", {"name": _string, "role": _string}))


def _reference_target(v):
    """Semantic Extension section 7.2: only `external: true` lets the target leave the document."""
    return v.get("external") is True or _anchor_uri(v.get("target"))


# Legal Extension section 3.2: the fields that make up each `form`.
_CITATION_FIELDS = {"reporter": ("volume", "reporter", "page"), "code": ("title", "code", "section"),
                    "other": ("text",)}
_CITATION_FORM = _one_of(*_CITATION_FIELDS)


def _citation_form(v):
    return _CITATION_FORM(v.get("form")) and all(name in v for name in _CITATION_FIELDS[v["form"]])


_TEXTS = _list_of(_node_of("text"))
_CAPTION = _either(_string, _TEXTS)
_PIXELS = _integer(1)

# Content Blocks sections 3.1 and 6.1: what every block may carry.
_COMMON = _record("", {"id": _string, "attributes": _record("", {
    "dir": _one_of("ltr", "rtl", "auto"), "lang": _string, "style": _string,
    "writingMode": _one_of("horizontal-tb", "vertical-rl", "vertical-lr", "sideways-rl", "sideways-lr"),
})})


def _childless(required, fields, also=None):
    """A block that takes no children."""
    return _record(required, {**fields, "children": lambda v: v == []}, also)


def _children(rule, least=0):
    return _record("children", {"children": _list_of(rule, least)})


# Content Blocks section 4. A measurement's `display` and a code block's `tokens` are not hashed,
# so neither is judged (section 7.1).
CORE_BLOCK_RULES = {
    "text": _childless("value", {"value": _string, "marks": lambda v: isinstance(v, list)}),
    "paragraph": _children(_node_of("text")),
    "heading": _record("level children", {"level": _integer(1, 6), "children": _TEXTS}),
    "list": _record("ordered children", {
        "ordered": _boolean, "start": _integer(0), "children": _list_of(_node_of("listItem")),
    }, lambda v: "start" not in v or v["ordered"] is True),
    "listItem": _record("children", {"checked": _either(_boolean, _null), "children": _BLOCKS}),
    "blockquote": _children(_node),
    "codeBlock": _record("children", {
        "language": _string, "highlighting": _one_of("none", "tokens"),
        "children": lambda v: _TEXTS(v) and len(v) == 1 and v[0].get("marks", []) == [],
    }),
    "horizontalRule": _childless("", {}),
    "image": _childless("src alt", {
        "src": _string, "alt": _string, "title": _string, "width": _PIXELS, "height": _PIXELS,
        "external": _boolean, "fallback": _string,
    }),
    "table": _children(_node_of("tableRow")),
    "tableRow": _record("children", {"header": _boolean, "children": _list_of(_node_of("tableCell"))}),
    "tableCell": _record("children", {
        "colspan": _integer(1), "rowspan": _integer(1), "align": _one_of("left", "center", "right"),
        "children": _BLOCKS,
    }),
    "math": _childless("display format value", {
        "display": _boolean, "format": _one_of("latex", "mathml"), "value": _string}),
    "break": _childless("", {}),
    "definitionList": _children(_node_of("definitionItem"), 1),
    "definitionItem": _children(_either(_node_of("definitionTerm"), _node_of("definitionDescription"))),
    "definitionTerm": _children(_node_of("text")),
    "definitionDescription": _children(_node),
    "measurement": _childless("value", {
        "value": _number, "uncertainty": _number, "exponent": _integer(), "unit": _string,
        "uncertaintyNotation": _one_of("parenthetical", "plusminus", "range", "percent"),
    }),
    "signature": _childless("signatureType", {
        "signatureType": _one_of("handwritten", "digital", "electronic", "stamp"),
        "image": _string, "timestamp": _string, "digitalSignatureRef": _string, "external": _boolean,
        "purpose": _one_of("certification", "approval", "witness", "acknowledgment", "authorship"),
        "signer": _record("", dict.fromkeys(("name", "title", "organization", "email", "id"), _string)),
    }),
    "svg": _childless("alt", {
        "src": _string, "content": _string, "alt": _string, "title": _string,
        "width": _PIXELS, "height": _PIXELS, "external": _boolean,
    }, _exactly_one("src", "content")),
    "barcode": _childless("format data alt", {
        "format": _one_of("qr", "datamatrix", "code128", "code39", "ean13", "ean8", "upca", "pdf417"),
        "data": _string, "alt": _string, "errorCorrection": _one_of("L", "M", "Q", "H"),
        "size": _PIXELS, "quietZone": _integer(0),
    }),
    "figure": _record("", {
        "numbering": _either(_one_of("auto", "none"), _integer(1)), "caption": _CAPTION,
        "children": _list_of(_either(*map(_node_of, ("image", "svg", "table", "math", "barcode", "figcaption")))),
        "subfigures": _list_of(_record("children", {
            "id": _string, "label": _string, "caption": _CAPTION, "children": _list_of(_node, 1)}), 1),
    }, _exactly_one("children", "subfigures")),
    "figcaption": _children(_node_of("text")),
    "admonition": _record("variant children", {
        "variant": _one_of("note", "tip", "info", "warning", "caution", "danger", "important", "example"),
        "title": _string, "children": _BLOCKS,
    }),
}

CORE_MARK_RULES = {
    "link": _record("href", {"href": _string, "title": _string}),
    "anchor": _record("id", {"id": _identifier}),
    "math": _record("format source", {"format": _one_of("latex", "mathml"), "source": _string}),
}

# (block types, or None for every block; path; defining extension; rule). Presentation Extension
# sections 7.1 and 7.2, and Semantic Extension section 3.2.
EXTENSION_FIELD_RULES = (
    ({"image", "figure"}, ("float",), "presentation", _record("", {
        "position": _one_of("top", "bottom", "inline", "page-top", "page-bottom"),
        "span": _one_of("column", "page", "spread"), "clearance": _string})),
    ({"figure"}, ("numberingConfig",), "presentation", _record("", {"style": _string, "chapter": _boolean})),
    (None, ("attributes", "semantic"), "semantic", _record("", {
        "@type": _either(_string, _list_of(_string)), "@id": _string,
        "@context": lambda v: v is None or isinstance(v, (str, dict, list))})),
)
FIELD_NAMES.update(path[-1] for _, path, _, _ in EXTENSION_FIELD_RULES)


def _fields_hold(block, rule, unsupported):
    """Whether a block obeys the rule of its type and the rules for the fields every block or
    another extension adds to it."""
    if not (rule(block) and _COMMON(block)):
        return False
    for types, path, extension, field_rule in EXTENSION_FIELD_RULES:
        if any(t.startswith(extension + ":") for t in unsupported) or (types and block["type"] not in types):
            continue
        owner = _member(block, *path[:-1])
        if isinstance(owner, dict) and path[-1] in owner and not field_rule(owner[path[-1]]):
            return False
    return True


EXTENSION_BLOCK_RULES = {
    "academic:abstract": _record("", {
        "children": _BLOCKS, "keywords": _list_of(_string),
        "sections": _list_of(_record("label children", {"label": _string, "children": _BLOCKS})),
    }, _exactly_one("children", "sections")),
    "academic:theorem": _record("variant children", {
        "variant": _string, "number": _string, "numbering": _one_of("auto", "none"), "title": _string,
        "uses": _list_of(_anchor_uri), "restate": _boolean, "children": _BLOCKS,
    }),
    "academic:proof": _record("children", {
        "of": _anchor_uri, "title": _string, "qed": _one_of("symbol", "text", "none"), "children": _BLOCKS,
        "method": _one_of("direct", "contradiction", "contrapositive", "induction", "strong-induction",
                          "structural-induction", "cases", "construction", "counting", "probabilistic"),
    }),
    "academic:exercise": _record("children", {
        "number": _string, "difficulty": _one_of("easy", "medium", "hard"), "children": _BLOCKS,
        "hints": _BLOCKS, "solution": _SOLUTION,
        "parts": _list_of(_record("label children", {
            "label": _string, "children": _BLOCKS, "hints": _BLOCKS, "solution": _SOLUTION})),
    }),
    "academic:exercise-set": _record("exercises", {
        "title": _string, "preamble": _BLOCKS, "exercises": _list_of(_node_of("academic:exercise")),
    }),
    "academic:equation-group": _record("lines", {
        "environment": _one_of("align", "gather", "alignat", "split"),
        "lines": _list_of(_record("value", {
            "value": _string, "number": _either(_string, _null), "tag": _string, "id": _string,
        }, lambda v: not ("number" in v and "tag" in v))),
    }),
    "academic:algorithm": _record("lines", {
        "number": _string, "title": _string, "caption": _string, "lineNumbering": _boolean,
        "startLine": _integer(1), "inputs": _list_of(_ALGORITHM_PARAMETER),
        "outputs": _list_of(_ALGORITHM_PARAMETER),
        "lines": _list_of(_record("content", {
            "content": _string, "indent": _integer(0), "label": _string, "comment": _string})),
    }),
    "semantic:footnote": _record("", {
        "number": _integer(1), "symbol": _FOOTNOTE_SYMBOL, "children": _BLOCKS, "content": _string,
    }, lambda v: _exactly_one("number", "symbol")(v) and _exactly_one("children", "content")(v)),
    "semantic:bibliography": _record("", {
        "style": _string, "title": _string, "filter": _either(_string, _null),
        "entries": _list_of(_record("id type", {
            **dict.fromkeys(("id", "type", "title", "container-title", "DOI", "URL", "ISBN", "ISSN",
                             "publisher", "publisher-place", "renderedText"), _string),
            **dict.fromkeys(("page", "volume", "issue"), _either(_string, _number)),
            "author": _list_of(_record("", {"family": _string, "given": _string, "literal": _string})),
            "issued": _record("", {
                "year": _integer(), "month": _integer(), "day": _integer(),
                "date-parts": _list_of(_list_of(_either(_string, _number)))}),
        })),
    }),
    "semantic:term": _record("term definition", {
        "term": _string, "definition": _string, "see": _list_of(_string)}),
    "semantic:ref": _record("target", {
        "target": _string, "format": _string, "external": _boolean,
        "children": _list_of(_node_of("text")),
    }, _reference_target),
    "semantic:glossary": _record("", {"title": _string, "sort": _string}),
    "semantic:measurement": _record("value unit", {
        "value": _number, "unit": _string,
        "schema": _record("", {"@type": _one_of("QuantitativeValue"), "value": _number,
                               "unitCode": _string, "unitText": _string}),
    }),
    "legal:caption": _record("court", {
        "court": _string, "caseNumber": _string, "docket": _string, "judge": _string,
        "parties": _record("", dict.fromkeys(("plaintiff", "defendant", "appellant", "appellee",
                                              "petitioner", "respondent"), _PARTY)),
    }),
    "legal:signatureBlock": _record("role signer", {
        "role": _one_of("counsel", "attorney", "party", "witness", "notary"), "date": _string,
        "signer": _record("", dict.fromkeys(("name", "title", "barNumber", "firm", "address", "telephone",
                                             "fax", "email"), _string)),
    }),
    "legal:tableOfAuthorities": _record("", {
        "title": _string, "pageReferences": _boolean, "passimThreshold": _integer(1),
        "categories": _list_of(_record("name key", {"name": _string, "key": _string, "format": _string})),
    }),
    "forms:form": _record("children", {
        "action": _string, "method": _one_of("GET", "POST"), "encoding": _string, "children": _BLOCKS}),
    "forms:textInput": _record("name", {
        **_FIELD, "inputType": _one_of("text", "email", "password", "tel", "number"),
        "maxLength": _integer(1), "autocomplete": _string}),
    "forms:textArea": _record("name", {**_FIELD, "rows": _integer(1), "maxLength": _integer(1)}),
    "forms:checkbox": _record("name", {**_FIELD, "defaultChecked": _boolean}),
    "forms:radioGroup": _record("name options", {**_FIELD, "options": _OPTIONS, "defaultValue": _string}),
    "forms:dropdown": _record("name options", {
        **_FIELD, "options": _OPTIONS, "defaultValue": _either(_string, _list_of(_string)),
        "searchable": _boolean, "multiple": _boolean}),
    "forms:datePicker": _record("name", {
        **_FIELD, "format": _string, "minDate": _string, "maxDate": _string, "includeTime": _boolean}),
    "forms:signature": _record("name", {**_FIELD, "width": _integer(100), "height": _integer(50)}),
    "forms:submit": _record("", {"label": _string}),
    "presentation:reference": _record("target", {"target": _string, "format": _string}),
}
EXTENSION_MARK_RULES = {
    "citation": _record("refs", {
        "refs": _list_of(_string, 1), "suppressAuthor": _boolean,
        **dict.fromkeys(("locator", "locatorType", "pages", "prefix", "suffix"), _string)}),
    "footnote": _record("", {
        "number": _integer(1), "symbol": _FOOTNOTE_SYMBOL, "id": _string,
    }, _exactly_one("number", "symbol")),
    "entity": _record("uri", {"uri": _string, "entityType": _string, "source": _string}),
    "glossary": _record("ref", {"ref": _string}),
    "academic:theorem-ref": _CROSS_REFERENCE,
    "academic:equation-ref": _CROSS_REFERENCE,
    "academic:algorithm-ref": _record("target", {
        "target": _anchor_uri, "line": _string, "format": _string}),
    "presentation:index": _record("term", {"term": _string, "subterm": _string}),
    "presentation:footnote": _record("content", {"id": _string, "content": _BLOCKS}),
    "legal:cite": _record("category form", dict.fromkeys((
        "category", "form", "parties", "volume", "reporter", "page", "court", "year", "title", "code",
        "section", "suffix", "text", "pinpoint", "shortForm", "format"), _string), _citation_form),
}


def _member(node, *path):
    """The value at `path`, or None where any step is missing."""
    for key in path:
        node = node.get(key) if isinstance(node, dict) else None
    return node


def _items(value):
    return value if isinstance(value, list) else []


def _extension_block_lists(node):
    """Every list of blocks an extension block or mark nests."""
    t = node.get("type")
    if t in ("academic:theorem", "academic:proof", "semantic:footnote", "semantic:ref", "forms:form"):
        lists = [node.get("children")]
    elif t == "academic:abstract":
        lists = [node.get("children"), *(_member(s, "children") for s in _items(node.get("sections")))]
    elif t == "academic:exercise":
        lists = [_member(owner, *path) for owner in (node, *_items(node.get("parts")))
                 for path in (("children",), ("hints",), ("solution", "children"))]
    elif t == "academic:exercise-set":
        lists = [node.get("preamble"), node.get("exercises")]
    elif t == "presentation:footnote":
        lists = [node.get("content")]
    elif t in EXTENSION_BLOCK_RULES and t.startswith("forms:") and t != "forms:submit":
        lists = [[node["fallback"]]] if isinstance(node.get("fallback"), dict) else []
    else:
        lists = []
    return [blocks for blocks in lists if isinstance(blocks, list)]


def _block_malformed(block, parent_type):
    """checkBlock re-derived: upward containment + figure/definitionItem cardinality."""
    t = block.get("type")
    if t in REQUIRED_PARENT and parent_type != ROOT_EXCERPT and parent_type != REQUIRED_PARENT[t]:
        return True
    if t == "figure" and isinstance(block.get("children"), list):
        content = caption = 0
        for c in block["children"]:
            if isinstance(c, dict) and c.get("type") == "figcaption":
                caption += 1
            else:
                content += 1
        if content != 1 or caption > 1:
            return True
    if t == "definitionItem" and isinstance(block.get("children"), list):
        terms = descs = 0
        for c in block["children"]:
            if not isinstance(c, dict):
                continue
            if c.get("type") == "definitionTerm":
                terms += 1
            elif c.get("type") == "definitionDescription":
                descs += 1
        if terms < 1 or descs < 1:
            return True
    return False


def _mark_malformed(t, mark):
    if t in STRING_MARKS:
        return True  # valid only as a bare string
    return t in CORE_MARK_RULES and not CORE_MARK_RULES[t](mark)


def _classify_mark(m, out, depth, unsupported):
    t = m.get("type") if isinstance(m, dict) else m
    if isinstance(t, str) and t in unsupported and ":" not in t:
        return  # ignored, never refused (Content Blocks section 5.1)
    if isinstance(m, str):
        if m in STRING_MARKS:
            return
        if m in KNOWN_MARKS and m not in unsupported:
            out.add("mark_malformed")
        elif NS_RE.fullmatch(m):
            out.add("mark_ns")
        else:
            out.add("mark_bare")
        return
    if isinstance(m, dict):
        if not isinstance(t, str):
            out.add("mark_bare")
        elif t in KNOWN_MARKS and t not in unsupported:
            if _mark_malformed(t, m):
                out.add("mark_malformed")
            if t in EXTENSION_MARK_RULES:
                if not EXTENSION_MARK_RULES[t](m):
                    out.add("ext_mark_malformed")
                for blocks in _extension_block_lists(m):
                    _walk(blocks, t, out, depth, unsupported)
        elif NS_RE.fullmatch(t):
            out.add("mark_ns")
        else:
            out.add("mark_bare")
        return
    out.add("mark_bare")  # neither string nor object


def _bad_container(node):
    # Mirror of content-classifier.ts hasMalformedContainer: a node-bearing field of
    # the wrong shape (children/subfigures/marks not a list; caption neither list nor
    # str). Applied to a block and to each subfigure object.
    return (
        ("children" in node and not isinstance(node["children"], list))
        or ("subfigures" in node and not isinstance(node["subfigures"], list))
        or ("marks" in node and not isinstance(node["marks"], list))
        or ("caption" in node and not isinstance(node["caption"], list) and not isinstance(node["caption"], str))
    )


def _walk(elements, parent_type, out, depth, unsupported):
    # Mirror of content-classifier.ts `walk`. Unknown blocks are opaque (namespaced=IGNORE
    # render-a-fallback, bare=REJECT); a registered extension block is judged by its own
    # rules and descended only where it nests blocks. Classify marks on the blocks that
    # carry them, and bound the recursion depth.
    if depth > MAX_CONTENT_DEPTH:
        return
    for el in elements:
        if not isinstance(el, dict):
            out.add("block_bare")  # non-object in a block position: fail closed
            continue
        t = el.get("type")
        if isinstance(t, str) and t in BLOCK_TYPES and t not in unsupported:
            if NS_RE.fullmatch(t):
                if not _fields_hold(el, EXTENSION_BLOCK_RULES[t], unsupported):
                    out.add("ext_block_malformed")
                for blocks in _extension_block_lists(el):
                    _walk(blocks, t, out, depth + 1, unsupported)
                continue
            bad_container = _bad_container(el) or (
                isinstance(el.get("subfigures"), list)
                and any((not isinstance(sf, dict)) or _bad_container(sf) for sf in el["subfigures"])
            )
            if _block_malformed(el, parent_type) or bad_container or not _fields_hold(el, CORE_BLOCK_RULES[t], unsupported):
                out.add("block_malformed")
            if isinstance(el.get("marks"), list):
                for m in el["marks"]:
                    _classify_mark(m, out, depth + 1, unsupported)
            if isinstance(el.get("children"), list):
                _walk(el["children"], t, out, depth + 1, unsupported)
            if isinstance(el.get("caption"), list):
                _walk(el["caption"], t, out, depth + 1, unsupported)
            subs = el.get("subfigures")
            if isinstance(subs, list):
                for sf in subs:
                    if not isinstance(sf, dict):
                        continue
                    if isinstance(sf.get("children"), list):
                        _walk(sf["children"], t, out, depth + 1, unsupported)
                    if isinstance(sf.get("caption"), list):
                        _walk(sf["caption"], t, out, depth + 1, unsupported)
            continue
        if isinstance(t, str) and NS_RE.fullmatch(t):
            out.add("block_ns")  # opaque: not descended
            continue
        out.add("block_bare")  # opaque: document is refused


CLASSIFIER_CODES = {
    "block_bare": "CDX-E-BLOCK-TYPE-UNKNOWN-BARE",
    "block_ns": "CDX-E-BLOCK-TYPE-UNKNOWN-NAMESPACED",
    "block_malformed": "CDX-E-BLOCK-MALFORMED",
    "ext_block_malformed": "CDX-E-EXTENSION-BLOCK-MALFORMED",
    "ext_mark_malformed": "CDX-E-EXTENSION-MARK-MALFORMED",
    "mark_bare": "CDX-E-MARK-TYPE-UNKNOWN-BARE",
    "mark_ns": "CDX-E-MARK-TYPE-UNKNOWN-NAMESPACED",
    "mark_malformed": "CDX-E-MARK-MALFORMED",
}


def classify_blocks(lines, unsupported):
    """For each line, a JSON array of blocks, the sorted codes of the classes in it."""
    for line in lines:
        out = set()
        _walk(json.loads(line), ROOT_DOCUMENT, out, 1, unsupported)
        yield json.dumps(sorted(CLASSIFIER_CODES[c] for c in out))


def classify_content(data, cd):
    """The set of classifier defect classes present in the content tree."""
    out = set()
    val = _content_value(data, cd)
    if isinstance(val, dict) and isinstance(val.get("blocks"), list):
        _walk(val["blocks"], ROOT_DOCUMENT, out, 1, _unsupported_types(data, cd))
    return out


def _text_violation(s):
    """The section 4.3.2 item-2 violation class of one string: "ill-formed" (an unpaired
    surrogate) or "non-nfc", else None. Independently re-derived; shares no code with
    canonicalize.ts storedTextViolation.

    Well-formedness is tested first, and by a genuinely different mechanism than the
    reference: CPython detects a lone surrogate by refusing to UTF-8 encode it, where the
    reference scans code units. NFC is the one predicate the two implementations cannot
    derive independently — both ask their runtime's Unicode tables — so the independence
    here is that CPython's and V8's tables AGREE, not that the logic differs. A Unicode
    version skew between them would surface as a fixture disagreement.
    """
    try:
        s.encode("utf-8")
    except UnicodeEncodeError:
        return "ill-formed"
    if unicodedata.normalize("NFC", s) != s:
        return "non-nfc"
    return None


# Position relative to a TEXT node's `marks`: "array" is the marks array, "mark" one of its
# elements, "inert" anything beneath a mark that canonicalization carries as authored. None is
# everywhere else, INCLUDING inside a mark's block-content arrays, which section 4.3.1 item 4
# makes ordinary block content.
def _element_at(at):
    if at is None:
        return None
    return "mark" if at == "array" else "inert"


def _member_at(node, key, at):
    if at is None:
        return "array" if key == "marks" and node.get("type") == "text" else None
    if at == "mark" and key in BLOCK_CONTENT_KEYS and isinstance(node[key], list):
        return None
    return "inert"


def _walk_text_violations(value, out, in_derived=False, at=None, key=None, blocked=False):
    """Record every section 4.3.2 item-2 violation class present in the HASHED material.

    Scans object KEYS as well as string values, and each maximal run of two or more
    adjacent text nodes as a CONCATENATION — a combining sequence split across a
    text-node boundary leaves each node's own value in NFC while the run is not.

    Scope is what canonicalization HASHES: section 5.4.2's rows and both codes bind a
    "hashed object key or string value", and a field canon deletes (crdt, a measurement
    display, a codeBlock tokens) is not hashed. _is_deleted says where canon does that; a
    field of one of those names anywhere else survives canonicalization and IS reported.
    """
    if isinstance(value, str):
        if in_derived:
            return
        v = _text_violation(value)
        if v:
            out.add(v)
    elif isinstance(value, list):
        # The run rule applies only where the array holds block content; every string is still
        # checked individually. Same key test as the merge.
        in_content = at is None and (not blocked) and key in BLOCK_CONTENT_KEYS
        run, run_nodes = "", 0
        for el in value:
            if in_content and isinstance(el, dict) and el.get("type") == "text" and isinstance(el.get("value"), str):
                run += el["value"]
                run_nodes += 1
            else:
                if not in_derived and run_nodes >= 2 and unicodedata.normalize("NFC", run) != run:
                    out.add("non-nfc")
                run, run_nodes = "", 0
            _walk_text_violations(el, out, in_derived, _element_at(at), key, blocked)
        if not in_derived and run_nodes >= 2 and unicodedata.normalize("NFC", run) != run:
            out.add("non-nfc")
    elif isinstance(value, dict):
        for k, v in value.items():
            if not in_derived:
                kv = _text_violation(k)
                if kv:
                    out.add(kv)
            _walk_text_violations(
                v,
                out,
                in_derived or _is_stripped(value, k, at, blocked),
                _member_at(value, k, at),
                k,
                blocked or k == CONTENT_BARRIER_KEY,
            )


def stored_text_violations(data, cd):
    """The set of section 4.3.2 item-2 violation classes in the document's HASHED basis:
    the whole content part, plus the five PROJECTED Dublin Core terms only.

    Scoping the metadata half to the projected terms is deliberate — section 4.3.1 keeps
    only title/description/creator/subject/language, so a non-NFC `terms.rights` never
    enters the document id and must not reject the document.
    """
    out = set()
    val = _content_value(data, cd)
    if val is not None:
        _walk_text_violations(val, out)
    m = manifest_obj(data, cd)
    meta = m.get("metadata") if isinstance(m, dict) else None
    dc_path = meta.get("dublinCore") if isinstance(meta, dict) else None
    if isinstance(dc_path, str):
        text = part_text(data, cd_map(cd), dc_path)
        if text is not None:
            try:
                dc = _loads(text)
            except json.JSONDecodeError:
                dc = None
            terms = dc.get("terms") if isinstance(dc, dict) else None
            if isinstance(terms, dict):
                for t in ("title", "description", "creator", "subject", "language"):
                    if t in terms:
                        _walk_text_violations(terms[t], out)
    return out


def content_root_malformed(data, cd):
    """The content part parses but violates its root envelope (Content Blocks 2.2, 7.1):
    not an object, or `version`/`blocks` absent or of the wrong JSON type.

    Independently re-derived, sharing no code with content-classifier.ts checkContentRoot.
    Note the guard in classify_content above is the reason this defect class matters: that
    walk (and the reference implementation's, independently) descends only when `blocks` IS
    a list, so a non-list `blocks` withdraws every content-level defect class at once.

    The root is OPEN — an unrecognized extra member is NOT this defect — and the `version`
    VALUE is not checked, only its type; a value-invalid version has no section 5.4.2 row.
    Returns False when the part is absent or will not parse: those are other codes.

    Parseability is re-derived here rather than read off _content_value, which returns None
    for "absent", "unparseable" AND a content part of literal `null` — three states the
    shared helper's callers do not need to tell apart but this one does, since a `null`
    root IS this defect (the reference reports it; a None-means-absent reading would not).
    """
    m = manifest_obj(data, cd)
    if m is None:
        return False
    c = m.get("content")
    path = c.get("path") if isinstance(c, dict) else None
    if not isinstance(path, str):
        return False
    text = part_text(data, cd_map(cd), path)
    if text is None:
        return False  # absent: CDX-E-CONTENT-PART-MISSING
    try:
        val = _loads(text)
    except json.JSONDecodeError:
        return False  # CDX-E-CONTENT-PART-UNPARSEABLE
    if not isinstance(val, dict):
        return True
    if not isinstance(val.get("version"), str):
        return True
    if not isinstance(val.get("blocks"), list):
        return True
    return False


# --- B1b-3a "declared vs computed": file-hash + document-id recompute ----------
# Independent (shared-nothing) confirmers for the §5.4.2 "File `hash` or document-ID
# mismatch" row. The file-hash check re-hashes the stored content bytes with `hashlib`
# (vs the reader's Node crypto). The document-id check re-derives the canonical id from
# scratch, reusing canonicalize_oracle.py's JCS+digest approach — NOT importing the TS.

def _hash_of(algorithm, raw):
    """`algorithm:hexdigest` over raw bytes, or None if the algorithm is un-computable here."""
    fn = HASHLIB.get(algorithm)
    return None if fn is None else f"{algorithm}:{fn(raw).hexdigest()}"


def file_hash_mismatch(data, cd):
    """The declared file-level content.hash differs from sha256(stored content bytes).
    Present iff both are readable, the hash is well-formed and computable, and they differ."""
    m = manifest_obj(data, cd)
    if m is None:
        return False
    c = m.get("content")
    if not (isinstance(c, dict) and isinstance(c.get("path"), str) and isinstance(c.get("hash"), str)):
        return False  # a shape defect is CDX-E-MANIFEST-REFERENCE-MALFORMED
    declared = c["hash"]
    if not is_valid_content_hash(declared):
        return False  # a malformed hash is CDX-E-MANIFEST-HASH-MALFORMED
    e = cd_map(cd).get(c["path"])
    if e is None:
        return False  # a missing content part is CDX-E-CONTENT-PART-MISSING
    raw = store_bytes(data, e)
    if raw is None:
        return False  # non-Store / unreadable (the document fixtures are all Store)
    real = _hash_of(declared.split(":", 1)[0], raw)
    return real is not None and real != declared  # blake3 → un-confirmable


def _dublin_core_value(data, cd):
    """The parsed Dublin Core object the document id projects over. Mirrors the reader's
    dc-resolution gate: UNREFERENCED (no metadata.dublinCore) → `{}` (the id was computed
    over empty metadata); REFERENCED-AND-CLEAN → the parsed value. A REFERENCED-BUT-
    UNLOADABLE part (absent, duplicate-key, or unparseable) is INDETERMINATE, not `{}` —
    the reader skips the recompute for it (the missing/unparseable-DC defect is a B1b-3b
    row), so the oracle raises OracleUnsupported rather than recompute over a wrong basis."""
    m = manifest_obj(data, cd)
    if m is None:
        return {}
    meta = m.get("metadata")
    # A MISTYPED reference is not the empty-metadata basis: the reader treats the
    # declaration as unusable and suspends the recompute (dcResolvable = false), so
    # projecting {} here would model a different document. _dc_state draws the same
    # line; the two resolutions in this file must not disagree on it.
    if ("metadata" in m and not isinstance(meta, dict)) or (
        isinstance(meta, dict) and "dublinCore" in meta and not isinstance(meta["dublinCore"], str)
    ):
        raise OracleUnsupported("Dublin Core reference is mistyped; the id basis is indeterminate")
    ref = meta.get("dublinCore") if isinstance(meta, dict) else None
    if not isinstance(ref, str):
        return {}  # unreferenced → empty-metadata basis
    text = part_text(data, cd_map(cd), ref)
    if text is None:
        raise OracleUnsupported("Dublin Core part referenced but absent")
    if has_duplicate_key(text):
        raise OracleUnsupported("Dublin Core part has a duplicate key")  # reader's parseStrictJson rejects it
    try:
        return _loads(text)  # a non-object value is rejected downstream by _project_metadata
    except json.JSONDecodeError:
        raise OracleUnsupported("Dublin Core part referenced but unparseable")


def _require_inert_string(s):
    """Reject a string the reference canonicalizer would refuse (validateStoredByteInvariants,
    §4.3.2): not well-formed Unicode (a lone surrogate), or not in NFC. The reference throws
    on these — so the id is indeterminate and the oracle must not compute a (wrong) one, and
    must not crash on the later UTF-8 encode. Distinguishing absent (`t not in terms`) from a
    present JSON `null` matches the reference too (projectMetadata throws on a null term)."""
    try:
        s.encode("utf-8")
    except UnicodeEncodeError:
        raise OracleUnsupported("metadata string is not well-formed Unicode")
    if unicodedata.normalize("NFC", s) != s:
        raise OracleUnsupported("metadata string is not in NFC")


def _project_metadata(dc):
    """Re-encode canonicalize.ts projectMetadata (§4.3.1): title/description as strings,
    creator/subject/language as string arrays (scalars coerced), empty values omitted. A
    malformed term (present but non-string / non-array, incl. a present `null`) or a string
    the reference rejects (non-NFC / ill-formed) raises OracleUnsupported, never silently
    drops — the reference throws on exactly these, so the id would be indeterminate."""
    out = {}
    if not isinstance(dc, dict):
        raise OracleUnsupported("Dublin Core is not an object")
    if "terms" not in dc:
        return out  # absent terms → no projected metadata
    terms = dc["terms"]  # a present `null` is not a dict → raises below, matching the reference
    if not isinstance(terms, dict):
        raise OracleUnsupported("Dublin Core `terms` is not an object")
    for t in ("title", "description"):
        if t not in terms:
            continue  # absent → omit (a present `null` falls through and raises below)
        v = terms[t]
        if not isinstance(v, str):
            raise OracleUnsupported(f"term {t} is not a string")
        _require_inert_string(v)
        if v != "":
            out[t] = v
    for t in ("creator", "subject", "language"):
        if t not in terms:
            continue
        v = terms[t]
        if isinstance(v, str):
            _require_inert_string(v)
            if v != "":
                out[t] = [v]
        elif isinstance(v, list):
            if not all(isinstance(e, str) for e in v):
                raise OracleUnsupported(f"term {t} array is not all strings")
            for e in v:
                _require_inert_string(e)
            ne = [e for e in v if e != ""]
            if ne:
                out[t] = ne
        else:
            raise OracleUnsupported(f"term {t} is neither a string nor an array")
    return out


def _canonical_content(content, assets={}):
    """The canonical content (Document Hashing section 4.3.1), of content on which items 1 to 4 have
    no effect, except for the `src` of an image that is a path in `assets`. Raises OracleUnsupported for any other content."""
    names, renamed = {}, {}

    def define(node, in_marks, in_array, parent_key, blocked):
        i = _defined_id(node, in_marks, in_array, parent_key, blocked)
        if i is None or (not in_marks and node.get("type") in ("semantic:term", "semantic:footnote")):
            return
        if i in names:
            raise OracleUnsupported("content defines an id twice")
        names[i] = renamed[id(node)] = f"b{len(names)}"

    _walk_content(content, define)

    def reference(value):
        target = _anchor_target(value)
        return f"#{names[target]}{value[1 + len(target):]}" if target in names else value

    def rewrite(value, key=None, in_marks=False):
        if isinstance(value, str):
            _require_inert_string(value)
        elif isinstance(value, float) or (isinstance(value, int) and abs(value) > 2 ** 53 - 1):
            raise OracleUnsupported("content carries a number that is not a safe integer")
        elif isinstance(value, list):
            texts = [isinstance(x, dict) and x.get("type") == "text" for x in value]
            if any(a and b for a, b in zip(texts, texts[1:])):
                raise OracleUnsupported("content has adjacent text nodes")
            if key == "marks" and len(value) != 1:
                raise OracleUnsupported("content has a `marks` array of other than one mark")
            return [rewrite(x, None, in_marks or key == "marks") for x in value]
        elif isinstance(value, dict):
            return {k: member(value, k, v, in_marks) for k, v in value.items()}
        return value

    def member(node, key, value, in_marks):
        _require_inert_string(key)
        if key == "src" and node.get("type") == "image" and "external" not in node and isinstance(value, str) and value in assets:
            return assets[value]
        if key in ("attributes", "crdt", "display", "image", "src", "tokens"):
            raise OracleUnsupported(f"content carries a `{key}`, which a transform can treat differently")
        kind = node.get("type")
        if key == "id" and id(node) in renamed:
            return renamed[id(node)]
        if key == "href" and _is_packaged_asset_ref(value):
            raise OracleUnsupported("content links to an asset")
        references = _MARK_REFS if in_marks else _BLOCK_REFS
        field, detail = references.get(kind, (None, None)) if isinstance(kind, str) else (None, None)
        if key == field and detail is not True:
            value = reference(value)
        elif key == field and isinstance(value, list):
            value = [reference(x) for x in value]
        return rewrite(value, key)

    return rewrite(content)


def _jcs(obj):
    """RFC 8785 JCS for content whose keys are ASCII and whose numbers are integers — as canonicalize_oracle.py."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _recompute_id(content, dc, algorithm, assets={}):
    """The INDEPENDENT canonical document id: build the {content, metadata} envelope (§4.2),
    JCS it, and digest. Raises OracleUnsupported if _canonical_content does not model the
    content or the algorithm is un-computable here."""
    content = _canonical_content(content, assets)
    if algorithm not in HEX_LEN:
        raise OracleUnsupported(f"un-computable id algorithm {algorithm!r}")
    envelope = {"content": content, "metadata": _project_metadata(dc)}
    canonical = signature_oracle.jcs(envelope).encode("utf-8")
    return f"blake3:{_blake3(canonical)}" if algorithm == "blake3" else _hash_of(algorithm, canonical)


def _has_no_document_id(data, cd):
    """Whether Document Hashing section 4.3.1 gives the content no ID because of a defect in it."""
    return bool(document_id_uncomputable(data, cd) or _asset_reference_findings(data, cd)
                or "collision" in _content_reference_findings(data, cd))


def document_id_mismatch(data, cd):
    """The declared manifest.id differs from the recomputed canonical document id, or is
    still pending after draft. May raise OracleUnsupported for
    content the oracle does not model (a loud signal, surfaced by check())."""
    m = manifest_obj(data, cd)
    if m is None:
        return False
    declared = m.get("id")
    if declared == "pending":
        return m.get("state") in ("review", "frozen", "published")
    if not (isinstance(declared, str) and is_valid_content_hash(declared)):
        return False  # a malformed id is not this row
    content = _content_value(data, cd)
    if content is None or _has_no_document_id(data, cd):
        return False
    recomputed = _recompute_id(content, _dublin_core_value(data, cd), declared.split(":", 1)[0], _counted_assets(data, cd))
    return recomputed != declared


_CANONICAL_NAME = re.compile(r"b[0-9]+")


def document_id_uncomputable(data, cd):
    """The `marks` of a text node is not an array (section 4.3.1 item 3), or an identifier or
    reference in the content spells a canonical name where item 5 forbids it: a text node's id,
    a type-preserved id, or a Content Anchor URI naming no relabeled id."""
    content = _content_value(data, cd)
    if content is None:
        return False
    amap = _complete_asset_map(data, cd)

    def reserved(i):
        return isinstance(i, str) and _CANONICAL_NAME.fullmatch(i) is not None

    def without_attributes(v):
        if isinstance(v, list):
            return [without_attributes(x) for x in v]
        if isinstance(v, dict):
            return {k: without_attributes(x) for k, x in v.items() if k != CONTENT_BARRIER_KEY}
        return v

    relabeled, hits = set(), []

    def define(node, in_marks, in_array, parent_key, blocked):
        i = _defined_id(node, in_marks, in_array, parent_key, blocked)
        if i is None:
            return
        if not in_marks and node.get("type") in ("semantic:term", "semantic:footnote"):
            if reserved(i):
                hits.append(i)
        else:
            relabeled.add(i)

    labels = without_attributes(content)
    _walk_content(labels, define, asset_map=amap)

    def refer(node, in_marks, in_array, parent_key, blocked):
        t = node.get("type")
        if not isinstance(t, str):
            return
        if in_marks:
            fields = [node.get(_MARK_REFS[t][0])] if t in _MARK_REFS else []
        elif t in _BLOCK_REFS:
            value = node.get(_BLOCK_REFS[t][0])
            if _BLOCK_REFS[t][1]:
                fields = value if isinstance(value, list) else []
            else:
                fields = [value]
        else:
            fields = []
        hits.extend(f for f in fields if reserved(_anchor_target(f)) and _anchor_target(f) not in relabeled)

    _walk_content(content, refer, asset_map=amap)

    def text_nodes(value, key, at):
        if isinstance(value, list):
            for x in value:
                if (at is None and key in BLOCK_CONTENT_KEYS and isinstance(x, dict)
                        and x.get("type") == "text" and reserved(x.get("id"))):
                    hits.append(x["id"])
                text_nodes(x, key, _element_at(at))
        elif isinstance(value, dict):
            for k, x in value.items():
                if at is None and _has_no_marks_array(value, k):
                    hits.append(k)
                if not _is_deleted(value, k, at, False):
                    text_nodes(x, k, _member_at(value, k, at))

    text_nodes(labels, None, None)
    return bool(hits)


# --- B1b-3b-1: required metadata, path-only parts, reference resolution --------
# Independent (shared-nothing) confirmers. The identifier namespace and the reference
# fields are RE-ENCODED from the specification here, never imported from the TypeScript:
# Document Hashing §4.3.1 item 5 for the namespace, and the same section's reference
# rewriting for which fields hold a Content Anchor URI.


def _dublin_core_defect(dc):
    """'malformed' | 'missing-term' | None. 'malformed' is everything the metadata
    projection REJECTS (§4.3.1) — a non-object `terms`, a wrong-typed string term, or an
    array term that is neither a string nor an array of strings. Kept distinct because the
    projection THROWS on those, which would otherwise silently disable the document-ID
    recompute; 'missing-term' is the narrower §3.3.1/§3.3.2 requirement and still projects."""
    terms = dc.get("terms")
    if terms is None and "terms" not in dc:
        return "missing-term"  # projects as {}, but title/creator are absent
    if not isinstance(terms, dict):
        return "malformed"
    for t in ("title", "description"):
        if t in terms and not isinstance(terms[t], str):
            return "malformed"
    for t in ("creator", "subject", "language"):
        if t not in terms or isinstance(terms[t], str):
            continue
        if not isinstance(terms[t], list) or not all(isinstance(e, str) for e in terms[t]):
            return "malformed"
    title = terms.get("title")
    if not isinstance(title, str) or title == "":
        return "missing-term"
    creator = terms.get("creator")
    if isinstance(creator, str):
        return "missing-term" if creator == "" else None
    if isinstance(creator, list) and any(isinstance(c, str) and c != "" for c in creator):
        return None
    return "missing-term"


def _dc_state(data, cd):
    """(state, parsed) for the Dublin Core part: one of 'no-manifest', 'unreferenced',
    'mistyped', 'absent', 'unparseable', 'duplicate-key', 'ok'. Mirrors the arms the reader distinguishes without
    reusing its own resolution. 'unreferenced' and 'mistyped' are MANIFEST defects
    (a required field absent or wrong-typed, both REJECT); only 'absent',
    'unparseable' and a missing term are the PART-level metadata row."""
    m = manifest_obj(data, cd)
    if m is None:
        # No usable manifest at all — the manifest-absent/unparseable rows, not a FIELD
        # defect. Kept distinct so manifest_field_missing cannot rubber-stamp a fixture
        # whose recipe simply dropped or corrupted manifest.json.
        return ("no-manifest", None)
    meta = m.get("metadata")
    if "metadata" in m and not isinstance(meta, dict):
        return ("mistyped", None)  # a mistyped required field is the manifest REJECT
    # `in` rather than a None test: JSON null is a PRESENT but wrong-typed value
    # (manifest.schema.json types dublinCore as a relativePath string), so it is mistyped,
    # not unreferenced. _metadata_reference_malformed below already models it this way.
    if isinstance(meta, dict) and "dublinCore" in meta and not isinstance(meta["dublinCore"], str):
        return ("mistyped", None)
    ref = meta.get("dublinCore") if isinstance(meta, dict) else None
    if not isinstance(ref, str):
        return ("unreferenced", None)
    text = part_text(data, cd_map(cd), ref)
    if text is None:
        return ("absent", None)
    if has_duplicate_key(text):
        return ("duplicate-key", None)  # the state-invariant REJECT, not this row
    try:
        value = _loads(text)
    except json.JSONDecodeError:
        return ("unparseable", None)
    return ("ok", value) if isinstance(value, dict) else ("unparseable", None)


def metadata_part_missing(data, cd):
    # 'unreferenced' is deliberately NOT here: an absent `metadata` or `metadata.dublinCore`
    # field is a malformed manifest (manifest_field_missing below), not a part-level defect.
    # Section 5.4.2's metadata row is explicitly PART-level.
    return _dc_state(data, cd)[0] == "absent"


def manifest_field_missing(data, cd):
    # `metadata` is required, and so is `dublinCore` within it (Manifest section 4.11), and `clusters` within `phantoms` (4.12).
    m = manifest_obj(data, cd)
    if m is None:
        return False
    phantoms = m.get("phantoms")
    return (not {"id", "created", "modified"} <= m.keys() or _dc_state(data, cd)[0] == "unreferenced"
            or (isinstance(phantoms, dict) and "clusters" not in phantoms))


def manifest_id_malformed(data, cd):
    m = manifest_obj(data, cd) or {}
    return "id" in m and m["id"] != "pending" and not is_valid_content_hash(m["id"])


def manifest_timestamp_malformed(data, cd):
    m = manifest_obj(data, cd) or {}
    return any(not isinstance(m.get(field, ""), str) for field in ("created", "modified"))


def metadata_part_unparseable(data, cd):
    state, value = _dc_state(data, cd)
    # A loaded-but-unprojectable part counts too: the reader reports it here rather than
    # letting the projection throw inside the id recompute's catch.
    return state == "unparseable" or (state == "ok" and _dublin_core_defect(value) == "malformed")


def metadata_term_missing(data, cd):
    state, value = _dc_state(data, cd)
    return state == "ok" and _dublin_core_defect(value) == "missing-term"


def _signatures_path(m):
    security = m.get("security")
    return security.get("signatures") if isinstance(security, dict) else None


def _encryption_path(m):
    security = m.get("security")
    return security.get("encryption") if isinstance(security, dict) else None


def part_missing_unbound(data, cd):
    """A manifest reference carrying a path but NO hash whose target is not in the
    archive. Re-derived from the manifest schema: `provenance` and `metadata.jsonld` are
    bare relativePath strings, as are `collaboration.comments`/`.changes`,
    `phantoms.clusters`, `security.signatures` and `security.encryption`. A `{path, hash}` reference is a DIFFERENT row (it is bound by
    the manifest projection) and is deliberately not collected here."""
    m = manifest_obj(data, cd)
    if m is None:
        return False
    meta = m.get("metadata") if isinstance(m.get("metadata"), dict) else {}
    collab = m.get("collaboration") if isinstance(m.get("collaboration"), dict) else {}
    phantoms = m.get("phantoms") if isinstance(m.get("phantoms"), dict) else {}
    custom = list(meta.get("custom").values()) if isinstance(meta.get("custom"), dict) else []
    refs = [m.get("provenance"), meta.get("jsonld"), collab.get("comments"),
            collab.get("changes"), phantoms.get("clusters"), _signatures_path(m), _encryption_path(m), *custom]
    names = {e["name"] for e in cd}
    return any(isinstance(r, str) and r not in names for r in refs)


# §4.3.1 item 5: arrays whose items carry a sub-block id though they have no block `type`,
# arrays whose typed items are blocks, and the array whose items address a SEPARATE namespace.
SUB_BLOCK_ID_ARRAYS = {"lines", "subfigures"}
# Fields holding one block rather than an array of them.
SINGLE_BLOCK_KEYS = {"fallback"}
ID_ARRAYS = {"blocks", "caption", "children", "content", "exercises", "hints", "lines", "preamble", "subfigures"}
_DATA_PAYLOAD_ID_ARRAYS = {"entries"}
BLOCK_ARRAYS = ID_ARRAYS - SUB_BLOCK_ID_ARRAYS


def _defined_id(node, in_marks, in_array, parent_key, blocked):
    """§4.3.1 item 5's namespace, keyed on WHERE the node sits, not merely its shape.
    Inside `marks` only an `anchor` mark contributes. Outside it, a typed array item
    contributes only from a listed array, or beneath `attributes` from any but `entries`;
    an untyped object contributes only as a `lines`/`subfigures` item. A `text` node's id
    is preserved verbatim, so it is out."""
    if in_marks:
        return node.get("id") if node.get("type") == "anchor" and isinstance(node.get("id"), str) else None
    if not isinstance(node.get("id"), str):
        return None
    if node.get("type") == "text":
        return None
    named_array_item = in_array and parent_key is not None
    if isinstance(node.get("type"), str):
        if not named_array_item:
            return node["id"]
        member = parent_key not in _DATA_PAYLOAD_ID_ARRAYS if blocked else parent_key in ID_ARRAYS
        return node["id"] if member else None
    return node["id"] if named_array_item and parent_key in SUB_BLOCK_ID_ARRAYS else None


def _is_derived_field(node, key):
    """The fields section 4.3.1 item 1 names. _is_deleted says where it applies."""
    if not isinstance(node.get("type"), str):
        return False
    if key == "crdt":
        return True
    if key == "display":
        return node["type"] == "measurement"
    if key == "tokens":
        return node["type"] == "codeBlock"
    return False


def _is_stripped(node, key, at, blocked):
    """_is_derived_field, where item 1 applies: not in a text node's marks outside their
    block-content arrays, and not beneath `attributes`."""
    return at is None and not blocked and _is_derived_field(node, key)


def _is_deleted(node, key, at, blocked):
    """Whether a walk over marks and ids leaves this member out. The `marks` of a text node that is
    not an array holds neither (item 3)."""
    return _is_stripped(node, key, at, blocked) or at is None and not blocked and _has_no_marks_array(node, key)


def _has_no_marks_array(node, key):
    return key == "marks" and node.get("type") == "text" and not isinstance(node[key], list)


def _normalize_path(p):
    """Resolve ./.. segments, as canonicalize.ts normalizePath does."""
    out = []
    for seg in p.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if out and out[-1] != "..":
                out.pop()
            else:
                out.append("..")
            continue
        out.append(seg)
    return "/".join(out)


def _is_packaged_asset_ref(v):
    """A link href resolveAssetRef would actually rewrite. ONLY an `assets/`-rooted path
    can hit the asset map — every key is `assets/<category>/…` and anything else comes
    back verbatim — so masking a wider set would merge nodes canon keeps distinct and
    destroy a real id collision."""
    if not isinstance(v, str) or v.startswith("#") or re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", v):
        return False
    return v.startswith("assets/") or _normalize_path(v).startswith("assets/")


def _resolve_ref_for_comparison(ref, external, asset_map):
    """Section 4.3.1 item 2's resolution without the error, for comparing raw nodes. The map
    comes before the `assets/` test because an index entry's `path` can escape its category
    directory. A miss names its path only when there is a map to have missed."""
    if external or ref.startswith("#") or re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", ref):
        return ref
    path = _normalize_path(ref)
    if asset_map is not None and path in asset_map:
        return asset_map[path]
    if not _is_packaged_asset_ref(ref):
        return ref
    return "\u0000unresolved-asset" if asset_map is None else "\u0000unresolved-asset:" + path


def _comparable_mark(mark, asset_map):
    """One mark of a TEXT node as section 4.3.1 leaves it before identifiers are relabelled:
    its own link href resolved, its block-content arrays transformed, the rest as authored."""
    if not isinstance(mark, dict):
        return mark
    out = dict(mark)
    if mark.get("type") == "link" and isinstance(mark.get("href"), str):
        out["href"] = _resolve_ref_for_comparison(mark["href"], False, asset_map)
    for key in mark:
        if key in BLOCK_CONTENT_KEYS and isinstance(mark[key], list):
            out[key] = _comparable(mark[key], asset_map, key)
    return out


def _comparable_marks(marks, asset_map):
    by_jcs = {_jcs(m): m for m in (_comparable_mark(m, asset_map) for m in marks)}
    return [by_jcs[k] for k in sorted(by_jcs)]


def _comparable(value, asset_map, key=None):
    """Section 4.3.1 items 1 to 4 over raw content, used ONLY to decide whether two marks
    are equal. Both sides of that comparison go through here, so its key order is immaterial.
    None of those items applies beneath `attributes`, which is carried whole."""
    if isinstance(value, list):
        out = []
        for el in (_comparable(v, asset_map, key) for v in value):
            prev = out[-1] if out else None
            if (key in BLOCK_CONTENT_KEYS and _is_plain_text(el) and _is_plain_text(prev)
                    and _jcs(prev.get("marks", [])) == _jcs(el.get("marks", []))):
                prev["value"] += el["value"]
            else:
                out.append(el)
        return out
    if not isinstance(value, dict):
        return value
    out = {}
    for k, v in value.items():
        if _is_derived_field(value, k):
            continue
        if k == CONTENT_BARRIER_KEY:
            out[k] = v
            continue
        if k == "marks" and value.get("type") == "text":
            if isinstance(v, list):
                v = _comparable_marks(v, asset_map)
                if not v:
                    continue
            out[k] = v
            continue
        out[k] = _comparable(v, asset_map, k)
    field = {"image": "src", "svg": "src", "signature": "image"}.get(value.get("type")) if isinstance(value.get("type"), str) else None
    if field is not None and isinstance(value.get(field), str):
        out[field] = _resolve_ref_for_comparison(value[field], value.get("external") is True, asset_map)
    return out


def _is_plain_text(node):
    return (isinstance(node, dict) and node.get("type") == "text" and isinstance(node.get("value"), str)
            and set(node) <= {"type", "value", "marks"})


def _merge_key(node, asset_map=None):
    """The key mergeAdjacentText compares, modelled IN CANON'S ORDER: canon recurses into a
    child (deleting its derived fields, normalizing a text node's marks) and merges the
    array only afterwards. None when the node is not merge-eligible, so it breaks the run.

    A packaged-asset link href resolves through `asset_map` exactly as normalizeMarks does,
    so hrefs naming the same bytes under different paths compare EQUAL (their nodes merge)
    while hrefs naming different bytes stay distinct (their nodes do not)."""
    if not (isinstance(node, dict) and node.get("type") == "text" and isinstance(node.get("value"), str)):
        return None
    kept = [k for k in node if not _is_derived_field(node, k)]
    if any(k not in ("type", "value", "marks") for k in kept):
        return None
    marks = node.get("marks", [])
    return _jcs(_comparable_marks(marks, asset_map)) if isinstance(marks, list) else None


def _drop_absorbed_text_nodes(arr, asset_map=None):
    """Remove each text node mergeAdjacentText would fold into its predecessor (§4.3.1
    item 4). The absorbed node's marks vanish with it, so two adjacent text nodes bearing
    the SAME `anchor` id are ONE id after canonicalization, not a collision."""
    out, prev_key = [], None
    for node in arr:
        key = _merge_key(node, asset_map)
        if key is not None and prev_key is not None and key == prev_key:
            continue
        prev_key = key
        out.append(node)
    return out


def _walk_content(value, visit, in_marks=False, in_array=False, parent_key=None, at=None, asset_map=None, blocked=False):
    """Raw-content walk reproducing every canon transform that changes which ids exist:
    adjacent merge-eligible text nodes with equal mark sets collapse, marks identical
    within ONE TEXT NODE's array dedup, and derived fields drop, none of it beneath
    `attributes`. The last two are scoped like canon's: it normalizes `marks` under `case 'text'` alone (so a non-text node's
    duplicate marks genuinely survive), and a derived field carried on such a mark itself
    survives and its ids ARE relabelled. A mark's block-content arrays are block content."""
    if isinstance(value, list):
        # Scoped exactly as the merge is (BLOCK_CONTENT_KEYS). This walk exists to reproduce
        # canon's view of which ids exist, so dropping a node where canon no longer merges
        # inverts the answer: canon rejects a duplicate id the document verdict never sees.
        merges_here = at is None and (not blocked) and parent_key in BLOCK_CONTENT_KEYS
        items = _drop_absorbed_text_nodes(value, asset_map) if merges_here else value
        for el in items:
            _walk_content(el, visit, in_marks, True, parent_key, _element_at(at), asset_map, blocked)
        return
    if not isinstance(value, dict):
        return
    visit(value, in_marks, in_array, parent_key, blocked)
    for key in sorted(value, key=signature_oracle._utf16):
        if _is_deleted(value, key, at, blocked):
            continue
        child = value[key]
        child_at = _member_at(value, key, at)
        is_marks = key == "marks" and isinstance(child, list)
        if is_marks and child_at == "array" and not blocked:
            seen, deduped = set(), []
            for mark in child:
                k = _jcs(_comparable_mark(mark, asset_map))
                if k not in seen:
                    seen.add(k)
                    deduped.append(mark)
            child = deduped
        _walk_content(child, visit, is_marks, False, key, child_at, asset_map, blocked or key == CONTENT_BARRIER_KEY)


def _unjudged(content, unsupported):
    """Identities of the objects that are, or sit within, a block or mark of an unrecognized
    namespaced type (State Machine 5.4.3), one in `unsupported` included. A `type` makes an object a block only where a
    block can sit, which the content root and an extension's own data are not."""
    out = set()

    def unknown(node, vocabulary):
        t = node.get("type")
        return isinstance(t, str) and bool(NS_RE.fullmatch(t)) and (t not in vocabulary or t in unsupported)

    def walk(node, role, at, within):
        """`role`: what an object here is, one of "block", "mark" or None."""
        if isinstance(node, list):
            for x in node:
                walk(x, role, _element_at(at), within)
        elif isinstance(node, dict):
            within = (within or (role == "block" and unknown(node, BLOCK_TYPES))
                      or (role == "mark" and unknown(node, KNOWN_MARKS)))
            if within:
                out.add(id(node))
            for k, v in node.items():
                if k == CONTENT_BARRIER_KEY and not within:
                    continue
                child_at = _member_at(node, k, at)
                if isinstance(v, list):
                    holds = "mark" if k == "marks" else "block" if k in BLOCK_ARRAYS else None
                else:
                    holds = "block" if k in SINGLE_BLOCK_KEYS else None
                if holds == "block" and child_at is not None:
                    holds = None
                walk(v, holds, child_at, within)

    walk(content, None, None, False)
    return out


def _collect_ids(content, asset_map=None):
    """(unique ids in first-occurrence order, ids defined more than once)."""
    seen, ids, duplicates = set(), [], []

    def visit(node, in_marks, in_array, parent_key, blocked):
        i = _defined_id(node, in_marks, in_array, parent_key, blocked)
        if i is None:
            return
        if i in seen:
            duplicates.append(i)
        else:
            seen.add(i)
            ids.append(i)

    _walk_content(content, visit, asset_map=asset_map)
    return ids, duplicates


def _anchor_target(value):
    """The id of a Content Anchor URI `#id[/offset[-end]]`, or None if not a `#` ref."""
    if not isinstance(value, str) or not value.startswith("#"):
        return None
    slash = value.find("/")
    return value[1:] if slash == -1 else value[1:slash]


# The Content Anchor URI fields of §4.3.1 item 5, split by kind of reference.
_MARK_REFS = {"link": ("href", "anchor"), "academic:theorem-ref": ("target", "xref"),
              "academic:equation-ref": ("target", "xref"), "academic:algorithm-ref": ("target", "xref")}
_BLOCK_REFS = {"academic:proof": ("of", False), "academic:theorem": ("uses", True),
               "semantic:ref": ("target", False), "presentation:reference": ("target", False)}


def _content_reference_findings(data, cd):
    """{'anchor', 'block', 'xref', 'collision'} present in the content part."""
    content = _content_value(data, cd)
    out = set()
    if content is None:
        return out
    # The asset map decides which adjacent text nodes MERGE, so it decides which ids
    # survive into the namespace — without it two nodes linking to DIFFERENT assets
    # over-merge and a real collision goes unseen.
    ids, duplicates = _collect_ids(content, _complete_asset_map(data, cd))
    if duplicates:
        out.add("collision")
    defined = set(ids)
    unjudged = _unjudged(content, _unsupported_types(data, cd))

    def visit(node, in_marks, in_array, parent_key, blocked):
        t = node.get("type")
        if blocked or id(node) in unjudged or not isinstance(t, str):
            return
        if in_marks:
            spec = _MARK_REFS.get(t)
            if spec and _anchor_target(node.get(spec[0])) not in (None, *defined):
                out.add(spec[1])
            return
        spec = _BLOCK_REFS.get(t)
        if spec is None:
            return
        field, many = spec
        values = _items(node.get(field)) if many else [node.get(field)]
        for v in values:
            if _anchor_target(v) not in (None, *defined):
                out.add("block")

    _walk_content(content, visit)
    return out


# --- B1b-3c-1a: anchor POSITION validity (03a sections 2.2, 3, 7.3) ------------
# Independently re-derived. One genuine independence property worth naming: Python's
# len() on a str counts CODE POINTS natively, where the reference must opt in with
# Array.from — so the two implementations reach the same unit by different mechanisms,
# and an implementation that silently reverted to UTF-16 units would disagree here.

# ASCII digits and fullmatch, both deliberate — Python's regex defaults differ from the
# ECMA-262 semantics the schema's `contentAnchorUri` pattern is written in, and each default
# makes this oracle ACCEPT a suffix the reference rejects:
#   * `\d` on a str matches every Unicode decimal digit, so `#p1/0-٥` parses here (int('٥')
#     is 5) while JS `\d` and the schema's literal [0-9] reject it;
#   * `$` matches before a trailing newline, so `#p1/0-99\n` parses here and not there.
# Either way the oracle would "independently confirm" an out-of-range finding on a document
# the reference reports as structurally invalid — the shared-nothing check confirming a
# defect that is not there. `re.fullmatch` and an explicit [0-9] remove both.
_URI_POINT = re.compile(r"([0-9]+)")
_URI_RANGE = re.compile(r"([0-9]+)-([0-9]+)")


def _uri_position(value):
    """The position component of a Content Anchor URI: None, ('point', n), ('range', a, b),
    or ('bad', raw) for a suffix the URI grammar does not admit."""
    if not isinstance(value, str) or "/" not in value:
        return None
    raw = value.split("/", 1)[1]
    m = _URI_POINT.fullmatch(raw)
    if m:
        return ("point", int(m.group(1)))
    m = _URI_RANGE.fullmatch(raw)
    if m:
        return ("range", int(m.group(1)), int(m.group(2)))
    return ("bad", raw)


def _object_position(anchor):
    """The position a ContentAnchor OBJECT expresses (03a section 2.2's combination rule)."""
    has = lambda k: anchor.get(k) is not None or k in anchor  # noqa: E731
    ho, hs, he = has("offset"), has("start"), has("end")
    if not (ho or hs or he):
        return None
    if ho and (hs or he):
        return ("bad", "offset alongside start/end")
    if hs != he:
        return ("bad", "half range")
    # A JSON Schema "integer" accepts 1.0 and 1e0, which Python's json parses as float while
    # the reference's Number.isInteger accepts. Rejecting a float outright made this oracle
    # stricter than both the schema and the reference, so it refused a conformant anchor —
    # invisible to the obvious probe, since JSON.stringify writes 1.0 back out as 1 and only
    # hand-written bytes reach the case.
    def ok_int(v):
        if isinstance(v, bool):
            return False
        if isinstance(v, int):
            return v >= 0
        return isinstance(v, float) and v.is_integer() and v >= 0
    if ho:
        return ("point", anchor["offset"]) if ok_int(anchor.get("offset")) else ("bad", "offset")
    if ok_int(anchor.get("start")) and ok_int(anchor.get("end")):
        return ("range", anchor["start"], anchor["end"])
    return ("bad", "start/end")


# SYNC: transcribed from content.schema.json's block dispatch — the block types whose
# `children.items` are textNode. The reference derives this from the schema; the oracle
# re-encodes it by hand, as it does BLOCK_TYPES and KNOWN_MARKS, for the same
# shared-nothing reason. Matches 03a section 3's own enumeration: "paragraph, heading,
# figcaption, definitionTerm, and codeBlock".
#
# `codeBlock` reaches textNode through an allOf that narrows it (section 4: exactly one
# marks-free text node), not through a direct $ref. Both implementations dropped it at first
# — the reference by matching only a direct $ref, this file by copying that result rather
# than section 3 — which reported a conformant anchor into a code block as targeting a
# non-text-bearing block. Transcribe from the SPECIFICATION here, never from the reference's
# output, or the shared-nothing check confirms the reference's own mistake.
TEXT_BEARING_TYPES = {"codeBlock", "definitionTerm", "figcaption", "heading", "paragraph"}


def _anchor_targets(content, unsupported):
    """id -> ('anchor-mark', 0) | ('text-bearing', code_point_length) | ('other', 0)
    | ('unjudged', 0).

    Mirrors 03a section 3: a block's text content is the concatenation of its text-node
    children, and only a block whose children ARE text nodes has text content of its own.
    """
    targets = {}
    unjudged = _unjudged(content, unsupported)

    def visit(node, in_marks, in_array, parent_key, blocked):
        nid = _defined_id(node, in_marks, in_array, parent_key, blocked)
        if nid is None or nid in targets:
            return
        if id(node) in unjudged:
            targets[nid] = ("unjudged", 0)
            return
        if in_marks:
            targets[nid] = ("anchor-mark", 0)
            return
        kids = node.get("children")
        # Text-bearing is decided by BOTH type and child shape. Shape alone cannot
        # separate an empty paragraph from an empty blockquote — they are structurally
        # identical and differ only in `type` — so a purely structural test would call an
        # empty container text-bearing and accept a position against it (03a section 3).
        if node.get("type") in TEXT_BEARING_TYPES and isinstance(kids, list) and all(
            isinstance(k, dict) and k.get("type") == "text" and isinstance(k.get("value"), str) for k in kids
        ):
            targets[nid] = ("text-bearing", len("".join(k["value"] for k in kids)))
        else:
            targets[nid] = ("other", 0)

    _walk_content(content, visit)
    return targets


def _position_verdict(pos, target):
    """'invalid' | 'out-of-range' | None for one position against its target."""
    if pos is None:
        return None
    if pos[0] == "bad":
        return "invalid"
    if pos[0] == "range" and not pos[1] < pos[2]:
        return "invalid"
    if target is None:
        return None  # unresolved: the dangling row owns it
    kind, length = target
    if kind == "unjudged":
        return None
    if kind in ("anchor-mark", "other"):
        return "invalid"
    largest = pos[1] if pos[0] == "point" else pos[2]
    return "out-of-range" if largest > length else None


def _anchor_position_findings(data, cd):
    """Anchor-position findings in the HASHED content, TAGGED BY KIND OF REFERENCE.

    Yields 'invalid:<kind>' and/or 'out-of-range:<kind>' for kind in {anchor, block, xref}, from
    the two tables above. One undifferentiated 'out-of-range' would confirm any of the
    codes for any of the fields, and could not catch a reader that routed them wrongly.
    """
    content = _content_value(data, cd)
    out = set()
    if content is None:
        return out
    targets = _anchor_targets(content, _unsupported_types(data, cd))
    unjudged = _unjudged(content, _unsupported_types(data, cd))

    def check(value, row):
        if not isinstance(value, str) or not value.startswith("#"):
            return
        v = _position_verdict(_uri_position(value), targets.get(_anchor_target(value)))
        if v:
            out.add(f"{v}:{row}")

    def visit(node, in_marks, in_array, parent_key, blocked):
        t = node.get("type")
        if blocked or id(node) in unjudged or not isinstance(t, str):
            return
        if in_marks:
            spec = _MARK_REFS.get(t)
            if spec:
                check(node.get(spec[0]), spec[1])
            return
        spec = _BLOCK_REFS.get(t)
        if spec is None:
            return
        field, many = spec
        values = _items(node.get(field)) if many else [node.get(field)]
        for v in values:
            check(v, "block")

    _walk_content(content, visit)
    return out


# Out-of-hash annotation parts, and the anchor positions their schemas DECLARE. A
# generic sweep would be wrong: phantoms embed a full content tree and collaboration
# change records carry verbatim before/after block snapshots naming removed content.
_ANNOTATION_ANCHORS = [("annotations", "anchor", None), ("comments", "anchor", None),
                       ("changes", "anchor", ("position", ("before", "after"))), ("clusters", "anchor", None)]
_OUT_OF_HASH_DIRS = ("collaboration/", "phantoms/", "forms/")
_OUT_OF_HASH_FILES = ("security/annotations.json",)


def _out_of_hash_paths(data, cd):
    """The conventional out-of-hash locations, plus EVERY path-only manifest reference
    wherever it points — the same set whose absence is the unbound-part row. Covering
    absence but not corruption would report the milder defect and miss the worse one.
    The manifest and content parts have their own rows and are excluded."""
    m = manifest_obj(data, cd) or {}
    paths = {e["name"] for e in cd
             if e["name"].endswith(".json") and (e["name"] in _OUT_OF_HASH_FILES or e["name"].startswith(_OUT_OF_HASH_DIRS))}
    meta = m.get("metadata") if isinstance(m.get("metadata"), dict) else {}
    collab = m.get("collaboration") if isinstance(m.get("collaboration"), dict) else {}
    phantoms = m.get("phantoms") if isinstance(m.get("phantoms"), dict) else {}
    custom = list(meta.get("custom").values()) if isinstance(meta.get("custom"), dict) else []
    signatures = _signatures_path(m)
    if "cdx.security" not in _supported_extensions(m) and isinstance(signatures, str):
        paths.discard(signatures)  # State Machine section 5.4.2, note 1
        signatures = None
    for ref in (m.get("provenance"), meta.get("jsonld"), collab.get("comments"),
                collab.get("changes"), phantoms.get("clusters"), signatures, _encryption_path(m), *custom):
        if isinstance(ref, str):
            paths.add(ref)
    content = m.get("content")
    paths.discard("manifest.json")
    if isinstance(content, dict) and isinstance(content.get("path"), str):
        paths.discard(content["path"])
    return paths


def extension_data_part_unparseable(data, cd):
    """An out-of-hash extension data part present but not well-formed JSON. A duplicate
    key is the state-invariant REJECT instead, so it is excluded here."""
    cdm = cd_map(cd)
    for path in sorted(_out_of_hash_paths(data, cd)):
        text = part_text(data, cdm, path)
        if text is None or has_duplicate_key(text):
            continue
        try:
            _loads(text)
        except json.JSONDecodeError:
            return True
    return False


def _annotation_paths(data, cd):
    """Scoped tighter than the unparseable sweep: only an ANNOTATION layer anchors into
    content, so an unrelated path-only part that happens to carry a `changes` array is not
    read as one."""
    m = manifest_obj(data, cd) or {}
    collab = m.get("collaboration") if isinstance(m.get("collaboration"), dict) else {}
    phantoms = m.get("phantoms") if isinstance(m.get("phantoms"), dict) else {}
    paths = {p for p in _out_of_hash_paths(data, cd)
             if p in _OUT_OF_HASH_FILES or p.startswith(_OUT_OF_HASH_DIRS)}
    for ref in (collab.get("comments"), collab.get("changes"), phantoms.get("clusters")):
        if isinstance(ref, str):
            paths.add(ref)
    return paths - _set_aside(data, cd)


def annotation_anchor_position_invalid(data, cd):
    """An out-of-hash annotation anchor carries a defective position — structurally
    invalid OR out of bounds. ONE class out of hash, where hashed content splits the two:
    both take the same section 5.4.2 row in both columns, so the split would record a
    distinction the specification does not make."""
    content = _content_value(data, cd)
    if content is None:
        return False
    targets = _anchor_targets(content, _unsupported_types(data, cd))
    cdm = cd_map(cd)
    for path in sorted(_annotation_paths(data, cd)):
        text = part_text(data, cdm, path)
        if text is None:
            continue
        try:
            part = _loads(text)
        except json.JSONDecodeError:
            continue
        if not isinstance(part, dict):
            continue
        for array, anchor_field, _block_id_spec in _ANNOTATION_ANCHORS:
            for element in part.get(array) or []:
                if not isinstance(element, dict):
                    continue
                anchor = element.get(anchor_field)
                if isinstance(anchor, dict) and isinstance(anchor.get("blockId"), str):
                    if _position_verdict(_object_position(anchor), targets.get(anchor["blockId"])):
                        return True
                elif isinstance(anchor, str) and anchor.startswith("#"):
                    if _position_verdict(_uri_position(anchor), targets.get(_anchor_target(anchor))):
                        return True
    return False


def annotation_anchor_dangling(data, cd):
    content = _content_value(data, cd)
    if content is None:
        return False
    defined = set(_collect_ids(content, _complete_asset_map(data, cd))[0])
    cdm = cd_map(cd)
    for path in sorted(_annotation_paths(data, cd)):
        text = part_text(data, cdm, path)
        if text is None:
            continue
        try:
            part = _loads(text)
        except json.JSONDecodeError:
            continue
        if not isinstance(part, dict):
            continue
        for array, anchor_field, block_id_spec in _ANNOTATION_ANCHORS:
            for element in part.get(array) or []:
                if not isinstance(element, dict):
                    continue
                anchor = element.get(anchor_field)
                if isinstance(anchor, dict) and isinstance(anchor.get("blockId"), str):
                    if anchor["blockId"] not in defined:
                        return True
                elif isinstance(anchor, str) and _anchor_target(anchor) not in (None, *defined):
                    return True
                if block_id_spec is not None:
                    holder = element.get(block_id_spec[0])
                    if isinstance(holder, dict):
                        for key in block_id_spec[1]:
                            v = holder.get(key)
                            if isinstance(v, str) and v not in defined:
                                return True
    return False


# --- B1b-3b-2: assets, presentation, and the config-slot side files -----------
# INDEPENDENCE, stated plainly. Asset PATH RESOLUTION below is a genuine from-scratch
# re-derivation: joining `assets/<category>/` with an index entry's `path`, normalizing,
# and matching is simple enough to re-derive without reference to the TS, so a porting slip
# in the reader would show up here. The same holds for the hash chain (hashlib vs Node
# crypto) and the presence sweeps.
#
# What this section does NOT confirm is the DOCUMENT ID of a fixture whose content refers to an
# asset (ID_NOT_RECOMPUTED). The Level-0 `document-id` vectors cover it: their asset cases have
# canonical bytes that were transcribed by hand and digested with shasum.

_ASSET_DIR = "assets/"


def _asset_categories(data, cd):
    """`manifest.assets` as a dict of category -> declaration, or {}."""
    m = manifest_obj(data, cd) or {}
    assets = m.get("assets")
    return assets if isinstance(assets, dict) else {}


def _asset_index(data, cd, category):
    """The parsed index for a category, read from the DERIVED path, or None. Asset
    Embedding section 3.1 requires the declared `index` to EQUAL that path and section
    5.4.2 rejects a divergence, so for every loadable document the two name one file;
    reading the derived path keeps this oracle on the bytes the document ID is built
    from (section 4.3.1 item 2 derives every asset path from the category key)."""
    text = part_text(data, cd_map(cd), f"assets/{category}/index.json")
    if text is None:
        return None
    try:
        val = _loads(text)
    except Exception:  # noqa: BLE001
        return None
    return val if isinstance(val, dict) else None


def _asset_entries(index):
    """The index's asset entries, or [] when it carries no `assets` array."""
    entries = index.get("assets") if isinstance(index, dict) else None
    return [a for a in entries if isinstance(a, dict)] if isinstance(entries, list) else []


def _locates_file(entry):
    """Whether an index entry, or an image variant, has a string `path` and a well-formed `hash`
    (Asset Embedding section 3.2)."""
    return isinstance(entry, dict) and isinstance(entry.get("path"), str) and is_valid_content_hash(entry.get("hash"))


def _index_is_usable(index):
    """Whether a parsed index leads to every file that it lists (Asset Embedding section 3.2)."""
    if index is None or not isinstance(index.get("assets"), list):
        return False
    for a in index["assets"]:
        variants = a.get("variants", []) if isinstance(a, dict) else []
        if not isinstance(variants, list) or not all(map(_locates_file, [a, *variants])):
            return False
    return True


def _unresolvable_categories(data, cd):
    """Categories whose index did not load: their references are indeterminate rather than
    dangling."""
    return {category for category in _asset_categories(data, cd)
            if not _index_is_usable(_asset_index(data, cd, category)) or _index_repeats_a_key(data, cd, category)}


def _index_repeats_a_key(data, cd, category):
    return has_duplicate_key(part_text(data, cd_map(cd), f"assets/{category}/index.json"))


def _asset_map(data, cd):
    """archive path -> declared hash, over the categories that loaded, or None when their
    indexes cannot be used: a category key is not a path segment, or a path has two
    different hashes.

    The join is NORMALIZED, here and at every other `assets/<category>/<path>` join below:
    Asset Embedding section 3.2 matches a reference "after path normalization", so an entry
    whose `path` carries a dot segment is stored at, and referenced by, the normalized
    location. Joining without normalizing looks for an archive entry that cannot exist."""
    out = {}
    unresolvable = _unresolvable_categories(data, cd)
    for category in _asset_categories(data, cd):
        if category in unresolvable:
            continue
        if category in ("", ".", "..") or "/" in category:
            return None
        for a in _asset_entries(_asset_index(data, cd, category)):
            if out.setdefault(_normalize_path(f"assets/{category}/{a['path']}"), a["hash"]) != a["hash"]:
                return None
    return out


def _counted_assets(data, cd):
    """archive path -> hash of the assets that count in the document ID: also those of an index
    that another entry makes unusable (Asset Embedding section 3.2). Empty where a path has
    two different hashes."""
    out = {}
    for category in _asset_categories(data, cd):
        index = _asset_index(data, cd, category)
        if index is None or not isinstance(index.get("assets"), list) or _index_repeats_a_key(data, cd, category):
            continue
        for a in filter(_locates_file, index["assets"]):
            if out.setdefault(_normalize_path(f"assets/{category}/{a['path']}"), a["hash"]) != a["hash"]:
                return {}
    return out


def _complete_asset_map(data, cd):
    """`_asset_map`, or None when a category did not load: a path missing from a partial map
    may name the same bytes as one present, so treating it as distinct reports a false
    collision."""
    return None if _unresolvable_categories(data, cd) else _asset_map(data, cd)


def asset_index_path_divergent(data, cd):
    for category, declared in _asset_categories(data, cd).items():
        index = declared.get("index") if isinstance(declared, dict) else None
        if isinstance(index, str) and index != f"assets/{category}/index.json":
            return True
    return False


def _conflicting_asset_paths(category, index):
    """Archive paths an index lists more than once under different hashes."""
    seen = {}
    conflicting = set()
    for a in _asset_entries(index):
        if isinstance(a.get("path"), str) and isinstance(a.get("hash"), str):
            path = _normalize_path(f"assets/{category}/{a['path']}")
            if seen.setdefault(path, a["hash"]) != a["hash"]:
                conflicting.add(path)
    return conflicting


def asset_index_unusable(data, cd):
    """An index PRESENT but unusable: not JSON, not an object, no `assets` array, an entry that
    does not lead to a file, or refused by `_asset_map`."""
    cdm = cd_map(cd)
    for category in _asset_categories(data, cd):
        if cdm.get(f"assets/{category}/index.json") is None:
            continue  # absent is CDX-E-PART-MISSING-BOUND
        if _index_repeats_a_key(data, cd, category):
            continue  # CDX-E-PART-DUPLICATE-KEYS
        if not _index_is_usable(_asset_index(data, cd, category)):
            return True
    return _asset_map(data, cd) is None


def asset_index_hash_mismatch(data, cd):
    cdm = cd_map(cd)
    for category, declared in _asset_categories(data, cd).items():
        if not isinstance(declared, dict) or not is_valid_content_hash(declared.get("hash")):
            continue
        e = cdm.get(f"assets/{category}/index.json")
        if e is None:
            continue
        raw = store_bytes(data, e)
        if raw is None:
            continue
        real = _hash_of(declared["hash"].split(":", 1)[0], raw)
        if real is not None and real != declared["hash"]:
            return True
    return False


def asset_path_unsafe(data, cd):
    for category in _asset_categories(data, cd):
        for a in _asset_entries(_asset_index(data, cd, category)):
            variants = a.get("variants") if isinstance(a.get("variants"), list) else []
            for entry in [a] + [v for v in variants if isinstance(v, dict)]:
                if isinstance(entry.get("path"), str) and _forbidden_asset_path(entry["path"]):
                    return True
    return False


def _forbidden_asset_path(path):
    """Whether Asset Embedding section 3.2 forbids the `path` of an asset or an image variant."""
    return "\\" in path or not {"", ".", ".."}.isdisjoint(path.split("/"))


def _listed_files(data, cd):
    """(index entry, its type, stored bytes, whether its path is listed under different hashes)
    of each asset and variant an index lists. An absent file and a forbidden path are other rows."""
    cdm = cd_map(cd)
    for category in _asset_categories(data, cd):
        index = _asset_index(data, cd, category)
        if index is None:
            continue
        conflicting = _conflicting_asset_paths(category, index)
        for a in _asset_entries(index):
            variants = a.get("variants") if isinstance(a.get("variants"), list) else []
            for entry in [a] + [v for v in variants if isinstance(v, dict)]:
                if not isinstance(entry.get("path"), str) or _forbidden_asset_path(entry["path"]):
                    continue
                archive_path = _normalize_path(f"assets/{category}/{entry['path']}")
                if archive_path not in cdm:
                    continue
                raw = store_bytes(data, cdm[archive_path])
                if raw is not None:
                    yield entry, a.get("type"), raw, archive_path in conflicting


def asset_hash_mismatch(data, cd):
    for entry, _, raw, conflicting in _listed_files(data, cd):
        declared = entry.get("hash")
        if not conflicting and is_valid_content_hash(declared):
            real = _hash_of(declared.split(":", 1)[0], raw)
            if real is not None and real != declared:
                return True
    return False


def asset_size_mismatch(data, cd):
    def is_number(size):
        return isinstance(size, (int, float)) and not isinstance(size, bool)
    for category in _asset_categories(data, cd):
        for a in _asset_entries(_asset_index(data, cd, category) or {}):
            variants = a.get("variants") if isinstance(a.get("variants"), list) else []
            if not all(is_number(entry.get("size")) for entry in [a, *variants] if isinstance(entry, dict)):
                return True
    return any(is_number(entry.get("size")) and entry["size"] != len(raw) for entry, _, raw, _ in _listed_files(data, cd))


def asset_type_mismatch(data, cd):
    return any(isinstance(mime, str) and not _is_of_type(mime, raw) for _, mime, raw, _ in _listed_files(data, cd))


# --- a file's declared type (Asset Embedding section 11.3) -----------------

_SIGNATURES = {
    "image/png": (b"\x89PNG\r\n\x1a\n",),
    "image/jpeg": (b"\xff\xd8\xff",),
    "font/woff2": (b"wOF2",),
    "font/woff": (b"wOFF",),
    "font/ttf": (b"\x00\x01\x00\x00",),
    "font/otf": (b"\x00\x01\x00\x00", b"OTTO"),
}


def _is_of_type(mime, raw):
    mime = mime.lower()
    if mime in _SIGNATURES:
        return raw.startswith(_SIGNATURES[mime])
    if mime == "image/webp":
        return raw[:4] + raw[8:12] == b"RIFFWEBP"
    if mime == "image/avif":
        box = int.from_bytes(raw[:4], "big")
        brands = [raw[8:12]] + [raw[i:i + 4] for i in range(16, min(box, len(raw)) - 3, 4)]
        return raw[4:8] == b"ftyp" and (b"avif" in brands or b"avis" in brands)
    if mime == "image/svg+xml":
        prefix, colon, local = (_first_element(raw) or "").partition(":")
        return (prefix == "svg" and not colon) or (prefix != "" and local == "svg")
    return True


_XML_CLOSERS = {"<?": "?>", "<!--": "-->", '"': '"', "'": "'"}
_XML_PROLOG = re.compile(r"[ \t\r\n]*(<\?|<!--|<!DOCTYPE)")
_XML_DOCTYPE = re.compile(r"<\?|<!--|[\"'\[\]>]")
_XML_ELEMENT = re.compile(r"[ \t\r\n]*<([^ \t\r\n/>]+)[ \t\r\n/>]")


def _first_element(raw):
    """The name of an XML file's first element, or None. The file need not be well formed."""
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        text = raw.decode("utf-16", "replace")
    else:
        text = raw.removeprefix(b"\xef\xbb\xbf").decode("latin-1")
    at = 0
    in_doctype = in_subset = False
    while True:
        m = _XML_DOCTYPE.search(text, at) if in_doctype else _XML_PROLOG.match(text, at)
        if m is None:
            break
        at = m.end()
        token = m[m.lastindex or 0]
        if token in _XML_CLOSERS:
            at = text.find(_XML_CLOSERS[token], at)
            if at < 0:
                return None
            at += len(_XML_CLOSERS[token])
        elif token == "<!DOCTYPE":
            in_doctype = True
        elif token in "[]":
            in_subset = token == "["
        elif not in_subset:
            in_doctype = False
    m = None if in_doctype else _XML_ELEMENT.match(text, at)
    return m[1] if m else None


def asset_variant_missing(data, cd):
    cdm = cd_map(cd)
    for category in _asset_categories(data, cd):
        index = _asset_index(data, cd, category)
        if index is None:
            continue
        for a in _asset_entries(index):
            for v in a.get("variants", []) if isinstance(a.get("variants"), list) else []:
                if (isinstance(v, dict) and isinstance(v.get("path"), str) and not _forbidden_asset_path(v["path"])
                        and f"assets/{category}/{v['path']}" not in cdm):
                    return True
    return False


def _presentation_entries(data, cd):
    m = manifest_obj(data, cd) or {}
    entries = m.get("presentation")
    return [e for e in entries if isinstance(e, dict)] if isinstance(entries, list) else []


_PATH_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-")


def _is_archive_relative_path(path):
    """The anchor.schema.json `relativePath` grammar, by segment rather than by its regex."""
    return all(seg not in ("", ".", "..") and _PATH_CHARS.issuperset(seg) for seg in path.split("/"))


def _config_slot_scan(data, cd):
    """(declared, findings) over the extension config slots: `declared` maps each validly
    declared path to the SET of hashes declared for it, `findings` holds 'unbound' and
    'traversal' (Security Extension section 9.7)."""
    return _scan_config_slots(manifest_obj(data, cd) or {})


def _scan_config_slots(m):
    declared = {}
    findings = set()

    def is_reference(v):
        return (isinstance(v, dict) and set(v) == {"path", "hash"}
                and isinstance(v["path"], str) and is_valid_content_hash(v["hash"]))

    # An explicit stack: recursion overflows on a deeply nested slot.
    stack = [m.get(slot) for slot in ("academic", "semantic", "legal", "collaboration")]
    while stack:
        v = stack.pop()
        if isinstance(v, list):
            stack.extend(v)
        elif is_reference(v):
            if _is_archive_relative_path(v["path"]):
                declared.setdefault(v["path"], set()).add(v["hash"])
            else:
                findings.add("traversal")
        elif isinstance(v, dict):
            if "hash" in v and not is_reference(v["hash"]):
                findings.add("unbound")
            stack.extend(v.values())
    return declared, findings


def part_missing_bound(data, cd):
    """A hash-BOUND referenced part absent from the archive: a declared presentation
    layer, the access-control file, a category's index file, or an asset the index lists."""
    cdm = cd_map(cd)
    for category in _asset_categories(data, cd):
        if f"assets/{category}/index.json" not in cdm:
            return True
        index = _asset_index(data, cd, category)
        if index is None:
            continue
        for a in _asset_entries(index):
            if isinstance(a.get("path"), str) and not _forbidden_asset_path(a["path"]) and f"assets/{category}/{a['path']}" not in cdm:
                return True
    policy = _access_control(data, cd)
    for entry in [*_presentation_entries(data, cd), *([policy] if isinstance(policy, dict) else [])]:
        path = entry.get("path")
        if not isinstance(path, str):
            continue
        if path not in cdm:
            return True
        # State Machine section 5.4.2: an unparseable bound part counts as missing. A duplicate
        # key is a REJECT of its own.
        text = part_text(data, cdm, path)
        if text is not None and not has_duplicate_key(text):
            try:
                _loads(text)
            except json.JSONDecodeError:
                return True
    return False


def presentation_hash_mismatch(data, cd):
    return _differs_from_its_hash(data, cd, _presentation_entries(data, cd))


def access_control_hash_mismatch(data, cd):
    policy = _access_control(data, cd)
    return isinstance(policy, dict) and _differs_from_its_hash(data, cd, [policy])


def _differs_from_its_hash(data, cd, refs):
    """Whether the file that one of the `{path, hash}` objects `refs` names has another hash."""
    cdm = cd_map(cd)
    for entry in refs:
        if not isinstance(entry.get("path"), str) or not is_valid_content_hash(entry.get("hash")):
            continue
        e = cdm.get(entry["path"])
        if e is None:
            continue
        raw = store_bytes(data, e)
        if raw is None:
            continue
        real = _hash_of(entry["hash"].split(":", 1)[0], raw)
        if real is not None and real != entry["hash"]:
            return True
    return False


_PRESENTATION_TYPES = {"paginated", "continuous", "responsive", "precise"}


# Type of a layout -> (the member that names the type, the member that holds the layout), section 13.3.
_LAYOUT_STRUCTURE = {"paginated": ("type", "pages"), "continuous": ("type", "sections"),
                     "responsive": ("type", "breakpoints"), "precise": ("presentationType", "pages")}


def _declared_layouts(data, cd):
    """(type, value of the file) for each entry of `presentation` with a type that section 4.7 lists and a file
    that can be read. A file that is not JSON, or that repeats a key, has its own row."""
    cdm = cd_map(cd)
    for entry in _presentation_entries(data, cd):
        kind, path = entry.get("type"), entry.get("path")
        if kind not in list(_LAYOUT_STRUCTURE) or not isinstance(path, str) or not _is_archive_relative_path(path):
            continue
        text = part_text(data, cdm, path)
        if text is None or has_duplicate_key(text):
            continue
        try:
            yield kind, _loads(text)
        except json.JSONDecodeError:
            continue


def _is_layout(kind, layout):
    """Whether a file is a layout of a type, with the structure of that type (Presentation Layers section 13.3)."""
    names_type, holds = _LAYOUT_STRUCTURE[kind]
    if not isinstance(layout, dict) or layout.get(names_type) != kind or not isinstance(layout.get(holds), list):
        return False
    if kind == "precise":
        return len(layout[holds]) > 0
    return {"pages", "sections", "breakpoints"} & set(layout) == {holds}


def presentation_type_mismatch(data, cd):
    """A stored file that an entry of `presentation` names and that is not a layout of the entry's type."""
    return any(not _is_layout(kind, layout) for kind, layout in _declared_layouts(data, cd))


def presentation_stale(data, cd):
    """A frozen or published document that declares a precise layout whose `contentHash` is missing, is not a hash or is
    not the `id` in the manifest (Presentation Layers section 12.6)."""
    m = manifest_obj(data, cd) or {}
    return m.get("state") in ("frozen", "published") and any(
        kind == "precise" and _is_layout(kind, layout) and (not is_valid_content_hash(layout.get("contentHash")) or layout["contentHash"] != m.get("id"))
        for kind, layout in _declared_layouts(data, cd))


def presentation_undeclared(data, cd):
    """A LAYOUT file under `presentation/` that no manifest.presentation[] entry declares, so
    no hash binds it (Presentation Layers section 12). Membership is decided by the file's own
    discriminator (section 13.3) — `presentationType` for a precise layout, `type` for a
    reactive one — not by location alone: an unrelated file parked under the directory is an
    unrecognized file, which State Machine section 5.4.2 IGNOREs. A `.json` file that the
    manifest does not name and that cannot be parsed counts as a layout."""
    named = _declared_part_paths(data, cd)
    declared = {e["path"] for e in _presentation_entries(data, cd) if isinstance(e.get("path"), str)}
    cdm = cd_map(cd)
    for e in cd:
        name = e["name"]
        if not name.startswith("presentation/") or name.endswith("/") or name in declared:
            continue
        text = part_text(data, cdm, name)
        if text is None:
            continue
        try:
            part = _loads(text)
        except json.JSONDecodeError:
            if name.endswith(".json") and name not in named:
                return True
            continue
        if not isinstance(part, dict):
            continue
        if any(isinstance(part.get(k), str) and part[k] in _PRESENTATION_TYPES for k in ("presentationType", "type")):
            return True
    return False


def config_part_missing(data, cd):
    cdm = cd_map(cd)
    for path in _config_slot_scan(data, cd)[0]:
        if path not in cdm:
            return True
        text = part_text(data, cdm, path)
        if text is None:
            continue
        try:
            _loads(text)
        except json.JSONDecodeError:
            if not has_duplicate_key(text):
                return True
    return False


def config_file_hash_mismatch(data, cd):
    cdm = cd_map(cd)
    for path, hashes in _config_slot_scan(data, cd)[0].items():
        e = cdm.get(path)
        if e is None:
            continue
        raw = store_bytes(data, e)
        if raw is None:
            continue
        # An uncomputable algorithm (None) leaves the file indeterminate, not mismatched.
        if all(_hash_of(h.split(":", 1)[0], raw) not in (None, h) for h in hashes):
            return True
    return False


def _config_value(data, cd, slot_key, member):
    """(declared, parsed-value) for `manifest.<slot>.<member>` — a {path, hash} reference.
    `declared and value is None` means the namespace is INDETERMINATE, not empty."""
    m = manifest_obj(data, cd) or {}
    slot = m.get(slot_key)
    ref = slot.get(member) if isinstance(slot, dict) else None
    path = ref.get("path") if isinstance(ref, dict) else None
    if not isinstance(path, str):
        return False, None
    text = part_text(data, cd_map(cd), path)
    if text is None or path in _set_aside(data, cd):
        return True, None
    try:
        return True, _loads(text)
    except Exception:  # noqa: BLE001
        return True, None


def _asset_reference_findings(data, cd):
    """Every unresolvable packaged-asset reference in the content, mirroring which nodes
    the canonicalizer actually resolves: `image`/`svg` `src` and `signature` `image`
    (honouring `external`), and a `link` mark href taken from the TEXT node that owns it —
    the canonicalizer resolves link hrefs only under `case 'text'`. A mark's block-content
    arrays are resolved as any block content is. Nothing beneath `attributes` is resolved
    (section 4.3.1 item 2). References into an
    unresolvable category are indeterminate and excluded."""
    content = _content_value(data, cd)
    amap = _asset_map(data, cd)
    if content is None or amap is None:
        return False
    unresolvable = _unresolvable_categories(data, cd)
    hits = []

    def check(value, external):
        if external or not isinstance(value, str):
            return
        if value.startswith("#") or re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", value):
            return
        normalized = _normalize_path(value)
        if not (value.startswith(_ASSET_DIR) or normalized.startswith(_ASSET_DIR)):
            return
        if normalized in amap:
            return
        parts = normalized.split("/")
        if len(parts) >= 3 and parts[1] in unresolvable:
            return
        hits.append(normalized)

    def walk(node, at):
        if isinstance(node, list):
            for x in node:
                walk(x, _element_at(at))
            return
        if not isinstance(node, dict):
            return
        if at is None:
            t = node.get("type")
            if t in ("image", "svg"):
                check(node.get("src"), node.get("external") is True)
            elif t == "signature":
                check(node.get("image"), node.get("external") is True)
            elif t == "text" and isinstance(node.get("marks"), list):
                for mk in node["marks"]:
                    if isinstance(mk, dict) and mk.get("type") == "link":
                        check(mk.get("href"), False)
        for key, child in node.items():
            if key != CONTENT_BARRIER_KEY and not _is_deleted(node, key, at, False):
                walk(child, _member_at(node, key, at))

    walk(content, None)
    return bool(hits)


def _presentation_reference_findings(data, cd):
    """A presentation rule targeting a block id the content does not define."""
    content = _content_value(data, cd)
    if content is None:
        return False
    ids = _collect_ids(content, _complete_asset_map(data, cd))[0]
    cdm = cd_map(cd)
    for entry in _presentation_entries(data, cd):
        path = entry.get("path")
        if not isinstance(path, str):
            continue
        text = part_text(data, cdm, path)
        if text is None:
            continue
        try:
            part = _loads(text)
        except Exception:  # noqa: BLE001
            continue
        if not isinstance(part, dict):
            continue
        targets = []
        for page in part.get("pages", []) if isinstance(part.get("pages"), list) else []:
            for el in page.get("elements", []) if isinstance(page, dict) and isinstance(page.get("elements"), list) else []:
                if not isinstance(el, dict):
                    continue
                targets.append(el.get("blockId"))
                if isinstance(el.get("blockIds"), list):
                    targets += el["blockIds"]
        for section in part.get("sections", []) if isinstance(part.get("sections"), list) else []:
            if isinstance(section, dict) and isinstance(section.get("blockRefs"), list):
                targets += section["blockRefs"]
        if any(isinstance(t, str) and t not in ids for t in targets):
            return True
    return False


def _semantic_reference_findings(data, cd):
    """{'citation', 'glossary'} for the namespaces that have a dangling reference. A
    DECLARED-but-unusable side file leaves its namespace indeterminate, so nothing in it
    is reported."""
    content = _content_value(data, cd)
    if content is None or "cdx.semantic" not in _supported_extensions(manifest_obj(data, cd)):
        return set()
    bib_declared, bib_value = _config_value(data, cd, "semantic", "bibliography")
    gls_declared, gls_value = _config_value(data, cd, "semantic", "glossary")

    # PRECEDENCE, not union (Semantic Extension sections 4.4 and 8.3): a DECLARED external
    # side file is the single authoritative source and the in-document fallback is not
    # consulted; with no declaration, the in-document source IS the namespace. `None` means
    # indeterminate — declared but not usable.
    def walk_blocks(node, visit, at=None):
        if isinstance(node, list):
            for x in node:
                walk_blocks(x, visit, _element_at(at))
        elif isinstance(node, dict):
            visit(node)
            for k, x in node.items():
                if k != CONTENT_BARRIER_KEY and not _is_deleted(node, k, at, False):
                    walk_blocks(x, visit, _member_at(node, k, at))

    bib_ids = None if (bib_declared and bib_value is None) else set()
    if bib_ids is not None:
        if bib_declared:
            if isinstance(bib_value, dict) and isinstance(bib_value.get("entries"), list):
                bib_ids |= {e["id"] for e in bib_value["entries"] if isinstance(e, dict) and isinstance(e.get("id"), str)}
        else:
            def visit_bib(node):
                if node.get("type") == "semantic:bibliography" and isinstance(node.get("entries"), list):
                    bib_ids.update(e["id"] for e in node["entries"] if isinstance(e, dict) and isinstance(e.get("id"), str))
            walk_blocks(content, visit_bib)

    gls_ids = None if (gls_declared and gls_value is None) else set()
    if gls_ids is not None:
        if gls_declared:
            if isinstance(gls_value, dict) and isinstance(gls_value.get("terms"), list):
                gls_ids |= {t["id"] for t in gls_value["terms"] if isinstance(t, dict) and isinstance(t.get("id"), str)}
        else:
            # Section 8.3 rule 2: the in-document `semantic:term` blocks are the source.
            def visit_term(node):
                if node.get("type") == "semantic:term" and isinstance(node.get("id"), str):
                    gls_ids.add(node["id"])
            walk_blocks(content, visit_term)

    out = set()
    unjudged = _unjudged(content, _unsupported_types(data, cd))

    def walk(node, in_marks, at=None):
        if isinstance(node, list):
            for x in node:
                walk(x, in_marks, _element_at(at))
            return
        if not isinstance(node, dict) or id(node) in unjudged:
            return
        t = node.get("type")
        if in_marks and t == "citation" and isinstance(node.get("refs"), list) and bib_ids is not None:
            if any(isinstance(r, str) and r not in bib_ids for r in node["refs"]):
                out.add("citation")
        if in_marks and t == "glossary" and gls_ids is not None and isinstance(node.get("ref"), str) and node["ref"] not in gls_ids:
            out.add("glossary")
        if not in_marks and t == "semantic:term" and isinstance(node.get("see"), list) and gls_ids is not None:
            if any(isinstance(s, str) and s not in gls_ids for s in node["see"]):
                out.add("glossary")
        for key, child in node.items():
            if key != CONTENT_BARRIER_KEY and not _is_deleted(node, key, at, False):
                walk(child, key == "marks" and isinstance(child, list), _member_at(node, key, at))

    walk(content, False)
    return out


def legal_category_unlisted(data, cd):
    """A `legal:cite` whose category no Table of Authorities lists (Legal Extension section 5)."""
    content = _content_value(data, cd)
    if content is None or "cdx.legal" not in _supported_extensions(manifest_obj(data, cd)):
        return False
    unjudged = _unjudged(content, _unsupported_types(data, cd))
    cited = set()
    tables = []

    def walk(node, in_marks, at=None):
        if isinstance(node, list):
            for x in node:
                walk(x, in_marks, _element_at(at))
            return
        if not isinstance(node, dict):
            return
        t = node.get("type")
        if in_marks and t == "legal:cite" and id(node) not in unjudged and isinstance(node.get("category"), str):
            cited.add(node["category"])
        if not in_marks and t == "legal:tableOfAuthorities":
            tables.append(node)
        for key, child in node.items():
            if key != CONTENT_BARRIER_KEY and not _is_deleted(node, key, at, False):
                walk(child, key == "marks" and isinstance(child, list), _member_at(node, key, at))

    walk(content, False)
    if all(id(table) in unjudged for table in tables):
        return False
    listed = set()
    for table in tables:
        entries = table.get("categories")
        keys = [e.get("key") if isinstance(e, dict) else None for e in entries] if isinstance(entries, list) else [None]
        if not all(isinstance(k, str) for k in keys):
            return False  # it lists every category, or its list is malformed
        listed.update(keys)
    return bool(cited - listed)


def _footnote_findings(data, cd):
    """{'dangling', 'ambiguous', 'repeated'} for the footnote defects present (Semantic Extension 4.5.2).

    A mark with an `id` resolves by it alone, and any other mark by its `number` or `symbol`.
    A marker that more than one block has is ambiguous rather than dangling. 4.5.2 gives
    footnotes no side file, so there is no indeterminate case.
    """
    content = _content_value(data, cd)
    if content is None or "cdx.semantic" not in _supported_extensions(manifest_obj(data, cd)):
        return set()
    unjudged = _unjudged(content, _unsupported_types(data, cd))
    marks, blocks, uncounted = [], [], []

    def keys(node):
        """Its `id`, `number` and `symbol`, each None where it has no usable one. 1 and 1.0 are one JSON value."""
        i, n, s = (node.get(k) for k in ("id", "number", "symbol"))
        return (i if isinstance(i, str) else None,
                n if isinstance(n, (int, float)) and not isinstance(n, bool) else None,
                s if isinstance(s, str) else None)

    def visit(node, in_marks, in_array, parent_key, blocked):
        kind = node.get("type")
        if blocked:
            return
        if in_marks and kind == "footnote" and id(node) not in unjudged:
            marks.append(keys(node))
        elif not in_marks and kind == "semantic:footnote":
            compared = _defined_id(node, in_marks, in_array, parent_key, blocked) is not None
            (uncounted if id(node) in unjudged else blocks).append((*keys(node), compared))

    _walk_content(content, visit, asset_map=_complete_asset_map(data, cd))

    def clash(a, b):
        """Whether two blocks share a key that must be unique. Item 5 of section 4.3.1 covers two ids that it compares."""
        same = [x is not None and x == y for x, y in zip(a[:3], b[:3])]
        return same[0] and not (a[3] and b[3]) or (same[1] or same[2]) and None in (a[0], b[0])

    out = {"repeated"} if any(clash(a, b) for n, a in enumerate(blocks) for b in blocks[:n]) else set()
    for mark in marks:
        if mark[0] is not None:
            if all(b[0] != mark[0] for b in blocks + uncounted):
                out.add("dangling")
            continue
        if mark[1] is None and mark[2] is None:
            continue  # a malformed mark (4.5.1), which the classifier reports
        for k in (1, 2):
            if mark[k] is None:
                continue
            count = sum(b[k] == mark[k] for b in blocks)
            if count > 1:
                out.add("ambiguous")
            if count or any(b[k] == mark[k] for b in uncounted):
                break
        else:
            out.add("dangling")
    return out


def _document_id_holds(data, cd):
    """Whether `manifest.id` is the ID of this content and metadata (Security Extension section 3.7 step 1)."""
    dc_state, dc = _dc_state(data, cd)
    if (not is_valid_content_hash(manifest_obj(data, cd).get("id")) or _content_value(data, cd) is None
            or content_root_malformed(data, cd) or dc_state != "ok" or _dublin_core_defect(dc) == "malformed"
            or _has_no_document_id(data, cd)):
        return False
    return not document_id_mismatch(data, cd)


def _signatures(data, cd):
    """(the defects among the signature rows of State Machine section 5.4.2, each signature's id and state)."""
    m = manifest_obj(data, cd) or {}
    cdm = cd_map(cd)
    path = _signatures_path(m)
    if "cdx.security" not in _supported_extensions(m):
        # Note 1: any reader can see whether the file is there.
        locked = m.get("state") in ("frozen", "published")
        return ({"none-valid"} if locked and not (isinstance(path, str) and path in cdm) else set()), []
    text = part_text(data, cdm, path) if isinstance(path, str) and path not in _set_aside(data, cd) else None
    try:
        file = None if text is None else signature_oracle.parse(text)
    except signature_oracle.Refused:
        file = None

    def file_hash(layout, algorithm):
        if algorithm not in HASHLIB:
            raise OracleUnsupported(f"un-computable hash algorithm {algorithm!r}")
        return _hash_of(algorithm, store_bytes(data, cdm[layout])) if layout in cdm else None
    found, states = signature_oracle.findings(
        m, file, lambda: _document_id_holds(data, cd), file_hash, signature_oracle.suite_trust(_checked_at))
    if isinstance(file, dict) and "documentId" in file and is_valid_content_hash(m.get("id")) and file["documentId"] != m["id"]:
        found = found | {"id-copy"}
    ids = [i for i, _ in states if isinstance(i, str)]
    if len(ids) != len(set(ids)):
        found = found | {"id-duplicate"}
    return found, states


SIGNATURE_CODES = {
    "none-valid": "CDX-E-SIGNATURE-NONE-VALID",
    "projection-missing": "CDX-E-SIGNATURE-PROJECTION-MISSING",
    "policy-absent": "CDX-E-SIGNATURE-POLICY-ABSENT",
    "signer-unsatisfied": "CDX-E-REQUIRED-SIGNER-UNSATISFIED",
    "signer-pending": "CDX-E-REQUIRED-SIGNER-PENDING",
    "id-copy": "CDX-E-SIGNATURES-DOCUMENT-ID-MISMATCH",
    "id-duplicate": "CDX-E-SIGNATURE-ID-DUPLICATE",
}


def signature_codes(data, cd):
    return {SIGNATURE_CODES[f] for f in _signatures(data, cd)[0]}


DECLARATION_CODES = {
    "extension": "CDX-E-MANIFEST-EXTENSION-MALFORMED",
    "extension-repeat": "CDX-E-MANIFEST-EXTENSION-DUPLICATE",
    "layout-repeat": "CDX-E-MANIFEST-PRESENTATION-DUPLICATE",
    "layout-type": "CDX-E-MANIFEST-PRESENTATION-TYPE-UNKNOWN",
    "layout-default": "CDX-E-MANIFEST-PRESENTATION-DEFAULT-AMBIGUOUS",
}
POLICY_CODES = {
    "set": "CDX-E-MANIFEST-REQUIRED-SIGNER-SET-INVALID",
    "kind": "CDX-E-MANIFEST-REQUIRED-SIGNER-KIND-AMBIGUOUS",
    "identity": "CDX-E-MANIFEST-REQUIRED-SIGNER-ID-MALFORMED",
    "repeat": "CDX-E-MANIFEST-REQUIRED-SIGNER-DUPLICATE",
}


CONFIRMERS = {
    **{code: (lambda data, cd, code=code: code in signature_codes(data, cd)) for code in SIGNATURE_CODES.values()},
    "CDX-E-FOOTNOTE-REFERENCE-DANGLING": lambda data, cd: "dangling" in _footnote_findings(data, cd),
    "CDX-E-FOOTNOTE-REFERENCE-AMBIGUOUS": lambda data, cd: "ambiguous" in _footnote_findings(data, cd),
    "CDX-E-FOOTNOTE-KEY-DUPLICATE": lambda data, cd: "repeated" in _footnote_findings(data, cd),
    "CDX-E-CONTENT-ROOT-MALFORMED": content_root_malformed,
    "CDX-E-PART-STRING-NOT-NFC": lambda data, cd: "non-nfc" in stored_text_violations(data, cd),
    "CDX-E-PART-STRING-ILL-FORMED": lambda data, cd: "ill-formed" in stored_text_violations(data, cd),
    "CDX-E-PART-DUPLICATE-KEYS": any_part_has_duplicate_key,
    "CDX-E-PART-MISSING-BOUND": part_missing_bound,
    "CDX-E-ASSET-INDEX-UNUSABLE": asset_index_unusable,
    "CDX-E-ASSET-INDEX-HASH-MISMATCH": asset_index_hash_mismatch,
    "CDX-E-ASSET-HASH-MISMATCH": asset_hash_mismatch,
    "CDX-E-ASSET-VARIANT-MISSING": asset_variant_missing,
    "CDX-E-ASSET-SIZE-MISMATCH": asset_size_mismatch,
    "CDX-E-ASSET-TYPE-MISMATCH": asset_type_mismatch,
    "CDX-E-ASSET-INDEX-PATH-DIVERGENT": asset_index_path_divergent,
    "CDX-E-ASSET-REFERENCE-DANGLING": _asset_reference_findings,
    "CDX-E-PRESENTATION-HASH-MISMATCH": presentation_hash_mismatch,
    "CDX-E-PRESENTATION-UNDECLARED": presentation_undeclared,
    "CDX-E-PRESENTATION-TYPE-MISMATCH": presentation_type_mismatch,
    "CDX-E-PRESENTATION-STALE": presentation_stale,
    "CDX-E-PRESENTATION-REFERENCE-DANGLING": _presentation_reference_findings,
    "CDX-E-ACCESS-CONTROL-HASH-MISMATCH": access_control_hash_mismatch,
    "CDX-E-CONFIG-PART-MISSING": config_part_missing,
    "CDX-E-CONFIG-FILE-HASH-MISMATCH": config_file_hash_mismatch,
    "CDX-E-LEGAL-CATEGORY-UNLISTED": legal_category_unlisted,
    "CDX-E-CITATION-REFERENCE-DANGLING": lambda data, cd: "citation" in _semantic_reference_findings(data, cd),
    "CDX-E-GLOSSARY-REFERENCE-DANGLING": lambda data, cd: "glossary" in _semantic_reference_findings(data, cd),
    "CDX-E-MANIFEST-FIELD-MISSING": manifest_field_missing,
    "CDX-E-MANIFEST-ID-MALFORMED": manifest_id_malformed,
    "CDX-E-MANIFEST-LINEAGE-MALFORMED": lineage_malformed,
    "CDX-E-MANIFEST-TIMESTAMP-MALFORMED": manifest_timestamp_malformed,
    "CDX-E-ASSET-PATH-TRAVERSAL": asset_path_unsafe,
    "CDX-E-METADATA-PART-MISSING": metadata_part_missing,
    "CDX-E-METADATA-PART-UNPARSEABLE": metadata_part_unparseable,
    "CDX-E-METADATA-TERM-MISSING": metadata_term_missing,
    "CDX-E-PART-MISSING-UNBOUND": part_missing_unbound,
    "CDX-E-EXTENSION-DATA-PART-UNPARSEABLE": extension_data_part_unparseable,
    "CDX-E-ANNOTATION-ANCHOR-DANGLING": annotation_anchor_dangling,
    "CDX-E-ANCHOR-DANGLING": lambda data, cd: "anchor" in _content_reference_findings(data, cd),
    "CDX-E-BLOCK-REFERENCE-DANGLING": lambda data, cd: "block" in _content_reference_findings(data, cd),
    "CDX-E-CROSS-REFERENCE-DANGLING": lambda data, cd: "xref" in _content_reference_findings(data, cd),
    "CDX-E-ID-COLLISION": lambda data, cd: "collision" in _content_reference_findings(data, cd),
    **{f"CDX-E-{name}-POSITION-{defect.upper()}": (lambda data, cd, found=f"{defect}:{kind}": found in _anchor_position_findings(data, cd))
       for kind, name in (("anchor", "ANCHOR"), ("block", "BLOCK-REFERENCE"), ("xref", "CROSS-REFERENCE"))
       for defect in ("invalid", "out-of-range")},
    "CDX-E-ANNOTATION-ANCHOR-POSITION-INVALID": annotation_anchor_position_invalid,
    **{code: (lambda data, cd, found=found: found in classify_content(data, cd))
       for found, code in CLASSIFIER_CODES.items()},
    "CDX-E-PART-NUMBER-NON-REPRESENTABLE": content_has_non_representable_number,
    "CDX-E-CONTENT-PART-MISSING": content_part_missing,
    "CDX-E-CONTENT-PART-UNPARSEABLE": content_unparseable,
    "CDX-E-MANIFEST-ABSENT": lambda data, cd: not any(e["name"] == "manifest.json" for e in cd),
    "CDX-E-MANIFEST-UNPARSEABLE": manifest_unparseable,
    "CDX-E-MANIFEST-STATE-UNKNOWN": state_unknown,
    "CDX-E-MANIFEST-VERSION-MALFORMED": version_malformed,
    "CDX-E-MANIFEST-REFERENCE-MALFORMED": lambda data, cd: (
        _metadata_reference_malformed(data, cd) or manifest_member_mistyped(data, cd)
        or "shape" in _bound_reference_defects(data, cd)),
    "CDX-E-MANIFEST-HASH-MALFORMED": lambda data, cd: "hash" in _bound_reference_defects(data, cd),
    "CDX-E-MANIFEST-REFERENCE-HASH-CONFLICT": hash_conflict,
    "CDX-E-CONFIG-REFERENCE-UNBOUND": lambda data, cd: "unbound" in _config_slot_scan(data, cd)[1],
    **{code: (lambda data, cd, found=found: found in _declaration_defects(data, cd)) for found, code in DECLARATION_CODES.items()},
    **{code: (lambda data, cd, found=found: _policy_defect(data, cd) == found) for found, code in POLICY_CODES.items()},
    "CDX-E-MANIFEST-PATH-TRAVERSAL": lambda data, cd: manifest_path_unsafe(data, cd) or "traversal" in _config_slot_scan(data, cd)[1],
    "CDX-E-VERSION-MAJOR-UNSUPPORTED": major_unsupported,
    "CDX-E-VERSION-MINOR-UNSUPPORTED": minor_unsupported,
    "CDX-E-EXTENSION-REQUIRED-UNSUPPORTED": required_extension_unsupported,
    "CDX-E-EXTENSION-OPTIONAL-UNSUPPORTED": optional_extension_unsupported,
    "CDX-E-EXTENSION-DATA-VERSION-MISMATCH": extension_data_version_mismatch,
    "CDX-E-FILE-HASH-MISMATCH": file_hash_mismatch,
    "CDX-E-DOCUMENT-ID-MISMATCH": document_id_mismatch,
    "CDX-E-DOCUMENT-ID-UNCOMPUTABLE": document_id_uncomputable,
}


def confirm_clean(name, data, tolerated=frozenset()):
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            z.namelist()
    except Exception as exc:  # noqa: BLE001
        return f"expected a clean archive, zipfile could not read it: {exc}"
    cd = parse_cd(data)
    cdm = cd_map(cd)
    mtext = part_text(data, cdm, "manifest.json")
    if mtext is None:
        return "clean case has no readable manifest.json"
    if has_duplicate_key(mtext):
        return "clean case manifest has a duplicate key"
    try:
        manifest = _loads(mtext)
    except Exception as exc:  # noqa: BLE001
        return f"clean case manifest is not valid JSON: {exc}"
    # Parseable JSON is not necessarily an OBJECT. Without this the arms below call
    # `.get` on a list and raise AttributeError, and `check` does not wrap this call —
    # so a clean fixture whose manifest was an array aborted the entire oracle run with
    # a traceback rather than reporting a refusal. Found by driving this guard from
    # `reject-manifest-not-object`, which is exactly what the selftest below does.
    if not isinstance(manifest, dict):
        return "clean case manifest is not a JSON object"
    path = (manifest.get("content") or {}).get("path") if isinstance(manifest.get("content"), dict) else None
    if not isinstance(path, str) or path not in cdm:
        return "clean case manifest does not reference an existing content part"
    if manifest_path_unsafe(data, cd):
        return "clean case manifest declares an unsafe path"
    if manifest_field_missing(data, cd):
        return "clean case manifest is missing a required field"
    if manifest_id_malformed(data, cd):
        return "clean case manifest has a malformed id"
    if manifest_timestamp_malformed(data, cd):
        return "clean case manifest has a timestamp that is not a string"
    if _bound_reference_defects(data, cd):
        return "clean case manifest has a malformed content, layout, access-control or asset index reference"
    declaration_defects = _declaration_defects(data, cd)
    if declaration_defects:
        return f"clean case manifest has declaration defect(s): {sorted(declaration_defects)}"
    if hash_conflict(data, cd):
        return "clean case manifest declares one path with two hashes"
    if _policy_defect(data, cd) is not None:
        return f"clean case manifest has a signer policy with a defect in: {_policy_defect(data, cd)}"
    if lineage_malformed(data, cd):
        return "clean case manifest has a malformed lineage"
    ctext = part_text(data, cdm, path)
    if ctext is None or has_duplicate_key(ctext):
        return "clean case content part is missing or has a duplicate key"
    try:
        _loads(ctext)
    except Exception as exc:  # noqa: BLE001
        return f"clean case content part is not valid JSON: {exc}"
    # §5.4.3: a duplicate key in ANY part REJECTs, so a genuinely clean fixture must
    # have none anywhere — not only in the manifest and content. Scan every JSON part
    # AND every manifest-declared part path, matching the reader's sweep (a part need
    # not be named `.json`).
    declared_clean = _declared_part_paths(data, cd)
    for e in cd:
        if (e["name"].endswith(".json") or e["name"] in declared_clean) and e["method"] == 0:
            text = part_text(data, {e["name"]: e}, e["name"])
            if text is not None and has_duplicate_key(text):
                return f"clean case part {e['name']} has a duplicate key"
    # B1b-3c-1a: a genuinely clean fixture's content root must satisfy its envelope.
    # This arm is not optional and is checked BEFORE the classifier below: classify_content
    # descends only when `blocks` is a list, so a clean fixture whose envelope silently
    # broke would report no classifier findings and be confirmed loadable — the walk going
    # quiet is indistinguishable from the walk finding nothing.
    if content_root_malformed(data, cd):
        return "clean case content root violates its envelope (not an object, or version/blocks absent or mistyped)"
    # B1b-3c-1a: a genuinely clean fixture's hashed basis must satisfy section 4.3.2's
    # stored-byte TEXT invariants in every state, so a clean case carrying one is not
    # clean. Without this arm the astral positive control would have NO independent
    # confirmation: it exists to prove a well-formed surrogate PAIR is accepted, and a
    # reader that silently stopped checking well-formedness would still pass it.
    text_violations = stored_text_violations(data, cd)
    if text_violations:
        return f"clean case hashed basis violates the stored-byte text invariants: {sorted(text_violations)}"
    if content_has_non_representable_number(data, cd):
        return "clean case content carries a non-representable hashed number"
    # B1b-3c-1a: a clean fixture's anchor positions must be valid and in bounds. Without
    # this arm the two positive controls (an in-bounds range, and one ending exactly at
    # the text length) would have NO independent confirmation — both exist to prove a
    # check does NOT fire, which a reader that stopped checking entirely also satisfies.
    position_findings = _anchor_position_findings(data, cd)
    if position_findings:
        return f"clean case content has anchor-position finding(s): {sorted(position_findings)}"
    if annotation_anchor_position_invalid(data, cd):
        return "clean case out-of-hash annotation anchor carries a defective position"
    # B1b-2: a genuinely clean fixture's content tree must carry no unknown/malformed
    # block or mark — otherwise it would not be CLEAN. Independently re-derive.
    findings = classify_content(data, cd) - tolerated
    if findings:
        return f"clean case content has block/mark classifier finding(s): {sorted(findings)}"
    # B1b-3b-1: a genuinely clean document must have required metadata, no dangling
    # reference of any kind, no id collision, and no unreadable out-of-hash part — a
    # reader that skipped any of these checks would otherwise pass this fixture.
    dc_state, dc_value = _dc_state(data, cd)
    if dc_state in ("no-manifest", "unreferenced", "mistyped", "absent"):
        return "clean case has no readable Dublin Core part"
    if dc_state == "unparseable":
        return "clean case Dublin Core part is not a JSON object"
    if dc_state == "ok" and _dublin_core_defect(dc_value) is not None:
        return "clean case Dublin Core is malformed or omits a required term (title / creator)"
    if part_missing_unbound(data, cd):
        return "clean case declares a path-only part reference that the archive omits"
    if extension_data_part_unparseable(data, cd):
        return "clean case has an unparseable out-of-hash extension data part"
    if extension_data_version_mismatch(data, cd):
        return "clean case has an extension data file of another version than the manifest declares"
    if annotation_anchor_dangling(data, cd):
        return "clean case has an out-of-hash annotation anchored at no content id"
    refs = _content_reference_findings(data, cd)
    if refs:
        return f"clean case content has reference finding(s): {sorted(refs)}"
    if document_id_uncomputable(data, cd):
        return "clean case content has no document id: a reserved canonical name, or `marks` that is not an array"
    # B1b-3b-2: a genuinely clean document's hash-bound material must all be present and
    # verified — every asset index, asset and variant; every declared presentation layer;
    # every config-slot side file — and every asset, presentation and cross-reference must
    # resolve. Without these arms a reader that skipped the whole asset chain would still
    # pass positive-asset-resolved.
    if asset_path_unsafe(data, cd):
        return "clean case has an asset index with an unsafe path"
    if part_missing_bound(data, cd):
        return "clean case is missing a hash-bound part (asset index, listed asset, presentation layer, or access-control file)"
    if asset_index_unusable(data, cd):
        return "clean case has an asset index that cannot be used to resolve the category"
    if asset_index_path_divergent(data, cd):
        return "clean case declares an asset index path that differs from the derived location"
    if asset_index_hash_mismatch(data, cd):
        return "clean case asset index does not match its declared hash"
    if asset_hash_mismatch(data, cd):
        return "clean case asset or variant does not match its declared hash"
    if asset_variant_missing(data, cd):
        return "clean case lists an image variant the archive omits"
    if asset_size_mismatch(data, cd):
        return "clean case asset or variant is not of its declared size"
    if asset_type_mismatch(data, cd):
        return "clean case asset or variant is not of its declared type"
    if _asset_reference_findings(data, cd):
        return "clean case content references an asset that resolves to no registered asset"
    if presentation_hash_mismatch(data, cd):
        return "clean case presentation layer does not match its declared hash"
    if access_control_hash_mismatch(data, cd):
        return "clean case access-control file does not match its declared hash"
    if presentation_type_mismatch(data, cd):
        return "clean case presentation layer is not of the type its manifest entry declares"
    if presentation_stale(data, cd):
        return "clean case declares a precise layout that was generated for another document ID"
    if presentation_undeclared(data, cd):
        return "clean case ships a presentation file no manifest.presentation[] entry declares"
    if _presentation_reference_findings(data, cd):
        return "clean case presentation targets a block id the content does not define"
    config_findings = _config_slot_scan(data, cd)[1]
    if config_findings:
        return f"clean case config slot has binding defect(s): {sorted(config_findings)}"
    if config_part_missing(data, cd):
        return "clean case declares a config-slot side file that is absent or unparseable"
    if config_file_hash_mismatch(data, cd):
        return "clean case config-slot side file does not match its declared hash"
    semantic = _semantic_reference_findings(data, cd)
    if semantic:
        return f"clean case has dangling cross-reference(s): {sorted(semantic)}"
    if legal_category_unlisted(data, cd):
        return "clean case cites a legal category that no Table of Authorities lists"
    # Without this arm the positive footnote fixture had NO independent confirmation: the
    # footnote confirmer was wired into CONFIRMERS (which only ever checks that an EXPECTED
    # defect is present) but not here, so a clean fixture whose footnotes silently stopped
    # resolving would still be reported loadable — the one check that would catch a shared
    # error between the two implementations.
    footnotes = _footnote_findings(data, cd)
    if footnotes:
        return f"clean case has footnote resolution defect(s): {sorted(footnotes)}"
    # B1b-3a: a clean fixture's declared file hash must match the stored bytes, and — for
    # a document carrying a real id — the recomputed canonical document id must match it.
    # Otherwise a reader that skips hash/id verification would wrongly pass this fixture.
    if file_hash_mismatch(data, cd):
        return "clean case content.hash does not match the stored content bytes"
    declared_id = manifest.get("id")
    if declared_id == "pending" and manifest.get("state") != "draft":
        return "clean case id is still pending after draft"
    if isinstance(declared_id, str) and is_valid_content_hash(declared_id):
        try:
            recomputed = _recompute_id(_loads(ctext), _dublin_core_value(data, cd), declared_id.split(":", 1)[0], _counted_assets(data, cd))
            if recomputed != declared_id:
                return "clean case recomputed document id does not match manifest.id"
        except OracleUnsupported as exc:
            if name not in ID_NOT_RECOMPUTED:
                return f"clean case document id cannot be recomputed ({exc}); extend the oracle"
    return None


# Clean fixtures whose content _canonical_content does not model.
ID_NOT_RECOMPUTED = {"positive-aliased-assets-merge", "positive-semantic-references-resolved"}

# Finding code -> the classifier class it reports, for the types a reader ignores.
IGNORED_TYPE_CLASSES = {
    "CDX-E-MARK-TYPE-UNKNOWN-NAMESPACED": "mark_ns",
    "CDX-E-BLOCK-TYPE-UNKNOWN-NAMESPACED": "block_ns",
}


def check_case(name, codes, disposition, data):
    """(number of expected defects confirmed, failure messages) for one fixture."""
    try:
        problem = signature_problem(codes, disposition, data)
    except OracleUnsupported as exc:
        problem = f"the signature check cannot model this fixture ({exc}); extend the oracle"
    failures = [] if problem is None else [problem]
    if not codes:
        err = confirm_clean(name, data)
        return 0, failures + ([] if err is None else [err])
    confirmed = 0
    cd = parse_cd(data)
    for code in codes:
        confirm = CONFIRMERS.get(code)
        if confirm is None:
            failures.append(f"no independent confirmer for {code} (add one to CONFIRMERS)")
            continue
        try:
            present = confirm(data, cd)
        except OracleUnsupported as exc:
            # A negative fixture whose content the id recompute does not model —
            # a loud signal to extend the oracle, never a silent pass.
            failures.append(f"confirmer for {code} cannot model this fixture ({exc}); extend the oracle")
            continue
        if present:
            confirmed += 1
        else:
            failures.append(f"could not independently confirm {code} in case.cdx")
    # The suite's own comparison tolerates an unexpected finding (ADAPTER.md, Level 1).
    for code, declared in (("CDX-E-ASSET-HASH-MISMATCH", "hash"), ("CDX-E-ASSET-SIZE-MISMATCH", "size"),
                           ("CDX-E-ASSET-TYPE-MISMATCH", "type")):
        if code not in codes and CONFIRMERS[code](data, cd):
            failures.append(f"an asset does not match the {declared} its index declares, and the case does not "
                            f"expect {code}")
    # What a reader ignores leaves the document loadable, so all else must be clean.
    ignored = set(codes) - {"CDX-E-EXTENSION-OPTIONAL-UNSUPPORTED"}
    if ignored <= set(IGNORED_TYPE_CLASSES):
        err = confirm_clean(name, data, frozenset(IGNORED_TYPE_CLASSES[c] for c in ignored))
        if err is not None:
            failures.append(err)
    return confirmed, failures


def _has_projection(data):
    """Whether the manifest has a projection (Security Extension section 9.7). Without one, no signature is valid."""
    try:
        signature_oracle.project(manifest_obj(data, parse_cd(data)))
    except signature_oracle.Refused:
        return False
    return True


def signature_problem(codes, disposition, data):
    """What is wrong with the signatures of a fixture that expects `codes` and `disposition`, or None."""
    found = signature_codes(data, parse_cd(data))
    passes = disposition["atMost"] in ("IGNORE", "WARNING")
    if not passes and not codes:
        only = found <= {SIGNATURE_CODES["policy-absent"]}
        return "expects a failure and names no finding, and no signature defect is present" if only else None
    tolerated = set() if passes else {SIGNATURE_CODES["policy-absent"]}
    rejected = disposition["atLeast"] == "REJECT"
    unprojectable = rejected and any(c.startswith(("CDX-E-MANIFEST-", "CDX-E-ASSET-INDEX-PATH-")) for c in codes) and not _has_projection(data)
    if unprojectable or {SIGNATURE_CODES["signer-unsatisfied"], "CDX-E-MANIFEST-ID-MALFORMED"} & set(codes):
        tolerated.add(SIGNATURE_CODES["none-valid"])
    extra = sorted(found - set(codes) - tolerated)
    return f"has a signature defect that the case does not expect: {extra}" if extra else None


SEVERITY = ("IGNORE", "WARNING", "INTEGRITY-ERROR", "REJECT")


def _dispositions():
    """{code: (disposition below frozen, disposition in a frozen or published document)}."""
    with open(os.path.join(CONFORMANCE, "errors.json"), encoding="utf-8") as f:
        codes = json.load(f)["codes"]
    return {code: (c.get("disposition"), c.get("frozenDisposition", c.get("disposition"))) for code, c in codes.items()}


# Fixtures without a failure in which a reader has, or may have, something to report, for which
# section 5.4.2 names no disposition.
REPORTED = {"positive-frozen-document-id-blake3", "positive-frozen-second-signature-not-valid",
            "positive-frozen-second-signature-certificate-unknown", "positive-review-signer-certificate-expired",
            "positive-frozen-presentation-document-id-blake3", "positive-frozen-presentation-entry-unchecked", "positive-frozen-signature-rule-order", "positive-frozen-signature-states", "positive-frozen-signing-time-after-timestamp-time",
            "positive-frozen-signing-time-future", "positive-frozen-signing-time-past", "positive-frozen-timestamp-unverifiable",
            "positive-manifest-unchecked-members",
            "positive-manifest-unchecked-advisory-members",
            "positive-review-presentation-stale",
            "positive-review-signature-not-valid", "positive-review-signature-without-manifest"}


# Signatures whose state depends on what the reader supports: a reader without BLAKE3 cannot
# recompute the document ID, and one without Ed25519 cannot decode the key.
STATE_DEPENDS = {
    ("positive-frozen-document-id-blake3", "sig-1"): ("valid", "unknown"),
    ("positive-frozen-presentation-document-id-blake3", "sig-1"): ("valid", "unknown"),
    ("integrity-error-signature-key-type", "sig-1"): ("invalid", "unknown"),
    ("integrity-error-signature-did-jwk-key-type", "sig-1"): ("invalid", "unknown"),
    ("integrity-error-signature-certificate-key-type", "sig-1"): ("invalid", "unknown"),
    ("integrity-error-signer-certificate-names-of-anchor", "sig-1"): ("untrusted", "unknown"),
}


def state_problems(name, expected, states):
    """What is wrong with the signature states that a fixture expects, given (id, state) for each signature."""
    if [e["id"] for e in expected] != [i for i, _ in states]:
        return [f"expects states for the signatures {[e['id'] for e in expected]}, and the document has {[i for i, _ in states]}"]
    problems = []
    for e, (i, state) in zip(expected, states):
        allowed = tuple(e["anyOf"]) if "anyOf" in e else (e["state"],)
        if state not in allowed or allowed != STATE_DEPENDS.get((name, i), (state,)):
            problems.append(f"expects {' or '.join(allowed)} for {i}, which is {state}")
    return problems


def _holds(interval, assigned):
    """Whether an authored interval is the assigned disposition, with the escalation of an
    integrity error that State Machine section 5.4.1 allows."""
    most = "REJECT" if assigned == "INTEGRITY-ERROR" else assigned
    return (interval["atLeast"], interval["atMost"]) == (assigned, most)


def interval_problems(name, expect, state, dispositions, unlisted=()):
    """What is wrong with the severities of a fixture that expects `expect`, for a document in `state`.
    `unlisted` has the codes of the signature defects found, for a fixture that lists no finding."""
    column = state in ("frozen", "published")
    problems, assigned = [], []
    for finding in expect["findings"]:
        value = dispositions.get(finding["code"], (None, None))[column]
        if value not in SEVERITY:
            problems.append(f"expects {finding['code']}, which has no disposition")
            continue
        assigned.append(value)
        if not _holds(finding, value):
            problems.append(f"{finding['code']} is {value} in a {state} document, not {finding['atLeast']}..{finding['atMost']}")
    document = expect["documentDisposition"]
    if name in REPORTED:
        right, value = document == {"atLeast": "IGNORE", "atMost": "WARNING"}, "IGNORE..WARNING"
    else:
        value = max(assigned or [dispositions[code][column] for code in unlisted] or ["IGNORE"], key=SEVERITY.index)
        right = _holds(document, value)
    if not right:
        problems.append(f"its findings make the document {value}, not {document['atLeast']}..{document['atMost']}")
    return problems


def check_fixture(name, expect, data, dispositions):
    """(number of expected defects confirmed, failure messages) for one fixture and its expected verdict."""
    confirmed, problems = check_case(name, [f["code"] for f in expect["findings"]], expect["documentDisposition"], data)
    cd = parse_cd(data)
    state = (manifest_obj(data, cd) or {}).get("state")
    try:
        found, states = _signatures(data, cd)
    except OracleUnsupported:
        return confirmed, problems  # check_case has reported it
    unlisted = () if expect["findings"] else {SIGNATURE_CODES[f] for f in found}
    if "signatures" in expect:
        problems = problems + state_problems(name, expect["signatures"], states)
    return confirmed, problems + interval_problems(name, expect, state, dispositions, unlisted)


# When the archive is checked, in seconds of Unix time.
_checked_at = time.time()


def _load_case(name):
    """(expected verdict, archive bytes) of one committed fixture. Sets the clock to the time that the case names, or to now."""
    global _checked_at
    with open(os.path.join(FIXTURES, name, "case.json"), encoding="utf-8") as f:
        case = json.load(f)
    named = case.get("verificationTime")
    _checked_at = time.time() if named is None else signature_oracle.unix_time(named)
    with open(os.path.join(FIXTURES, name, "case.cdx"), "rb") as f:
        return case["expect"], f.read()


def check():
    if not os.path.isdir(FIXTURES):
        print(f"FAIL: no fixtures directory at {FIXTURES}")
        return 1  # the document track is committed; a missing directory is a failure
    failures = 0
    n_malformed = 0
    n_clean = 0
    dispositions = _dispositions()
    for name in sorted(os.listdir(FIXTURES)):
        if not os.path.isdir(os.path.join(FIXTURES, name)):
            continue
        expect, data = _load_case(name)
        confirmed, problems = check_fixture(name, expect, data, dispositions)
        n_malformed += confirmed
        n_clean += expect["documentDisposition"]["atMost"] == "IGNORE" and not expect["findings"] and not problems
        for problem in problems:
            print(f"FAIL {name}: {problem}")
        failures += len(problems)
    if failures:
        print(f"{failures} failure(s).")
        return 1
    print(f"confirmed {n_malformed} injected defect(s) present; {n_clean} clean document(s) loadable.")
    return 0


# Drives the clean-case guards in `confirm_clean` from the MALFORMED corpus. Each row is
# (fixture, message fragment, what the fixture carries).
#
# Why this table has to exist: an arm of `confirm_clean` only ever runs on a CLEAN fixture,
# and a fixture carrying the defect that arm looks for is by definition not clean. So no
# corpus case reaches the arm with its defect present, and deleting the arm outright left
# every gate green — the arms added by B1b-3c-1a were unmutatable in exactly that way.
# archive_oracle.py records the same trap — "Drive the REAL clean-case guard, not its
# parts" — though its own selftest is a single targeted probe rather than a table.
#
# The fragment matters as much as the fixture. `confirm_clean` returns on its FIRST failing
# arm, so `is not None` is satisfied by ANY later arm and would still pass with the arm
# under test deleted — the assertion has to be attributable to the arm it is pinning.
CLEAN_GUARD_CASES = (
    # Listed in the order `confirm_clean` runs them, so this table reads alongside it.
    # --- the archive, the manifest and the content part ---
    ("reject-manifest-absent", "has no readable manifest.json",
     "no manifest.json at all"),
    ("reject-manifest-duplicate-keys", "manifest has a duplicate key",
     "a duplicate key in the manifest"),
    ("reject-manifest-unparseable", "manifest is not valid JSON",
     "a manifest that is not valid JSON"),
    ("reject-manifest-not-object", "manifest is not a JSON object",
     "a manifest that parses as an array rather than an object"),
    ("reject-content-part-missing", "manifest does not reference an existing content part",
     "a content reference naming a part the archive omits"),
    ("reject-provenance-path-traversal", "manifest declares an unsafe path",
     "a path-only reference that escapes the archive root"),
    ("reject-manifest-created-missing", "manifest is missing a required field",
     "a manifest without `created`"),
    ("reject-manifest-id-malformed", "manifest has a malformed id",
     "a manifest whose `id` is not a hash"),
    ("reject-manifest-modified-mistyped", "manifest has a timestamp that is not a string",
     "a manifest whose `modified` is null"),
    ("reject-access-control-hash-malformed", "manifest has a malformed content, layout, access-control or asset index reference",
     "an access-control reference whose `hash` is not a hash"),
    ("reject-extension-duplicate", "declaration defect(s): ['extension-repeat']",
     "an extension that is declared twice"),
    ("reject-config-hash-conflict", "declares one path with two hashes",
     "a config file with two hashes"),
    ("reject-signer-policy-empty", "signer policy with a defect in: set",
     "a signer policy that names no signer"),
    ("warn-lineage-parent-malformed", "manifest has a malformed lineage",
     "a lineage whose `parent` is not a hash"),
    ("reject-duplicate-json-keys", "content part is missing or has a duplicate key",
     "a duplicate key in the content part"),
    ("reject-content-unparseable", "content part is not valid JSON",
     "a content part that is not valid JSON"),
    # Two drivers, because the sweep is over EVERY declared part rather than the two
    # named ones: a guard narrowed back to manifest+content still passes the first.
    ("reject-dublincore-duplicate-keys", "part metadata/dublin-core.json has a duplicate key",
     "a duplicate key in the Dublin Core part"),
    ("reject-declared-part-duplicate-keys", "part metadata/doc.jsonld has a duplicate key",
     "a duplicate key in a manifest-declared part that is not named .json by convention"),
    ("reject-config-part-duplicate-keys", "part academic/numbering.dat has a duplicate key",
     "a duplicate key in a config-slot side file that is not named .json"),

    # --- B1b-3c-1a: content-part validity ---
    ("reject-content-root-blocks-missing", "content root violates its envelope",
     "a content root whose `blocks` is absent"),
    ("reject-content-key-non-nfc", "stored-byte text invariants: ['non-nfc']",
     "a non-NFC object KEY in the content half of the hashed basis"),
    ("reject-content-text-ill-formed-and-non-nfc", "stored-byte text invariants: ['ill-formed']",
     "an ill-formed UTF-16 sequence in the hashed basis"),
    ("reject-metadata-term-non-nfc-array-element", "stored-byte text invariants: ['non-nfc']",
     "a non-NFC Dublin Core term in the METADATA half of the hashed basis"),
    ("reject-non-representable-number", "non-representable hashed number",
     "an integer above 2^53 - 1 at the content root"),
    # The three position rows assert the KIND as well as the arm. All three take the SAME
    # arm, so without the kind any one of them would be satisfied by any position defect at
    # all and would pin nothing about the field it names. That keeps these rows honest; it
    # is not extra routing coverage, which CONFIRMERS already provides — misrouting `block`
    # to `anchor` was measured to fail check() on its own, with the selftest disabled.
    ("warn-anchor-position-out-of-range", "anchor-position finding(s): ['out-of-range:anchor']",
     "an out-of-range position on a mark anchor"),
    ("warn-block-reference-position-out-of-range", "anchor-position finding(s): ['out-of-range:block']",
     "an out-of-range position on a block reference"),
    ("warn-cross-reference-position-out-of-range", "anchor-position finding(s): ['out-of-range:xref']",
     "an out-of-range position on a semantic cross-reference"),
    ("warn-annotation-anchor-position-malformed", "out-of-hash annotation anchor carries a defective position",
     "a structurally malformed position on an out-of-hash annotation anchor"),

    # --- B1b-2: the block/mark classifier, one row per tag it can return ---
    # Two rows, because `block_bare` is emitted from two different places — a non-object in a
    # block position (fail closed) and an unknown bare type (refused) — and one row cannot
    # tell which path went silent.
    ("reject-block-position-non-object", "classifier finding(s): ['block_bare']",
     "a non-object in a block position"),
    ("reject-block-type-unknown-bare", "classifier finding(s): ['block_bare']",
     "an unknown BARE block type"),
    ("warn-block-figure-cardinality", "classifier finding(s): ['block_malformed']",
     "a known block type violating its own cardinality rule"),
    ("ignore-block-namespaced-opaque-subtree", "classifier finding(s): ['block_ns']",
     "an unknown NAMESPACED block type"),
    ("reject-mark-type-unknown-bare", "classifier finding(s): ['mark_bare']",
     "an unknown BARE mark type"),
    ("warn-mark-anchor-no-id", "classifier finding(s): ['mark_malformed']",
     "a known mark type missing a required field"),
    ("ignore-mark-type-unknown-namespaced", "classifier finding(s): ['mark_ns']",
     "an unknown NAMESPACED mark type"),

    # --- B1b-3b-1: metadata, out-of-hash parts and content references ---
    ("reject-metadata-reference-malformed", "has no readable Dublin Core part",
     "a Dublin Core reference that resolves to nothing"),
    ("warn-metadata-part-unparseable", "Dublin Core part is not a JSON object",
     "a Dublin Core part that is not a JSON object"),
    ("warn-metadata-term-malformed", "Dublin Core is malformed or omits a required term",
     "a Dublin Core part missing a required term"),
    ("warn-custom-metadata-part-missing", "declares a path-only part reference that the archive omits",
     "a path-only part reference the archive omits"),
    ("warn-extension-data-part-unparseable", "unparseable out-of-hash extension data part",
     "an unparseable out-of-hash extension data part"),
    ("warn-extension-data-version-newer", "extension data file of another version",
     "an extension data file newer than the manifest declares"),
    ("warn-annotation-anchor-dangling", "out-of-hash annotation anchored at no content id",
     "an out-of-hash annotation anchored at no content id"),
    # One row per reference tag, for the same reason the position rows carry their kind.
    ("warn-anchor-dangling", "reference finding(s): ['anchor']",
     "a dangling core anchor"),
    ("warn-block-reference-dangling", "reference finding(s): ['block']",
     "a dangling extension block reference"),
    ("warn-cross-reference-dangling", "reference finding(s): ['xref']",
     "a dangling semantic cross-reference"),
    ("integrity-error-id-collision", "reference finding(s): ['collision']",
     "two content nodes sharing an id"),
    ("warn-document-id-uncomputable-text-id", "content has no document id",
     "a text node id spelling a canonical name"),

    # --- B1b-3b-2: hash-bound assets, presentation layers and config slots ---
    ("reject-asset-path-inner-parent-segment", "asset index with an unsafe path",
     "an asset index with a path that has a `..` segment"),
    ("warn-asset-index-missing", "missing a hash-bound part",
     "a hash-bound part the archive omits"),
    ("warn-asset-index-unusable", "asset index that cannot be used to resolve the category",
     "an asset index that cannot resolve its category"),
    ("reject-asset-index-path-divergent", "asset index path that differs from the derived location",
     "an asset index declared at a path other than its derived location"),
    ("warn-asset-index-hash-mismatch", "asset index does not match its declared hash",
     "an asset index whose bytes do not match its declared hash"),
    ("warn-asset-hash-mismatch", "asset or variant does not match its declared hash",
     "an asset whose bytes do not match its declared hash"),
    ("warn-asset-variant-missing", "lists an image variant the archive omits",
     "a listed image variant the archive omits"),
    ("warn-asset-size-mismatch", "asset or variant is not of its declared size",
     "an asset one byte smaller than its declared size"),
    ("warn-asset-type-mismatch", "asset or variant is not of its declared type",
     "an SVG image declared as a PNG image"),
    ("warn-asset-reference-dangling", "references an asset that resolves to no registered asset",
     "content referencing an unregistered asset"),
    ("warn-presentation-hash-mismatch", "presentation layer does not match its declared hash",
     "a presentation layer whose bytes do not match its declared hash"),
    ("warn-access-control-hash-mismatch", "access-control file does not match its declared hash",
     "an access-control file whose bytes do not match its declared hash"),
    ("warn-presentation-type-differs", "presentation layer is not of the type its manifest entry declares",
     "a presentation layer of another type than its entry says"),
    ("integrity-error-frozen-presentation-stale", "declares a precise layout that was generated for another document ID",
     "a precise layout of a frozen document with another `contentHash`"),
    ("warn-presentation-undeclared", "ships a presentation file no manifest.presentation[] entry declares",
     "a presentation file no manifest entry declares"),
    ("warn-presentation-reference-dangling", "presentation targets a block id the content does not define",
     "a presentation targeting an undefined block id"),
    ("warn-config-part-missing", "config-slot side file that is absent or unparseable",
     "a config-slot side file that is absent"),
    ("warn-config-file-hash-mismatch", "config-slot side file does not match its declared hash",
     "a config-slot side file whose bytes do not match its declared hash"),

    # --- semantic cross-references, footnotes, and the hash/id recomputes ---
    ("warn-citation-and-glossary-dangling", "dangling cross-reference(s): ['citation', 'glossary']",
     "dangling citation and glossary references"),
    ("warn-legal-category-unlisted", "cites a legal category that no Table of Authorities lists",
     "a citation whose category no Table of Authorities lists"),
    ("warn-footnote-reference-dangling", "footnote resolution defect(s): ['dangling']",
     "a footnote mark resolving to no block"),
    ("warn-footnote-reference-ambiguous", "footnote resolution defect(s): ['ambiguous', 'repeated']",
     "a footnote marker resolving to more than one block"),
    ("warn-file-and-id-mismatch", "content.hash does not match the stored content bytes",
     "a content.hash that does not match the stored bytes"),
    ("warn-review-id-pending", "id is still pending after draft",
     "a review document whose id is still pending"),
    ("warn-asset-document-id-mismatch", "recomputed document id does not match manifest.id",
     "a manifest.id that is not the recomputed canonical id"),
)


# The archive-unreadable arm is the one refusal `confirm_clean` has that NO document fixture
# can drive: every document fixture is a readable zip, and the only two archives in the corpus
# that are not — reject-truncated-no-eocd, reject-unsafe-overlong-utf8 — are container-layer,
# which the rows above resolve no path for. `confirm_clean` takes BYTES rather than a fixture,
# so it is driven directly, the same shape as archive_oracle.py's targeted probe. Without it
# the coverage assertion below could not reach every arm and would have to carry an exemption.
UNREADABLE_ARCHIVE_PROBE = (
    b"PK\x03\x04 not a readable archive",
    "zipfile could not read it",
    "bytes that are not a readable archive",
)


_PROBE_HASH = "sha256:" + "a" * 64
_REF = {"path": "semantic/bibliography.json"}

# Config-slot shapes. Each is (slot, member, expected findings), set as
# `probe` in that slot of an otherwise clean fixture; an empty list must be confirmed clean.
CONFIG_SLOT_PROBES = (
    ("semantic", {**_REF, "hash": 42}, ["unbound"]),
    ("academic", {**_REF, "hash": _PROBE_HASH[:-1]}, ["unbound"]),
    ("legal", {"path": 42, "hash": _PROBE_HASH}, ["unbound"]),
    ("collaboration", {"hash": _PROBE_HASH}, ["unbound"]),
    ("semantic", {**_REF, "hash": _PROBE_HASH, "note": "y"}, ["unbound"]),
    ("semantic", [{"nested": {"hash": None}}], ["unbound"]),
    ("semantic", {"path": "semantic/my file.json", "hash": _PROBE_HASH}, ["traversal"]),
    ("semantic", {"path": "./semantic/x.json", "hash": _PROBE_HASH}, ["traversal"]),
    ("semantic", {"path": "/x.json", "hash": _PROBE_HASH}, ["traversal"]),
    ("semantic", {"path": "a\\..\\x.json", "hash": _PROBE_HASH}, ["traversal"]),
    ("semantic", {"path": "C:/x.json", "hash": _PROBE_HASH}, ["traversal"]),
    ("semantic", {"hash": {"path": "../x.json", "hash": _PROBE_HASH}}, ["traversal"]),
    ("semantic", dict(_REF), []),
    ("semantic", {**_REF, "style": "apa", "note": "house style"}, []),
    # Residual limit: a misspelled key cannot be told from advisory configuration.
    ("semantic", {**_REF, "hasg": _PROBE_HASH}, []),
)
CONFIG_PROBE_FIXTURE = "positive-semantic-references-resolved"

# (algorithms whose correct digest is declared, wrong hashes declared, is it a mismatch), all
# for one stored file.
CONFIG_HASH_PROBES = (
    ((), (_PROBE_HASH, "sha256:" + "b" * 64), True),
    (("sha256",), (_PROBE_HASH,), False),
    (("sha256", "sha512"), (), False),
    ((), (_PROBE_HASH, "blake3:" + "a" * 64), False),
)


def _with_config_probe(slot, member):
    """CONFIG_PROBE_FIXTURE's bytes with `member` added to one manifest config slot."""
    return _with_manifest_edit(lambda manifest: manifest.setdefault(slot, {}).update(probe=member))


def _edited(fixture, edits, added={}):
    """A fixture's bytes with each {part: function} in `edits` applied to that part's bytes, and the {part: text} in `added`."""
    out = io.BytesIO()
    with zipfile.ZipFile(os.path.join(FIXTURES, fixture, "case.cdx")) as src, \
            zipfile.ZipFile(out, "w", zipfile.ZIP_STORED) as dst:
        for part in edits:
            src.getinfo(part)  # raises if the fixture has no such part
        for info in src.infolist():
            raw = src.read(info)
            dst.writestr(info.filename, edits[info.filename](raw) if info.filename in edits else raw)
        for part, text in added.items():
            dst.writestr(part, text)
    return out.getvalue()


def _with_manifest_edit(edit):
    """CONFIG_PROBE_FIXTURE's bytes with `edit` applied to the parsed manifest."""
    def apply(raw):
        manifest = json.loads(raw)
        edit(manifest)
        return json.dumps(manifest).encode("utf-8")
    return _edited(CONFIG_PROBE_FIXTURE, {"manifest.json": apply})


def _with_blocks(blocks, edits={}):
    """CONFIG_PROBE_FIXTURE's bytes with its content blocks replaced and `edits` applied."""
    raw = json.dumps({"version": "0.1", "blocks": blocks}).encode("utf-8")
    return _edited(CONFIG_PROBE_FIXTURE, {"content/document.json": lambda _: raw, **edits})


def _confirm_clean_arms():
    """{line number: static message text} for every REFUSAL return in `confirm_clean`.

    Derived from this file's own AST rather than listed, so the count cannot drift from the
    function it describes. Nested callables are SKIPPED: `ast.walk` descends into them, so a
    local helper's `return` would be enumerated as an arm — and the tracer below filters on
    the frame's code name, so nothing could ever mark it reached. That combination produces a
    selftest failure no row can satisfy, pointing the maintainer at a defect that does not exist.
    """
    fn = next(n for n in ast.walk(ast.parse(io.open(__file__, encoding="utf-8").read()))
              if isinstance(n, ast.FunctionDef) and n.name == "confirm_clean")

    def static_text(node):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.JoinedStr):
            return "".join(v.value for v in node.values
                           if isinstance(v, ast.Constant) and isinstance(v.value, str))
        return ""

    arms = {}

    def visit(node):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                continue  # a nested helper's return belongs to the helper, not to this arm set
            if isinstance(child, ast.Return) and not (
                child.value is None
                or (isinstance(child.value, ast.Constant) and child.value.value is None)
            ):
                arms[child.lineno] = static_text(child.value)
            visit(child)

    visit(fn)
    return arms


# (manifest members around a path, whether section 5.4.2's unsafe-path row governs it)
MANIFEST_PATH_PROBES = (
    (lambda p: {"content": {"path": p, "hash": _PROBE_HASH}}, True),
    (lambda p: {"presentation": [{"type": "paginated", "path": p, "hash": _PROBE_HASH}]}, True),
    (lambda p: {"metadata": {"dublinCore": p}}, True),
    (lambda p: {"metadata": {"jsonld": p}}, True),
    (lambda p: {"provenance": p}, True),
    (lambda p: {"phantoms": {"clusters": p}}, True),
    (lambda p: {"collaboration": {"comments": p}}, True),
    (lambda p: {"collaboration": {"changes": p}}, True),
    (lambda p: {"security": {"signatures": p}}, True),
    (lambda p: {"security": {"encryption": p}}, True),
    (lambda p: {"security": {"accessControl": {"path": p, "hash": _PROBE_HASH}}}, True),
    (lambda p: {"presentation": [{"path": "a/y.json"}, {"path": p}]}, True),
    (lambda p: {"academic": {"numbering": {"path": p}}}, True),
    (lambda p: {"semantic": {"bibliography": {"path": p}}}, True),
    (lambda p: {"semantic": {"glossary": {"path": p}}}, True),
    (lambda p: {"metadata": {"custom": {"notes": p}}}, False),
    (lambda p: {"assets": {"images": {"index": p, "hash": _PROBE_HASH}}}, False),
)


# (member, value, expected code): a required manifest member, where the state does not matter.
MANIFEST_FIELD_PROBES = (
    *((member, None, "CDX-E-MANIFEST-TIMESTAMP-MALFORMED") for member in ("created", "modified")),
    ("created", 5, "CDX-E-MANIFEST-TIMESTAMP-MALFORMED"),
    ("modified", "yesterday", None),
    *(("id", value, "CDX-E-MANIFEST-ID-MALFORMED") for value in (None, 7, "", "Pending", "md5:" + "a" * 32, "sha256:" + "A" * 64)),
    ("id", "pending", None),
    ("id", "sha256:" + "a" * 64, None),
    *(("state", value, "CDX-E-MANIFEST-STATE-UNKNOWN") for value in (None, 5, "Draft", ["draft"], {})),
    ("phantoms", {}, "CDX-E-MANIFEST-FIELD-MISSING"),
    *(("phantoms", value, None) for value in (None, {"clusters": None}, {"clusters": "a.json"})),
)

_PROBE_EXTENSION = {"id": "cdx.semantic", "version": "0.1", "required": False}
_PROBE_FILE = {"path": "a.json", "hash": _PROBE_HASH}
_PROBE_LAYOUT = {"type": "paginated", **_PROBE_FILE}
_OTHER_PROBE_HASH = "sha256:" + "b" * 64

# (manifest members, expected code): what the manifest declares, where the state does not matter.
MANIFEST_REFERENCE_PROBES = (
    *(({"content": content}, "CDX-E-MANIFEST-REFERENCE-MALFORMED") for content in (
        "content/document.json", None, {"hash": _PROBE_HASH}, {"path": 5, "hash": "garbage"})),
    *(({"content": {"path": "content/document.json", **hashed}}, "CDX-E-MANIFEST-HASH-MALFORMED") for hashed in ({}, {"hash": 5}, {"hash": "garbage"})),
    *(({"presentation": [layout]}, "CDX-E-MANIFEST-REFERENCE-MALFORMED") for layout in (
        None, "a.json", {"path": "a.json", "hash": _PROBE_HASH}, {"type": 5, "path": "a.json", "hash": _PROBE_HASH},
        {"type": "paginated", "hash": _PROBE_HASH}, {"type": "paginated", "path": None, "hash": "garbage"})),
    *(({"presentation": [{"type": "paginated", "path": "a.json", **hashed}]}, "CDX-E-MANIFEST-HASH-MALFORMED")
      for hashed in ({}, {"hash": None}, {"hash": "garbage"}, {"hash": "md5:" + "a" * 32})),
    ({"presentation": [{"type": "paginated", "path": "a.json", "hash": _PROBE_HASH}]}, None),
    ({"presentation": [{"type": "paginated", "path": "a.json", "hash": _PROBE_HASH}, {"type": "paginated", "path": "b.json"}]}, "CDX-E-MANIFEST-HASH-MALFORMED"),
    ({"presentation": []}, None),
    *(({"presentation": layouts}, "CDX-E-MANIFEST-REFERENCE-MALFORMED") for layouts in (None, {}, "a.json")),
    *(({"extensions": extensions}, "CDX-E-MANIFEST-EXTENSION-MALFORMED") for extensions in (
        None, {}, "cdx.semantic", [None], ["cdx.semantic"], [_PROBE_EXTENSION, {}],
        *([{**_PROBE_EXTENSION, member: value}] for member, value in (
            ("id", 5), ("version", 0.1), ("version", None), ("required", "false"), ("required", 0), ("config", None), ("config", []), ("config", "x"))),
        *([{k: v for k, v in _PROBE_EXTENSION.items() if k != member}] for member in _PROBE_EXTENSION))),
    *(({"extensions": [_PROBE_EXTENSION, {**_PROBE_EXTENSION, **other}]}, "CDX-E-MANIFEST-EXTENSION-DUPLICATE")
      for other in ({}, {"version": "0.2"}, {"required": True}, {"config": {}})),
    ({"extensions": [_PROBE_EXTENSION, {**_PROBE_EXTENSION, "id": "CDX.semantic", "config": {}}]}, None),
    ({"extensions": [_PROBE_EXTENSION, {**_PROBE_EXTENSION, "id": "cdx.legal"}, _PROBE_EXTENSION]}, "CDX-E-MANIFEST-EXTENSION-DUPLICATE"),
    ({"extensions": []}, None),
    *(({"presentation": [_PROBE_LAYOUT, {**_PROBE_LAYOUT, **other}]}, "CDX-E-MANIFEST-PRESENTATION-DUPLICATE")
      for other in ({}, {"default": True}, {"generated": "2025-01-10T08:00:00Z"})),
    ({"presentation": [_PROBE_LAYOUT, {**_PROBE_LAYOUT, "path": "b.json"}, _PROBE_LAYOUT]}, "CDX-E-MANIFEST-PRESENTATION-DUPLICATE"),
    *(({"presentation": [layout, layout]}, code) for layout, code in (
        ({**_PROBE_LAYOUT, "hash": "garbage"}, "CDX-E-MANIFEST-HASH-MALFORMED"), ({**_PROBE_LAYOUT, "path": None}, "CDX-E-MANIFEST-REFERENCE-MALFORMED"))),
    *(({"presentation": [_PROBE_LAYOUT, {**_PROBE_LAYOUT, **other}]}, None)
      for other in ({"path": "b.json"}, {"type": "continuous"}, {"path": "b.json", "default": True})),
    *(({"presentation": [{**_PROBE_LAYOUT, "type": kind}]}, "CDX-E-MANIFEST-PRESENTATION-TYPE-UNKNOWN") for kind in ("brochure", "", "Paginated")),
    *(({"presentation": [{**_PROBE_LAYOUT, "type": kind}]}, None) for kind in ("continuous", "responsive", "precise")),
    ({"presentation": [{**_PROBE_LAYOUT, "default": True}, {**_PROBE_LAYOUT, "path": "b.json", "default": True}]}, "CDX-E-MANIFEST-PRESENTATION-DEFAULT-AMBIGUOUS"),
    *(({"presentation": [{**_PROBE_LAYOUT, "default": True}, {**_PROBE_LAYOUT, "path": "b.json", "default": other}]}, None) for other in (False, 1, "true")),
    ({"presentation": [{**_PROBE_LAYOUT, "type": "brochure", "default": True}, {**_PROBE_LAYOUT, "default": True}]},
     ("CDX-E-MANIFEST-PRESENTATION-TYPE-UNKNOWN", "CDX-E-MANIFEST-PRESENTATION-DEFAULT-AMBIGUOUS")),
    *((members, "CDX-E-MANIFEST-REFERENCE-HASH-CONFLICT") for members in (
        {"presentation": [_PROBE_LAYOUT, {**_PROBE_LAYOUT, "hash": _OTHER_PROBE_HASH}]},
        {"content": _PROBE_FILE, "presentation": [{**_PROBE_LAYOUT, "hash": _OTHER_PROBE_HASH}]},
        {"semantic": {"a": _PROBE_FILE}, "legal": {"a": [{**_PROBE_FILE, "hash": "sha512:" + "a" * 128}]}},
        {"semantic": {"a": _PROBE_FILE}, "security": {"accessControl": {**_PROBE_FILE, "hash": _OTHER_PROBE_HASH}}},
        {"assets": {"images": {"index": "a.json", "hash": _PROBE_HASH}, "fonts": {"index": "a.json", "hash": _OTHER_PROBE_HASH}}})),
    *((members, None) for members in (
        {"semantic": {"a": _PROBE_FILE, "b": _PROBE_FILE}, "presentation": [_PROBE_LAYOUT]},
        {"semantic": {"a": _PROBE_FILE, "b": {**_PROBE_FILE, "hash": _OTHER_PROBE_HASH, "note": "y"}}})),
    *(({"signaturePolicy": policy}, "CDX-E-MANIFEST-REQUIRED-SIGNER-SET-INVALID") for policy in (
        None, [], "alice", {}, {"requiredSigners": None}, {"requiredSigners": {}}, {"requiredSigners": []},
        {"requiredSigners": [{"jkt": "AAAA"}], "threshold": 2})),
    *(({"signaturePolicy": {"requiredSigners": [signer]}}, "CDX-E-MANIFEST-REQUIRED-SIGNER-KIND-AMBIGUOUS") for signer in (
        None, "did:key:zA", {}, {"kid": "did:key:zA"}, {"did": "did:key:zA", "jkt": "AAAA"}, {"did": "did:key:zA", "name": "Alice"})),
    *(({"signaturePolicy": {"requiredSigners": [signer]}}, "CDX-E-MANIFEST-REQUIRED-SIGNER-ID-MALFORMED") for signer in (
        {"did": None}, {"did": ""}, {"did": "did:example:a"}, {"did": "did:key:zA#key"}, {"jkt": "AAA"}, {"x5tS256": "AA=="}, {"jkt": 5})),
    ({"signaturePolicy": {"requiredSigners": [{"jkt": "AAAA"}, {"did": "did:key:zA"}, {"jkt": "AAAA"}]}}, "CDX-E-MANIFEST-REQUIRED-SIGNER-DUPLICATE"),
    ({"signaturePolicy": {"requiredSigners": [{"jkt": "AAAA"}, {"x5tS256": "AAAA"}, {"did": "did:web:example.com"}]}}, None),
    *(({"signaturePolicy": {}, "extensions": [{"id": "cdx.security", "version": version, "required": False}]}, None) for version in ("9.0", "next")),
    *(({"security": {"accessControl": ref}}, "CDX-E-MANIFEST-REFERENCE-MALFORMED")
      for ref in ("a.json", [], {}, {"hash": _PROBE_HASH}, {"path": 5, "hash": _PROBE_HASH})),
    *(({"security": {"accessControl": {"path": "a.json", **hashed}}}, "CDX-E-MANIFEST-HASH-MALFORMED")
      for hashed in ({}, {"hash": 5}, {"hash": _PROBE_HASH[:-1]})),
    ({"security": {"accessControl": {"path": "a.json", "hash": _PROBE_HASH, "compression": "none"}}}, None),
    ({"security": {"accessControl": None}}, None),
    ({"security": None}, None),
    *(({"assets": {"images": category}}, "CDX-E-MANIFEST-REFERENCE-MALFORMED")
      for category in ("x", None, {"hash": _PROBE_HASH}, {"index": 5, "hash": "garbage"})),
    *(({"assets": {"images": {"index": "assets/images/index.json", **hashed}}}, "CDX-E-MANIFEST-HASH-MALFORMED") for hashed in ({}, {"hash": "garbage"})),
    ({"assets": {"images": {"index": "assets/images/index.json", "hash": _PROBE_HASH}}}, None),
    ({"assets": {"images": {"index": "assets/images/index.json", "hash": _PROBE_HASH}, "fonts": {"index": "assets/fonts/index.json"}}}, "CDX-E-MANIFEST-HASH-MALFORMED"),
    *(({section: value}, "CDX-E-MANIFEST-REFERENCE-MALFORMED")
      for section in ("assets", "phantoms", "academic", "semantic", "legal", "collaboration", "security")
      for value in (None, [], 5) if (section, value) != ("security", None)),
    *(({section: {}}, None) for section in ("assets", "phantoms", "academic", "semantic", "legal", "collaboration", "security")),
    *(({"metadata": {"dublinCore": "metadata/dublin-core.json", "custom": custom}}, code) for custom, code in (
        *((custom, "CDX-E-MANIFEST-REFERENCE-MALFORMED") for custom in (None, [], "a.json", {"a": "a.json", "b": None}, {"a": ["a.json"]})),
        ({}, None), ({"a": "a.json"}, None))),
    *((around(value), "CDX-E-MANIFEST-REFERENCE-MALFORMED") for around in (
        lambda p: {"provenance": p}, lambda p: {"metadata": {"dublinCore": "metadata/dublin-core.json", "jsonld": p}},
        lambda p: {"phantoms": {"clusters": p}}, lambda p: {"collaboration": {"comments": p}}, lambda p: {"collaboration": {"changes": p}},
        lambda p: {"academic": {"numbering": {"path": p}}}, lambda p: {"semantic": {"bibliography": {"path": p}}},
        lambda p: {"semantic": {"glossary": {"path": p}}}) for value in (None, 5, ["a.json"], {"path": "a.json"})),
    *(({"security": {member: value}}, None if value is None else "CDX-E-MANIFEST-REFERENCE-MALFORMED")
      for member in ("signatures", "encryption") for value in (None, 5, {"path": "a.json"})),
    *(({slot: {name: value}}, None if value == {} else "CDX-E-MANIFEST-REFERENCE-MALFORMED")
      for slot, name in (("semantic", "bibliography"), ("semantic", "glossary"), ("academic", "numbering")) for value in ({}, None, [], "a.json", 5)),
    *(({"lineage": lineage}, "CDX-E-MANIFEST-LINEAGE-MALFORMED") for lineage in (
        "x", [], {"parent": "pending"}, {"parent": ""}, {"parent": 5}, {"parent": _PROBE_HASH.upper()}, {"ancestors": [_PROBE_HASH, "garbage"]},
        {"ancestors": _PROBE_HASH}, {"ancestors": None}, {"mergedFrom": [None]}, {"mergedFrom": {}})),
    *(({"lineage": lineage}, None) for lineage in (
        None, {}, {"parent": None, "ancestors": []}, {"parent": _PROBE_HASH, "ancestors": [_PROBE_HASH], "mergedFrom": [_PROBE_HASH]})),
)
MANIFEST_REFERENCE_CODES = ("CDX-E-MANIFEST-REFERENCE-MALFORMED", "CDX-E-MANIFEST-HASH-MALFORMED", "CDX-E-MANIFEST-LINEAGE-MALFORMED",
                            "CDX-E-MANIFEST-REFERENCE-HASH-CONFLICT", *DECLARATION_CODES.values(), *POLICY_CODES.values())
MANIFEST_FIELD_CODES = ("CDX-E-MANIFEST-FIELD-MISSING", "CDX-E-MANIFEST-ID-MALFORMED", "CDX-E-MANIFEST-STATE-UNKNOWN", "CDX-E-MANIFEST-TIMESTAMP-MALFORMED")

# (path in an asset index, whether Asset Embedding section 3.2 forbids it)
ASSET_PATH_PROBES = (
    *((p, True) for p in ("", ".", "..", "/a.svg", "a.svg/", "b//a.svg", "./a.svg", "b/../a.svg", "../../a.svg", "..\\a.svg")),
    *((p, False) for p in ("a.svg", "b/a.svg", "...", "..a", "b/.a", "a b.svg", "caf\u00e9.svg", "a:b.svg")),
)

# (entry of an asset index, whether the index can be used with it)
_USABLE_ENTRY = {"path": "a.svg", "hash": "sha256:" + "a" * 64}
INDEX_ENTRY_PROBES = (
    (_USABLE_ENTRY, True),
    *((entry, False) for entry in (None, "a.svg", [], {}, {"path": "a.svg"}, {"hash": _USABLE_ENTRY["hash"]})),
    *(({**_USABLE_ENTRY, "path": path}, False) for path in (None, 5, ["a.svg"])),
    *(({**_USABLE_ENTRY, "hash": value}, False) for value in (None, 5, "garbage", "sha256:abc", "md5:" + "a" * 32)),
)

# (the `variants` of an asset, whether the index can be used with it)
VARIANTS_PROBES = (([], True), ([_USABLE_ENTRY], True), (None, False), ({}, False), (_USABLE_ENTRY, False), ("a.svg", False), (0, False))

# (`size` of an asset or a variant, whether it is a number)
SIZE_TYPE_PROBES = ((61, True), (61.0, True), (None, False), ("61", False), (True, False), ([61], False))

_PROBE_LAYOUT_FILES = {"paginated": {"type": "paginated", "pages": []}, "continuous": {"type": "continuous", "sections": []},
                       "responsive": {"type": "responsive", "breakpoints": []}, "precise": {"presentationType": "precise", "pages": [{}]}}
# (type in the manifest, the file as JSON text, whether the file is not a layout of that type)
LAYOUT_TYPE_PROBES = (
    *((kind, json.dumps(file), kind != other) for kind in _PROBE_LAYOUT_FILES for other, file in _PROBE_LAYOUT_FILES.items()),
    *((kind, json.dumps({k: v for k, v in file.items() if k != member}), True) for kind, file in _PROBE_LAYOUT_FILES.items() for member in file),
    *((kind, json.dumps({k: v if isinstance(v, str) else {} for k, v in file.items()}), True) for kind, file in _PROBE_LAYOUT_FILES.items()),
    *(("continuous", json.dumps({**_PROBE_LAYOUT_FILES["continuous"], member: None}), True) for member in ("pages", "breakpoints")),
    ("precise", json.dumps({**_PROBE_LAYOUT_FILES["precise"], "sections": []}), False),
    ("precise", json.dumps({**_PROBE_LAYOUT_FILES["precise"], "pages": []}), True),
    *(("continuous", text, True) for text in ("[]", "null", '"continuous"')),
    *(("continuous", text, False) for text in ("{", '{"type":"paginated","type":"paginated"}')),
    ("brochure", "{}", False),
)

# (`id` of the manifest, members of a precise layout, whether the layout is stale once the document is frozen)
STALE_LAYOUT_PROBES = (
    (_PROBE_HASH, {"contentHash": _PROBE_HASH}, False), (_PROBE_HASH, {}, True), (_PROBE_HASH, {"contentHash": 5}, True),
    (_PROBE_HASH, {"contentHash": [_PROBE_HASH]}, True), (_PROBE_HASH, {"contentHash": "pending"}, True),
    (_PROBE_HASH, {"contentHash": _OTHER_PROBE_HASH}, True), ("pending", {"contentHash": "pending"}, True),
    (_PROBE_HASH, {"contentHash": _OTHER_PROBE_HASH, "pages": []}, False),
)

# (file, the text in it before which a member with a broken octet goes, the code that this gives)
NOT_UTF8_PROBES = (
    ("manifest.json", b'"cdx"', "CDX-E-MANIFEST-UNPARSEABLE"),
    ("content/document.json", b'"version"', "CDX-E-CONTENT-PART-UNPARSEABLE"),
    ("metadata/dublin-core.json", b'"version"', "CDX-E-METADATA-PART-UNPARSEABLE"),
)


def _marked(mark):
    return [{"type": "paragraph", "id": "p1", "children": [{"type": "text", "value": "a", "marks": [mark]}]}]


def _term_seeing(target):
    return [{"type": "semantic:term", "id": "t1", "term": "T", "definition": "D", "see": [target]}]


# (blocks, message fragment, what they carry)
CONTENT_PROBES = (
    (_marked(42), "classifier finding(s): ['mark_bare']", "a mark that is neither a string nor an object"),
    (_marked({"type": 42}), "classifier finding(s): ['mark_bare']", "a mark whose type is not a string"),
    (_marked({"type": "link", "href": "#p1/x"}), "anchor-position finding(s): ['invalid:anchor']",
     "a malformed anchor position"),
    (_marked({"type": "link", "href": "#p1/3-1"}), "anchor-position finding(s): ['invalid:anchor']",
     "a reversed anchor range"),
    (_marked({"type": "link", "href": "#q/0"})
     + [{"type": "blockquote", "id": "q", "children": [{"type": "paragraph", "children": []}]}],
     "anchor-position finding(s): ['invalid:anchor']", "an anchor position in a block that holds no text"),
    (_term_seeing("gone"), "dangling cross-reference(s): ['glossary']", "a dangling `see` on a term"),
)

# (`see` target, part edits) that must report nothing: a defined term, then an unreadable glossary.
SILENT_SEE_PROBES = (
    ("entropy", {}),
    ("gone", {"semantic/glossary.json": lambda _: b"{"}),
)

# (version of a data file no extension declaration covers, whether a reader uses the file)
DATA_FILE_VERSION_PROBES = (("0.9", True), ("1.0", False))

# (fixture, a data file in it that the manifest does not name)
DATA_DIRECTORY_PROBES = (
    ("warn-extension-data-part-unparseable", "collaboration/comments.json"),
    ("warn-extension-data-version-newer-major-unbound", "forms/2026/answers.json"),
)

_SHARED = {"semantic": {"glossary": {"path": "x.json"}}, "academic": {"numbering": {"path": "x.json"}}}
# (manifest members, a file, its version, whether the file is set aside, whether a difference is reported)
DATA_FILE_SCOPE_PROBES = (
    ({}, "phantoms/clusters.json", "1.0", True, False),
    ({}, "phantoms/assets/index.json", "1.0", False, False),
    ({}, "security/annotations.json", "1.0", False, False),
    ({}, "forms/data.txt", "1.0", False, False),
    ({"content": {"path": "forms/data.json"}}, "forms/data.json", "1.0", False, False),
    ({"metadata": {"dublinCore": "forms/data.json"}}, "forms/data.json", "1.0", False, False),
    ({"presentation": [{"path": "forms/data.json"}]}, "forms/data.json", "1.0", False, False),
    ({"extensions": [{"id": "cdx.forms", "version": "0.1"}]}, "collaboration/other.json", "0.2", False, False),
    ({"extensions": [{"id": "cdx.forms", "version": "1.0"}]}, "forms/data.json", "0.1", False, False),
    ({}, "forms/data.json", "draft", False, False),
    ({}, "forms/data.json", "0000000000.1", False, False),
    ({}, "forms/data.json", "0000000001.0", True, True),
    ({"extensions": [{"id": "cdx.forms", "version": "0.1"}, {"id": "cdx.forms", "version": "0.2"}]}, "forms/data.json", "0.2", False, False),
    ({**_SHARED, "extensions": [{"id": "cdx.semantic", "version": "0.1"}, {"id": "cdx.academic", "version": "0.2"}]}, "x.json", "0.2", False, True),
    ({**_SHARED, "extensions": [{"id": "cdx.semantic", "version": "0.2"}, {"id": "cdx.academic", "version": "0.1"}]}, "x.json", "0.2", False, True),
)

# (a block holding a dangling link inside an object of an unknown namespaced type, whether the
# object is a block there)
_UNKNOWN_NODE = {"type": "vendor:x", "children": _marked({"type": "link", "href": "#gone"})}
UNRECOGNIZED_POSITION_PROBES = (
    (_UNKNOWN_NODE, True),
    ({"type": "blockquote", "children": [_UNKNOWN_NODE]}, True),
    ({"type": "academic:exercise-set", "exercises": [_UNKNOWN_NODE]}, True),
    ({"type": "forms:textInput", "name": "n", "label": "L", "fallback": _UNKNOWN_NODE}, True),
    ({"type": "semantic:bibliography", "entries": [{"id": "e", **_UNKNOWN_NODE}]}, False),
    ({"type": "figure", "subfigures": [_UNKNOWN_NODE], "children": []}, False),
    ({"type": "paragraph", "extra": _UNKNOWN_NODE, "children": []}, False),
    ({"type": "paragraph", "extra": [_UNKNOWN_NODE], "children": []}, False),
    (_marked({"type": "link", "href": "#p1", "extra": {"children": [_UNKNOWN_NODE]}})[0], False),
)

# (content blocks, function that must not report, finding). Each has a member the reference
# reader does not read as a reference.
UNREAD_REFERENCE_PROBES = (
    ([{"type": "academic:theorem", "variant": "lemma", "uses": "#gone", "children": []}],
     _content_reference_findings, "a dangling `uses`"),
    ([{"type": "academic:theorem", "variant": "lemma", "uses": "#gone/2-1", "children": []}],
     _anchor_position_findings, "a position in `uses`"),
    ([{"type": "paragraph", "children": [], "crdt": {"x": _marked({"type": "citation", "refs": ["gone"]})}}],
     _semantic_reference_findings, "a citation in deleted `crdt` state"),
    ([{"type": "paragraph", "children": [], "crdt": {"x": {"type": "semantic:term", "see": ["gone"]}}}],
     _semantic_reference_findings, "a `see` in deleted `crdt` state"),
)

_LEGAL_CITE = _marked({"type": "legal:cite", "category": "statutes"})


def _legal_table(**fields):
    return {"type": "legal:tableOfAuthorities", **fields}


_CASES_TABLE = _legal_table(categories=[{"name": "Cases", "key": "cases"}])

# (content blocks, whether the category of the citation in them is reported)
LEGAL_CATEGORY_PROBES = (
    ([_CASES_TABLE, *_LEGAL_CITE], True),
    ([_legal_table(categories=[]), *_LEGAL_CITE], True),
    (_LEGAL_CITE, False),
    ([_CASES_TABLE, _legal_table(), *_LEGAL_CITE], False),
    ([_CASES_TABLE, _legal_table(categories=[{"name": "Statutes"}]), *_LEGAL_CITE], False),
    ([_CASES_TABLE, {"type": "paragraph", "children": [], "crdt": {"x": _LEGAL_CITE}}], False),
    ([_CASES_TABLE, {"type": "vendor:x", "children": _LEGAL_CITE}], False),
    ([{"type": "vendor:x", "children": [_CASES_TABLE]}, *_LEGAL_CITE], False),
    ([_CASES_TABLE, {"type": "vendor:x", "children": [_legal_table()]}, *_LEGAL_CITE], False),
    ([_CASES_TABLE, {"type": "vendor:x", "children": [_CASES_TABLE]}, *_LEGAL_CITE], True),
    ([_CASES_TABLE, _legal_table(categories=[None]), *_LEGAL_CITE], False),
    ([_CASES_TABLE, _legal_table(categories="x"), *_LEGAL_CITE], False),
    ([_CASES_TABLE, {"type": "paragraph", "children": [], "attributes": {"semantic": {"@type": "Q", "n": _LEGAL_CITE}}}], False),
    ([_CASES_TABLE, *_marked({"type": "legal:cite"})], False),
    ([_CASES_TABLE, {"type": "semantic:bibliography", "entries": [{"type": "legal:cite", "category": "statutes"}]}], False),
    ([_CASES_TABLE, *_marked(_legal_table(categories=[{"name": "Statutes", "key": "statutes"}])), *_LEGAL_CITE], True),
)

# (fixture whose category index is absent or unusable, function that must not report, finding)
INDETERMINATE_ASSET_PROBES = (
    ("warn-asset-index-missing", lambda data, cd: _asset_reference_findings(data, cd), "a dangling asset reference"),
    ("warn-asset-index-unusable", lambda data, cd: _asset_reference_findings(data, cd), "a dangling asset reference"),
    ("warn-asset-index-missing-marks-not-compared",
     lambda data, cd: "collision" in _content_reference_findings(data, cd), "an id collision"),
)

def _altered(raw):
    return raw + b" "


def _altered_in_place(raw):
    return raw[:-1] + b" "


def _relisted(raw):
    """An asset index with its first entry listed again under another hash."""
    index = json.loads(raw)
    index["assets"].append({**index["assets"][0], "hash": _PROBE_HASH})
    return json.dumps(index).encode("utf-8")


def _relisted_with_a_repeated_key(raw):
    return b'{"version":"0.1",' + _relisted(raw)[1:]


def _declaring(**fields):
    """An asset index whose first entry declares `fields`."""
    def edit(raw):
        index = json.loads(raw)
        index["assets"][0].update(fields)
        return json.dumps(index).encode("utf-8")
    return edit


def _unknown_block_and_mark(_raw):
    return json.dumps({"version": "0.1", "blocks": [
        *_marked({"type": "vendor:m"}), {"type": "vendor:b"}]}).encode("utf-8")


_PINNED = {"atLeast": "IGNORE", "atMost": "WARNING"}
_FAILING = {"atLeast": "INTEGRITY-ERROR", "atMost": "REJECT"}


def _signature_entries(edit, **members):
    """An edit of the signatures file that applies `edit` to its list of signatures and sets `members`."""
    def apply(raw):
        file = json.loads(raw)
        return json.dumps({**file, "signatures": edit(file["signatures"]), **members}).encode("utf-8")
    return apply


_ADJACENT_TEXT = b'{"version":"0.1","blocks":[{"type":"paragraph","children":[{"type":"text","value":"a"},{"type":"text","value":"b"}]}]}'

# (part of CONFIG_PROBE_FIXTURE, code for that part when it is not JSON)
NOT_JSON_PROBES = (
    ("manifest.json", "CDX-E-MANIFEST-UNPARSEABLE"),
    ("content/document.json", "CDX-E-CONTENT-PART-UNPARSEABLE"),
    ("metadata/dublin-core.json", "CDX-E-METADATA-PART-UNPARSEABLE"),
    ("semantic/bibliography.json", "CDX-E-CONFIG-PART-MISSING"),
)

# (fixture, part edits, codes the case expects, how many are confirmed, failure fragment or None)
CASE_PROBES = (
    ("integrity-error-id-collision-distinct-assets", {"assets/images/fig2.svg": _altered_in_place},
     ["CDX-E-ID-COLLISION"], 1, "does not match the hash its index declares"),
    ("integrity-error-id-collision-distinct-assets", {"assets/images/index.json": _relisted},
     ["CDX-E-ID-COLLISION"], 0, "could not independently confirm"),
    ("positive-asset-variant-resolved", {"assets/images/fig1-4.svg": _altered},
     [], 0, "asset or variant does not match its declared hash"),
    ("ignore-mark-type-unknown-namespaced", {"content/document.json": _altered},
     ["CDX-E-MARK-TYPE-UNKNOWN-NAMESPACED"], 1, "content.hash does not match"),
    ("ignore-block-type-unknown-namespaced", {"content/document.json": _altered},
     ["CDX-E-BLOCK-TYPE-UNKNOWN-NAMESPACED"], 1, "content.hash does not match"),
    ("ignore-optional-extension-unknown", {"content/document.json": _altered},
     ["CDX-E-EXTENSION-OPTIONAL-UNSUPPORTED"], 1, "content.hash does not match"),
    ("ignore-references-inside-unrecognized-mark", {"content/document.json": _unknown_block_and_mark},
     ["CDX-E-BLOCK-TYPE-UNKNOWN-NAMESPACED"], 1, "classifier finding(s): ['mark_ns']"),
    ("ignore-references-inside-unrecognized-mark", {"content/document.json": _unknown_block_and_mark},
     ["CDX-E-MARK-TYPE-UNKNOWN-NAMESPACED"], 1, "classifier finding(s): ['block_ns']"),
    ("positive-asset-resolved", {}, ["CDX-E-ASSET-HASH-MISMATCH"], 0, "could not independently confirm"),
    ("positive-asset-resolved", {}, ["CDX-E-DOCUMENT-ID-MISMATCH"], 0, "could not independently confirm"),
    ("positive-asset-resolved", {"assets/images/index.json": _declaring(hash="sha256:" + "a" * 64)},
     ["CDX-E-DOCUMENT-ID-MISMATCH"], 1, "does not match the hash its index declares"),
    ("positive-aliased-assets-merge", {}, ["CDX-E-DOCUMENT-ID-MISMATCH"], 0, "cannot model this fixture"),
    ("positive-draft-minimal", {}, ["CDX-E-DOCUMENT-ID-MISMATCH"], 0, "could not independently confirm"),
    *((fixture, {}, ["CDX-E-DOCUMENT-ID-MISMATCH", "CDX-E-SIGNATURE-NONE-VALID", "CDX-E-SIGNATURE-POLICY-ABSENT"], 2,
       "could not independently confirm")
      for fixture in ("integrity-error-frozen-document-id-uncomputable", "integrity-error-frozen-id-collision")),
    ("positive-asset-resolved", {}, ["CDX-E-NO-SUCH-CODE"], 0, "no independent confirmer"),
    ("positive-asset-resolved", {"assets/images/index.json": _relisted},
     ["CDX-E-ASSET-INDEX-UNUSABLE"], 1, None),
    ("positive-asset-resolved", {"assets/images/index.json": _declaring(hash="sha256:0")},
     ["CDX-E-ASSET-INDEX-UNUSABLE"], 1, None),
    ("positive-asset-types", {"assets/images/index.json": _declaring(
        path="../fonts/tiny.ttf", type="font/ttf", size=640, hash="blake3:" + "0" * 64)},
     ["CDX-E-ASSET-INDEX-UNUSABLE"], 1, None),
    ("positive-asset-resolved", {"assets/images/index.json": _relisted_with_a_repeated_key},
     ["CDX-E-ASSET-INDEX-UNUSABLE"], 0, "could not independently confirm"),
    ("positive-asset-resolved", {"assets/images/index.json": lambda _: b'{"version":"0.1","version":"0.1"}'},
     ["CDX-E-ASSET-INDEX-UNUSABLE"], 0, "could not independently confirm"),
    ("positive-asset-resolved", {"assets/images/index.json": _declaring(size=float("nan"))},
     ["CDX-E-ASSET-INDEX-UNUSABLE"], 1, None),
    ("warn-asset-reference-dangling", {"assets/images/index.json": _declaring(hash="sha256:0")},
     ["CDX-E-ASSET-REFERENCE-DANGLING"], 0, "could not independently confirm"),
    ("positive-asset-resolved", {"manifest.json": lambda raw: raw.replace(b'"assets/images/index', b'"./assets/images/index')},
     ["CDX-E-ASSET-INDEX-PATH-DIVERGENT"], 1, None),
    ("positive-asset-resolved", {}, ["CDX-E-ASSET-INDEX-PATH-DIVERGENT"], 0, "could not independently confirm"),
    ("positive-asset-resolved", {"assets/images/index.json": _declaring(size=61)},
     ["CDX-E-ASSET-INDEX-HASH-MISMATCH"], 1, "does not match the size its index declares"),
    ("positive-asset-resolved", {"assets/images/index.json": _declaring(type="image/png")},
     ["CDX-E-ASSET-INDEX-HASH-MISMATCH"], 1, "does not match the type its index declares"),
    ("positive-asset-resolved", {"assets/images/index.json": _declaring(size="61")},
     ["CDX-E-ASSET-INDEX-HASH-MISMATCH"], 1, "does not match the size its index declares"),
    ("positive-asset-resolved", {"assets/images/index.json": _declaring(type=7)},
     ["CDX-E-ASSET-INDEX-HASH-MISMATCH"], 1, None),
    ("positive-frozen-signed", {"security/signatures.json": _signature_entries(lambda s: [])},
     ["CDX-E-SIGNATURE-NONE-VALID"], 1, "REQUIRED-SIGNER-UNSATISFIED"),
    ("positive-frozen-signed", {"content/document.json": lambda _: _ADJACENT_TEXT},
     ["CDX-E-FILE-HASH-MISMATCH"], 1, "the signature check cannot model this fixture"),
)


# (fixture, part edits, codes the case expects, disposition it expects, failure fragment or None)
SIGNATURE_PROBES = (
    ("reject-frozen-extension-duplicate", {}, ["CDX-E-BLOCK-TYPE-UNKNOWN-BARE"], {"atLeast": "REJECT", "atMost": "REJECT"}, "SIGNATURE-NONE-VALID"),
    ("positive-frozen-signed", {"security/signatures.json": _signature_entries(lambda s: [])},
     [], _PINNED, "SIGNATURE-NONE-VALID"),
    ("positive-published-signed", {"security/signatures.json": _signature_entries(lambda s: s[:1])},
     [], _PINNED, "REQUIRED-SIGNER-UNSATISFIED"),
    ("positive-frozen-second-signature-not-valid", {"security/signatures.json": _signature_entries(lambda s: s[1:])},
     [], _PINNED, "SIGNATURE-NONE-VALID"),
    ("positive-frozen-signed", {"manifest.json": lambda raw: raw.replace(b'"frozen"', b'"published"')},
     [], _PINNED, "SIGNATURE-NONE-VALID"),
    ("positive-frozen-signed", {"security/signatures.json": _signature_entries(lambda s: [{**s[0], "webauthn": {}}])},
     [], _PINNED, "SIGNATURE-NONE-VALID"),
    ("positive-frozen-signed", {"manifest.json": lambda raw: raw.replace(b'"version":"0.1","required"', b'"version":"1.0","required"')},
     [], _PINNED, None),
    ("positive-frozen-signed", {"manifest.json": lambda raw: raw.replace(b'"version":"0.1","required"', b'"version":"1.0","required"')
                                                                .replace(b'security/signatures.json', b'security/signature.json')},
     [], _PINNED, "SIGNATURE-NONE-VALID"),
    ("positive-review-signed", {"manifest.json": lambda raw: raw.replace(b'"version":"0.1","required"', b'"version":"1.0","required"')
                                                                .replace(b'security/signatures.json', b'security/signature.json')},
     [], _PINNED, None),
    ("positive-frozen-signed", {}, [], _FAILING, "no signature defect is present"),
    ("warn-frozen-signer-policy-absent", {}, [], _FAILING, "no signature defect is present"),
    ("positive-frozen-signed", {"security/signatures.json": _signature_entries(lambda s: [])}, [], _FAILING, None),
    ("positive-frozen-signed", {}, [], _PINNED, None),
    ("warn-frozen-signer-policy-absent", {}, [], _PINNED, "SIGNATURE-POLICY-ABSENT"),
    ("positive-frozen-signed", {"security/signatures.json": _signature_entries(lambda s: s, documentId=_PROBE_HASH)},
     [], _PINNED, "SIGNATURES-DOCUMENT-ID-MISMATCH"),
    ("positive-frozen-signed", {"security/signatures.json": _signature_entries(lambda s: s, documentId=None)},
     [], _PINNED, "SIGNATURES-DOCUMENT-ID-MISMATCH"),
    ("integrity-error-frozen-anchor-dangling", {}, ["CDX-E-ANCHOR-DANGLING"], _FAILING, None),
    ("integrity-error-frozen-anchor-dangling", {"security/signatures.json": _signature_entries(lambda s: [])},
     ["CDX-E-ANCHOR-DANGLING"], _FAILING, "SIGNATURE-NONE-VALID"),
)

_IGNORED = {"atLeast": "IGNORE", "atMost": "IGNORE"}
# (fixture that lists no finding, disposition of the document, whether the fixture may expect it)
UNLISTED_PROBES = (
    ("positive-frozen-signed", _IGNORED, True),
    ("positive-frozen-signed", _PINNED, False),
    ("positive-frozen-signed", {"atLeast": "WARNING", "atMost": "WARNING"}, False),
    ("positive-frozen-timestamp-unverifiable", _PINNED, True),
    ("positive-frozen-timestamp-unverifiable", _IGNORED, False),
    ("integrity-error-signature-scope-unknown-member", _FAILING, True),
    ("integrity-error-signature-scope-unknown-member", {"atLeast": "INTEGRITY-ERROR", "atMost": "INTEGRITY-ERROR"}, False),
    ("integrity-error-signature-scope-unknown-member", {"atLeast": "WARNING", "atMost": "REJECT"}, False),
)

# (blocks of which _canonical_content does not know the canonical form, why)
UNMODELLED_PROBES = (
    ([{"type": "paragraph", "id": "p"}, {"type": "paragraph", "id": "p"}], "defines an id twice"),
    ([{"type": "vendor:x", "n": 0.5}], "not a safe integer"),
    ([{"type": "vendor:x", "n": 2 ** 53}], "not a safe integer"),
    ([{"type": "vendor:x", "s": "e\u0301"}], "not in NFC"),
    ([{"type": "vendor:x", "e\u0301": 1}], "not in NFC"),
    ([{"type": "codeBlock", "tokens": []}], "`tokens`"),
    *(([{"type": "image", "src": src}], "`src`") for src in ("assets/images/none.svg", "./assets/images/a.svg", 5)),
    ([{"type": "image", "src": "assets/images/a.svg", "external": True}], "`src`"),
    ([{"type": "svg", "src": "assets/images/a.svg"}], "`src`"),
    ([{"type": "text", "value": "a"}, {"type": "text", "value": "b"}], "adjacent text"),
    *(([{"type": "text", "value": "a", "marks": [{"type": "link", "href": href}]}], "links to an asset")
      for href in ("assets/images/a.svg", "./assets/images/a.svg", "x/../assets/images/a.svg")),
)

# A member that has the name or the shape of a reference is one only where section 4.3.1 item 5 says so.
_P = {"type": "paragraph", "id": "p"}
_NOT_REFERENCES = [
    {"type": "academic:theorem", "uses": "#p"}, {"type": "academic:proof", "of": ["#p"]},
    {"type": "vendor:x", "data": {"type": "link", "href": "#p"}},
    {"type": "text", "value": "a", "marks": [{"type": "semantic:ref", "target": "#p"}]}]
_REFERENCES = [
    {"type": "academic:theorem", "uses": ["#p", 7]}, {"type": "academic:proof", "of": "#p/2"},
    {"type": "text", "value": "a", "marks": [{"type": "link", "href": "#p"}]}]

# (version of cdx.security that the manifest declares, whether an unreadable signatures file is reported)
SIGNATURES_FILE_PROBES = ((b"0.1", True), (b"1.0", False))

_WARNING = {"atLeast": "WARNING", "atMost": "WARNING"}
_INTEGRITY_ERROR = {"atLeast": "INTEGRITY-ERROR", "atMost": "INTEGRITY-ERROR"}

# (state, code, interval of the finding and of the document, whether that is right)
INTERVAL_PROBES = (
    ("draft", "CDX-E-ANCHOR-DANGLING", _WARNING, True),
    ("review", "CDX-E-ANCHOR-DANGLING", _WARNING, True),
    ("frozen", "CDX-E-ANCHOR-DANGLING", _WARNING, False),
    ("published", "CDX-E-ANCHOR-DANGLING", _WARNING, False),
    ("draft", "CDX-E-ANCHOR-DANGLING", _FAILING, False),
    ("frozen", "CDX-E-ANCHOR-DANGLING", _FAILING, True),
    ("published", "CDX-E-ANCHOR-DANGLING", _FAILING, True),
    ("frozen", "CDX-E-ANCHOR-DANGLING", _INTEGRITY_ERROR, False),
    ("frozen", "CDX-E-ANCHOR-DANGLING", {"atLeast": "WARNING", "atMost": "REJECT"}, False),
    ("frozen", "CDX-E-ANNOTATION-ANCHOR-DANGLING", _WARNING, True),
    ("frozen", "CDX-E-ANNOTATION-ANCHOR-DANGLING", _FAILING, False),
)


# Driven directly: `display` and `tokens` hold no number in a schema-valid document.
NUMBER_SCOPE_PROBES = (
    ({"type": "measurement", "display": [2 ** 53]}, False),
    ({"type": "codeBlock", "tokens": [2 ** 53]}, False),
    ({"type": "paragraph", "display": [2 ** 53]}, True),
    ({"type": "paragraph", "tokens": [2 ** 53]}, True),
    ({"type": "x:w", "data": {"crdt": [2 ** 53]}}, True),
    ({"type": "text", "value": "x", "marks": {"n": 2 ** 53}}, True),
)


def _wrong_states(dispositions):
    """The expectations of signature states that are wrong and that `check_fixture` accepts."""
    name = "positive-frozen-signature-states"
    expect, data = _load_case(name)
    signatures = expect["signatures"]
    wrong = {"no signature": [], "one signature too few": signatures[1:], "another order": signatures[::-1],
             "one signature too many": signatures + [{"id": "sig-9", "state": "valid"}]}
    for i, e in enumerate(signatures):
        for state in ("valid", "invalid", "expired", "revoked", "untrusted", "unknown"):
            if state != e["state"]:
                for entry in ({"state": state}, {"anyOf": [e["state"], state]}):
                    wrong[f"{entry} for {e}"] = signatures[:i] + [{"id": e["id"], **entry}] + signatures[i + 1:]
    for why, signatures in wrong.items():
        if not check_fixture(name, {**expect, "signatures": signatures}, data, dispositions)[1]:
            yield f"{why} in {name}"
    name = "positive-frozen-document-id-blake3"
    expect, data = _load_case(name)
    for state in ("valid", "unknown"):
        if not check_fixture(name, {**expect, "signatures": [{"id": "sig-1", "state": state}]}, data, dispositions)[1]:
            yield f"only {state} in {name}"
    if not state_problems(name, expect["signatures"], [("sig-1", "invalid")]):
        yield f"another state than the ones allowed in {name}"


def selftest():
    """Assert the clean-case guards REFUSE every document carrying what they look for.

    Drives those guards through the REAL `confirm_clean`, not the helper predicates behind it.
    Asserting the helpers directly is the trap archive_oracle.py records: such a selftest passes with the
    guard removed from the clean-case path entirely, which is the only place it does any work.

    Two properties, and the second is what keeps the first honest:

      1. Every driver is refused BY ITS OWN ARM, checked on the refusal message rather than on
         "was refused at all" — `confirm_clean` returns on its first failing arm, so a bare
         is-not-None assertion is satisfied by any LATER arm and survives deleting the one
         under test.
      2. Every refusal arm is reached by some driver. Without this the table is a snapshot: it
         restores coverage for the arms present today while adding nothing that keeps a NEWLY
         added arm from being silent — which is exactly how the four B1b-3c-1a arms came to be
         unmutatable. The arms are enumerated from the AST and the drivers traced, so a new
         arm with no row fails here instead of passing quietly.

    A CONSEQUENCE FOR FIXTURE AUTHORS, since nothing else states it: each driver below must
    trip the arm its row names and no EARLIER one. Giving one of them a second, unrelated
    defect makes an earlier arm fire, which both fails that row and leaves its own arm
    unreached — so the two reports are correlated and the second is diagnosed as shadowing
    rather than as a missing row.

    Failures accumulate rather than returning on the first, so one rotted fragment reports
    every other rotted row in the same run instead of costing a run each.
    """
    arms = _confirm_clean_arms()
    reached = set()
    failures = []
    shadowed_fragments = []

    def trace(frame, event, arg):
        if frame.f_code.co_name != "confirm_clean":
            return None
        if event == "line" and frame.f_lineno in arms:
            reached.add(frame.f_lineno)
        return trace

    def edited(fixture, edits):
        try:
            return _edited(fixture, edits)
        except FileNotFoundError:
            failures.append(f"fixture {fixture} is missing")
            return None

    def drive(label, data, fragment, why):
        verdict = confirm_clean(label, data)
        if verdict is None:
            failures.append(f"the clean-case guards blessed {label}, which carries {why} "
                            f"— the guard for it is vacuous or absent")
        elif fragment not in verdict:
            failures.append(f"{label} carries {why}, but the clean-case guards refused it for a "
                            f"different reason: {verdict!r} (expected to contain {fragment!r})")
            shadowed_fragments.append((fragment, label))

    previous = sys.gettrace()  # restore, do not clobber: a caller may be profiling or tracing
    sys.settrace(trace)
    try:
        for fixture, fragment, why in CLEAN_GUARD_CASES:
            path = os.path.join(FIXTURES, fixture, "case.cdx")
            if not os.path.exists(path):
                failures.append(f"fixture {fixture} is missing")
                continue
            drive(fixture, open(path, "rb").read(), fragment, why)
        drive("<synthetic>", *UNREADABLE_ARCHIVE_PROBE)
        for slot, member, expected in CONFIG_SLOT_PROBES:
            label = f"<{slot} config probe {json.dumps(member)}>"
            data = _with_config_probe(slot, member)
            if expected:
                drive(label, data, f"config slot has binding defect(s): {expected}", f"config-slot defect(s) {expected}")
                continue
            verdict = confirm_clean(CONFIG_PROBE_FIXTURE, data)
            if verdict is not None:
                failures.append(f"{label} is conformant, but the clean-case guards refused it: {verdict!r}")
        for blocks, fragment, why in CONTENT_PROBES:
            drive(f"<content probe {json.dumps(blocks)}>", _with_blocks(blocks), fragment, why)
        for see, edits in SILENT_SEE_PROBES:
            data = _with_blocks(_term_seeing(see), edits)
            if _semantic_reference_findings(data, parse_cd(data)):
                failures.append(f"`see` naming {see!r} was reported dangling with {list(edits)} edited")
        drive("<unmodelled content>", _edited(CONFIG_PROBE_FIXTURE, {}), "document id cannot be recomputed", "content that is not modelled")
        for version, used in DATA_FILE_VERSION_PROBES:
            shared = "semantic/glossary.json"
            part = {"version": version, "terms": [], "comments": [{"anchor": {"blockId": "gone"}}]}
            data = _edited(CONFIG_PROBE_FIXTURE, {
                "manifest.json": lambda raw: json.dumps({**json.loads(raw), "collaboration": {"comments": shared}}).encode("utf-8"),
                shared: lambda _, part=part: json.dumps(part).encode("utf-8"),
            })
            cd = parse_cd(data)
            found = {"a dangling glossary mark": "glossary" in _semantic_reference_findings(data, cd),
                     "a dangling comment anchor": annotation_anchor_dangling(data, cd),
                     "the file's version": not extension_data_version_mismatch(data, cd)}
            failures += [f"a data file of version {version}: wrong result for {what}" for what, ok in found.items() if ok != used]
        for extension, members in _NAMED_DATA_FILES:
            named = "semantic/glossary.json"
            for member in reversed(members):
                named = {member: named}
            for version, id_, declared in (("1.0", extension, "0.1"), ("0.2", extension, "0.1"), ("0.1", extension, "0.1"),
                                           ("0.2", extension, "0.2"), ("0.1", "cdx.other", "0.2")):
                manifest = {"extensions": [{"id": id_, "version": declared}, {"id": id_, "version": "0.3"}], **named}
                data = _edited(CONFIG_PROBE_FIXTURE, {
                    "manifest.json": lambda raw, m=manifest: json.dumps(
                        {**{k: v for k, v in json.loads(raw).items() if k != "semantic"}, **m}).encode("utf-8"),
                    "semantic/glossary.json": lambda _, v=version: json.dumps({"version": v}).encode("utf-8"),
                })
                cd = parse_cd(data)
                differs = version != declared and id_ == extension
                got = (extension_data_version_mismatch(data, cd), bool(_set_aside(data, cd)))
                if got != (differs and extension in SUPPORTED_EXTENSIONS, version == "1.0"):
                    failures.append(f"{'.'.join(members)}: version {version} against {id_} {declared} gave {got}")
        for fixture, part in DATA_DIRECTORY_PROBES:
            for text in ('{"version":"1.0"}', '{"version":"%s"}' % ("9" * 5000), '{"version":"1.0","n":%s}' % ("9" * 5000)):
                data = _edited(fixture, {part: lambda _, t=text: t.encode("utf-8")})
                if _set_aside(data, parse_cd(data)) != {part}:
                    failures.append(f"{fixture}: {part} was used although its major version is not supported")
        for members, path, version, unused, differs in DATA_FILE_SCOPE_PROBES:
            data = _edited(CONFIG_PROBE_FIXTURE, {"manifest.json": lambda raw, m=members: json.dumps({**json.loads(raw), **m}).encode("utf-8")},
                           {path: json.dumps({"version": version})})
            cd = parse_cd(data)
            got = (path in _set_aside(data, cd), extension_data_version_mismatch(data, cd))
            if got != (unused, differs):
                failures.append(f"{path} of version {version} beside {json.dumps(members)} gave {got}")
        for block, is_block in UNRECOGNIZED_POSITION_PROBES:
            data = _with_blocks([block])
            if ("anchor" in _content_reference_findings(data, parse_cd(data))) == is_block:
                failures.append(f"a dangling link inside {json.dumps(block)} should {'not ' * is_block}be reported")
        for symbol in (1, True):
            data = _with_blocks([*_marked({"type": "footnote", "number": 1}),
                                 {"type": "vendor:x", "children": [{"type": "semantic:footnote", "symbol": symbol}]}])
            if "dangling" not in _footnote_findings(data, parse_cd(data)):
                failures.append(f"a footnote whose symbol is {symbol!r} resolved a mark by number")
        for second, repeated in (("fn1", True), ("fn2", False)):
            data = _with_blocks([{"type": "academic:theorem", "notes": [
                {"type": "semantic:footnote", "id": i, "number": n} for n, i in enumerate(("fn1", second))]}])
            if ("repeated" in _footnote_findings(data, parse_cd(data))) != repeated:
                failures.append(f"footnotes fn1 and {second} in a theorem's own array should {'not ' * (not repeated)}be reported as repeated")
        for blocks, reports, finding in UNREAD_REFERENCE_PROBES:
            data = _with_blocks(blocks)
            if reports(data, parse_cd(data)):
                failures.append(f"{finding} was reported")
        for blocks, reported in LEGAL_CATEGORY_PROBES:
            data = _with_blocks(blocks)
            if legal_category_unlisted(data, parse_cd(data)) != reported:
                failures.append(f"the category of the citation in {json.dumps(blocks)} should be {'reported' if reported else 'accepted'}")
        hidden = {"type": "paragraph", "crdt": {"x": {"type": "semantic:term", "id": "t"}},
                  "children": _marked({"type": "glossary", "ref": "t"})[0]["children"]}
        data = _with_blocks([hidden])
        # The probe archive declares a glossary file, which would be the only source of terms.
        with mock.patch.dict(globals(), _config_value=lambda *_: (False, None)):
            if _semantic_reference_findings(data, parse_cd(data)) != {"glossary"}:
                failures.append("a glossary mark resolved against a term in deleted `crdt` state")
            del hidden["crdt"]
            data = _with_blocks([{"type": "semantic:term", "id": "t"}, hidden])
            if _semantic_reference_findings(data, parse_cd(data)):
                failures.append("a glossary mark did not resolve against a term in the content")
        for fixture, reports, finding in INDETERMINATE_ASSET_PROBES:
            data = edited(fixture, {})
            if data is None:
                continue
            cd = parse_cd(data)
            if reports(data, cd):
                failures.append(f"{fixture}: {finding} was reported, but its asset category is indeterminate")
            with mock.patch.dict(globals(), _unresolvable_categories=lambda data, cd: set()):
                if not reports(data, cd):
                    failures.append(f"{fixture} no longer carries what would be reported as {finding}")
        for fixture, edits, codes, expected, fragment in CASE_PROBES:
            data = edited(fixture, edits)
            if data is None:
                continue
            confirmed, problems = check_case(fixture, codes, _PINNED, data)
            if confirmed != expected or len(problems) != (fragment is not None) or (problems and fragment not in problems[0]):
                failures.append(f"{fixture} with {list(edits)} edited, expecting {codes}: {confirmed} confirmed, "
                                f"{problems}; should be {expected} and {fragment!r}")
        for fixture, edits, codes, disposition, fragment in SIGNATURE_PROBES:
            data = edited(fixture, edits)
            if data is None:
                continue
            problem = signature_problem(codes, disposition, data)
            if (problem is None) != (fragment is None) or fragment is not None and fragment not in problem:
                failures.append(f"{fixture} with {list(edits)} edited, expecting {codes}: {problem!r} should be {fragment!r}")
        for version, is_reported in SIGNATURES_FILE_PROBES:
            data = edited("positive-review-signed", {
                "manifest.json": lambda raw, v=version: raw.replace(b'"version":"0.1","required"', b'"version":"' + v + b'","required"'),
                "security/signatures.json": lambda _: b"{"})
            if data is not None and extension_data_part_unparseable(data, parse_cd(data)) != is_reported:
                failures.append(f"an unreadable signatures file beside cdx.security {version}: reported should be {is_reported}")
        dispositions = _dispositions()
        for state, code, interval, right in INTERVAL_PROBES:
            for finding, document in ((interval, interval), (interval, None), (None, interval)):
                fits = _FAILING if state in ("frozen", "published") and code == "CDX-E-ANCHOR-DANGLING" else _WARNING
                expect = {"documentDisposition": document or fits, "findings": [{"code": code, **(finding or fits)}]}
                if (not interval_problems("", expect, state, dispositions)) != right:
                    failures.append(f"{code} in a {state} document as {expect}: should be {'accepted' if right else 'refused'}")
        for name, document, right in UNLISTED_PROBES:
            expect, data = _load_case(name)
            if (not check_fixture(name, {**expect, "documentDisposition": document}, data, dispositions)[1]) != right:
                failures.append(f"{name} as {document}: should be {'accepted' if right else 'refused'}")
        without = {"documentDisposition": _IGNORED, "findings": [{"code": "CDX-E-MANIFEST-ID-PENDING", **_WARNING}]}
        if not interval_problems("", without, "draft", dispositions):
            failures.append("a finding whose code has no disposition was accepted")
        for blocks, reason in UNMODELLED_PROBES:
            try:
                _canonical_content({"version": "0.1", "blocks": blocks}, {"assets/images/a.svg": "sha256:" + "a" * 64})
                failures.append(f"{json.dumps(blocks)} was given a canonical form")
            except OracleUnsupported as exc:
                if reason not in str(exc):
                    failures.append(f"{json.dumps(blocks)} was refused because {exc}, not because of {reason!r}")
        got = json.dumps(_canonical_content([_P, *_NOT_REFERENCES, *_REFERENCES]))
        if got != json.dumps([{**_P, "id": "b0"}, *_NOT_REFERENCES]).removesuffix("]") + ", " + json.dumps(_REFERENCES)[1:].replace("#p", "#b0"):
            failures.append(f"references were rewritten to {got}")
        # Keys sort by UTF-16 code unit (RFC 8785), which puts U+1F600 before U+FB01.
        terms = {"terms": {"title": "T"}}
        by_hand = ('{"content":{"\U0001F600":{"id":"b0","type":"vendor:x"},"\uFB01":{"id":"b1","type":"vendor:x"}},"metadata":%s}'
                   % json.dumps(_project_metadata(terms), separators=(",", ":")))
        content = {"\uFB01": {"type": "vendor:x", "id": "p"}, "\U0001F600": {"type": "vendor:x", "id": "q"}}
        if _recompute_id(content, terms, "sha256") != _hash_of("sha256", by_hand.encode("utf-8")):
            failures.append("the keys of the content were not taken in the order of their UTF-16 code units")
        expect, data = _load_case("positive-frozen-signed")
        data = _edited("positive-frozen-signed", {"content/document.json": lambda _: _ADJACENT_TEXT})
        if not any("cannot model this fixture" in p for p in check_fixture("positive-frozen-signed", expect, data, dispositions)[1]):
            failures.append("a signed fixture whose content is not modelled was not reported")
        failures += [f"accepted {why}" for why in _wrong_states(dispositions)]
        # From the test vectors that the BLAKE3 authors publish: byte i of the input is i mod 251.
        for length, digest in ((0, "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"),
                               (1024, "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7")):
            if _blake3(bytes(i % 251 for i in range(length))) != digest:
                failures.append(f"wrong BLAKE3 digest of {length} bytes")
        name = "integrity-error-frozen-anchor-dangling"
        expect, data = _load_case(name)
        lenient = {"documentDisposition": _WARNING, "findings": [{**f, **_WARNING} for f in expect["findings"]]}
        if check_fixture(name, expect, data, dispositions)[1] or not check_fixture(name, lenient, data, dispositions)[1]:
            failures.append(f"{name}: wrong result for an expectation of INTEGRITY-ERROR or of WARNING")
        reserved = _load_case("integrity-error-frozen-document-id-uncomputable")[1]
        cd = parse_cd(reserved)
        naive = _recompute_id(_content_value(reserved, cd), _dublin_core_value(reserved, cd), "sha256")
        data = edited("integrity-error-frozen-document-id-uncomputable", {
            "manifest.json": lambda raw: json.dumps({**json.loads(raw), "id": naive}).encode("utf-8")})
        if data is not None and _document_id_holds(data, parse_cd(data)):
            failures.append("content with a reserved id was given a document id")
        modelled = 0
        for kind in ("document-id", "canonicalize"):
            with open(os.path.join(CONFORMANCE, "vectors", f"{kind}.json"), encoding="utf-8") as f:
                vectors = json.load(f)["vectors"]
            for v in vectors:
                if "expectedId" not in v:
                    continue
                parts = v["parts"]
                try:
                    got = _recompute_id(json.loads(parts["content"]), json.loads(parts["dublinCore"]), v.get("algorithm", "sha256"))
                except OracleUnsupported:
                    continue
                modelled += 1
                if got != v["expectedId"]:
                    failures.append(f"vector {v['name']}: the recomputed document id is {got}")
        if modelled < 46:
            failures.append(f"only {modelled} published document ids were recomputed")
        for key in ("", ".", "..", "a/b"):
            data = _edited("positive-asset-resolved",
                           {"manifest.json": lambda raw, k=key: raw.replace(b'"images":', f'"{k}":'.encode("utf-8"))},
                           {f"assets/{key}/index.json": '{"version":"0.1","assets":[]}'})
            if not asset_index_unusable(data, parse_cd(data)):
                failures.append(f"asset category key {key!r} was accepted")
        for part, code in NOT_JSON_PROBES:
            for name in (b"NaN", b"Infinity", b"-Infinity"):
                data = _edited(CONFIG_PROBE_FIXTURE, {part: lambda raw, n=name: raw.replace(b"{", b'{"n":' + n + b",", 1)})
                if not CONFIRMERS[code](data, parse_cd(data)):
                    failures.append(f"{name.decode()} in {part} was accepted, not reported as {code}")
        target = "content/document.json"
        with zipfile.ZipFile(os.path.join(FIXTURES, CONFIG_PROBE_FIXTURE, "case.cdx")) as z:
            raw = z.read(target)
        for right, wrong, expected in CONFIG_HASH_PROBES:
            hashes = [_hash_of(a, raw) for a in right] + list(wrong)
            data = _with_config_probe("legal", [{"path": target, "hash": h} for h in hashes])
            if config_file_hash_mismatch(data, parse_cd(data)) != expected:
                failures.append(f"config file declared under {hashes}: hash mismatch should be {expected}")
        for member, value, expected in MANIFEST_FIELD_PROBES:
            data = _with_manifest_edit(lambda manifest: manifest.update({member: value}))
            got = [code for code in MANIFEST_FIELD_CODES if CONFIRMERS[code](data, parse_cd(data))]
            if got != ([] if expected is None else [expected]):
                failures.append(f"a manifest whose {member} is {json.dumps(value)} gave {got}")
        for member in ("id", "created", "modified"):
            data = _with_manifest_edit(lambda manifest: manifest.pop(member))
            got = [code for code in MANIFEST_FIELD_CODES if CONFIRMERS[code](data, parse_cd(data))]
            if got != ["CDX-E-MANIFEST-FIELD-MISSING"]:
                failures.append(f"a manifest without {member} gave {got}")
        for members, expected in MANIFEST_REFERENCE_PROBES:
            data = _with_manifest_edit(lambda manifest: manifest.update(members))
            got = [code for code in MANIFEST_REFERENCE_CODES if CONFIRMERS[code](data, parse_cd(data))]
            if got != ([expected] if isinstance(expected, str) else list(expected or ())):
                failures.append(f"a manifest with {json.dumps(members)} gave {got}")
        for path, forbidden in ASSET_PATH_PROBES:
            for entry in ({"path": path}, {"path": "a.svg", "variants": [{"path": path}]}):
                data = _edited("positive-asset-resolved", {"assets/images/index.json": lambda _: json.dumps({"assets": [entry]}).encode("utf-8")})
                if asset_path_unsafe(data, parse_cd(data)) != forbidden:
                    failures.append(f"asset entry {json.dumps(entry)}: refusal should be {forbidden}")
        for entry, usable in INDEX_ENTRY_PROBES:
            for assets in ([_USABLE_ENTRY, entry], [{**_USABLE_ENTRY, "variants": [_USABLE_ENTRY, entry]}]):
                data = _edited("positive-asset-resolved", {"assets/images/index.json": lambda _: json.dumps({"assets": assets}).encode("utf-8")})
                if _counted_assets(data, parse_cd(data)) != {"assets/images/a.svg": _USABLE_ENTRY["hash"]}:
                    failures.append(f"index entry {json.dumps(entry)}: the usable asset beside it does not count")
                if asset_index_unusable(data, parse_cd(data)) == usable:
                    failures.append(f"index entry {json.dumps(entry)}: the index should be {'usable' if usable else 'unusable'}")
        for variants, usable in VARIANTS_PROBES:
            index = json.dumps({"assets": [{**_USABLE_ENTRY, "variants": variants}]}).encode("utf-8")
            data = _edited("positive-asset-resolved", {"assets/images/index.json": lambda _: index})
            if asset_index_unusable(data, parse_cd(data)) == usable or not _counted_assets(data, parse_cd(data)):
                failures.append(f"`variants` {json.dumps(variants)}: the index should be {'usable' if usable else 'unusable'}, and its asset should count")
        for size, is_number in SIZE_TYPE_PROBES:
            for entry in ({"path": "gone.svg", "size": size}, {"path": "gone.svg", "size": 1, "variants": [{"path": "gone.svg", "size": size}]}):
                data = _edited("positive-asset-resolved", {"assets/images/index.json": lambda _: json.dumps({"assets": [entry]}).encode("utf-8")})
                if asset_size_mismatch(data, parse_cd(data)) == is_number:
                    failures.append(f"an index with {json.dumps(entry)} should {'not ' * is_number}be reported for its `size`")
        for kind, text, differs in LAYOUT_TYPE_PROBES:
            data = _edited("positive-draft-minimal", {"manifest.json": lambda raw: json.dumps(
                {**json.loads(raw), "presentation": [{"type": "brochure", "path": "b.dat", "hash": _PROBE_HASH}, {"type": kind, "path": "l.dat", "hash": _PROBE_HASH}]})
                .encode("utf-8")}, {"l.dat": text})
            if presentation_type_mismatch(data, parse_cd(data)) != differs:
                failures.append(f"a file {text} declared as {kind} should {'' if differs else 'not '}be reported")
        for doc_id, members, stale in STALE_LAYOUT_PROBES:
            for state, locked in (("draft", False), ("review", False), ("frozen", True), ("published", True)):
                layout = {**_PROBE_LAYOUT_FILES["precise"], **members}
                data = _edited("positive-draft-minimal", {"manifest.json": lambda raw: json.dumps(
                    {**json.loads(raw), "id": doc_id, "state": state, "presentation": [{"type": "precise", "path": "l.dat", "hash": _PROBE_HASH}]})
                    .encode("utf-8")}, {"l.dat": json.dumps(layout)})
                if presentation_stale(data, parse_cd(data)) != (stale and locked):
                    failures.append(f"a layout with {json.dumps(members)} in a {state} document with the id {doc_id} gave the wrong result")
        for comments, undeclared in (("presentation/c.json", False), ("other.json", True)):
            data = _edited("positive-draft-minimal", {
                "manifest.json": lambda raw: json.dumps({**json.loads(raw), "collaboration": {"comments": comments}}).encode("utf-8"),
            }, {"presentation/c.json": "{"})
            if presentation_undeclared(data, parse_cd(data)) != undeclared:
                failures.append(f"presentation/c.json, where the manifest names {comments}: should be {'un' if undeclared else ''}declared")
        for part, before, code in NOT_UTF8_PROBES:
            for octets in (b"\xff", b"\xc0\xaf", b"\xed\xa0\x80", b"\xef\xbf\xbd"):
                data = _edited(CONFIG_PROBE_FIXTURE, {part: lambda raw: raw.replace(before, b'"n":"' + octets + b'",' + before, 1)})
                if CONFIRMERS[code](data, parse_cd(data)) != (octets != b"\xef\xbf\xbd"):
                    failures.append(f"the octets {octets.hex()} in {part} gave the wrong result for {code}")
        for around, governed in MANIFEST_PATH_PROBES:
            for path in ("../x.json", "/x.json", "a/./x.json", "a//x.json", "a b.json", ""):
                data = _with_manifest_edit(lambda manifest: manifest.update(around(path)))
                if manifest_path_unsafe(data, parse_cd(data)) != governed:
                    failures.append(f"unsafe path in {json.dumps(around(path))}: refusal should be {governed}")
            data = _with_manifest_edit(lambda manifest: manifest.update(around("a/x.dat")))
            if manifest_path_unsafe(data, parse_cd(data)):
                failures.append(f"{json.dumps(around('a/x.dat'))} was called unsafe")
            if governed and "content" not in around("") and "a/x.dat" not in _declared_part_paths(data, parse_cd(data)):
                failures.append(f"duplicate-key sweep misses the part in {json.dumps(around('a/x.dat'))}")
        deep = {"path": "../x.json", "hash": _PROBE_HASH}
        for _ in range(20000):
            deep = [deep]
        if _scan_config_slots({"semantic": deep})[1] != {"traversal"}:
            failures.append("config-slot scan misses a deeply nested reference")
        for block, expected in NUMBER_SCOPE_PROBES:
            if walk_non_representable({"blocks": [block]}) != expected:
                failures.append(f"number scan of {json.dumps(block)} should be {expected}")
        for string, violation in (("e\u0301", "non-nfc"), ("\ud800", "ill-formed")):
            data = _with_blocks([{"type": "paragraph", "children": [{"type": "text", "value": "x", "marks": {"id": string}}]}])
            if stored_text_violations(data, parse_cd(data)) != {violation}:
                failures.append(f"a string in `marks` that is not an array should be {violation}")
    finally:
        sys.settrace(previous)

    for line in sorted(set(arms) - reached):
        # An arm goes unreached for two very different reasons, and the remedies are opposite.
        # If a row exists but its driver was refused by an EARLIER arm, the row is not missing
        # — the fixture grew a second defect — and telling the maintainer to add a row makes
        # them add a duplicate. Correlate the two reports rather than emitting both blind.
        shadow = next(((frag, label) for frag, label in shadowed_fragments
                       if frag and frag in arms[line]), None)
        if shadow is not None:
            failures.append(f"confirm_clean line {line} went unreached because its driver "
                            f"{shadow[1]} was refused by an EARLIER arm — fix that fixture, "
                            f"do NOT add a row")
        else:
            failures.append(f"confirm_clean line {line} is a refusal arm no driver reaches: "
                            f"{arms[line] or '(dynamic message)'} — add a row to "
                            f"CLEAN_GUARD_CASES that carries that defect, or a probe if no "
                            f"fixture can")

    for failure in failures:
        print(f"FAIL selftest: {failure}")
    if failures:
        print(f"{len(failures)} selftest failure(s).")
        return 1
    print(f"selftest: all {len(arms)} refusal arms in confirm_clean reached")
    return 0


def main():
    if len(sys.argv) >= 2 and sys.argv[1] == "check":
        sys.exit(selftest() or check())
    if len(sys.argv) >= 2 and sys.argv[1] == "classify":
        unsupported = _types_outside(set() if sys.argv[2:] == ["core"] else SUPPORTED_EXTENSIONS)
        for codes in classify_blocks(sys.stdin, unsupported):
            print(codes)
        return
    if len(sys.argv) >= 2 and sys.argv[1] == "rules":
        print(json.dumps({"blocks": sorted([*CORE_BLOCK_RULES, *EXTENSION_BLOCK_RULES]),
                          "marks": sorted([*CORE_MARK_RULES, *EXTENSION_MARK_RULES]),
                          "strings": sorted(ALLOWED_STRINGS), "fields": sorted(FIELD_NAMES),
                          "refusedInId": [c for c in range(sys.maxunicode + 1) if _refused_in_id(chr(c))]}))
        return
    if len(sys.argv) >= 2 and sys.argv[1] == "types":
        print(json.dumps([_is_of_type(mime, base64.b64decode(raw)) for mime, raw in json.load(sys.stdin)]))
        return
    print("usage: document_oracle.py check | classify [core] | rules | types", file=sys.stderr)
    sys.exit(2)


if __name__ == "__main__":
    main()
