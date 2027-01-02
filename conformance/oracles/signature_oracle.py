#!/usr/bin/env python3
"""
Independent signature oracle for the document fixtures. NON-NORMATIVE testing artifact.

A second implementation of the signature rules of the Security Extension (sections 3.4, 3.7 to 3.12,
7.4, 9.5 and 9.7), for ES256 under a `did:key`, a `did:jwk` or a certificate. It shares no code with
scripts/lib/.

Python + standard library only.

Usage: signature_oracle.py check
"""

import base64
import calendar
import collections
import decimal
import hashlib
import json
import math
import os
import re
import sys
import time
import unicodedata

import pki_oracle

HERE = os.path.dirname(os.path.abspath(__file__))
VECTORS = os.path.join(HERE, "..", "vectors")
KNOWN_ANSWERS = os.path.join(HERE, "es256-known-answers.json")
PINS = os.path.join(HERE, "..", "trust", "pins.json")
STORES = os.path.join(HERE, "..", "trust", "stores.json")
PKI_KNOWN_ANSWERS = os.path.join(HERE, "pki-known-answers.json")


class Refused(Exception):
    """The input breaks a rule, so what was asked for does not exist."""


# --- JSON and JCS (RFC 8785) ------------------------------------------------

def parse(text):
    """JSON without a repeated key, `NaN` or `Infinity`."""
    def pairs(items):
        out = dict(items)
        if len(out) != len(items):
            raise Refused("a repeated key")
        return out

    def constant(name):
        raise Refused(f"{name} is not JSON")
    try:
        return json.loads(text, object_pairs_hook=pairs, parse_constant=constant)
    except (ValueError, RecursionError) as exc:
        raise Refused(f"not JSON: {exc}") from exc


def _utf16(s):
    return s.encode("utf-16-be", "surrogatepass")


def jcs(v):
    if isinstance(v, dict):
        return "{" + ",".join(f"{jcs(k)}:{jcs(v[k])}" for k in sorted(v, key=_utf16)) + "}"
    if isinstance(v, list):
        return "[" + ",".join(map(jcs, v)) + "]"
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return _number(v)
    return json.dumps(v, ensure_ascii=False)


def _number(v):
    """`Number.prototype.toString` of ECMAScript, which RFC 8785 section 3.2.2.3 requires."""
    try:
        v = float(v)
    except OverflowError:
        v = math.inf
    if not math.isfinite(v):
        raise Refused("a number that is not finite")
    if v == 0:
        return "0"
    sign, digits, exponent = decimal.Decimal(repr(v)).normalize().as_tuple()
    s = "".join(map(str, digits))
    k, n = len(s), len(s) + exponent
    if k <= n <= 21:
        s += "0" * (n - k)
    elif 0 < n <= 21:
        s = f"{s[:n]}.{s[n:]}"
    elif -6 < n <= 0:
        s = "0." + "0" * -n + s
    else:
        s = f"{s[0]}{'.' * (k > 1)}{s[1:]}e{n - 1:+d}"
    return "-" * sign + s


def _require_stored_byte_invariants(v):
    """Document Hashing section 4.3.2: NFC, well-formed Unicode, finite numbers, safe integers."""
    if isinstance(v, dict):
        for k, x in v.items():
            _require_stored_byte_invariants(k)
            _require_stored_byte_invariants(x)
    elif isinstance(v, list):
        for x in v:
            _require_stored_byte_invariants(x)
    elif isinstance(v, str):
        if any(0xD800 <= ord(c) <= 0xDFFF for c in v):
            raise Refused("a lone surrogate")
        if unicodedata.normalize("NFC", v) != v:
            raise Refused("a string that is not NFC")
    elif isinstance(v, (int, float)) and not isinstance(v, bool):
        if not math.isfinite(v) or (v == int(v) and abs(v) > 2 ** 53 - 1):
            raise Refused("a number that is not finite, or an integer that is not safe")


# --- encodings ---------------------------------------------------------------

def b64url_decode(s):
    if not re.fullmatch("[A-Za-z0-9_-]*", s) or len(s) % 4 == 1:
        raise Refused("not base64url")
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def b64url(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


_BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _base58_decode(s):
    n = 0
    for c in s:
        if c not in _BASE58:
            raise Refused("not base58btc")
        n = n * 58 + _BASE58.index(c)
    zeros = len(s) - len(s.lstrip("1"))
    return bytes(zeros) + n.to_bytes((n.bit_length() + 7) // 8, "big")


# --- ECDSA (FIPS 186-5) over P-256 (NIST SP 800-186) -------------------------

P = 2 ** 256 - 2 ** 224 + 2 ** 192 + 2 ** 96 - 1
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
     0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)
_INFINITY = (1, 1, 0)


# P-384, for the check of a public key alone.
P384 = 2 ** 384 - 2 ** 128 - 2 ** 96 + 2 ** 32 - 1
B384 = 0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF


def _on_curve(x, y, p=P, b=B):
    return 0 <= x < p and 0 <= y < p and (y * y - (x * x * x - 3 * x + b)) % p == 0


def _double(p):
    """A point doubled, in Jacobian coordinates."""
    x, y, z = p
    if z == 0:
        return p
    s = 4 * x * y * y % P
    m = 3 * (x - z * z) * (x + z * z) % P
    x3 = (m * m - 2 * s) % P
    return x3, (m * (s - x3) - 8 * y ** 4) % P, 2 * y * z % P


def _add(p, q):
    if p[2] == 0:
        return q
    if q[2] == 0:
        return p
    pz, qz = p[2] ** 2 % P, q[2] ** 2 % P
    u1, u2 = p[0] * qz % P, q[0] * pz % P
    s1, s2 = p[1] * qz * q[2] % P, q[1] * pz * p[2] % P
    if u1 == u2:
        return _double(p) if s1 == s2 else _INFINITY
    h, r = u2 - u1, s2 - s1
    h2 = h * h % P
    h3 = h * h2 % P
    x3 = (r * r - h3 - 2 * u1 * h2) % P
    return x3, (r * (u1 * h2 - x3) - s1 * h3) % P, h * p[2] * q[2] % P


def es256_verifies(x, y, message, signature):
    """RFC 7518 section 3.4: `signature` is R || S, 32 octets each."""
    if len(signature) != 64 or not _on_curve(x, y):
        return False
    r, s = int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
    if not (0 < r < N and 0 < s < N):
        return False
    w = pow(s, -1, N)
    u1 = int.from_bytes(hashlib.sha256(message).digest(), "big") * w % N
    u2 = r * w % N
    g, q = (*G, 1), (x, y, 1)
    table = (_INFINITY, g, q, _add(g, q))
    point = _INFINITY
    for bit in range(255, -1, -1):
        point = _add(_double(point), table[(u1 >> bit & 1) + 2 * (u2 >> bit & 1)])
    if point[2] == 0:
        return False
    return point[0] * pow(point[2], -2, P) % P % N == r


# --- did:key and did:jwk (section 3.11) --------------------------------------

def multibase_jwk(multibase):
    """The JWK of a Multikey: base58btc of a multicodec prefix and the public key."""
    if not re.fullmatch("z.{1,63}", multibase):
        raise Refused("not a base58btc multibase key of a supported length")
    raw = _base58_decode(multibase[1:])
    if raw[:2] == b"\xed\x01" and len(raw) == 34:
        return {"kty": "OKP", "crv": "Ed25519", "x": b64url(raw[2:])}
    if raw[:2] == b"\x80\x24" and len(raw) == 35 and raw[2] in (2, 3):
        x = int.from_bytes(raw[3:], "big")
        y = pow(x ** 3 - 3 * x + B, (P + 1) // 4, P)
        if y & 1 != raw[2] & 1:
            y = P - y
        if _on_curve(x, y):
            return {"kty": "EC", "crv": "P-256", "x": b64url(raw[3:]), "y": b64url(y.to_bytes(32, "big"))}
    raise Refused("not a P-256 or Ed25519 public key")


# The octets of a coordinate, for each kind of key that has one.
_COORDINATE = {("EC", "P-256"): 32, ("EC", "P-384"): 48, ("OKP", "Ed25519"): 32}


def _kind(jwk):
    """(key type, curve), or (`RSA`, None). A type or curve that is not a string has no kind."""
    kind = jwk.get("kty"), None if jwk.get("kty") == "RSA" else jwk.get("crv")
    return kind if all(isinstance(v, str) for v in kind) or kind == ("RSA", None) else None


def did_jwk(encoded):
    """The JWK of a `did:jwk`: the base64url of its JSON text."""
    try:
        jwk = parse(b64url_decode(encoded).decode("utf-8"))
    except UnicodeDecodeError as exc:
        raise Refused("not UTF-8") from exc
    if not isinstance(jwk, dict):
        raise Refused("not a JWK")
    if _kind(jwk) == ("RSA", None):
        members = ("e", "kty", "n")
    elif _kind(jwk) in _COORDINATE:
        members = ("crv", "kty", "x", "y")[:4 if jwk["kty"] == "EC" else 3]
    else:
        raise Refused("not a kind of key that this oracle knows")
    if not all(isinstance(jwk.get(m), str) for m in members):
        raise Refused("a JWK without its key")
    octets = [b64url_decode(jwk[m]) for m in members if m in "xyen"]
    if jwk["kty"] == "RSA":
        if not all(octets):
            raise Refused("an empty RSA key")
    elif any(len(o) != _COORDINATE[_kind(jwk)] for o in octets):
        raise Refused("a coordinate of the wrong length")
    elif jwk["kty"] == "EC":
        curve = (P, B) if jwk["crv"] == "P-256" else (P384, B384)
        if not _on_curve(*(int.from_bytes(o, "big") for o in octets), *curve):
            raise Refused("not a point on the curve")
    return {m: jwk[m] for m in members}


def self_certifying_key(did):
    method, encoded = did.split(":", 2)[1:]
    return multibase_jwk(encoded) if method == "key" else did_jwk(encoded)


# --- the manifest projection (section 9.7) -----------------------------------

_HEX_LENGTH = {"sha256": 64, "sha384": 96, "sha512": 128, "sha3-256": 64, "sha3-512": 128, "blake3": 64}
_SIGNER_ID = {"did": "did:(key|jwk|web):[A-Za-z0-9._:%-]+", "x5tS256": "[A-Za-z0-9_-]{4,}", "jkt": "[A-Za-z0-9_-]{4,}"}


def is_content_hash(v):
    algorithm, _, digest = v.partition(":") if isinstance(v, str) else ("", "", "")
    return re.fullmatch("[0-9a-f]*", digest) is not None and len(digest) == _HEX_LENGTH.get(algorithm)


def is_relative_path(v):
    return isinstance(v, str) and all(
        s not in (".", "..") and re.fullmatch("[A-Za-z0-9._-]+", s) for s in v.split("/"))


def _reference(v, path="path"):
    if not isinstance(v, dict) or not is_relative_path(v.get(path)) or not is_content_hash(v.get("hash")):
        raise Refused("not a reference with a path and a hash")
    return {"path": v[path], "hash": v["hash"]}


def _sorted(items):
    return sorted(items, key=lambda v: _utf16(jcs(v)))


def _unique_by_path(references):
    """The distinct references, refusing two hashes for one path."""
    hash_of = {}
    for r in references:
        if hash_of.setdefault(r["path"], r["hash"]) != r["hash"]:
            raise Refused(f"two hashes for {r['path']}")
    return _sorted({"path": p, "hash": h} for p, h in hash_of.items())


def _config_files(slot):
    """The `{path, hash}` references anywhere in a config slot."""
    if isinstance(slot, list):
        for v in slot:
            yield from _config_files(v)
    elif isinstance(slot, dict):
        if set(slot) == {"path", "hash"} and isinstance(slot["path"], str) and is_content_hash(slot["hash"]):
            yield _reference(slot)
        else:
            for v in slot.values():
                yield from _config_files(v)


def policy_defect(policy):
    """Why a `signaturePolicy` is not well-formed (section 3.12): the first of 'set', 'kind', 'identity' and 'repeat', or None."""
    signers = policy["requiredSigners"] if isinstance(policy, dict) and list(policy) == ["requiredSigners"] else None
    if not isinstance(signers, list) or not signers:
        return "set"
    for s in signers:
        kind, identity = next(iter(s.items())) if isinstance(s, dict) and len(s) == 1 else (None, None)
        if kind not in _SIGNER_ID:
            return "kind"
        if not isinstance(identity, str) or not re.fullmatch(_SIGNER_ID[kind], identity):
            return "identity"
    return "repeat" if len({jcs(s) for s in signers}) != len(signers) else None


def required_signers(policy):
    """The projected entries of a `signaturePolicy` (section 3.12)."""
    defect = policy_defect(policy)
    if defect is not None:
        raise Refused(f"a signature policy with a defect in: {defect}")
    return _sorted(policy["requiredSigners"])


def project(manifest):
    if not isinstance(manifest, dict) or manifest.get("id") == "pending":
        raise Refused("a manifest without a document ID has no projection")
    if not isinstance(manifest.get("cdx"), str) or not re.fullmatch("[0-9]+\\.[0-9]+", manifest["cdx"]):
        raise Refused("malformed `cdx`")
    if manifest.get("state") not in ("draft", "review", "frozen", "published"):
        raise Refused("unknown state")
    out = {"cdx": manifest["cdx"], "state": manifest["state"], "content": _reference(manifest.get("content"))}

    for section in ("academic", "semantic", "legal", "collaboration", "security", "assets"):
        if not isinstance(manifest.get(section, {}), dict) and (section, manifest[section]) != ("security", None):
            raise Refused(f"`{section}` is not an object")
    for declared in ("presentation", "extensions"):
        if not isinstance(manifest.get(declared, []), list):
            raise Refused(f"`{declared}` is not a list")
    presentation = manifest.get("presentation")
    if presentation:
        entries = []
        for e in presentation:
            projected = _reference(e)
            if e.get("type") not in ("paginated", "continuous", "responsive", "precise"):
                raise Refused("unknown presentation type")
            projected["type"] = e["type"]
            if e.get("default") is True:
                projected["default"] = True
            entries.append(projected)
        if len({(e["type"], e["path"], e["hash"]) for e in entries}) != len(entries):
            raise Refused("a presentation declared twice")
        out["presentation"] = _sorted(entries)

    extensions = manifest.get("extensions")
    if extensions:
        entries = []
        for e in extensions:
            if (not isinstance(e, dict) or not isinstance(e.get("id"), str) or not isinstance(e.get("version"), str)
                    or not isinstance(e.get("required"), bool) or not isinstance(e.get("config", {}), dict)):
                raise Refused("malformed extension entry")
            entries.append({k: e[k] for k in ("id", "version", "required", "config") if k in e
                            and (k != "config" or e["required"])})
        if len({e["id"] for e in entries}) != len(entries):
            raise Refused("an extension declared twice")
        out["extensions"] = _sorted(entries)

    lineage = manifest.get("lineage")
    if lineage is not None and not isinstance(lineage, dict):
        raise Refused("malformed lineage")
    if lineage:
        out["lineage"] = lineage
    if "signaturePolicy" in manifest:
        out["signaturePolicy"] = {"requiredSigners": required_signers(manifest["signaturePolicy"])}

    config = _unique_by_path(r for slot in ("academic", "semantic", "legal", "collaboration")
                             for r in _config_files(manifest.get(slot)))
    if config:
        out["configFiles"] = config
    assets = manifest.get("assets")
    if assets:
        out["assets"] = _unique_by_path(_reference(category, "index") for category in assets.values())
    security = manifest.get("security")
    if isinstance(security, dict) and security.get("accessControl") is not None:
        out["accessControl"] = _reference(security["accessControl"])

    _require_stored_byte_invariants(out)
    return out


# --- one signature (sections 3.4, 3.7, 3.8, 9.5) -------------------------------

_ALGORITHM_KEY = {"ES256": ("EC", "P-256"), "ES384": ("EC", "P-384"), "EdDSA": ("OKP", "Ed25519"),
                  "PS256": ("RSA", None), "ML-DSA-65": None}


def _is_time(v):
    """An ISO 8601 date and time in UTC, ending in `Z` (section 3.4)."""
    match = re.fullmatch(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(\.[0-9]+)?Z",
                         v if isinstance(v, str) else "")
    if match is None:
        return False
    year, month, day, hour, minute, second = map(int, match.groups()[:6])
    return (1 <= month <= 12 and 1 <= day <= calendar.monthrange(year, month)[1]
            and hour < 24 and minute < 60 and second < 60)


# A DID with an optional fragment. The identifier of a `did:key` or `did:jwk` has no colon.
_KID = re.compile("did:(?:(?:key|jwk):[A-Za-z0-9._%-]+|web:[A-Za-z0-9._%:-]+)(?:#[A-Za-z0-9._%-]+)?")


def _credential(header):
    """`kid` or `x5c`: the one credential path of a header that satisfies section 3.4."""
    alg = header.get("alg")
    if not isinstance(alg, str) or alg not in _ALGORITHM_KEY or header.get("b64") is not False or header.get("crit") != ["b64"]:
        raise Refused("malformed `alg`, `b64` or `crit`")
    if not _is_time(header.get("sigT")):
        raise Refused("malformed `sigT`")
    if ("kid" in header) == ("x5c" in header or "x5t#S256" in header):
        raise Refused("not exactly one credential path")
    if "kid" not in header:
        chain, fingerprint = header.get("x5c"), header.get("x5t#S256")
        if (not isinstance(chain, list) or not chain or not all(isinstance(c, str) and c for c in chain)
                or not isinstance(fingerprint, str) or not re.fullmatch("[A-Za-z0-9_-]{43}", fingerprint) or "jkt" in header):
            raise Refused("malformed certificate credential")
        return "x5c"
    if not isinstance(header["kid"], str) or not _KID.fullmatch(header["kid"]):
        raise Refused("malformed `kid`")
    if ("jkt" in header) != header["kid"].startswith("did:web:"):
        raise Refused("`jkt` belongs to `did:web` alone")
    return "kid"


def _scope_holds(scope, manifest, projection, file_hash):
    if not set(scope) <= {"documentId", "manifest", "layouts"} or scope.get("documentId") != manifest.get("id"):
        return False
    if "manifest" in scope and (projection is None or jcs(scope["manifest"]) != jcs(projection)):
        return False
    layouts = scope.get("layouts", {})
    return isinstance(layouts, dict) and all(
        is_content_hash(declared) and file_hash(path, declared.split(":")[0]) == declared
        for path, declared in layouts.items())


def _octets(text):
    """The octets of a base64 text, or None for anything else."""
    try:
        raw = base64.b64decode(text, validate=True)
    except (TypeError, ValueError):
        return None
    return raw if base64.b64encode(raw).decode("ascii") == text else None


def _certificate(text):
    """The certificate in an `x5c` or an `ltv.certificates`, or None if this oracle cannot read it."""
    raw = _octets(text)
    return None if raw is None else pki_oracle.read_certificate(raw, _on_curve)


def _certified_state(entry, header, message, trust):
    """The state of a signature with a certificate (sections 3.9 and 3.10), from what the document has."""
    chain = header["x5c"]
    raw = _octets(chain[0])
    if raw is None:
        return "unknown"
    if b64url(hashlib.sha256(raw).digest()) != header["x5t#S256"]:
        raise Refused("the fingerprint of another certificate")
    certificate = _certificate(chain[0])
    if certificate is None:
        return "unknown"
    if " ".join(filter(None, _ALGORITHM_KEY[header["alg"]] or ())) != certificate.key[0]:
        raise Refused("the key does not fit the algorithm")
    if header["alg"] != "ES256":
        return "unknown"
    if not es256_verifies(*certificate.key[1:], message, b64url_decode(entry["signature"])):
        raise Refused("the signature does not verify")
    ltv = entry["ltv"].get("certificates") if isinstance(entry.get("ltv"), dict) else None
    others = [c for c in map(_certificate, chain[1:] + (ltv if isinstance(ltv, list) else [])) if c is not None]
    states = pki_oracle.certificate_states(certificate, others, trust.certificates, trust.now, es256_verifies)
    return sorted(states)[0]


def signature_state(entry, manifest, projection, id_holds, file_hash, trust):
    """(state, signer): the state of section 3.8, and who signed, as an entry of `requiredSigners` names them (section 3.12), or None."""
    try:
        if not isinstance(entry, dict) or not isinstance(entry.get("scope"), dict):
            raise Refused("no scope")
        if not id_holds() or not _scope_holds(entry["scope"], manifest, projection, file_hash):
            raise Refused("the scope does not match the document")
        jws = "protected" in entry or "signature" in entry
        if jws == ("webauthn" in entry):
            raise Refused("not exactly one shape")
        if not jws:
            return "unknown", None
        if not isinstance(entry.get("protected"), str) or not isinstance(entry.get("signature"), str):
            raise Refused("malformed entry")
        header = parse(b64url_decode(entry["protected"]).decode("utf-8"))
        if not isinstance(header, dict):
            raise Refused("the header is not an object")
        message = f"{entry['protected']}.{jcs(entry['scope'])}".encode("utf-8", "surrogatepass")
        if _credential(header) == "x5c":
            return _certified_state(entry, header, message, trust), ("x5tS256", header["x5t#S256"])
        if header["kid"].startswith("did:web:"):
            return "unknown", None
        did = header["kid"].split("#")[0]
        try:
            jwk = self_certifying_key(did)
        except Refused:
            return "unknown", None
        if _ALGORITHM_KEY[header["alg"]] != _kind(jwk):
            raise Refused("the key does not fit the algorithm")
        if header["alg"] != "ES256":
            return "unknown", None
        x, y = (int.from_bytes(b64url_decode(jwk[k]), "big") for k in "xy")
        if not es256_verifies(x, y, message, b64url_decode(entry["signature"])):
            raise Refused("the signature does not verify")
    except (Refused, RecursionError, UnicodeDecodeError):
        return "invalid", None
    return ("valid" if did in trust.dids else "untrusted"), ("did", did)


# --- the document (State Machine section 5.4.2) --------------------------------

def findings(manifest, file, id_holds, file_hash, trust):
    """(the defects among the signature rows of section 5.4.2, the id and state of each signature)."""
    locked = manifest.get("state") in ("frozen", "published")
    try:
        projection = project(manifest)
        jcs(projection)
    except (Refused, RecursionError):
        projection = None
    entries = file.get("signatures") if isinstance(file, dict) else None
    entries = entries if isinstance(entries, list) else []
    results = [signature_state(e, manifest, projection, id_holds, file_hash, trust) for e in entries]
    signers = {signer for state, signer in results if state == "valid"}

    out = set()
    if locked and not signers:
        out.add("none-valid")
    if locked and any(not isinstance(e, dict) or not isinstance(e.get("scope"), dict) or "manifest" not in e["scope"]
                      for e in entries):
        out.add("projection-missing")
    if "signaturePolicy" not in manifest:
        if locked:
            out.add("policy-absent")
    else:
        try:
            required = required_signers(manifest["signaturePolicy"])
        except Refused:
            required = []  # State Machine section 5.4.2 has a row for a malformed policy.
        if any(next(iter(r.items())) not in signers for r in required):
            out.add("signer-unsatisfied" if locked else "signer-pending")
    ids = [e.get("id") if isinstance(e, dict) else None for e in entries]
    return out, list(zip(ids, (state for state, _ in results)))


# What a verifier trusts, and the time that it checks at in seconds of Unix time.
Trust = collections.namedtuple("Trust", "dids certificates now")


def unix_time(text):
    form = "%Y-%m-%dT%H:%M:%SZ"
    seconds = calendar.timegm(time.strptime(text, form))
    if time.strftime(form, time.gmtime(seconds)) != text:  # strptime reads 61 seconds
        raise ValueError(f"not a time: {text}")
    return seconds


def suite_trust(now):
    with open(PINS, encoding="utf-8") as f:
        dids = frozenset(json.load(f)["trustedDids"])
    with open(STORES, encoding="utf-8") as f:
        certificates = [_certificate(text) for text in json.load(f)["signatures"]]
    if None in certificates:
        raise ValueError(f"stores.json: this oracle cannot read certificate {certificates.index(None)} of `signatures`")
    return Trust(dids, certificates, now)


# --- this oracle against answers it did not compute ----------------------------

def _vectors(kind):
    with open(os.path.join(VECTORS, f"{kind}.json"), encoding="utf-8") as f:
        return json.load(f)["vectors"]


def _sha256(text):
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def _refuses(manifest_text):
    try:
        project(parse(manifest_text))
    except Refused:
        return True
    return False


# The example of the did:jwk method specification for a P-256 key.
_DID_JWK = ("eyJjcnYiOiJQLTI1NiIsImt0eSI6IkVDIiwieCI6ImFjYklRaXVNczNpOF91c3pFakoydHBUdFJNNEVVM3l6OTFQSDZDZEgyVjAi"
            "LCJ5IjoiX0tjeUxqOXZXTXB0bm1LdG00NkdxRHo4d2Y3NEk1TEtncmwyR3pIM25TRSJ9")
_DID_JWK_KEY = {"crv": "P-256", "kty": "EC", "x": "acbIQiuMs3i8_uszEjJ2tpTtRM4EU3yz91PH6CdH2V0",
                "y": "_KcyLj9vWMptnmKtm46GqDz8wf74I5LKgrl2GzH3nSE"}


# A point of P-256 whose x coordinate is 5, which a JWK has to pad to its full length.
SHORT_X, SHORT_X_Y = "BQ", "RZJDuapYGAb-kTvOmYF63hHKUDxk2aPFM0FcCDJI-8w"


# The P-384 key of RFC 6979 section A.2.6.
_P384_KEY = {"crv": "P-384", "kty": "EC", "x": "7DpOQVtOGaRWhhgCn0J_pdqai8SukuAuBqrlKGswDGTe-PDqkFWGYGSiVFFUgLwT",
             "y": "gBXZty19VyROqO-awMYhiWcIpZNn-d-59UyoSz8cnbEoiyMcOuDU_nNE_SUzJkcg"}


def _encoded(jwk):
    return b64url(json.dumps(jwk).encode("utf-8"))


def _refuses_jwk(encoded):
    try:
        did_jwk(encoded)
    except Refused:
        return True
    return False


def _state_under(alg, kid, **members):
    """The state of a signature that does not verify, under a header with this algorithm and `kid`."""
    header = {"alg": alg, "b64": False, "crit": ["b64"], "sigT": "2025-01-15T10:00:00Z", "kid": kid, **members}
    entry = {"protected": b64url(jcs(header).encode("utf-8")), "signature": "AA", "scope": {"documentId": "x"}}
    return signature_state(entry, {"id": "x"}, None, lambda: True, lambda *_: None, Trust(frozenset(), [], 0))[0]


def _header_checks():
    p256, p384 = f"did:jwk:{_DID_JWK}", f"did:jwk:{_encoded(_P384_KEY)}"
    rsa = f"did:jwk:{_encoded({'kty': 'RSA', 'n': 'AQAB', 'e': 'AQAB'})}"
    jkt = {"jkt": "A" * 43}
    for want, alg, kid, members in (
            ("unknown", "ES384", p384, {}), ("unknown", "PS256", rsa, {}), ("invalid", "ES256", p384, {}),
            ("invalid", "PS256", p256, {}), ("invalid", "ES384", p256, {}), ("invalid", "ML-DSA-65", p256, {}),
            ("unknown", "ES384", p384 + "#0", {}), ("invalid", "ES384", p384 + "#", {}), ("invalid", "ES384", p384 + "#a:b", {}),
            ("invalid", "ES384", p384.replace("jwk:", "jwk:a:"), {}), ("invalid", "ES384", "did:jwk:", {}),
            ("invalid", "ES384", "did:peer:0", {}), ("invalid", "ES384", p384, jkt),
            ("unknown", "ES384", "did:web:example.com:a#0", jkt), ("invalid", "ES384", "did:web:example.com", {})):
        yield f"{alg} under {kid[:20]}...{kid[-4:]} {members}", _state_under(alg, kid, **members) == want


def _no_time(text):
    try:
        unix_time(text)
    except ValueError:
        return True
    return False


def _gives_up(signer, authority):
    """Whether the search ends with an error where two authorities issued each other many certificates."""
    there = [authority._replace(raw=bytes([n]), issuer=b"other") for n in range(20)]
    back = [authority._replace(raw=bytes([n, n]), issuer=authority.subject, subject=b"other") for n in range(20)]
    try:
        pki_oracle.find_paths(signer, there + back, [], es256_verifies)
    except pki_oracle.TooManyPaths:
        return True
    return False


def _certificate_checks():
    with open(PKI_KNOWN_ANSWERS, encoding="utf-8") as f:
        known = json.load(f)
    made = {name: _certificate(text) for name, text in known["certificates"].items()}
    for a in known["answers"]:
        certificate, others, store = made[a["certificate"]], [made[n] for n in a["others"]], [made[n] for n in a["store"]]
        valid, failed = pki_oracle.find_paths(certificate, others, store, es256_verifies)
        yield f"{a['name']}: path", ("anchored" if valid else "untrusted" if failed else "unknown") == a["path"]
        yield a["name"], pki_oracle.certificate_states(certificate, others, store, unix_time(a["time"]), es256_verifies) == {a["state"]}
    path = [made["signer"], made["intermediate"]]
    yield "a path to an authority", pki_oracle.path_holds(path, es256_verifies) is True
    yield "an authority with a certificate of version 2", pki_oracle.path_holds([path[0], path[1]._replace(version=2)], es256_verifies) is False
    yield "a time with 61 seconds", _no_time("2025-06-01T00:00:61Z") and unix_time("2025-06-01T00:01:01Z") == 1748736061
    yield "two authorities with many certificates", _gives_up(made["signer"], made["intermediate"])
    for u in known["unreadable"]:
        raw = base64.b64decode(known["certificates"][u["certificate"]])
        damaged = raw[:u["at"]] + bytes.fromhex(u["insert"]) + raw[u["at"] + u["remove"]:]
        yield f"a certificate with {u['name']}", pki_oracle.read_certificate(damaged, _on_curve) is None


def _checks():
    """(name, whether it holds) of each answer."""
    # RFC 8785 section 3.2.2.
    numbers = "[333333333.33333329,1E30,4.50,2e-3,0.000000000000000000000000001]"
    yield "rfc8785-numbers", jcs(parse(numbers)) == "[333333333.3333333,1e+30,4.5,0.002,1e-27]"
    for v in _vectors("manifest-projection"):
        yield v["name"], jcs(project(parse(v["manifest"]))) == v["expectedJcs"]
    for v in _vectors("manifest-projection-errors"):
        yield v["name"], _refuses(v["manifest"])
    for v in _vectors("manifest-scope"):
        yield v["name"], jcs(v["scope"]) == v["expectedJcs"]
    for v in _vectors("jws-signing-input"):
        yield v["name"], _sha256(f"{b64url(jcs(v['header']).encode('utf-8'))}.{jcs(v['scope'])}") == v["expectedSha256"]
    for v in _vectors("multibase"):
        yield v["name"], multibase_jwk(v["multibase"]) == v["expectedJwk"]
    yield "did-jwk-example", did_jwk(_DID_JWK) == _DID_JWK_KEY and did_jwk(_encoded(_P384_KEY)) == _P384_KEY
    yield "did-jwk-not-utf-8", _refuses_jwk(b64url(json.dumps(_DID_JWK_KEY).encode("utf-8").replace(b"{", b'{"a": "\xff", ', 1)))
    yield from _header_checks()
    x, y = _DID_JWK_KEY["x"], _DID_JWK_KEY["y"]
    for edits in ({"kty": "OKP"}, {"kty": ["EC"]}, {"crv": "P-384"}, {"crv": ["P-256"]}, {"x": None}, {"x": y, "y": x}, {"x": x + "="},
                  {"x": SHORT_X, "y": SHORT_X_Y}, {"kty": "OKP", "crv": "Ed25519", "x": x[4:]}, {"kty": "RSA", "n": "", "e": "AQAB"}):
        yield f"did-jwk-refused {edits}", _refuses_jwk(_encoded({**_DID_JWK_KEY, **edits}))
    yield "did-jwk-full-length", not _refuses_jwk(_encoded({**_DID_JWK_KEY, "x": "A" * 42 + "U", "y": SHORT_X_Y}))
    with open(PINS, encoding="utf-8") as f:
        pins = json.load(f)["trustedDids"]
    for did_key, jwk in zip(pins[::2], pins[1::2], strict=True):
        yield f"the key of {did_key} in both forms", self_certifying_key(did_key) == self_certifying_key(jwk)
    with open(KNOWN_ANSWERS, encoding="utf-8") as f:
        answers = json.load(f)["answers"]
    for a in answers:
        x, y = (int.from_bytes(b64url_decode(a["publicKey"][k]), "big") for k in "xy")
        message = (a["signingInput"] if "signingInput" in a else f"{a['protected']}.{jcs(a['scope'])}").encode("utf-8")
        signature = b64url_decode(a["signature"])
        yield a["name"], es256_verifies(x, y, message, signature) == a["verifies"]
        for i in (0, 32, 63):
            altered = bytes(b ^ (j == i) for j, b in enumerate(signature))
            yield f"{a['name']}, octet {i} altered", not es256_verifies(x, y, message, altered)
        yield f"{a['name']}, message altered", not es256_verifies(x, y, message + b"\n", signature)


def check():
    results = [*_checks(), *_certificate_checks()]
    failures = [name for name, holds in results if not holds]
    for name in failures:
        print(f"FAIL {name}")
    if failures:
        print(f"{len(failures)} failure(s).")
        return 1
    print(f"signature oracle: {len(results)} answer(s) reproduced")
    return 0


if __name__ == "__main__":
    if sys.argv[1:] != ["check"]:
        print("usage: signature_oracle.py check", file=sys.stderr)
        sys.exit(2)
    sys.exit(check())
