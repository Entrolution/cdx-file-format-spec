"""
Independent certificate code for signature_oracle.py. NON-NORMATIVE testing artifact.

Certification paths by sections 3.8, 3.9 and 7.4 of the Security Extension and RFC 5280, for
certificates signed with ECDSA over P-256 and SHA-256. It shares no code with scripts/lib/.

Python + standard library only.
"""

import calendar
import collections
import re

# Object identifiers, as the octets of their DER content.
_ECDSA_SHA256 = bytes.fromhex("2a8648ce3d040302")
_EC_PUBLIC_KEY = bytes.fromhex("2a8648ce3d0201")
_P256 = bytes.fromhex("2a8648ce3d030107")
_ED25519 = bytes.fromhex("2b6570")
_BASIC_CONSTRAINTS, _KEY_USAGE, _NAME_CONSTRAINTS = bytes.fromhex("551d13"), bytes.fromhex("551d0f"), bytes.fromhex("551d1e")
# The others that a reader has to recognize or is asked to support (RFC 5280 section 4.2), which are all below 2.5.29:
# names, revocation lists, policies, and what a key is for.
_RECOGNIZED = [b"\x55\x1d" + bytes([n]) for n in (17, 31, 32, 33, 36, 37, 54)]

_BOOLEAN, _INTEGER, _BIT_STRING, _OCTET_STRING, _OID = 1, 2, 3, 4, 6
_SEQUENCE = 0x30


class Unreadable(Exception):
    """Octets that are not what they should be, or that this oracle does not know."""


# --- DER (ITU-T X.690) ---------------------------------------------------------

Node = collections.namedtuple("Node", "tag content raw")


def _need(holds, why):
    if not holds:
        raise Unreadable(why)


def _nodes(octets):
    """The elements that `octets` consists of."""
    out, at = [], 0
    while at < len(octets):
        start = at
        _need(len(octets) - at >= 2, "no length")
        tag, length = octets[at], octets[at + 1]
        _need(tag & 0x1F != 0x1F, "a tag of more than one octet")
        at += 2
        if length >= 0x80:
            count = length - 0x80
            _need(1 <= count <= 4 and at + count <= len(octets), "no definite length")
            length = int.from_bytes(octets[at:at + count], "big")
            _need(length >= 0x80 and length >> 8 * (count - 1), "a length that is not minimal")
            at += count
        _need(at + length <= len(octets), "an element that ends after its parent")
        out.append(Node(tag, octets[at:at + length], octets[start:at + length]))
        at += length
    return out


def _only(octets, tag):
    nodes = _nodes(octets)
    _need(len(nodes) == 1 and nodes[0].tag == tag, "not one element of the right type")
    return nodes[0]


class _Fields:
    """The members of a SEQUENCE, taken in order."""

    def __init__(self, node):
        _need(node.tag == _SEQUENCE, "not a SEQUENCE")
        self.nodes = _nodes(node.content)

    def take(self, *tags):
        _need(self.nodes and (not tags or self.nodes[0].tag in tags), "a missing member")
        return self.nodes.pop(0)

    def maybe(self, tag):
        return self.nodes.pop(0) if self.nodes and self.nodes[0].tag == tag else None

    def done(self):
        _need(not self.nodes, "one member too many")


def _integer(node):
    octets = node.content
    _need(node.tag == _INTEGER and octets, "not an INTEGER")
    _need(len(octets) == 1 or octets[0] not in (0, 0xFF) or (octets[0] ^ octets[1]) & 0x80, "an INTEGER that is not minimal")
    return int.from_bytes(octets, "big", signed=True)


def _boolean(node):
    _need(node.tag == _BOOLEAN and node.content in (b"\x00", b"\xff"), "not a DER BOOLEAN")
    return node.content == b"\xff"


def _bits(node):
    """The bits of a BIT STRING, as a string of `0` and `1`."""
    _need(node.tag == _BIT_STRING and node.content and node.content[0] < 8, "not a BIT STRING")
    unused, octets = node.content[0], node.content[1:]
    bits = "".join(f"{o:08b}" for o in octets)
    _need(unused == 0 or (octets and not int(bits[-unused:], 2)), "unused bits that are set")
    return bits[:len(bits) - unused]


def _whole_octets(node):
    bits = _bits(node)
    _need(len(bits) % 8 == 0, "not a whole number of octets")
    return node.content[1:]


def _time(node):
    """Seconds of Unix time (RFC 5280 section 4.1.2.5)."""
    text = node.content.decode("latin-1")
    if node.tag == 0x17 and re.fullmatch("[0-9]{12}Z", text):
        text = ("19" if text[:2] >= "50" else "20") + text
    else:
        _need(node.tag == 0x18 and re.fullmatch("[0-9]{14}Z", text), "not a time")
    year, month, day, hour, minute, second = (int(text[i:j]) for i, j in ((0, 4), (4, 6), (6, 8), (8, 10), (10, 12), (12, 14)))
    _need(year and 1 <= month <= 12 and 1 <= day <= calendar.monthrange(year, month)[1] and hour < 24 and minute < 60 and second < 60,
          "not a date and time")
    return calendar.timegm((year, month, day, hour, minute, second))


# --- certificates (RFC 5280 section 4) -----------------------------------------

Certificate = collections.namedtuple(
    "Certificate", "raw signed algorithm signature issuer subject start end key version extensions")


def _public_key(node):
    """("EC P-256", x, y) or ("OKP Ed25519",)."""
    info = _Fields(node)
    algorithm, octets = _Fields(info.take(_SEQUENCE)), _whole_octets(info.take(_BIT_STRING))
    info.done()
    kind = algorithm.take(_OID).content
    if kind == _ED25519 and len(octets) == 32:
        algorithm.done()
        return ("OKP Ed25519",)
    _need(kind == _EC_PUBLIC_KEY and algorithm.take(_OID).content == _P256, "not a kind of key that this oracle knows")
    algorithm.done()
    _need(len(octets) == 65 and octets[0] == 4, "not an uncompressed point")
    return "EC P-256", int.from_bytes(octets[1:33], "big"), int.from_bytes(octets[33:], "big")


def _extensions(node):
    found = {}
    for entry in _nodes(_only(node.content, _SEQUENCE).content):
        fields = _Fields(entry)
        name, flag, value = fields.take(_OID).content, fields.maybe(_BOOLEAN), fields.take(_OCTET_STRING).content
        fields.done()
        _need(name not in found, "an extension twice")
        found[name] = (flag is not None and _boolean(flag), value)
    return found


def read_certificate(raw, on_curve):
    """The certificate, or None if this oracle cannot read it. `on_curve` checks a point of P-256."""
    try:
        outer = _Fields(_only(raw, _SEQUENCE))
        signed, algorithm, signature = outer.take(_SEQUENCE), outer.take(_SEQUENCE), _whole_octets(outer.take(_BIT_STRING))
        outer.done()
        inner = _Fields(signed)
        version = inner.maybe(0xA0)
        version = 1 if version is None else _integer(_only(version.content, _INTEGER)) + 1
        _need(version in (1, 2, 3), "an unknown version")
        _integer(inner.take())
        _need(inner.take(_SEQUENCE).raw == algorithm.raw, "two signature algorithms")
        issuer = inner.take(_SEQUENCE).raw
        validity = _Fields(inner.take(_SEQUENCE))
        start, end = _time(validity.take()), _time(validity.take())
        validity.done()
        subject, key = inner.take(_SEQUENCE).raw, _public_key(inner.take(_SEQUENCE))
        _need(len(key) == 1 or on_curve(*key[1:]), "a point that is not on the curve")
        inner.maybe(0x81)
        inner.maybe(0x82)
        wrapper = inner.maybe(0xA3)
        inner.done()
        extensions = {} if wrapper is None else _extensions(wrapper)
        certificate = Certificate(raw, signed.raw, _Fields(algorithm).take(_OID).content, signature, issuer, subject,
                                  start, end, key, version, extensions)
        _limits(certificate)
        return certificate
    except Unreadable:
        return None


def _limits(certificate):
    """(whether it may issue certificates, its path length or None): RFC 5280 section 6.1.4 (k) to (n)."""
    _, value = certificate.extensions.get(_BASIC_CONSTRAINTS, (False, b"\x30\x00"))
    fields = _Fields(_only(value, _SEQUENCE))
    authority, limit = fields.maybe(_BOOLEAN), fields.maybe(_INTEGER)
    fields.done()
    authority = authority is not None and _boolean(authority)
    limit = None if limit is None else _integer(limit)
    _need(limit is None or limit >= 0, "a path length below 0")
    if _KEY_USAGE in certificate.extensions:
        KEY_CERT_SIGN = 5
        authority = authority and _bits(_only(certificate.extensions[_KEY_USAGE][1], _BIT_STRING))[KEY_CERT_SIGN:][:1] == "1"
    return authority, limit


# --- paths (section 3.9) ---------------------------------------------------------

def _ecdsa_octets(signature):
    """R || S of an `Ecdsa-Sig-Value` (RFC 3279 section 2.2.3), or None."""
    try:
        fields = _Fields(_only(signature, _SEQUENCE))
        r, s = _integer(fields.take()), _integer(fields.take())
        fields.done()
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")
    except (Unreadable, OverflowError):
        return None


def _issued(issuer, certificate, verifies):
    """Whether `issuer` signed `certificate`, or None if this oracle cannot tell."""
    if certificate.algorithm != _ECDSA_SHA256 or issuer.key[0] != "EC P-256":
        return None
    signature = _ecdsa_octets(certificate.signature)
    return signature is not None and verifies(*issuer.key[1:], certificate.signed, signature)


def path_holds(path, verifies):
    """The path check, for the certificates from the signer's to the anchor: True, False, or None if this oracle cannot tell."""
    verdicts = []
    followers = 0
    for certificate, issuer in zip(path, path[1:]):
        authority, limit = _limits(issuer)
        verdicts.append(authority and issuer.version == 3)
        verdicts.append(limit is None or followers <= limit)
        verdicts.append(_issued(issuer, certificate, verifies))
        if _NAME_CONSTRAINTS in issuer.extensions:
            verdicts.append(None)
        for name, (critical, _) in certificate.extensions.items():
            if critical and name not in (_BASIC_CONSTRAINTS, _KEY_USAGE, _NAME_CONSTRAINTS):
                verdicts.append(None if name in _RECOGNIZED else False)
        followers += issuer.issuer != issuer.subject
    return False if False in verdicts else None if None in verdicts else True


class TooManyPaths(Exception):
    """More work than this oracle does. It is for the fixtures of the suite, which have few paths."""


def find_paths(certificate, others, store, verifies):
    """(the valid paths, whether a complete path fails). `others` are the certificates that came with it, `store` the trusted ones."""
    candidates = list({c.raw: c for c in [*store, *others]}.values())
    valid_paths, complete_failures, steps = [], 0, 0
    waiting = [[certificate]]
    while waiting:
        steps += 1
        if steps > 1000:
            raise TooManyPaths("the certificates of one signature have more than 1000 paths and beginnings of one")
        path = waiting.pop()
        last = path[-1]
        if last in store:
            if len(path) == 1:
                valid_paths.append(path)
            else:
                holds = path_holds(path, verifies)
                if holds:
                    valid_paths.append(path)
                complete_failures += holds is False
            continue
        complete_failures += last.issuer == last.subject
        waiting += [path + [c] for c in candidates if c.subject == last.issuer and c not in path]
    return valid_paths, complete_failures > 0


def certificate_states(certificate, others, store, now, verifies):
    """
    The states that the certificate of a signature that verifies can give it, with no revocation proof at hand.

    `others` and `store` are those of `find_paths`, and `now` is in seconds of Unix time.
    """
    def dated(certificates):
        if any(now < c.start for c in certificates):
            return "invalid"
        return "expired" if any(now > c.end for c in certificates) else None

    valid_paths, failed = find_paths(certificate, others, store, verifies)
    if not valid_paths:
        return {"invalid" if dated([certificate]) == "invalid" else "untrusted" if failed else "unknown"}
    states = set()
    for path in valid_paths:
        if len(path) == 1:
            states.add(dated(path) or "valid")
        else:
            states.add("invalid" if dated(path[:-1]) == "invalid" else "unknown")
    return {"valid"} if "valid" in states else states
