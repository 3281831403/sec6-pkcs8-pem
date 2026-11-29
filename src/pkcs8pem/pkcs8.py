"""PKCS#8 private key decoding from PEM armored input.

The module accepts exactly one ``PRIVATE KEY`` block, decodes the DER
PrivateKeyInfo structure and validates the algorithm specific private key.

Every structural, length or tag violation raises :class:`ValueError`. The
input is never mutated and parsing is deterministic: identical input always
produces identical output.
"""

from __future__ import annotations

import base64
import binascii

_RSA_OID = "1.2.840.113549.1.1.1"
_EC_OID = "1.2.840.10045.2.1"

# curve OID -> (name, field width in bytes, key size in bits)
_CURVES = {
    "1.2.840.10045.3.1.7": ("P-256", 32, 256),
    "1.3.132.0.34": ("P-384", 48, 384),
    "1.3.132.0.35": ("P-521", 66, 521),
}

_B64_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
)
_PEM_BEGIN = "-----BEGIN PRIVATE KEY-----"
_PEM_END = "-----END PRIVATE KEY-----"


class _Reader:
    """Strict DER cursor with minimal-form length checks."""

    def __init__(self, data):
        self.data = bytes(data)
        self.pos = 0

    def remaining(self):
        return len(self.data) - self.pos

    def take(self, count):
        if count < 0 or count > self.remaining():
            raise ValueError("truncated DER")
        chunk = self.data[self.pos:self.pos + count]
        self.pos += count
        return chunk

    def byte(self):
        return self.take(1)[0]

    def length(self):
        first = self.byte()
        if first < 0x80:
            return first
        count = first & 0x7F
        # 0x80 is the indefinite form, which DER forbids; cap the length
        # octet count so the structure cannot claim unbounded sizes.
        if count == 0 or count > 4:
            raise ValueError("invalid DER length")
        raw = self.take(count)
        # Minimal long form: no redundant leading zero octets, and the value
        # must not be representable in the short form (< 0x80).
        if raw[0] == 0:
            raise ValueError("non-minimal DER length")
        value = int.from_bytes(raw, "big")
        if value < 0x80:
            raise ValueError("non-minimal DER length")
        return value

    def tlv(self):
        tag = self.byte()
        if tag & 0x1F == 0x1F:
            raise ValueError("unsupported DER tag")
        size = self.length()
        if size > self.remaining():
            raise ValueError("truncated DER")
        return tag, self.take(size)


def _sequence(reader):
    tag, body = reader.tlv()
    if tag != 0x30:
        raise ValueError("invalid SEQUENCE")
    return _Reader(body)


def _integer(reader):
    tag, body = reader.tlv()
    if tag != 0x02 or not body:
        raise ValueError("invalid INTEGER")
    if body[0] & 0x80:
        raise ValueError("negative INTEGER")
    if len(body) > 1 and body[0] == 0 and body[1] < 0x80:
        raise ValueError("non-minimal INTEGER")
    return int.from_bytes(body, "big")


def _oid_from_body(body):
    if not body:
        raise ValueError("invalid OID")
    first = body[0]
    if first < 40:
        arcs = [0, first]
    elif first < 80:
        arcs = [1, first - 40]
    else:
        arcs = [2, first - 80]
    value = 0
    started = False
    for octet in body[1:]:
        if not started:
            # First octet of a multi-octet arc must carry payload, otherwise
            # the arc has a redundant leading 0x80 octet.
            if octet & 0x80 and (octet & 0x7F) == 0:
                raise ValueError("non-minimal OID encoding")
            started = True
        value = (value << 7) | (octet & 0x7F)
        if octet & 0x80:
            continue
        arcs.append(value)
        value = 0
        started = False
    if started:
        raise ValueError("truncated OID")
    return ".".join(str(arc) for arc in arcs)


def _oid(reader):
    tag, body = reader.tlv()
    if tag != 0x06:
        raise ValueError("invalid OID")
    return _oid_from_body(body)


def parse_pem(text):
    """Decode exactly one PRIVATE KEY block and return the enclosed DER bytes."""
    if not isinstance(text, str):
        raise ValueError("invalid PEM")
    lines = text.split("\n")

    # Only empty lines are allowed before the block.
    index = 0
    while index < len(lines) and lines[index] == "":
        index += 1
    if index >= len(lines) or lines[index] != _PEM_BEGIN:
        raise ValueError("invalid PEM label")
    index += 1

    body_lines = []
    saw_end = False
    while index < len(lines):
        line = lines[index]
        if line == _PEM_END:
            saw_end = True
            index += 1
            break
        # Body lines must be non-empty, at most 64 characters and contain
        # only base64 alphabet characters (padding checked below).
        if not line or len(line) > 64:
            raise ValueError("invalid PEM body")
        for char in line:
            if char not in _B64_CHARS:
                raise ValueError("invalid PEM body")
        body_lines.append(line)
        index += 1
    if not saw_end:
        raise ValueError("invalid PEM label")

    # Only empty lines are allowed after the block (a second block or any
    # other text is therefore rejected).
    while index < len(lines):
        if lines[index] != "":
            raise ValueError("invalid PEM")
        index += 1

    body = "".join(body_lines)
    if len(body) % 4:
        raise ValueError("invalid PEM body")
    padding = len(body) - len(body.rstrip("="))
    if padding > 2:
        raise ValueError("invalid PEM body")
    if "=" in body[: len(body) - padding]:
        raise ValueError("invalid PEM body")
    try:
        return base64.b64decode(body, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("invalid PEM body") from exc


def _parameters(algorithm, oid):
    """Validate the AlgorithmIdentifier parameters and return the curve OID."""
    if not algorithm.remaining():
        if oid == _EC_OID:
            raise ValueError("missing EC parameters")
        return None
    tag, body = algorithm.tlv()
    if oid == _RSA_OID:
        if tag != 0x05 or body:
            raise ValueError("invalid RSA parameters")
        if algorithm.remaining():
            raise ValueError("invalid RSA parameters")
        return None
    if tag != 0x06:
        raise ValueError("invalid EC parameters")
    curve_oid = _oid_from_body(body)
    if curve_oid not in _CURVES:
        raise ValueError("unsupported curve")
    if algorithm.remaining():
        raise ValueError("invalid EC parameters")
    return curve_oid


def _attributes(body):
    reader = _Reader(body)
    seen = set()
    out = []
    while reader.remaining():
        # Each attribute is itself a SEQUENCE directly inside the [0] wrapper.
        tag, attr_body = reader.tlv()
        if tag != 0x30:
            raise ValueError("invalid attribute")
        attribute = _Reader(attr_body)
        oid = _oid(attribute)
        if oid in seen:
            raise ValueError("duplicate attribute")
        seen.add(oid)
        tag, values = attribute.tlv()
        if tag != 0x31 or not values:
            raise ValueError("invalid attribute values")
        if attribute.remaining():
            raise ValueError("invalid attribute")
        out.append(oid)
    return out


def _check_ec(key, curve_oid, width):
    reader = _Reader(key)
    root = _sequence(reader)
    if reader.remaining():
        raise ValueError("trailing EC key data")
    if _integer(root) != 1:
        raise ValueError("invalid EC key version")
    tag, scalar = root.tlv()
    if tag != 0x04:
        raise ValueError("invalid EC private key")
    if len(scalar) != width:
        raise ValueError("invalid EC scalar length")
    if root.remaining():
        tag, body = root.tlv()
        if tag == 0xA0:
            sub = _Reader(body)
            if _oid(sub) != curve_oid:
                raise ValueError("curve mismatch")
            if sub.remaining():
                raise ValueError("invalid EC parameters")
        elif tag != 0xA1:
            raise ValueError("invalid EC key")
    if root.remaining():
        tag, _body = root.tlv()
        if tag != 0xA1:
            raise ValueError("invalid EC key")
    if root.remaining():
        raise ValueError("trailing EC key data")


def _check_rsa(key):
    reader = _Reader(key)
    root = _sequence(reader)
    if reader.remaining():
        raise ValueError("trailing RSA key data")
    values = [_integer(root) for _ in range(9)]
    if root.remaining():
        raise ValueError("trailing RSA key data")
    version, modulus, exponent = values[0], values[1], values[2]
    if version != 0:
        raise ValueError("invalid RSA key version")
    if modulus.bit_length() < 2048:
        raise ValueError("RSA modulus too small")
    if exponent < 3 or exponent % 2 == 0:
        raise ValueError("invalid RSA exponent")
    return modulus.bit_length()


def parse_pkcs8(der):
    """Parse a DER PrivateKeyInfo structure."""
    if not isinstance(der, (bytes, bytearray)):
        raise ValueError("invalid DER")
    reader = _Reader(der)
    root = _sequence(reader)
    if reader.remaining():
        raise ValueError("trailing DER data")

    version = _integer(root)
    if version not in (0, 1):
        raise ValueError("unsupported version")

    algorithm = _sequence(root)
    oid = _oid(algorithm)
    if oid not in (_RSA_OID, _EC_OID):
        raise ValueError("unsupported algorithm")
    curve = None
    width = 0
    bits = 0
    params = _parameters(algorithm, oid)
    if params is not None:
        curve, width, bits = _CURVES[params]

    tag, key = root.tlv()
    if tag != 0x04 or not key:
        raise ValueError("invalid private key")

    attributes = []
    if root.remaining():
        tag, body = root.tlv()
        if tag != 0xA0:
            raise ValueError("invalid attributes")
        if version != 1:
            raise ValueError("attributes require version 1")
        attributes = _attributes(body)
    if root.remaining():
        raise ValueError("trailing DER data")

    if oid == _RSA_OID:
        bits = _check_rsa(key)
        name = "RSA"
    else:
        _check_ec(key, params, width)
        name = "EC"

    return {
        "version": version,
        "algorithm": name,
        "oid": oid,
        "curve": curve,
        "key_size": bits,
        "key": bytes(key),
        "attributes": attributes,
    }


def load_private_key(text):
    """Decode a PEM armored PKCS#8 private key."""
    return parse_pkcs8(parse_pem(text))
