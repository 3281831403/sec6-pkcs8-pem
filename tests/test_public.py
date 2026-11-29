"""Public contract tests for PKCS#8 private key import."""

from __future__ import annotations

import base64

import pytest

from pkcs8pem import load_private_key, parse_pkcs8

_EC = "1.2.840.10045.2.1"
_P256 = "1.2.840.10045.3.1.7"


def _length(size):
    if size < 0x80:
        return bytes([size])
    return b"\x81" + bytes([size])


def _tlv(tag, body):
    return bytes([tag]) + _length(len(body)) + body


def _int(value):
    body = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    if body[0] & 0x80:
        body = b"\x00" + body
    return _tlv(0x02, body)


def _seq(*parts):
    return _tlv(0x30, b"".join(parts))


def _oid(text):
    arcs = [int(part) for part in text.split(".")]
    body = bytes([arcs[0] * 40 + arcs[1]])
    for arc in arcs[2:]:
        chunk = [arc & 0x7F]
        arc >>= 7
        while arc:
            chunk.append(0x80 | (arc & 0x7F))
            arc >>= 7
        body += bytes(reversed(chunk))
    return _tlv(0x06, body)


def _ec_der(scalar, curve=_P256):
    inner = _seq(_int(1), _tlv(0x04, scalar), _tlv(0xA0, _oid(curve)))
    return _seq(_int(0), _seq(_oid(_EC), _oid(curve)), _tlv(0x04, inner))


def _pem(der, label="PRIVATE KEY"):
    body = base64.b64encode(der).decode("ascii")
    lines = [body[index:index + 60] for index in range(0, len(body), 60)]
    return "-----BEGIN %s-----\n%s\n-----END %s-----\n" % (
        label,
        "\n".join(lines),
        label,
    )


def _body_of(der):
    first = der[1]
    if first < 0x80:
        return der[2:]
    return der[2 + (first & 0x7F):]


EC_DER = _ec_der(bytes(range(32)))
EC_PEM = _pem(EC_DER)


def test_ec_key_size_is_reported_in_bits() -> None:
    parsed = load_private_key(EC_PEM)
    assert parsed["curve"] == "P-256"
    assert parsed["key_size"] == 256


def test_encrypted_pem_is_rejected() -> None:
    with pytest.raises(ValueError):
        load_private_key(_pem(EC_DER, "ENCRYPTED PRIVATE KEY"))


def test_trailing_text_on_end_line_is_rejected() -> None:
    damaged = EC_PEM.replace(
        "-----END PRIVATE KEY-----", "-----END PRIVATE KEY-----x"
    )
    with pytest.raises(ValueError):
        load_private_key(damaged)


def test_invalid_base64_character_is_rejected() -> None:
    lines = EC_PEM.splitlines()
    lines[1] = "!!!!" + lines[1]
    with pytest.raises(ValueError):
        load_private_key("\n".join(lines) + "\n")


def test_non_minimal_der_length_is_rejected() -> None:
    body = _body_of(EC_DER)
    assert len(body) < 0x100
    damaged = b"\x30\x82\x00" + bytes([len(body)]) + body
    with pytest.raises(ValueError):
        parse_pkcs8(damaged)