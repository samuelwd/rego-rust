"""Writes random certificate chains to <folder>/chains.jsonl, one JSON object a line.

    python3 chains.py <folder> <seed> <chains>

The program writes the DER of the certificates itself, so that a certificate can
break any rule. In about half of the chains, one certificate is changed at random
before it is signed. The signature covers the change, so most results depend on
the rules that are checked besides the signatures: dates, key usages, path lengths,
name constraints, policies, and host names. See chains.sh.

The keys are generated for each run, and are used nowhere else.
"""

import base64
import hashlib
import json
import random
import sys
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

folder, seed, count = Path(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])
r = random.Random(seed)
NOW = 1_800_000_000  # 15 January 2027
RSA = "1.2.840.113549.1.1."
SHA256 = "2.16.840.1.101.3.4.2.1"
NULL = b"\5\0"
HOST = "a.example.com"


def often(share):
    return r.random() < share


# DER -------------------------------------------------------------------------


def tlv(tag, *parts):
    body = b"".join(parts)
    size = len(body)
    if size < 128:
        return bytes([tag, size]) + body
    length = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(length)]) + length + body


def seq(*parts):
    return tlv(0x30, *parts)


def body(element):
    """Returns the content of the first DER element, and the bytes after that element."""
    start = 2 if element[1] < 128 else 2 + (element[1] & 127)
    size = element[1] if element[1] < 128 else int.from_bytes(element[2:start], "big")
    return element[start : start + size], element[start + size :]


def integer(n):
    return tlv(2, n.to_bytes(n.bit_length() // 8 + 1, "big", signed=True))


def oid(text):
    first, second, *rest = map(int, text.split("."))
    out = b""
    for part in [first * 40 + second, *rest]:
        digits = [part & 127]
        while part := part >> 7:
            digits.insert(0, part & 127 | 128)
        out += bytes(digits)
    return tlv(6, out)


def bits(raw, unused=0):
    return tlv(3, bytes([unused]), raw)


def name(text):
    return seq(tlv(0x31, seq(oid("2.5.4.3"), tlv(12, text.encode()))))


def utc(seconds):
    return tlv(0x17, datetime.fromtimestamp(seconds, timezone.utc).strftime("%y%m%d%H%M%SZ").encode())


# Keys ------------------------------------------------------------------------

P256 = [ec.generate_private_key(ec.SECP256R1()) for _ in range(8)]
# `aws-lc-rs` can't use some of these keys at all, and can check only some signature
# schemes with the others.
ODD = [
    ec.generate_private_key(ec.SECP224R1()),
    rsa.generate_private_key(65537, 1024),
    rsa.generate_private_key(65537, 2048),
]


def spki(key):
    return key.public_key().public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)


def pss_parameters():
    """Returns RSASSA-PSS-params, sometimes with an extra element or with one missing."""
    sha = seq(oid(SHA256), NULL)
    parts = [
        tlv(0xA0, sha, NULL if often(0.05) else b""),
        tlv(0xA1, seq(oid(RSA + "8"), sha), NULL if often(0.05) else b""),
        tlv(0xA2, integer(32)),
    ]
    if often(0.4):
        tail = [NULL, integer(1), tlv(0xA3, integer(1)), tlv(0xA3, integer(2)), tlv(0xA3), b"\5"]
        parts.append(r.choice(tail))
    if often(0.05):
        parts.pop(r.randrange(len(parts)))
    return seq(*parts)


def signed(make, key):
    """Returns a certificate signed with `key`. `make` gets the signature algorithm, and
    returns the part of the certificate that is signed."""
    if isinstance(key, ec.EllipticCurvePrivateKey):
        algorithm = seq(oid("1.2.840.10045.4.3.2"))
        sign = lambda data: key.sign(data, ec.ECDSA(hashes.SHA256()))
    elif often(0.5):
        algorithm = seq(oid(RSA + "10"), pss_parameters())
        pss = padding.PSS(padding.MGF1(hashes.SHA256()), 32)
        sign = lambda data: key.sign(data, pss, hashes.SHA256())
    else:
        algorithm = seq(oid(RSA + "11"), NULL)
        sign = lambda data: key.sign(data, padding.PKCS1v15(), hashes.SHA256())
    inside = make(algorithm)
    return seq(inside, algorithm, bits(sign(inside)))


# Extensions ------------------------------------------------------------------

HOSTS = [HOST, "example.com", "*.example.com", "b.test", "x.a.example.com", "A.Example.com"]
HOSTS += ["*.a.example.com", "test", "*.test", "a-b.example.com", "aexample.com", "*b.test"]
HOSTS += ["1.2.3.4", "a", "*", "a_b.test", "example.com.", "a..b", ""]
DOMAINS = ["example.com", ".example.com", HOST, "b.test", "test", ".test", "com", "EXAMPLE.com"]
DOMAINS += ["x.a.example.com", "", "*.example.com", "a-b.example.com"]
BOXES = ["ann@example.com", "ann@a.example.com", "ANN@Example.com", '"ann"@example.com']
BOXES += ["bob@b.test", "a.b@test", "nobody", "a\\@b@example.com", '"x@y"@b.test', "@b.test"]
URLS = ["https://a.example.com/", "https://b.test:8/", "urn:x", "https://1.2.3.4/"]
URLS += ["spiffe://example.com/a", "x://a.example.com:1:2/", "https://A.EXAMPLE.com:44/"]
URLS += ["https://u@b.test/", "//test/", "https://[::1]:2/", "x://test:/", "x://a,b.test:9/"]
URLS += ["x://b.test]a.example.com:80/", "x://[a.example.com:80/", "x://a]b]:80", "x://a:b]:80"]
ADDRESSES = [bytes([10, 1, 2, 3]), bytes([10, 9, 0, 1]), bytes([1, 2, 3, 4]), bytes(15) + b"\1"]
RANGES = [
    bytes([10, 0, 0, 0, 255, 0, 0, 0]),
    bytes([10, 1, 0, 0, 255, 255, 0, 0]),
    bytes([10, 9, 9, 9, 255, 254, 0, 0]),
    bytes([1, 2, 3, 4, 255, 255, 255, 255]),
    bytes(8),
    bytes(32),
]
POLICIES = ["2.5.29.32.0", "1.2.3", "1.2.4", "1.2.5", "2.999.99999999999999"]
SERVER, CLIENT, ANY_USE = "1.3.6.1.5.5.7.3.1", "1.3.6.1.5.5.7.3.2", "2.5.29.37.0"
USES = [SERVER, SERVER, CLIENT, "1.3.6.1.5.5.7.3.3", ANY_USE, "1.2.3.4"]


def extension(identifier, value, critical=False):
    return seq(oid(identifier), b"\1\1\xff" if critical else b"", tlv(4, value))


def general_name(rule):
    kind = r.choice([0x82, 0x82, 0x81, 0x86, 0x87])
    if kind == 0x87:
        return tlv(kind, r.choice(RANGES if rule else ADDRESSES))
    texts = {0x82: HOSTS, 0x81: BOXES, 0x86: URLS}[kind]
    if rule:
        texts = DOMAINS + (BOXES if kind == 0x81 else [])
    return tlv(kind, r.choice(texts).encode())


def constraints():
    side = lambda tag, most: tlv(tag, *(seq(general_name(True)) for _ in range(r.randint(1, most))))
    parts = [side(0xA0, 3)] if often(0.7) else []
    if not parts or often(0.5):
        parts.append(side(0xA1, 2))
    return extension("2.5.29.30", seq(*parts), often(0.6))


def key_usage():
    number = sum(1 << 15 - bit for bit in r.sample(range(8), r.randint(1, 5)))
    raw = bytes([number >> 8])
    unused = next(n for n in range(8) if raw[0] >> n & 1)
    return extension("2.5.29.15", bits(raw, unused), often(0.7))


def basic_constraints(authority, odd):
    parts = [b"\1\1\xff"] if authority and not often(odd * 0.15) else []
    if often(odd * 0.8):
        parts.append(integer(r.choice([0, 0, 1, 2, 3])))
    return extension("2.5.29.19", seq(*parts), often(0.8))


def policy_extensions(authority, odd):
    out = []
    if often(odd):
        listed = [seq(oid(p)) for p in r.sample(POLICIES, r.randint(1, 3))]
        out.append(extension("2.5.29.32", seq(*listed), often(0.3)))
    if often(odd * 0.5):
        parts = [tlv(tag, bytes([r.randint(0, 2)])) for tag in (0x80, 0x81) if often(0.6)]
        out.append(extension("2.5.29.36", seq(*parts), often(0.6)))
    if authority and often(odd * 0.4):
        pair = lambda: seq(oid(r.choice(POLICIES[1:])), oid(r.choice(POLICIES[1:])))
        out.append(extension("2.5.29.33", seq(*(pair() for _ in range(r.randint(1, 3))))))
    if often(odd * 0.3):
        out.append(extension("2.5.29.54", integer(r.choice([0, 1, 2])), often(0.5)))
    return out


def extensions(authority, key, signer, odd):
    """Returns the extensions of a certificate in random order. `odd`, from 0 to 1, scales
    the probability of each unusual extension or value."""
    of_key = lambda k: hashlib.sha1(spki(k)[-65:]).digest()
    out = policy_extensions(authority, odd)
    if authority or often(0.2):
        out.append(basic_constraints(authority, odd))
    if often(odd * 0.6):
        out.append(key_usage())
    if often(0.5):
        out.append(extension("2.5.29.14", tlv(4, of_key(key) if not often(odd * 0.2) else b"z")))
    if often(0.5):
        known = of_key(signer) if not often(odd * 0.2) else b"y"
        out.append(extension("2.5.29.35", seq(tlv(0x80, known))))
    if often(odd * 0.8 if authority else 0.9):
        plain = lambda: tlv(0x82, r.choice(HOSTS[:3]).encode())
        one = lambda: general_name(False) if odd > 0.1 else plain()
        names = [one() for _ in range(r.randint(1, 3))]
        out.append(extension("2.5.29.17", seq(*names), often(0.2)))
    if often(odd * 0.6):
        uses = [oid(use) for use in r.sample(USES, r.randint(1, 3))]
        out.append(extension("2.5.29.37", seq(*uses), often(0.2)))
    if often(odd * (0.8 if authority else 0.1)):
        out.append(constraints())
    if often(odd * 0.1):
        out.append(extension(r.choice(["1.2.3.4", "2.5.29.18"]), NULL, often(0.5)))
    if out and often(odd * 0.03):
        out.append(r.choice(out))
    r.shuffle(out)
    return out


# Chains ----------------------------------------------------------------------


def changed(inside):
    """Returns the signed part of a certificate with one to three random changes, most
    often in the extensions."""
    raw = bytearray(inside)
    low = max(raw.find(b"\x55\x1d") - 8, 0) if often(0.85) else 0
    for _ in range(r.choice([1, 1, 1, 2, 3])):
        at = r.randrange(min(low, len(raw) - 1), len(raw))
        kind = r.randrange(6)
        if kind == 0:
            raw[at] = r.randrange(256)
        elif kind == 1:
            raw[at] ^= 1 << r.randrange(8)
        elif kind == 2:
            raw[at] = r.choice(b"\0\1\2\3\4\5\6\x0c\x13\x16\x17\x18\x30\x31\x80\x81\x82\xa0\xa3\xff")
        elif kind == 3:
            raw[at] = (raw[at] + r.choice([1, 255])) % 256
        elif kind == 4:
            # Removes or doubles a byte, and corrects the outermost length.
            raw[at : at + 1] = b"" if often(0.5) else bytes([raw[at]] * 2)
            start = 2 if raw[1] < 128 else 2 + (raw[1] & 127)
            raw = bytearray(tlv(raw[0], bytes(raw[start:])))
        else:
            raw[at] = r.choice(b'ab.*@:/[]%\\"-')
    return bytes(raw)


def certificate(serial, names, keys, own, by, odd, authority, change=False):
    late, early = often(odd * 0.1), often(odd * 0.1)
    version = 2 if not often(odd * 0.1) else r.choice([0, 1])

    def make(algorithm):
        inside = seq(
            tlv(0xA0, integer(version)) if version else b"",
            integer(serial),
            algorithm,
            name(names[by]),
            seq(utc(NOW + 9 if late else NOW - 9), utc(NOW - 9 if early else NOW + 9)),
            name(names[own]),
            spki(keys[own]),
            tlv(0xA3, seq(*extensions(authority, keys[own], keys[by], odd))),
        )
        return changed(inside) if change else inside

    return signed(make, keys[by])


def chain():
    """Returns a chain: the trusted root, the intermediate certificates, and the leaf. The
    intermediates can be out of order, or include certificates that the chain doesn't need."""
    odd, depth = r.choice([0, 0.1, 0.2, 0.3, 0.5]), r.choice([0, 1, 1, 2, 2, 3, 4])
    keys = r.sample(P256, 6)
    if often(0.2):
        keys[r.randrange(depth + 2)] = r.choice(ODD)
    names = [f"c{at}" if not often(odd * 0.1) else "c0" for at in range(depth + 2)]
    touched = r.randrange(depth + 2) if often(0.5) else None
    serial = iter(range(1, 20))
    one = lambda own, by, change=False: certificate(
        next(serial), names, keys, own, by, odd, own <= depth, change
    )
    certs = [one(at, max(at - 1, 0), at == touched) for at in range(depth + 2)]
    between = certs[1:-1]
    if depth and often(0.25):
        at = r.randint(1, depth)
        between.append(one(at, at - 1))
    if depth and often(0.15):
        between.append(one(r.randint(0, depth), r.randint(0, depth)))
    if often(0.3):
        r.shuffle(between)
    return [certs[0], *between, certs[-1]]


def options():
    out = {"CurrentTime": NOW * 10**9}
    prefix = "KeyUsage"
    uses = r.choice([None, None, ["Any"], ["Any"], ["ServerAuth", "ClientAuth"], ["CodeSigning"]])
    if uses:
        out["KeyUsages"] = [prefix + use for use in uses]
    if often(0.25):
        out["DNSName"] = r.choice([HOST, "b.test", "example.com.", "10.1.2.3"])
    return out


folder.mkdir(parents=True, exist_ok=True)
with open(folder / "chains.jsonl", "w") as out:
    for at in range(count):
        certs = [base64.b64encode(cert).decode() for cert in chain()]
        whole = base64.b64encode(b"".join(map(base64.b64decode, certs))).decode()
        case = {"id": f"{seed}-{at}", "chain": whole, "certs": certs, "options": options()}
        out.write(json.dumps(case) + "\n")
