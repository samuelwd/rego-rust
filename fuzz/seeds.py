"""Writes the first inputs of the fuzz targets for tokens, certificates, keys, and
AWS requests into fuzz/corpus/<target>/: several hundred small files.

    python3 fuzz/seeds.py

The program generates new RSA and elliptic curve keys in each run, so that the
repository doesn't need to contain them. It needs the `cryptography` package, as
the comparisons with OPA do.
"""

import base64
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

HERE = Path(__file__).resolve().parent
CHAINS = HERE.parent / "crates/rego-rust-bench/chains.py"


def put(target, name, data):
    folder = HERE / "corpus" / target
    folder.mkdir(parents=True, exist_ok=True)
    (folder / name).write_bytes(data)


def elements(der):
    """Splits DER into its consecutive elements, and returns (tag, content, whole element) for each."""
    out = []
    while der:
        start = 2 if der[1] < 128 else 2 + (der[1] & 127)
        size = der[1] if der[1] < 128 else int.from_bytes(der[2:start], "big")
        out.append((der[0], der[start : start + size], der[: start + size]))
        der = der[start + size :]
    return out


def record(own, by, extensions, kind=2):
    """Returns the record of one certificate in the input format of the target `x509_chain`.
    `own` is the number of the subject and its key, and `by` that of the issuer and its key."""
    return bytes([own << 4 | by, own << 4 | by, kind]) + struct.pack(">H", len(extensions)) + extensions


def chains():
    with tempfile.TemporaryDirectory() as folder:
        subprocess.run([sys.executable, CHAINS, folder, "1", "300"], check=True)
        lines = (Path(folder) / "chains.jsonl").read_text().splitlines()
    for at, line in enumerate(lines):
        certs = [base64.b64decode(cert) for cert in json.loads(line)["certs"]]
        put("x509_read", f"chain{at}", b"\6" + b"".join(certs[:2]))
        records = b""
        try:
            for own, cert in enumerate(certs[:6]):
                parts = elements(elements(elements(cert)[0][1])[0][1])
                wrapped = [body for tag, body, _ in parts if tag == 0xA3]
                extensions = elements(wrapped[0])[0][1] if wrapped else b""
                records += record(own, max(own - 1, 0), extensions)
        except IndexError:
            continue  # The random change broke an element that is needed here.
        put("x509_chain", f"chain{at}", records)
    long_names()


def long_names():
    """Writes chains with one long name constraint and many names in the leaf, with many name
    constraints and one name, and with many of both."""
    authority = bytes.fromhex("300f0603551d130101ff040530030101ff")
    many = lambda *how, text: bytes([*how, len(text)]) + text
    mail, dns, uri = range(3)
    kinds = ((mail, b"@x", b"a@b"), (dns, b".x", b"*.a"), (uri, b".x", b"x://b/"))
    shapes = (((0, 19), (15, 0)), ((15, 1), (0, 0)), ((8, 11), (8, 0)))
    for kind, text, other in kinds:
        for side in (1, 2):
            for shape, (rule, names) in enumerate(shapes):
                middle = many(side, kind, *rule, text=text) + authority
                leaf = many(0, kind, *names, text=other)
                records = record(0, 0, authority) + record(1, 0, middle, 0x82)
                records += record(2, 1, leaf, 0x82)
                put("x509_chain", f"long{kind}{side}{shape}", records)


def keys():
    made = {
        "rsa": rsa.generate_private_key(65537, 2048),
        "p256": ec.generate_private_key(ec.SECP256R1()),
        "p521": ec.generate_private_key(ec.SECP521R1()),
        "p224": ec.generate_private_key(ec.SECP224R1()),
        "ed": ed25519.Ed25519PrivateKey.generate(),
    }
    plain = ser.NoEncryption()
    for name, key in made.items():
        pkcs8 = key.private_bytes(ser.Encoding.DER, ser.PrivateFormat.PKCS8, plain)
        put("x509_read", f"{name}-pkcs8", b"\1" + pkcs8)
        if name != "ed":
            old = key.private_bytes(ser.Encoding.DER, ser.PrivateFormat.TraditionalOpenSSL, plain)
            put("x509_read", f"{name}-old", (b"\2" if name == "rsa" else b"\3") + old)
        info = ser.PublicFormat.SubjectPublicKeyInfo
        put("x509_read", f"{name}-public", b"\4" + key.public_key().public_bytes(ser.Encoding.DER, info))
        pem = key.public_key().public_bytes(ser.Encoding.PEM, info)
        put("x509_read", f"{name}-pem", b"\7" + pem)
        put("jose", f"{name}-pem", b'{"alg":"RS256"}\0{}\0' + pem)
    return made


def tokens(made):
    url = lambda raw: base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
    number = lambda n: url(n.to_bytes((n.bit_length() + 7) // 8, "big"))
    p = made["rsa"].private_numbers()
    parts = {"d": p.d, "p": p.p, "q": p.q, "dp": p.dmp1, "dq": p.dmq1, "qi": p.iqmp}
    public = {"kty": "RSA", "n": number(p.public_numbers.n), "e": "AQAB"}
    point = made["p256"].private_numbers()
    x, y = point.public_numbers.x, point.public_numbers.y
    coordinate = lambda n: url(n.to_bytes(32, "big"))
    curve = {"kty": "EC", "crv": "P-256", "x": coordinate(x), "y": coordinate(y)}
    own = made["ed"].public_key().public_bytes_raw()
    ed = {"kty": "OKP", "crv": "Ed25519", "x": url(own)}
    jwks = {
        "rsa": public,
        "rsa-private": public | {k: number(v) for k, v in parts.items()},
        "rsa-short": public | {k: number(parts[k]) for k in "dpq"},
        "ec": curve,
        "ec-private": curve | {"d": coordinate(point.private_value)},
        "ed": ed,
        "ed-private": ed | {"d": url(made["ed"].private_bytes_raw())},
        "oct": {"kty": "oct", "k": url(b"made-up"), "kid": "a", "alg": "HS256", "key_ops": ["sign"]},
    }
    jwks["set"] = {"keys": [jwks["rsa"] | {"kid": "a"}, jwks["ec"] | {"kid": "b", "alg": "ES256"}]}
    claims = ['{"iss":"a","aud":["b"],"exp":9e9,"nbf":1}', "{}", '"text"']
    for name, key in jwks.items():
        for alg in ("HS256", "RS256", "PS384", "ES256", "EdDSA", "none"):
            headers = [{"alg": alg}, {"alg": alg, "typ": "JWT", "kid": "a"}, {"alg": alg, "cty": "JWT", "crit": ["b64"]}]
            for at, header in enumerate(headers):
                text = "\0".join([json.dumps(header), claims[at], json.dumps(key)])
                put("jose", f"{name}-{alg}-{at}", text.encode())


def requests():
    urls = ["https://example.com/a b?x=1&a=2", "https://H.test:443/%7Ea/../b//c", "https://[::1]:8/x"]
    urls += ["https://u:p@h/?b&a", "/path", "mailto:a@b", "https://h/%zz", ""]
    headers = [("X-A", " 1  2 "), ("host", "other"), ("Content-Type", "text/plain"), ("a;b", "c")]
    for at, address in enumerate(urls):
        for of, (header, value) in enumerate(headers):
            texts = ["get", address, header, value, '{"a":"<\u00e9>"}', "us-east-1", "session"]
            put("aws_sign", f"{at}-{of}", "\0".join(texts).encode())


chains()
tokens(keys())
requests()
for folder in sorted((HERE / "corpus").iterdir()):
    print(f"{len(list(folder.iterdir())):6} {folder.name}")
