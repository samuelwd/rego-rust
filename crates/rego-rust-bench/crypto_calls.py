"""Writes random calls of the token, certificate, key, and AWS functions.

    python3 crypto_calls.py <folder> <seed> <calls of each group>

Writes <folder>/calls.rego, with one rule a line. Some of the tokens, keys, and
certificates are valid, and others are broken on purpose. OPA and our engine
evaluate that file, and `differential compare` compares the answers. See crypto.sh.

A group gets one to four times the given number of calls (see GROUPS). Any
further arguments are the names of the only groups to write.

The keys are generated for each run, and are used nowhere else.
"""

import base64
import datetime as dt
import hashlib
import hmac
import ipaddress
import json
import random
import re
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, x25519
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import ExtendedKeyUsageOID as EKU
from cryptography.x509.oid import NameOID, ObjectIdentifier as OID

folder, seed, count = Path(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])
r = random.Random(seed)
now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
b64 = lambda raw: base64.b64encode(raw).decode()
url = lambda raw: base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
number = lambda n, size=None: url(n.to_bytes(size or max(1, (n.bit_length() + 7) // 8), "big"))
HASH = {"256": hashes.SHA256(), "384": hashes.SHA384(), "512": hashes.SHA512()}


def make_keys():
    keys = {f"rsa{bits}": rsa.generate_private_key(65537, bits) for bits in (1024, 2048, 3072)}
    keys["rsa3"] = rsa.generate_private_key(3, 2048)
    for curve in (ec.SECP256R1(), ec.SECP384R1(), ec.SECP521R1()):
        keys[f"p{curve.key_size}"] = ec.generate_private_key(curve)
    keys["other"] = ec.generate_private_key(ec.SECP256R1())
    keys["ed"] = ed25519.Ed25519PrivateKey.generate()
    keys["x"] = x25519.X25519PrivateKey.generate()
    return keys


KEYS = make_keys()
SIGNERS = [name for name in KEYS if name != "x"]
SECRETS = ["secret", "", "a longer secret of the kind people choose", "s\u00e9cret"]


def spki(key, form=ser.Encoding.PEM):
    return key.public_key().public_bytes(form, ser.PublicFormat.SubjectPublicKeyInfo)


def jwk(key, private=False):
    if isinstance(key, (str, bytes)):
        raw = key.encode() if isinstance(key, str) else key
        return {"kty": "oct", "k": url(raw)}
    if isinstance(key, rsa.RSAPrivateKey):
        p = key.private_numbers()
        out = {"kty": "RSA", "n": number(p.public_numbers.n), "e": number(p.public_numbers.e)}
        parts = {"d": p.d, "p": p.p, "q": p.q, "dp": p.dmp1, "dq": p.dmq1, "qi": p.iqmp}
        return out | ({k: number(v) for k, v in parts.items()} if private else {})
    if isinstance(key, ec.EllipticCurvePrivateKey):
        p, size = key.private_numbers(), (key.key_size + 7) // 8
        out = {"kty": "EC", "crv": f"P-{key.key_size}"}
        out |= {"x": number(p.public_numbers.x, size), "y": number(p.public_numbers.y, size)}
        return out | ({"d": number(p.private_value, size)} if private else {})
    raw = key.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
    crv = "X25519" if isinstance(key, x25519.X25519PrivateKey) else "Ed25519"
    out = {"kty": "OKP", "crv": crv, "x": url(raw)}
    return out | ({"d": url(key.private_bytes_raw())} if private else {})


def sign(alg, key, message):
    """Returns the signature of the message, or random bytes if the key can't sign with the
    algorithm. HMAC with an asymmetric key uses the PEM text of its public key. About one in
    20 ECDSA signatures is in DER, which isn't valid in a token."""
    kind, bits = alg[:2], alg[2:]
    try:
        if kind == "HS":
            raw = key.encode() if isinstance(key, str) else spki(key)
            return hmac.new(raw, message, f"sha{bits}").digest()
        if kind == "RS":
            return key.sign(message, padding.PKCS1v15(), HASH[bits])
        if kind == "PS":
            pss = padding.PSS(padding.MGF1(HASH[bits]), HASH[bits].digest_size)
            return key.sign(message, pss, HASH[bits])
        if kind == "ES":
            der = key.sign(message, ec.ECDSA(HASH[bits]))
            if r.random() < 0.05:
                return der
            size = (key.key_size + 7) // 8
            return b"".join(n.to_bytes(size, "big") for n in decode_dss_signature(der))
        if alg == "EdDSA":
            return key.sign(message)
    except (AttributeError, TypeError, ValueError, KeyError):
        pass
    return r.randbytes(r.choice([0, 1, 32, 64, 256]))


ALGS = [kind + bits for kind in ("HS", "RS", "PS", "ES") for bits in HASH] + ["EdDSA"]
FITS = {"HS": ["-"], "RS": ["rsa2048", "rsa3072", "rsa3"], "PS": ["rsa2048", "rsa3072"]}
FITS |= {"Ed": ["ed"]}
CURVES = {"ES256": "p256", "ES384": "p384", "ES512": "p521"}


def fit(alg):
    if r.random() < 0.12:
        return r.choice(SIGNERS + ["-"])
    return CURVES.get(alg) or r.choice(FITS[alg[:2]])


def dump(value):
    return json.dumps(value, ensure_ascii=False, separators=r.choice([(",", ":"), (", ", ": ")]))


def header(alg):
    out = {"alg": alg}
    if r.random() < 0.5:
        out["typ"] = r.choice(["JWT", "JWT", "at+jwt", "JOSE", ""])
    if r.random() < 0.25:
        out["kid"] = r.choice(["one", "two", "", "three"])
    odd = [
        ("alg", ["none", "None", "", "HS256", "RS256", "ES256", "hs256", "ES256K", "Ed25519", "EDDSA",
                 "HMAC_WITH_SHA256", "RSA_PKCS1v15_WITH_SHA256", "ECDSA_WITH_P256_AND_SHA256", 5, None]),
        ("crit", [["exp"], ["alg"], [], ["b64"], [1], ["b64", 1], "exp", None, {}, ["kid", "x"]]),
        ("b64", [False, True]),
        ("x", [1]),
        ("typ", [1, None, []]),
        ("kid", [1, None]),
        ("cty", ["JWT", "jwt", "", "json", "Jwt"]),
        ("enc", ["A256GCM", None]),
        ("jwk", [jwk(KEYS["p256"]), "x"]),
        ("x5c", [["AAAA"], 1]),
        ("jku", ["https://example.com/keys"]),
        ("n", [1.50, -0.0, 12345678901234567890123]),
    ]
    while r.random() < 0.25:
        name, values = r.choice(odd)
        out[name] = r.choice(values)
    text = dump(out)
    if r.random() < 0.04:
        text = text[:-1] + ',"alg":"%s"}' % r.choice(ALGS + ["none"])
    if r.random() < 0.02:
        text = r.choice(["[]", "1", "", "null", text + " ", text + "x", " " + text, '"a"', "{", "\ufeff" + text])
    return text


TIMES = [1700000000, 1700000000.5, 1.7e9, 1700000001, 1699999999, 4102444800, 0, -1, "1700000000", None, True, 1e30]
NAMES = ["me", "you", "", ["me"], ["me", "you"], [], ["you", 1], 1, None, {"me": 1}, "ME"]


def payload():
    # Every `iss` value is a string.
    out = {"sub": r.choice(["ann", "b\u00f6b", "\u0000", "<&>"])}
    for name, values in (("exp", TIMES), ("nbf", TIMES), ("iss", ["me", "you", "", "ME"]), ("aud", NAMES)):
        if r.random() < 0.35:
            out[name] = r.choice(values[:6] if r.random() < 0.8 else values)
    text = dump(out)
    if r.random() < 0.03:
        text = r.choice(["[]", "1", "", "null", "x", '{"a":1,"a":2}', '{"a":1.0}', '{"a":1.50,"b":-0}'])
    return text


def broken(token):
    """Returns the token after one random change. The result is usually invalid, but a few
    changes have no effect."""
    at = r.randrange(len(token) + 1)
    parts = token.split(".")
    which = r.randrange(3)
    part = parts[which]
    parts[which] = r.choice([part + "=", part + "==", part + "A", part[:-1], part + "\n", "", part[:4] + "\n" + part[4:],
                             part.replace("-", "+").replace("_", "/"), part + "*", " " + part])
    return r.choice([".".join(parts), token[:at] + r.choice("Aa.-_=+/ ") + token[at + 1:], token + ".", "." + token,
                     token + ".x", token.replace(".", "", 1), token[:at], f'"{token}"', token + "\n"])


def token(alg, key):
    head, body = header(alg), payload()
    wrap = r.random() < 0.06
    if wrap:
        inner = token(alg, key)
        body = r.choice([inner, f'"{inner}"', f"'{inner}'"])
        head = dump({"alg": alg, "cty": r.choice(["JWT", "JWT", "jwt"])})
    head, body = head.encode(), body.encode()
    if r.random() < 0.04:
        # A few bytes, usually not UTF-8, go in at a random place.
        at = r.randrange(len(body) + 1)
        body = body[:at] + r.randbytes(r.randint(1, 3)) + body[at:]
    message = f"{url(head)}.{url(body)}"
    out = f"{message}.{url(sign(alg, key, message.encode()))}"
    return broken(out) if r.random() < 0.15 else out


def bad_jwk(out):
    out = dict(out)
    for _ in range(r.randint(1, 2)):
        name = r.choice(list(out))
        value = out[name]
        change = r.randrange(8)
        if change == 0:
            del out[name]
            if not out:
                return {}
        elif change == 1:
            out[name] = r.choice([None, 1, "", [], {}, True, "AA", "*", "x"])
        elif isinstance(value, str) and value:
            at = r.randrange(len(value))
            out[name] = r.choice([value[:at] + r.choice("AbZ09-_+/=") + value[at + 1:], value + "=", value[1:], "AA" + value,
                                  value[:-1], value + "A", value + "\n", value.upper()])
    return out


def extras(alg):
    out = {}
    if r.random() < 0.3:
        out["alg"] = r.choice([alg, alg, alg, r.choice(ALGS), "none", "RSA-OAEP", "A128KW", "ES256K", "zzz", 1])
    if r.random() < 0.3:
        out["kid"] = r.choice(["one", "one", "two", "", None, 1])
    if r.random() < 0.15:
        out["use"] = r.choice(["sig", "enc", "", "other", None, 5])
    if r.random() < 0.15:
        out["key_ops"] = r.choice([["verify"], ["sign", "verify"], [], ["nothing"], "verify", None, [1]])
    if r.random() < 0.05:
        out["x5c"] = r.choice([[], [b64(CERTS[0])], ["AAAA"], [b64(CERTS[0]), 1], "x", [b64(CERTS[0])[:-4]]])
    if r.random() < 0.05:
        out[r.choice(["x5t", "x5u", "x5t#S256", "foo", "D"])] = r.choice(["x", 1, None])
    if r.random() < 0.02:
        # The value is never a string. If `kty` occurs in two spellings with different types, our
        # engine refuses the key, and OPA uses the last type.
        out["Kty"] = r.choice([1, None])
    return out


def pem(kind, der):
    text = b64(der)
    lines = [text[i:i + 64] for i in range(0, len(text), 64)]
    return "\n".join([f"-----BEGIN {kind}-----", *lines, f"-----END {kind}-----", ""])


def bad_pem(text):
    lines = text.split("\n")
    at = r.randrange(len(lines))
    change = r.randrange(12)
    if change == 0:
        lines[at] = lines[at] + r.choice([" ", "\t", "\r", "=", "x", "-"])
    elif change == 1:
        del lines[at]
    elif change == 2:
        lines.insert(at, r.choice(["", " ", "Proc-Type: 4,ENCRYPTED", "a: b", "-----BEGIN X-----", "-----END X-----", "junk"]))
    elif change == 3:
        lines[at] = " " + lines[at]
    elif change == 4:
        return "\r\n".join(lines)
    elif change == 5:
        return text.rstrip("\n")
    elif change == 6:
        return "text before\n" + text
    elif change == 7:
        return text + r.choice(["x", "\n", " ", text])
    elif change == 8:
        return b64(text.encode())
    elif change == 9:
        return "".join(lines)
    elif change == 10:
        return text.replace("-----END ", "-----END X ", 1)
    else:
        lines[at] = lines[at][: len(lines[at]) // 2]
    return "\n".join(lines)


# Parts of unusual elements. Of the tags above 30, `encoding/asn1` reads some, and `cryptobyte`
# reads none. Some lengths are at Go's limits.
ODD_TAGS = ["1f1f", "3f44", "ff44", "bf44", "9f1e", "9f8044", "bf87ffffff7f", "bf8880808000", "80", "a0", "a1", "a2",
            "e1", "02", "22", "30", "04", "06", "03", "05", "00"]
ODD_LENGTHS = ["00", "0100", "03020101", "80", "810161", "837fffff61", "8410000000", "847fffffff", "8480000000",
               "82008161", "850100000000", "8401000000", ""]


def with_odd_element(der):
    """Returns the DER element with an unusual element inserted at a random place, and
    corrects the lengths of the elements around it."""
    head = 2 + (der[1] & 0x7F if der[1] & 0x80 else 0)
    parts, at = [], head
    while at < len(der):
        long = der[at + 1] & 0x7F if der[at + 1] & 0x80 else 0
        size = int.from_bytes(der[at + 2:at + 2 + long]) if long else der[at + 1]
        parts.append(der[at:at + 2 + long + size])
        at += 2 + long + size
    inside = [n for n, part in enumerate(parts) if part[0] in (0x30, 0xA0) and part[1]]
    if inside and r.random() < 0.4:
        n = r.choice(inside)
        parts[n] = with_odd_element(parts[n])
    else:
        parts.insert(r.randrange(len(parts) + 1), bytes.fromhex(r.choice(ODD_TAGS) + r.choice(ODD_LENGTHS)))
    return tlv(der[0], *parts)


def mangled(der):
    """Returns the DER with one to three random changes, or with an unusual element."""
    if r.random() < 0.25:
        return with_odd_element(der)
    raw = bytearray(der)
    for _ in range(r.choice([1, 1, 1, 2, 3])):
        at = r.randrange(len(raw)) if r.random() < 0.5 else r.randrange(min(len(raw), 400))
        change = r.randrange(5)
        if change == 0:
            raw[at] = r.randrange(256)
        elif change == 1:
            raw[at] ^= 1 << r.randrange(8)
        elif change == 2:
            raw[at] = r.choice([0, 1, 2, 3, 4, 5, 6, 0x0C, 0x13, 0x16, 0x17, 0x18, 0x1E, 0x30, 0x31, 0x80, 0xA0, 0xFF])
        elif change == 3:
            raw[at] = (raw[at] + r.choice([1, 255])) % 256
        else:
            raw += r.randbytes(1)
    return bytes(raw)


def public_text(alg, name):
    """Returns a key in a form that a policy can contain: PEM, a certificate, a JWK, or a
    JWK set. Some are broken. The name "-" stands for a shared secret."""
    if name == "-":
        key = r.choice(SECRETS) if r.random() < 0.5 else "secret"
        out = jwk(key)
    else:
        key = KEYS[name]
        form = r.random()
        if form < 0.25:
            text = spki(key).decode()
            return bad_pem(text) if r.random() < 0.15 else text
        if form < 0.35:
            text = pem("CERTIFICATE", OWN[name]) if name in OWN else spki(key).decode()
            return bad_pem(text) if r.random() < 0.15 else text
        if form < 0.38:
            kind = r.choice(["CERTIFICATE", "RSA PUBLIC KEY", "PRIVATE KEY"])
            return pem(kind, spki(key, ser.Encoding.DER))
        out = jwk(key, r.random() < 0.1)
    out |= extras(alg)
    if r.random() < 0.12:
        out = bad_jwk(out)
    if r.random() < 0.35:
        others = [jwk(KEYS[n]) | extras(r.choice(ALGS)) for n in r.sample(SIGNERS, r.randint(0, 3))]
        keys = others + [out]
        r.shuffle(keys)
        out = {"keys": r.choice([keys, keys, keys, keys, [], {}, None]) if r.random() < 0.1 else keys}
    text = dump(out)
    return text + r.choice([" ", "\n", "x", "{}"]) if r.random() < 0.03 else text


def rego(value):
    return json.dumps(value)


def untyped(value):
    """Returns a Rego expression for the value. Values other than strings go through
    `json.unmarshal`, which hides their type. Otherwise, OPA's type check could refuse the
    policy before the evaluation."""
    return rego(value) if isinstance(value, str) else f"json.unmarshal({rego(rego(value))})"


def verify_call():
    alg = r.choice(ALGS)
    name = fit(alg)
    key = r.choice(SECRETS) if name == "-" else KEYS[name]
    text = token(alg, key)
    own = alg if r.random() < 0.9 else r.choice(ALGS)
    if own.startswith("HS"):
        second = key if name == "-" else spki(key).decode()
    else:
        second = public_text(alg, name if r.random() < 0.95 else r.choice(SIGNERS))
    if r.random() < 0.02:
        second = r.choice([1, None, "", "x", [], {}])
    return f"io.jwt.verify_{own.lower()}({rego(text)}, {untyped(second)})"


def decode_verify_call():
    alg = r.choice(ALGS)
    name = fit(alg)
    key = r.choice(SECRETS) if name == "-" else KEYS[name]
    text = token(alg, key)
    rules = {}
    if name == "-" and r.random() < 0.8:
        rules["secret"] = key
    else:
        rules["cert"] = public_text(alg, name)
    if r.random() < 0.05:
        rules["secret"] = r.choice([spki(KEYS["rsa2048"]).decode(), "secret", ""])
    if r.random() < 0.3:
        rules["alg"] = r.choice([alg, alg, alg, r.choice(ALGS), "none", ""])
    if r.random() < 0.4:
        rules["iss"] = r.choice(["me", "you", ""])
    if r.random() < 0.6:
        rules["aud"] = r.choice(["me", "you", "", "me"])
    if r.random() < 0.9:
        moments = [1700000000, 1700000000, 1699999999, 1700000001, 1600000000]
        rules["time"] = r.choice(moments) * 10**9 + r.choice([0, 0, 1, 500000000, 499999999, 123456789])
    if r.random() < 0.05:
        rules[r.choice(["time", "iss", "aud", "alg", "cert", "extra", "secret"])] = r.choice([1, -1, None, "x", [], 1e30, 0.5])
    return f"io.jwt.decode_verify({rego(text)}, {untyped(rules)})"


def decode_call():
    text = token(r.choice(ALGS), "secret")
    return f"io.jwt.decode({rego(text)})"


def sign_call():
    alg = r.choice(ALGS)
    name = fit(alg)
    key = r.choice(SECRETS) if name == "-" else KEYS[name]
    own = jwk(key, r.random() < 0.95) | extras(alg)
    if r.random() < 0.08:
        own = bad_jwk(own)
    if r.random() < 0.05:
        own = {"keys": [own, jwk(KEYS["ed"], True)]}
    head = header(alg)
    if r.random() < 0.5:
        call = f"io.jwt.encode_sign_raw({rego(head)}, {rego(payload())}, {rego(dump(own))})"
    else:
        try:
            head = json.dumps(json.loads(head), ensure_ascii=False)
        except ValueError:
            head = "{}"
        call = f"io.jwt.encode_sign(json.unmarshal({rego(head)}), json.unmarshal({rego(payload())}), {untyped(own)})"
    used = re.search('"alg": ?"([PE]S[0-9]+)"', head)
    if used:
        # Signatures of the PS and ES algorithms differ from call to call, so the rule checks that
        # the signature is valid instead of comparing the token.
        check = spki(key).decode() if name != "-" else "x"
        return f"[io.jwt.verify_{used[1].lower()}(t, {rego(check)}) | t := {call}]"
    return call


def name(*parts):
    kinds = {"cn": NameOID.COMMON_NAME, "o": NameOID.ORGANIZATION_NAME, "c": NameOID.COUNTRY_NAME,
             "sn": NameOID.SERIAL_NUMBER, "mail": NameOID.EMAIL_ADDRESS, "st": NameOID.STREET_ADDRESS}
    return x509.Name([x509.NameAttribute(kinds[k], v) for k, v in parts])


def general(kind=None):
    kind = kind or r.choice(["dns", "dns", "dns", "mail", "uri", "ip", "ip6", "dir", "other", "rid"])
    if kind == "dns":
        return x509.DNSName._init_without_validation(r.choice(["a.example.com", "example.com", "*.example.com", "b.test", "A.Example.Com", "", "x.a.example.com",
                                      "a_b.example.com", "-a.example.com", "exa mple.com", "a.example.com.", "*", "*.a.example.com"]))
    if kind == "mail":
        return x509.RFC822Name._init_without_validation(r.choice(["ann@example.com", "ann@Example.com", "\"a b\"@example.com", "a..b@example.com", "nobody", "a@b@c", "x@a.example.com"]))
    if kind == "uri":
        return x509.UniformResourceIdentifier._init_without_validation(r.choice([
            "https://a.example.com/x?y=1#z", "spiffe://example.com/ns/a", "https://user:pa%20ss@a.example.com:8443/%2Fa%20b?", "urn:a:b",
            "https://1.2.3.4/", "https://[::1]:8/x", "/only/path", "https://b.test", "https://a.example.com:x/", "http://a b/", "mailto:a@b.test",
            "https:///x", "a:b", "//host/p", "https://EXAMPLE.com/A", "https://a.example.com/%zz", "https://a..b/", "*", "?", "x?a#%41%"]))
    if kind == "ip":
        return x509.IPAddress(ipaddress.ip_address(r.choice(["10.1.2.3", "192.0.2.1", "10.0.0.0"])))
    if kind == "ip6":
        return x509.IPAddress(ipaddress.ip_address(r.choice(["2001:db8::1", "::1", "::ffff:10.1.2.3", "::", "1:0:0:2:0:0:0:3"])))
    if kind == "dir":
        return x509.DirectoryName(name(("cn", "dir")))
    if kind == "rid":
        return x509.RegisteredID(OID("1.2.3"))
    return x509.OtherName(OID("1.2.3.4"), b"\x05\x00")


def subtree():
    kind = r.choice(["dns", "dns", "mail", "uri", "ip", "ip6", "dir"])
    if kind == "dns":
        return x509.DNSName._init_without_validation(r.choice(["example.com", ".example.com", "a.example.com", "", "test", "EXAMPLE.com", "example.com.", "."]))
    if kind == "mail":
        return x509.RFC822Name._init_without_validation(r.choice(["example.com", "ann@example.com", ".example.com", "@", "ANN@example.com", "\"a b\"@example.com"]))
    if kind == "uri":
        return x509.UniformResourceIdentifier._init_without_validation(r.choice(["example.com", ".example.com", "1.2.3.4", "test", ""]))
    if kind == "ip":
        return x509.IPAddress(ipaddress.ip_network(r.choice(["10.0.0.0/8", "0.0.0.0/0", "192.0.2.1/32", "10.1.2.0/23"])))
    if kind == "ip6":
        return x509.IPAddress(ipaddress.ip_network(r.choice(["2001:db8::/32", "::/0", "::1/128"])))
    return x509.DirectoryName(name(("cn", "dir")))


POLICIES = ["2.5.29.32.0", "1.2.3", "1.2.4", "2.999.5", "2.23.140.1.2.1", "1.2.4294967296.1"]
USES = [EKU.SERVER_AUTH, EKU.CLIENT_AUTH, EKU.CODE_SIGNING, EKU.EMAIL_PROTECTION, EKU.ANY_EXTENDED_KEY_USAGE, OID("1.2.3.4"),
        EKU.TIME_STAMPING, EKU.OCSP_SIGNING]


def raw_extension(oid, der):
    return x509.UnrecognizedExtension(OID(oid), der)


def length(raw):
    size = len(raw).to_bytes((len(raw).bit_length() + 7) // 8, "big")
    return bytes([len(raw)]) if len(raw) < 128 else bytes([0x80 | len(size)]) + size


def tlv(tag, *inner):
    raw = b"".join(inner)
    return bytes([tag]) + length(raw) + raw


def oid_der(text):
    first, second, *rest = map(int, text.split("."))
    out = b""
    for n in [first * 40 + second, *rest]:
        part = [n & 0x7F]
        while n := n >> 7:
            part.insert(0, n & 0x7F | 0x80)
        out += bytes(part)
    return tlv(6, out)


def certificate(subject, key, issuer, signer, ca=None, odd=0.0, names=None, uses=None, start=-10, end=3650, digest=None):
    """Returns a signed certificate. `odd`, from 0 to 1, scales the probability of unusual
    parts. `start` and `end` are the days of its validity, counted from now, unless `odd`
    leads to other days."""
    maybe = lambda chance=1.0: r.random() < odd * chance
    if maybe(0.3):
        start, end = r.choice([(-10, -1), (5, 50), (-1, 1)])
    build = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(key.public_key())
             .serial_number(r.getrandbits(r.choice([1, 8, 64, 150])) + 1)
             .not_valid_before(now + dt.timedelta(days=start)).not_valid_after(now + dt.timedelta(days=end)))
    parts = []
    if ca is not None and not maybe(0.3):
        parts.append((x509.BasicConstraints(ca and not maybe(0.2), r.choice([None, 0, 1, 2]) if ca and maybe() else None), r.random() < 0.8))
    if maybe() or ca and r.random() < 0.5:
        flags = [r.random() < 0.5 for _ in range(9)]
        flags[5] = not maybe(0.4)
        flags[7], flags[8] = flags[7] and flags[4], flags[8] and flags[4] and not flags[7]
        parts.append((x509.KeyUsage(*flags), r.random() < 0.8))
    if names is None and maybe():
        names = [general() for _ in range(r.randint(1, 4))]
    if names:
        parts.append((x509.SubjectAlternativeName(names), r.random() < 0.2))
    if uses is None and maybe():
        uses = r.sample(USES, r.randint(1, 3))
    if uses:
        parts.append((x509.ExtendedKeyUsage(uses), r.random() < 0.2))
    if maybe(0.5):
        own = r.choice([x509.SubjectKeyIdentifier.from_public_key(key.public_key()), x509.SubjectKeyIdentifier(b"other")])
        parts.append((own, maybe(0.1)))
    if maybe(0.5):
        akid = r.choice([x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()),
                         x509.AuthorityKeyIdentifier(None, [x509.DirectoryName(issuer)], 5), x509.AuthorityKeyIdentifier(b"other", None, None)])
        parts.append((akid, maybe(0.1)))
    if ca and maybe():
        yes, no = [subtree() for _ in range(r.randint(0, 3))], [subtree() for _ in range(r.randint(0, 2))]
        if yes or no:
            parts.append((x509.NameConstraints(yes or None, no or None), r.random() < 0.7))
    if maybe(0.7):
        chosen = r.sample(POLICIES, r.randint(1, 3))
        parts.append((raw_extension("2.5.29.32", tlv(0x30, *(tlv(0x30, oid_der(p)) for p in chosen))), r.random() < 0.5))
    if ca and maybe(0.5):
        pairs = [tlv(0x30, oid_der(r.choice(POLICIES[1:4] + POLICIES[:1] * maybe(0.2))), oid_der(r.choice(POLICIES[1:4]))) for _ in range(r.randint(1, 3))]
        parts.append((raw_extension("2.5.29.33", tlv(0x30, *pairs)), r.random() < 0.5))
    if maybe(0.5):
        inner = [tlv(0x80, bytes([r.choice([0, 1, 5])]))] * r.randint(0, 1) + [tlv(0x81, bytes([r.choice([0, 1, 200])]))] * r.randint(0, 1)
        parts.append((raw_extension("2.5.29.36", tlv(0x30, *inner)), r.random() < 0.5))
    if maybe(0.3):
        parts.append((raw_extension("2.5.29.54", tlv(2, bytes([r.choice([0, 1, 3])]))), r.random() < 0.5))
    if maybe(0.3):
        parts.append((x509.AuthorityInformationAccess([
            x509.AccessDescription(OID("1.3.6.1.5.5.7.48.1"), x509.UniformResourceIdentifier("http://ocsp.example.com")),
            x509.AccessDescription(OID("1.3.6.1.5.5.7.48.2"), x509.UniformResourceIdentifier("http://ca.example.com/a.crt")),
            x509.AccessDescription(OID("1.3.6.1.5.5.7.48.2"), x509.DNSName("x"))]), maybe(0.1)))
    if maybe(0.3):
        points = [x509.DistributionPoint([x509.UniformResourceIdentifier("http://crl.example.com/a"), x509.UniformResourceIdentifier("ldap://b")], None, None, None),
                  x509.DistributionPoint(None, x509.RelativeDistinguishedName([x509.NameAttribute(NameOID.COMMON_NAME, "x")]), None, None)]
        parts.append((x509.CRLDistributionPoints(r.sample(points, r.randint(1, 2))), False))
    if maybe(0.3):
        parts.append((raw_extension(r.choice(["1.2.3.4.5", "2.5.29.99", "2.5.29.46"]), b"\x05\x00"), r.random() < 0.3))
    r.shuffle(parts)
    for part, critical in parts:
        build = build.add_extension(part, critical)
    if isinstance(signer, ed25519.Ed25519PrivateKey):
        return build.sign(signer, None)
    digest = digest or r.choice([hashes.SHA256(), hashes.SHA256(), hashes.SHA384(), hashes.SHA512()])
    pss = isinstance(signer, rsa.RSAPrivateKey) and r.random() < 0.2
    if pss:
        # A key of 1024 bits has no room for a salt as long as a SHA-512 hash.
        room = signer.key_size // 8 - digest.digest_size - 2
        salt = min(digest.digest_size, room) if r.random() < 0.8 else 20
        return build.sign(signer, digest, rsa_padding=padding.PSS(padding.MGF1(digest), salt))
    return build.sign(signer, digest)


der_of = lambda cert: cert.public_bytes(ser.Encoding.DER)
OWN = {}
CERTS = []


def tried(make):
    """Returns the result of `make`, which is called again for as long as the `cryptography`
    package refuses its random values."""
    while True:
        try:
            return make()
        except (ValueError, TypeError, x509.DuplicateExtension):
            pass


for own in SIGNERS:
    OWN[own] = der_of(certificate(name(("cn", own)), KEYS[own], name(("cn", own)), KEYS[own], ca=True))
    CERTS.append(OWN[own])
FAST = ["p256", "other", "ed", "p384", "rsa2048", "rsa1024", "p521"]
for _ in range(60):
    CERTS.append(tried(lambda: der_of(certificate(name(
        ("c", "SE"), ("o", r.choice(["Example", "\u00c5ngstr\u00f6m"])), ("o", "Two"), ("cn", "leaf"), ("sn", "5"), ("mail", "a@b.test"), ("st", "Road 1")),
        KEYS[r.choice(SIGNERS)], name(("cn", "ca")), KEYS[r.choice(FAST)], ca=r.choice([None, True, False]), odd=0.6))))


def cert_text(ders):
    form = r.random()
    if form < 0.6:
        text = "".join(pem("CERTIFICATE", der) for der in ders)
        return bad_pem(text) if r.random() < 0.08 else text
    if form < 0.8:
        return b64(b"".join(ders))
    return b64("".join(pem("CERTIFICATE", der) for der in ders).encode())


def parse_call():
    ders = r.choices(CERTS, k=r.choice([1, 1, 1, 2]))
    if r.random() < 0.6:
        ders[0] = mangled(ders[0])
    return f"crypto.x509.parse_certificates({rego(cert_text(ders))})"


def chain_call():
    odd = r.choice([0, 0.1, 0.1, 0.25, 0.4])
    depth = r.choice([0, 1, 1, 1, 2, 2, 3])
    keys = [KEYS[r.choice(FAST)] for _ in range(depth + 2)]
    titles = [name(("cn", f"n{i}")) for i in range(depth + 2)]
    if r.random() < odd * 0.3:
        titles[1] = titles[0]
    certs = [certificate(titles[0], keys[0], titles[0], keys[0], ca=True, odd=odd)]
    for i in range(1, depth + 1):
        certs.append(certificate(titles[i], keys[i], titles[i - 1], keys[i - 1], ca=True, odd=odd))
    names = [general() for _ in range(r.randint(1, 3))] if r.random() < 0.3 else [x509.DNSName("a.example.com")]
    leaf = certificate(titles[-1], keys[-1], titles[-2], keys[-2] if r.random() > odd * 0.2 else KEYS["other"], ca=False if r.random() < 0.5 else None, odd=odd, names=names)
    middle = certs[1:]
    if r.random() < 0.15 and middle:
        i = r.randrange(len(middle)) + 1
        middle.append(certificate(titles[i], keys[i], titles[i - 1], keys[i - 1], ca=True, odd=odd))
    if r.random() < 0.2:
        r.shuffle(middle)
    if r.random() < 0.05 and middle:
        middle.pop()
    ders = [der_of(c) for c in [certs[0], *middle, leaf]]
    if r.random() < 0.05:
        ders[r.randrange(len(ders))] = mangled(ders[0])
    text = cert_text(ders)
    if r.random() < 0.3:
        return f"crypto.x509.parse_and_verify_certificates({rego(text)})"
    options = {}
    if r.random() < 0.6:
        options["DNSName"] = r.choice(["a.example.com", "a.example.com", "A.EXAMPLE.com", "b.test", "x.a.example.com", "example.com", "10.1.2.3", "[::1]", "::1",
                                       "", "a.example.com.", "\"a.example.com\"", "*.example.com", "q.example.com", "::ffff:10.1.2.3", "a_b.example.com", "nobody", "2001:db8::1%eth0"])
    if r.random() < 0.5:
        options["KeyUsages"] = r.choice([["KeyUsageAny"], ["KeyUsageAny"], ["KeyUsageServerAuth"], ["KeyUsageClientAuth", "KeyUsageCodeSigning"], [], ["KeyUsageNone"], [1], "KeyUsageAny"])
    if r.random() < 0.3:
        moment = now + dt.timedelta(days=r.choice([0, 0, 100, -100, 4000]))
        options["CurrentTime"] = r.choice([int(moment.timestamp()) * 10**9, 0, "x", 1.5]) if r.random() < 0.1 else int(moment.timestamp()) * 10**9
    if r.random() < 0.05:
        options[r.choice(["MaxConstraintComparisons", "Other"])] = r.choice([1, "x", 1.5])
    return f"crypto.x509.parse_and_verify_certificates_with_options({rego(text)}, {untyped(options)})"


REQUESTS = []
for own in SIGNERS:
    for attempt in range(3):
        build = x509.CertificateSigningRequestBuilder().subject_name(name(("cn", own), ("o", "Example")))
        if attempt:
            build = build.add_extension(x509.SubjectAlternativeName([general() for _ in range(3)]), False)
            build = build.add_extension(x509.BasicConstraints(True, None), True)
        if attempt == 2:
            build = build.add_attribute(x509.oid.AttributeOID.CHALLENGE_PASSWORD, b"made up")
        digest = None if own == "ed" else hashes.SHA256()
        REQUESTS.append(build.sign(KEYS[own], digest).public_bytes(ser.Encoding.DER))


def request_call():
    der = r.choice(REQUESTS)
    if r.random() < 0.7:
        der = mangled(der)
    text = pem("CERTIFICATE REQUEST", der) if r.random() < 0.6 else b64(der)
    if r.random() < 0.1:
        text = bad_pem(pem(r.choice(["CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST"]), der))
    return f"crypto.x509.parse_certificate_request({rego(text)})"


FORMS = [("PRIVATE KEY", ser.PrivateFormat.PKCS8), (None, ser.PrivateFormat.TraditionalOpenSSL)]


def private_text(key):
    kind, form = r.choice(FORMS)
    if isinstance(key, (ed25519.Ed25519PrivateKey, x25519.X25519PrivateKey)):
        kind, form = FORMS[0]
    kind = kind or ("RSA PRIVATE KEY" if isinstance(key, rsa.RSAPrivateKey) else "EC PRIVATE KEY")
    der = key.private_bytes(ser.Encoding.DER, form, ser.NoEncryption())
    if r.random() < 0.35:
        der = mangled(der)
    if r.random() < 0.05:
        kind = r.choice(["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "DSA PRIVATE KEY", "X"])
    text = pem(kind, der)
    if r.random() < 0.1:
        text = bad_pem(text)
    if r.random() < 0.2:
        text = b64(text.encode())
    elif r.random() < 0.1:
        text = b64(der)
    return text


def key_call():
    keys = [KEYS[r.choice(list(KEYS))] for _ in range(r.choice([1, 1, 1, 2]))]
    text = "".join(private_text(key) for key in keys)
    which = r.choice(["parse_private_keys", "x509.parse_rsa_private_key"])
    return f"crypto.{which}({rego(text)})"


def pair_call():
    own = r.choice(SIGNERS)
    key = KEYS[own if r.random() < 0.9 else r.choice(SIGNERS)]
    ders = [OWN[own]] + ([r.choice(CERTS)] if r.random() < 0.3 else [])
    if r.random() < 0.1:
        ders[0] = mangled(ders[0])
    return f"crypto.x509.parse_keypair({rego(cert_text(ders))}, {rego(private_text(key))})"


def aws_call():
    request = {"method": r.choice(["get", "GET", "POST", "", "a b"]), "url": r.choice([
        "https://example.com", "https://example.com/a b?x=1&y=2", "http://example.com:8080/%2Fa/../b?", "https://h/\u00e5?q=\u00e5#f", "/path", "",
        "https://s3.example.com/b/k%20y+z", "http://a b/", "https://[::1]:9/x", "https://u:p@h/x", "mailto:x", "https://h/a;b=c,d?z&a", "https://H/*'()!", "%", "https://a%e2%82.test/", "https://%ff:80/?a=%ff"])}
    if r.random() < 0.7:
        request["headers"] = {k: r.choice(["v", "", 1, "a  b ", None, ["x"], "\u00e5\n"]) for k in r.sample(
            ["Content-Type", "user-agent", "Authorization", "X-Amzn-Trace-Id", "host", "x-amz-date", "\u00c5", "a b", "", "X-Amz-Target"], r.randint(0, 4))}
    if r.random() < 0.4:
        request["body"] = r.choice([{"a": [1, 2.50, "<x>"], "b": None}, "text", 1, None, [], {"\u00e5": 1e21}])
    if r.random() < 0.3:
        request["raw_body"] = r.choice(["raw", "", 1, "\u00e5"])
    if r.random() < 0.1:
        request[r.choice(["timeout", "cache", "bogus", "headers", "tls_server_name"])] = r.choice([1, "x", True])
    config = {"aws_access_key": "MADE-UP-ACCESS", "aws_secret_access_key": "made-up-secret", "aws_region": r.choice(["us-east-1", "eu-north-1", ""]),
              "aws_service": r.choice(["s3", "ec2", "glacier", "sts", "S3"])}
    if r.random() < 0.3:
        config["aws_session_token"] = r.choice(["made-up-session", "", 1])
    if r.random() < 0.3:
        config["disable_payload_signing"] = r.choice([True, False, "x", None])
    if r.random() < 0.08:
        config[r.choice(list(config))] = r.choice([1, None, ""])
    if r.random() < 0.05:
        del config[r.choice(list(config))]
    moment = r.choice([1451311705000000000, 0, -1, 1e3, 9223372036854775807, 9223372036854775808, 1.5, 1700000000999999999, -62135596800])
    return f"providers.aws.sign_req({untyped(request)}, {untyped(config)}, {untyped(moment)})"


GROUPS = {"verify": (verify_call, 4), "decode_verify": (decode_verify_call, 4), "decode": (decode_call, 1), "sign": (sign_call, 2),
          "parse": (parse_call, 3), "chain": (chain_call, 3), "request": (request_call, 1), "key": (key_call, 2), "pair": (pair_call, 1), "aws": (aws_call, 1)}
lines = ["package calls", ""]
for group, (make, share) in GROUPS.items():
    if len(sys.argv) > 4 and group not in sys.argv[4:]:
        continue
    for _ in range(share * count):
        lines.append(f"c{len(lines) - 2} := {tried(make)}")
folder.mkdir(parents=True, exist_ok=True)
(folder / "calls.rego").write_text("\n".join(lines) + "\n")
print(f"{len(lines) - 2} calls written, seed {seed}")
