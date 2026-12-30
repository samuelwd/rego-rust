//! The parameters of the elliptic curves, and the ASN.1 encodings of keys that
//! OpenSSL reads. SP 800-186, 3.2.1; RFC 5480; RFC 5915; RFC 8017, A.1.

use crate::builtins::primitives::Curve;
use num_bigint::BigUint;
use openssl::nid::Nid;
use zeroize::Zeroizing;

/// The parameters of a curve `y^2 = x^3 - 3x + b`. Each number is as long as
/// `prime`.
pub struct Shape {
    pub nid: Nid,
    /// The object identifier in DER, with its tag and length.
    name: &'static [u8],
    prime: &'static str,
    b: &'static str,
    order: &'static str,
    /// The base point `G`, as `x || y`.
    base: &'static str,
}

const P256: Shape = Shape {
    nid: Nid::X9_62_PRIME256V1,
    name: &[6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7],
    prime: "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
    b: "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b",
    order: "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
    base: "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296\
           4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
};

const P384: Shape = Shape {
    nid: Nid::SECP384R1,
    name: &[6, 5, 0x2b, 0x81, 4, 0, 34],
    prime: "ffffffffffffffffffffffffffffffffffffffffffffffff\
            fffffffffffffffeffffffff0000000000000000ffffffff",
    b: "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe814112\
        0314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef",
    order: "ffffffffffffffffffffffffffffffffffffffffffffffff\
            c7634d81f4372ddf581a0db248b0a77aecec196accc52973",
    base: "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b98\
           59f741e082542a385502f25dbf55296c3a545e3872760ab7\
           3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147c\
           e9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",
};

const P521: Shape = Shape {
    nid: Nid::SECP521R1,
    name: &[6, 5, 0x2b, 0x81, 4, 0, 35],
    prime: "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\
            ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    b: "0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e1\
        56193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00",
    order: "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\
            fa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409",
    base: "00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dba\
           a14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66\
           011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c\
           97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650",
};

/// Returns `None` for P-224, which no build uses for signatures.
pub fn shape(curve: Curve) -> Option<&'static Shape> {
    match curve {
        Curve::P224 => None,
        Curve::P256 => Some(&P256),
        Curve::P384 => Some(&P384),
        Curve::P521 => Some(&P521),
    }
}

fn number(digits: &str) -> BigUint {
    BigUint::parse_bytes(digits.as_bytes(), 16).unwrap_or_default()
}

fn bytes(digits: &str) -> Vec<u8> {
    let digit = |c: &u8| u8::try_from(char::from(*c).to_digit(16).unwrap_or(0)).unwrap_or(0);
    let pairs = digits.as_bytes().as_chunks().0.iter();
    pairs
        .map(|[high, low]| digit(high) << 4 | digit(low))
        .collect()
}

impl Shape {
    /// Returns the base point `G`, as `04 || x || y`.
    pub fn base(&self) -> Vec<u8> {
        [&[4][..], &bytes(self.base)].concat()
    }

    /// Whether `d` is as long as the order and is a private key of the curve:
    /// greater than zero and less than the order. The time depends only on the
    /// length of `d`, and not on its value.
    pub fn has(&self, d: &[u8]) -> bool {
        let order = bytes(self.order);
        if d.len() != order.len() {
            return false;
        }
        let (mut any, mut borrow) = (0, 0);
        for (d, order) in d.iter().zip(&order).rev() {
            any |= d;
            borrow = i32::from(i32::from(*d) - i32::from(*order) - borrow < 0);
        }
        any != 0 && borrow == 1
    }

    /// Returns the two points with this `x`, each as `04 || x || y`. The prime
    /// is 3 modulo 4, so a power gives the square root.
    pub fn points(&self, x: &[u8]) -> [Vec<u8>; 2] {
        let prime = number(self.prime);
        let at = BigUint::from_bytes_be(x);
        let square = &at * &at * &at + &prime * 3u32 - &at * 3u32 + number(self.b);
        let root = (square % &prime).modpow(&((&prime + 1u32) >> 2u32), &prime);
        let other = &prime - &root;
        [root, other].map(|y| {
            let y = y.to_bytes_be();
            let zeros = vec![0; x.len().saturating_sub(y.len())];
            [&[4][..], x, &zeros, &y].concat()
        })
    }
}

/// Bytes that can contain a private key. They are cleared when they're dropped.
type Der = Zeroizing<Vec<u8>>;

fn element(tag: u8, parts: &[&[u8]]) -> Der {
    let length: usize = parts.iter().map(|part| part.len()).sum();
    // Reserve the whole length: a buffer that grows leaves uncleared bytes
    // behind.
    let mut out = Zeroizing::new(Vec::with_capacity(length + 6));
    out.push(tag);
    match length {
        0..0x80 => out.push(length.to_le_bytes()[0]),
        _ => {
            let bytes = length.to_be_bytes();
            let zeros = bytes.iter().take_while(|b| **b == 0).count();
            out.push(0x80 | (bytes.len() - zeros).to_le_bytes()[0]);
            out.extend(&bytes[zeros..]);
        }
    }
    for part in parts {
        out.extend(*part);
    }
    out
}

fn integer(number: &[u8]) -> Der {
    let first = number.iter().position(|b| *b != 0).unwrap_or(number.len());
    let number = &number[first..];
    let sign: &[u8] = if number.first().is_none_or(|b| b & 0x80 != 0) {
        &[0]
    } else {
        &[]
    };
    element(2, &[sign, number])
}

const SEQUENCE: u8 = 0x30;
const EC: &[u8] = &[6, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1];
const RSA: &[u8] = &[6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 13, 1, 1, 1, 5, 0];

fn public(algorithm: &[&[u8]], key: &[u8]) -> Der {
    let algorithm = element(SEQUENCE, algorithm);
    element(SEQUENCE, &[&algorithm, &element(3, &[&[0], key])])
}

/// Encodes a point as `SubjectPublicKeyInfo`.
pub fn ec_public(shape: &Shape, point: &[u8]) -> Der {
    public(&[EC, shape.name], point)
}

pub fn rsa_public(n: &[u8], e: &[u8]) -> Der {
    let key = element(SEQUENCE, &[&integer(n), &integer(e)]);
    public(&[RSA], &key)
}

/// Encodes a private key as `PrivateKeyInfo`.
fn private(algorithm: &[&[u8]], key: &[u8]) -> Der {
    let algorithm = element(SEQUENCE, algorithm);
    element(SEQUENCE, &[&integer(&[]), &algorithm, &element(4, &[key])])
}

pub fn rsa_private(numbers: [&[u8]; 8]) -> Der {
    let numbers = numbers.map(integer);
    let mut parts: Vec<&[u8]> = vec![&[2, 1, 0]];
    parts.extend(numbers.iter().map(|number| &number[..]));
    private(&[RSA], &element(SEQUENCE, &parts))
}
