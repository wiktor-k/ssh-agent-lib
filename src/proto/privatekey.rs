//! Types for handling SSH private key data.

use core::fmt;

use ssh_encoding::{Decode, Decoder, Encode, Reader, Writer};
#[cfg(feature = "crypto-ecdsa")]
use ssh_key::{private, EcdsaCurve};
use ssh_key::{
    private::{DsaPrivateKey, Ed25519Keypair, RsaPrivateKey},
    Algorithm, Error, Result,
};
use subtle::{Choice, ConstantTimeEq};

#[cfg(feature = "crypto-ecdsa")]
/// Elliptic Curve Digital Signature Algorithm (ECDSA) private/public key pair.
#[derive(Clone, Debug)]
pub enum EcdsaPrivateKey {
    /// NIST P-256 ECDSA private key.
    NistP256(private::EcdsaPrivateKey<32>),

    /// NIST P-384 ECDSA private key.
    NistP384(private::EcdsaPrivateKey<48>),

    /// NIST P-521 ECDSA private key.
    NistP521(private::EcdsaPrivateKey<66>),
}

#[cfg(feature = "crypto-ecdsa")]
impl ConstantTimeEq for EcdsaPrivateKey {
    fn ct_eq(&self, other: &Self) -> Choice {
        let private_key_a = match self {
            Self::NistP256(private) => private.as_slice(),
            Self::NistP384(private) => private.as_slice(),
            Self::NistP521(private) => private.as_slice(),
        };

        let private_key_b = match other {
            Self::NistP256(private) => private.as_slice(),
            Self::NistP384(private) => private.as_slice(),
            Self::NistP521(private) => private.as_slice(),
        };

        private_key_a.ct_eq(private_key_b)
    }
}

#[cfg(feature = "crypto-ecdsa")]
impl Eq for EcdsaPrivateKey {}

#[cfg(feature = "crypto-ecdsa")]
impl PartialEq for EcdsaPrivateKey {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

#[cfg(feature = "crypto-ecdsa")]
impl EcdsaPrivateKey {
    fn decode_as(reader: &mut Decoder<impl Reader>, curve: EcdsaCurve) -> Result<Self> {
        match curve {
            EcdsaCurve::NistP256 => {
                private::EcdsaPrivateKey::<32>::decode(reader).map(Self::NistP256)
            }
            EcdsaCurve::NistP384 => {
                private::EcdsaPrivateKey::<48>::decode(reader).map(Self::NistP384)
            }
            EcdsaCurve::NistP521 => {
                private::EcdsaPrivateKey::<66>::decode(reader).map(Self::NistP521)
            }
        }
    }
}

#[cfg(feature = "crypto-ecdsa")]
impl Encode for EcdsaPrivateKey {
    fn encoded_len(&self) -> ssh_encoding::Result<usize> {
        match self {
            Self::NistP256(private) => private.encoded_len(),
            Self::NistP384(private) => private.encoded_len(),
            Self::NistP521(private) => private.encoded_len(),
        }
    }

    fn encode(&self, writer: &mut impl Writer) -> ssh_encoding::Result<()> {
        match self {
            Self::NistP256(private) => private.encode(writer),
            Self::NistP384(private) => private.encode(writer),
            Self::NistP521(private) => private.encode(writer),
        }
    }
}

/// Private key data stored within a `Credential` object
#[derive(Clone)]
#[non_exhaustive]
pub enum PrivateKeyData {
    /// Digital Signature Algorithm (DSA) private key.
    Dsa(DsaPrivateKey),

    /// ECDSA private key.
    #[cfg(feature = "crypto-ecdsa")]
    Ecdsa(EcdsaPrivateKey),

    // Note: OpenSSH is a little inconsistent, Ed25519 is the only one
    // algorithm that will always encode the full key pair.
    /// Ed25519 key pair.
    Ed25519(Ed25519Keypair),

    /// RSA private key.
    Rsa(RsaPrivateKey),
}

impl PrivateKeyData {
    /// Decode [`PrivateKeyData`] for the specified algorithm.
    pub fn decode_as(reader: &mut Decoder<impl Reader>, algorithm: Algorithm) -> Result<Self> {
        match algorithm {
            Algorithm::Dsa => DsaPrivateKey::decode(reader).map(Self::Dsa),
            #[cfg(feature = "crypto-ecdsa")]
            Algorithm::Ecdsa { curve } => {
                EcdsaPrivateKey::decode_as(reader, curve).map(Self::Ecdsa)
            }
            Algorithm::Ed25519 => Ed25519Keypair::decode(reader).map(Self::Ed25519),
            Algorithm::Rsa { .. } => RsaPrivateKey::decode(reader).map(Self::Rsa),
            #[allow(unreachable_patterns)]
            _ => Err(Error::AlgorithmUnknown),
        }
    }
}

impl fmt::Debug for PrivateKeyData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dsa(_) => write!(f, "PrivateKeyData::Dsa"),
            #[cfg(feature = "crypto-ecdsa")]
            Self::Ecdsa(_) => write!(f, "PrivateKeyData::Ecdsa"),
            Self::Ed25519(_) => write!(f, "PrivateKeyData::Ed25519"),
            Self::Rsa(_) => write!(f, "PrivateKeyData::Rsa"),
        }
    }
}

impl Encode for PrivateKeyData {
    fn encoded_len(&self) -> ssh_encoding::Result<usize> {
        match self {
            Self::Dsa(key) => key.encoded_len(),
            #[cfg(feature = "crypto-ecdsa")]
            Self::Ecdsa(key) => key.encoded_len(),
            Self::Ed25519(key) => key.encoded_len(),
            Self::Rsa(key) => key.encoded_len(),
        }
    }

    fn encode(&self, writer: &mut impl Writer) -> ssh_encoding::Result<()> {
        match self {
            Self::Dsa(key) => key.encode(writer)?,
            #[cfg(feature = "crypto-ecdsa")]
            Self::Ecdsa(key) => key.encode(writer)?,
            Self::Ed25519(key) => key.encode(writer)?,
            Self::Rsa(key) => key.encode(writer)?,
        }

        Ok(())
    }
}

impl ConstantTimeEq for PrivateKeyData {
    fn ct_eq(&self, other: &Self) -> Choice {
        // Note: constant-time with respect to key *data* comparisons, not algorithms
        match (self, other) {
            // ssh-key 0.7 dropped `subtle::ConstantTimeEq` on its key types in
            // favour of crypto-bigint's `CtEq`; their `PartialEq` remains
            // constant-time internally, so compare through it. `EcdsaPrivateKey`
            // is ssh-agent-lib's own type and still carries a `ConstantTimeEq`.
            (Self::Dsa(a), Self::Dsa(b)) => Choice::from((a == b) as u8),
            #[cfg(feature = "crypto-ecdsa")]
            (Self::Ecdsa(a), Self::Ecdsa(b)) => a.ct_eq(b),
            (Self::Ed25519(a), Self::Ed25519(b)) => Choice::from((a.private == b.private) as u8),
            (Self::Rsa(a), Self::Rsa(b)) => Choice::from((a == b) as u8),
            #[allow(unreachable_patterns)]
            _ => Choice::from(0),
        }
    }
}

impl Eq for PrivateKeyData {}

impl PartialEq for PrivateKeyData {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_ecdsa_private_keys() -> Result<()> {
        use ssh_key::EcdsaCurve::*;

        for (curve, size) in [(NistP256, 32), (NistP384, 48), (NistP521, 66)] {
            let mut bytes = Vec::new();
            vec![1u8; size].encode(&mut bytes)?;
            let mut reader = Decoder::from_bytes(&bytes)?;
            let key = PrivateKeyData::decode_as(&mut reader, Algorithm::Ecdsa { curve });
            #[cfg(feature = "crypto-ecdsa")]
            {
                let key = key?;
                let mut encoded = Vec::new();
                key.encode(&mut encoded)?;
                assert_eq!(key.encoded_len()?, bytes.len());
                assert_eq!(encoded, bytes);
            }
            #[cfg(not(feature = "crypto-ecdsa"))]
            assert!(matches!(key, Err(ssh_key::Error::AlgorithmUnknown)));
        }
        Ok(())
    }
}
