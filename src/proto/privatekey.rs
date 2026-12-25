//! Types for handling SSH private key data.

use core::fmt;

use ssh_encoding::{Decode, Decoder, Encode, Reader, Writer};
use ssh_key::{
    private::{self, DsaPrivateKey, Ed25519Keypair, RsaPrivateKey},
    Algorithm, EcdsaCurve, Error, Result,
};
use subtle::{Choice, ConstantTimeEq};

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

impl Eq for EcdsaPrivateKey {}

impl PartialEq for EcdsaPrivateKey {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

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
    Ecdsa(EcdsaPrivateKey),

    /// Ed25519 key pair.
    Ed25519(Ed25519Keypair),

    /// ML-DSA key pair.
    #[cfg(feature = "crypto-mldsa-standalone")]
    MlDsa(ssh_key::private::MlDsaKeypair),

    /// ML-DSA-44 and Ed25519 composite private key.
    #[cfg(feature = "crypto-mldsa44-ed25519")]
    MlDsa44Ed25519(ssh_key::private::MlDsa44Ed25519PrivateKey),

    /// ML-DSA-87 and P-384 composite private key.
    #[cfg(feature = "crypto-mldsa87-p384")]
    MlDsa87P384(ssh_key::private::MlDsa87P384PrivateKey),

    /// RSA private key.
    Rsa(RsaPrivateKey),
}

impl PrivateKeyData {
    /// Decode [`PrivateKeyData`] for the specified algorithm.
    pub fn decode_as(reader: &mut Decoder<impl Reader>, algorithm: Algorithm) -> Result<Self> {
        match algorithm {
            Algorithm::Dsa => DsaPrivateKey::decode(reader).map(Self::Dsa),
            Algorithm::Ecdsa { curve } => {
                EcdsaPrivateKey::decode_as(reader, curve).map(Self::Ecdsa)
            }
            Algorithm::Ed25519 => Ed25519Keypair::decode(reader).map(Self::Ed25519),
            #[cfg(feature = "crypto-mldsa-standalone")]
            Algorithm::MlDsa44 | Algorithm::MlDsa65 | Algorithm::MlDsa87 => {
                let key = ssh_key::private::MlDsaKeypair::decode(reader)?;
                if key.algorithm() != algorithm {
                    return Err(Error::AlgorithmUnknown);
                }
                Ok(Self::MlDsa(key))
            }
            // draft-ietf-sshm-composite-sigs-04 §5.2 omits the public key.
            #[cfg(feature = "crypto-mldsa44-ed25519")]
            Algorithm::MlDsa44Ed25519 => {
                use secrecy::zeroize::Zeroizing;
                use ssh_key::private::MlDsa44Ed25519PrivateKey;

                let mut seeds = Zeroizing::new([0; MlDsa44Ed25519PrivateKey::BYTE_SIZE]);
                let bytes = reader.read_string_bytes(seeds.as_mut_slice())?;
                MlDsa44Ed25519PrivateKey::try_from(bytes).map(Self::MlDsa44Ed25519)
            }
            #[cfg(feature = "crypto-mldsa87-p384")]
            Algorithm::MlDsa87P384 => Decode::decode(reader).map(Self::MlDsa87P384),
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
            Self::Ecdsa(_) => write!(f, "PrivateKeyData::Ecdsa"),
            Self::Ed25519(_) => write!(f, "PrivateKeyData::Ed25519"),
            #[cfg(feature = "crypto-mldsa-standalone")]
            Self::MlDsa(_) => write!(f, "PrivateKeyData::MlDsa"),
            #[cfg(feature = "crypto-mldsa44-ed25519")]
            Self::MlDsa44Ed25519(_) => write!(f, "PrivateKeyData::MlDsa44Ed25519"),
            #[cfg(feature = "crypto-mldsa87-p384")]
            Self::MlDsa87P384(_) => write!(f, "PrivateKeyData::MlDsa87P384"),
            Self::Rsa(_) => write!(f, "PrivateKeyData::Rsa"),
        }
    }
}

impl Encode for PrivateKeyData {
    fn encoded_len(&self) -> ssh_encoding::Result<usize> {
        match self {
            Self::Dsa(key) => key.encoded_len(),
            Self::Ecdsa(key) => key.encoded_len(),
            Self::Ed25519(key) => key.encoded_len(),
            #[cfg(feature = "crypto-mldsa-standalone")]
            Self::MlDsa(key) => key.encoded_len(),
            #[cfg(feature = "crypto-mldsa44-ed25519")]
            Self::MlDsa44Ed25519(_) => {
                const LENGTH_PREFIX_SIZE: usize = size_of::<u32>();
                Ok(LENGTH_PREFIX_SIZE + ssh_key::private::MlDsa44Ed25519PrivateKey::BYTE_SIZE)
            }
            #[cfg(feature = "crypto-mldsa87-p384")]
            Self::MlDsa87P384(key) => key.encoded_len(),
            Self::Rsa(key) => key.encoded_len(),
        }
    }

    fn encode(&self, writer: &mut impl Writer) -> ssh_encoding::Result<()> {
        match self {
            Self::Dsa(key) => key.encode(writer)?,
            Self::Ecdsa(key) => key.encode(writer)?,
            Self::Ed25519(key) => key.encode(writer)?,
            #[cfg(feature = "crypto-mldsa-standalone")]
            Self::MlDsa(key) => key.encode(writer)?,
            #[cfg(feature = "crypto-mldsa44-ed25519")]
            Self::MlDsa44Ed25519(key) => {
                ssh_key::private::MlDsa44Ed25519PrivateKey::BYTE_SIZE.encode(writer)?;
                writer.write(key.mldsa().as_slice())?;
                writer.write(key.ed25519().as_ref())?;
            }
            #[cfg(feature = "crypto-mldsa87-p384")]
            Self::MlDsa87P384(key) => key.encode(writer)?,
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
            (Self::Ecdsa(a), Self::Ecdsa(b)) => a.ct_eq(b),
            (Self::Ed25519(a), Self::Ed25519(b)) => Choice::from((a.private == b.private) as u8),
            #[cfg(feature = "crypto-mldsa-standalone")]
            (Self::MlDsa(a), Self::MlDsa(b)) => Choice::from((a == b) as u8),
            #[cfg(feature = "crypto-mldsa44-ed25519")]
            (Self::MlDsa44Ed25519(a), Self::MlDsa44Ed25519(b)) => Choice::from((a == b) as u8),
            #[cfg(feature = "crypto-mldsa87-p384")]
            (Self::MlDsa87P384(a), Self::MlDsa87P384(b)) => Choice::from((a == b) as u8),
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
