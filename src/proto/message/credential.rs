//! A container for a public / private key pair, or a certificate / private key.

use std::str::FromStr as _;

use ssh_encoding::{self, CheckedSum, Decode, Decoder, Encode, Reader, Writer};
use ssh_key::public::KeyData;
use ssh_key::{certificate::Certificate, private::KeypairData, Algorithm};

use crate::proto::{Error, PrivateKeyData, Result, Unparsed};

/// A container for a public / private key pair, or a certificate / private key.
///
/// When adding an identity to an agent, a user can provide either:
/// 1. A public / private key pair
/// 2. An OpenSSH [certificate](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.certkeys)
///
/// This structure covers both types of identities a user may
/// send to an agent as part of a [`Request::AddIdentity`](crate::proto::Request::AddIdentity) message.
#[derive(Clone, PartialEq, Debug)]
pub enum PrivateCredential {
    /// A public/private key pair
    Key {
        /// Public/private key pair data
        privkey: KeypairData,

        /// Key comment, if any.
        comment: String,
    },

    /// An OpenSSH [certificate](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.certkeys)
    Cert {
        /// Certificate algorithm.
        algorithm: Algorithm,

        /// Certificate data.
        certificate: Box<Certificate>,

        /// Private key data.
        privkey: PrivateKeyData,

        /// Comment, if any.
        comment: String,
    },
}

impl Decode for PrivateCredential {
    type Error = Error;

    fn decode(reader: &mut Decoder<impl Reader>) -> Result<Self> {
        let alg = String::decode(reader)?;
        let cert_alg = Algorithm::new_certificate(&alg);

        if let Ok(algorithm) = cert_alg {
            let certificate = reader
                .read_prefixed(|reader| {
                    let cert = Certificate::decode(reader)?;
                    Ok::<_, Error>(cert)
                })?
                .into();
            let privkey = PrivateKeyData::decode_as(reader, algorithm.clone())?;
            let comment = String::decode(reader)?;

            Ok(PrivateCredential::Cert {
                algorithm,
                certificate,
                privkey,
                comment,
            })
        } else {
            let algorithm = Algorithm::from_str(&alg).map_err(ssh_encoding::Error::from)?;
            let privkey = KeypairData::decode_as(reader, algorithm)?;
            let comment = String::decode(reader)?;
            Ok(PrivateCredential::Key { privkey, comment })
        }
    }
}

impl Encode for PrivateCredential {
    fn encoded_len(&self) -> ssh_encoding::Result<usize> {
        match self {
            Self::Key { privkey, comment } => {
                [privkey.encoded_len()?, comment.encoded_len()?].checked_sum()
            }
            Self::Cert {
                algorithm,
                certificate,
                privkey,
                comment,
            } => [
                algorithm.to_certificate_type().encoded_len()?,
                certificate.encoded_len_prefixed()?,
                privkey.encoded_len()?,
                comment.encoded_len()?,
            ]
            .checked_sum(),
        }
    }

    fn encode(&self, writer: &mut impl Writer) -> ssh_encoding::Result<()> {
        match self {
            Self::Key { privkey, comment } => {
                privkey.encode(writer)?;
                comment.encode(writer)
            }
            Self::Cert {
                algorithm,
                certificate,
                privkey,
                comment,
            } => {
                algorithm.to_certificate_type().encode(writer)?;
                certificate.encode_prefixed(writer)?;
                privkey.encode(writer)?;
                comment.encode(writer)
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq, Clone)]
/// Represents a public credential.
pub enum PublicCredential {
    /// Plain public key.
    Key(KeyData),
    /// Signed public key.
    Cert(Box<Certificate>),
    /// A public key or certificate with an unknown algorithm.
    Unknown {
        /// Algorithm name as sent by the agent, including any certificate suffix.
        algorithm: String,
        /// Remaining bytes of the credential, preserved for forwarding.
        data: Unparsed,
    },
}

impl PublicCredential {
    /// Returns a reference to the [KeyData] unless the credential is unknown.
    pub fn key_data(&self) -> Option<&KeyData> {
        match self {
            Self::Key(key) => Some(key),
            Self::Cert(cert) => Some(cert.public_key()),
            Self::Unknown { .. } => None,
        }
    }
}

// ssh-key can parse algorithm names and key data without the corresponding
// crypto features. For example, decoding an RSA public key only requires alloc.
// The features of this crate determine which algorithms are known.
#[inline]
fn known_algorithm(alg: Algorithm) -> Option<Algorithm> {
    match alg {
        #[cfg(feature = "crypto-dsa")]
        Algorithm::Dsa => Some(alg),
        #[cfg(feature = "crypto-p256")]
        Algorithm::Ecdsa {
            curve: ssh_key::EcdsaCurve::NistP256,
        }
        | Algorithm::SkEcdsaSha2NistP256 => Some(alg),
        #[cfg(feature = "crypto-p384")]
        Algorithm::Ecdsa {
            curve: ssh_key::EcdsaCurve::NistP384,
        } => Some(alg),
        #[cfg(feature = "crypto-p521")]
        Algorithm::Ecdsa {
            curve: ssh_key::EcdsaCurve::NistP521,
        } => Some(alg),
        #[cfg(feature = "crypto-ed25519")]
        Algorithm::Ed25519 | Algorithm::SkEd25519 => Some(alg),
        #[cfg(feature = "crypto-rsa")]
        Algorithm::Rsa { .. } => Some(alg),
        _ => None,
    }
}

impl Decode for PublicCredential {
    type Error = Error;

    fn decode(reader: &mut Decoder<impl Reader>) -> Result<Self> {
        let alg = String::decode(reader)?;
        if alg.is_empty() {
            return Err(ssh_encoding::Error::Length.into());
        }

        let cert_alg = Algorithm::new_certificate(&alg);
        let is_cert = cert_alg.is_ok();

        let Some(alg) = cert_alg
            .or_else(|_| Algorithm::new(&alg))
            .ok()
            .and_then(known_algorithm)
        else {
            return Ok(Self::Unknown {
                algorithm: alg,
                data: Unparsed::decode(reader)?,
            });
        };

        let credential = if is_cert {
            Self::Cert(Box::new(Certificate::decode_as(reader, alg)?))
        } else {
            Self::Key(KeyData::decode_as(reader, alg)?)
        };
        reader.ensure_finished()?;
        Ok(credential)
    }
}

impl Encode for PublicCredential {
    fn encoded_len(&self) -> std::result::Result<usize, ssh_encoding::Error> {
        match self {
            Self::Key(pubkey) => pubkey.encoded_len(),
            Self::Cert(certificate) => certificate.encoded_len(),
            Self::Unknown { algorithm, data } => {
                [algorithm.encoded_len()?, data.encoded_len()?].checked_sum()
            }
        }
    }

    fn encode(
        &self,
        writer: &mut impl ssh_encoding::Writer,
    ) -> std::result::Result<(), ssh_encoding::Error> {
        match self {
            Self::Key(pubkey) => pubkey.encode(writer),
            Self::Cert(certificate) => certificate.encode(writer),
            Self::Unknown { algorithm, data } => {
                algorithm.encode(writer)?;
                data.encode(writer)
            }
        }
    }
}

impl From<KeyData> for PublicCredential {
    fn from(value: KeyData) -> Self {
        Self::Key(value)
    }
}

impl From<Certificate> for PublicCredential {
    fn from(value: Certificate) -> Self {
        Self::Cert(value.into())
    }
}
