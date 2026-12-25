#![cfg(any(
    feature = "crypto-mldsa-standalone",
    feature = "crypto-mldsa44-ed25519",
    feature = "crypto-mldsa87-p384"
))]

use ssh_agent_lib::proto::{AddIdentity, PrivateCredential, PrivateKeyData, ProtoError, Request};
use ssh_encoding::{Decode, Decoder, Encode};
use ssh_key::{certificate::Builder, private::KeypairData, PrivateKey};
use testresult::TestResult;

fn check_certificate(pair: KeypairData, private: PrivateKeyData, fields: &[u8]) -> TestResult {
    let signer = PrivateKey::new(pair, "")?;
    let algorithm = signer.algorithm();
    let mut builder = Builder::new([1; 32], signer.public_key().key_data().clone(), 10, 20)?;
    builder.valid_principal("user")?;
    let certificate = builder.sign(&signer)?;

    // Assemble the agent request independently of PrivateKeyData::encode.
    let mut wire = vec![17];
    algorithm.to_certificate_type().encode(&mut wire)?;
    certificate.encode_prefixed(&mut wire)?;
    let start = wire.len();
    wire.extend_from_slice(fields);
    "test".encode(&mut wire)?;

    let request = Request::decode(&mut Decoder::from_bytes(&wire)?)?;
    assert_eq!(
        request,
        Request::AddIdentity(AddIdentity {
            credential: PrivateCredential::Cert {
                algorithm,
                certificate: Box::new(certificate),
                privkey: private,
                comment: "test".into(),
            },
        })
    );
    assert_eq!(request.encoded_len()?, wire.len());
    let mut encoded = Vec::new();
    request.encode(&mut encoded)?;
    assert_eq!(encoded, wire);

    // Reject a key that no longer matches the certificate.
    match signer.key_data() {
        #[cfg(feature = "crypto-mldsa-standalone")]
        KeypairData::MlDsa(pair) => {
            // Keep the embedded public key and seed consistent with one another.
            let other = ssh_key::private::MlDsaKeypair::from_seed(pair.algorithm(), &[9; 32])?;
            wire.truncate(start);
            other.encode(&mut wire)?;
            "test".encode(&mut wire)?;
        }
        _ => wire[start + fields.len() - 1] ^= 1,
    }
    assert!(matches!(
        Request::decode(&mut Decoder::from_bytes(&wire)?),
        Err(ProtoError::SshKey(ssh_key::Error::PublicKey))
    ));
    Ok(())
}

#[cfg(feature = "crypto-mldsa-standalone")]
#[test]
fn standalone_certificates() -> TestResult {
    use ssh_key::{private::MlDsaKeypair, Algorithm};
    for (algorithm, seed) in [
        (Algorithm::MlDsa44, [44; 32]),
        (Algorithm::MlDsa65, [65; 32]),
        (Algorithm::MlDsa87, [87; 32]),
    ] {
        let pair = MlDsaKeypair::from_seed(algorithm, &seed)?;
        // AsyncSSH encodes both the public key and the seed for certificates.
        let mut fields = Vec::new();
        pair.public().as_bytes().encode(&mut fields)?;
        seed.as_slice().encode(&mut fields)?;
        check_certificate(
            KeypairData::MlDsa(pair.clone()),
            PrivateKeyData::MlDsa(pair),
            &fields,
        )?;
    }
    Ok(())
}

#[cfg(feature = "crypto-mldsa44-ed25519")]
#[test]
fn mldsa44_ed25519_certificate() -> TestResult {
    use ssh_key::private::MlDsa44Ed25519PrivateKey;

    let mut seeds = [2; 64];
    seeds[32..].fill(3);
    let key = MlDsa44Ed25519PrivateKey::from_bytes(&seeds)?;
    let mut fields = Vec::new();
    seeds.as_slice().encode(&mut fields)?;
    check_certificate(
        KeypairData::MlDsa44Ed25519(key.clone().into()),
        PrivateKeyData::MlDsa44Ed25519(key),
        &fields,
    )
}

#[cfg(feature = "crypto-mldsa87-p384")]
#[test]
fn mldsa87_p384_certificate() -> TestResult {
    use ssh_key::private::MlDsa87P384PrivateKey;

    let mut bytes = [4; 80];
    bytes[32..].fill(0x80);
    let key = MlDsa87P384PrivateKey::from_bytes(&bytes)?;
    // The P-384 scalar is an mpint with a leading sign byte.
    let mut payload = bytes[..32].to_vec();
    payload.extend_from_slice(&[0, 0, 0, 49, 0]);
    payload.extend_from_slice(&bytes[32..]);
    let mut fields = Vec::new();
    payload.encode(&mut fields)?;
    check_certificate(
        KeypairData::MlDsa87P384(key.clone().into()),
        PrivateKeyData::MlDsa87P384(key),
        &fields,
    )
}
