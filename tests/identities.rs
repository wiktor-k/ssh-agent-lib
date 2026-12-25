use std::io::Cursor;

use ssh_agent_lib::{
    blocking::Client,
    proto::{PublicCredential, Response},
};
use ssh_encoding::{Decode, Decoder, Encode};
use testresult::TestResult;

#[test]
fn list_mixed_identities() -> TestResult {
    // Start with a captured response containing RSA, ECDSA, RSA and an RSA certificate.
    let mut reply = include_bytes!("messages/resp-identities-with-cert.bin").to_vec();
    reply[1..5].copy_from_slice(&7u32.to_be_bytes());
    let mut future = Vec::new();
    "future@example.com".encode(&mut future)?;
    future.extend_from_slice(&[0xff, 0, 1]);
    future.encode(&mut reply)?;
    "future".encode(&mut reply)?;

    let mut dsa = Vec::new();
    "ssh-dss".encode(&mut dsa)?;
    for value in [23u8, 11, 2, 8] {
        [value].as_slice().encode(&mut dsa)?;
    }
    dsa.encode(&mut reply)?;
    "dsa".encode(&mut reply)?;

    let mut ed25519 = Vec::new();
    "ssh-ed25519".encode(&mut ed25519)?;
    [42u8; 32].as_slice().encode(&mut ed25519)?;
    ed25519.encode(&mut reply)?;
    "ed25519".encode(&mut reply)?;

    // The client writes a five-byte request before reading the framed reply.
    let mut stream = vec![0; 5];
    reply.encode(&mut stream)?;
    let ids = Client::new(Cursor::new(stream)).request_identities()?;
    let expected = [
        "ssh-rsa",
        "ecdsa-sha2-nistp384",
        "ssh-rsa",
        "ssh-rsa-cert-v01@openssh.com",
        "future@example.com",
        "ssh-dss",
        "ssh-ed25519",
    ];
    let known: &[&str] = &[
        #[cfg(feature = "crypto-rsa")]
        "ssh-rsa",
        #[cfg(feature = "crypto-rsa")]
        "ssh-rsa-cert-v01@openssh.com",
        #[cfg(feature = "crypto-p384")]
        "ecdsa-sha2-nistp384",
        #[cfg(feature = "crypto-dsa")]
        "ssh-dss",
        #[cfg(feature = "crypto-ed25519")]
        "ssh-ed25519",
    ];
    assert_eq!(ids.len(), expected.len());
    for (id, name) in ids.iter().zip(expected) {
        assert_eq!(
            id.credential.key_data().is_some(),
            known.contains(&name),
            "{name}"
        );
        match &id.credential {
            PublicCredential::Unknown { algorithm, .. } => assert_eq!(algorithm, name),
            PublicCredential::Key(key) => assert_eq!(key.algorithm().as_str(), name),
            PublicCredential::Cert(cert) => {
                assert_eq!(cert.algorithm().to_certificate_type(), name)
            }
        }
    }
    assert_eq!(ids[4].comment, "future");
    assert_eq!(ids[6].comment, "ed25519");
    let response = Response::IdentitiesAnswer(ids);
    assert_eq!(response.encoded_len()?, reply.len());
    let mut encoded = Vec::new();
    response.encode(&mut encoded)?;
    assert_eq!(encoded, reply);
    Ok(())
}

#[test]
fn reject_truncated_algorithm() {
    assert!(
        PublicCredential::decode(&mut Decoder::from_bytes(b"\x00\x00\x00\x07ssh").unwrap())
            .is_err()
    );
}

#[cfg(feature = "crypto-ed25519")]
#[test]
fn reject_malformed_key_with_known_algorithm() {
    assert!(PublicCredential::decode(
        &mut Decoder::from_bytes(b"\x00\x00\x00\x0bssh-ed25519").unwrap()
    )
    .is_err());
}
