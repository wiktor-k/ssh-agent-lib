use ssh_agent_lib::proto::PublicCredential;
use ssh_encoding::{Decode, Decoder, Encode};
use testresult::TestResult;

#[test]
fn roundtrip_unknown_credential() -> TestResult {
    let mut future = Vec::new();
    "future@example.com".encode(&mut future)?;
    future.extend_from_slice(&[0xff, 0, 1]);
    let credential = PublicCredential::decode(&mut Decoder::from_bytes(&future)?)?;
    let PublicCredential::Unknown { algorithm, data } = &credential else {
        panic!("expected an unknown credential");
    };
    assert_eq!(algorithm, "future@example.com");
    assert_eq!(data.as_ref(), &[0xff, 0, 1]);
    assert!(credential.key_data().is_none());
    assert_eq!(credential.encoded_len()?, future.len());
    let mut encoded = Vec::new();
    credential.encode(&mut encoded)?;
    assert_eq!(encoded, future);
    Ok(())
}

#[test]
fn reject_truncated_algorithm() {
    assert!(
        PublicCredential::decode(&mut Decoder::from_bytes(b"\x00\x00\x00\x07ssh").unwrap())
            .is_err()
    );
}

#[test]
fn reject_malformed_key_with_known_algorithm() {
    assert!(PublicCredential::decode(
        &mut Decoder::from_bytes(b"\x00\x00\x00\x0bssh-ed25519").unwrap()
    )
    .is_err());
}
