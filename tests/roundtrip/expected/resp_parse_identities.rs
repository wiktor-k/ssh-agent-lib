use ssh_agent_lib::proto::{Identity, Response};

use super::fixtures;

pub fn expected() -> Response {
    #[cfg(feature = "crypto-p256")]
    let credential = ssh_key::public::KeyData::Ecdsa(fixtures::demo_key().into()).into();
    #[cfg(not(feature = "crypto-p256"))]
    let credential = {
        use ssh_encoding::Encode;
        let mut data = Vec::new();
        "nistp256".encode(&mut data).unwrap();
        fixtures::P256_PUBLIC_KEY_SEC1.encode(&mut data).unwrap();
        ssh_agent_lib::proto::PublicCredential::Unknown {
            algorithm: "ecdsa-sha2-nistp256".into(),
            data: data.into(),
        }
    };
    Response::IdentitiesAnswer(vec![Identity {
        credential,
        comment: "baloo@angela".to_string(),
    }])
}
