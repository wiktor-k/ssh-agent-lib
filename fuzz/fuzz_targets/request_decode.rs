#![no_main]

use libfuzzer_sys::fuzz_target;
use ssh_agent_lib::{
    proto::message::Request,
    ssh_encoding::{Decode as _, Decoder},
};

fuzz_target!(|data: &[u8]| {
    if let Ok(mut decoder) = Decoder::from_bytes(data) {
        let _ = Request::decode(&mut decoder);
    }
});
