use super::*;

#[schematic::supertest]
fn job_ids_are_fixed_lowercase_hex(value: String) {
    let valid = value.len() == 32
        && value
            .bytes()
            .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'));
    let parsed = JobId::parse(&value);
    assert_eq!(parsed.is_ok(), valid);
    if let Ok(id) = parsed {
        assert_eq!(id.to_string(), value);
    }
}

#[schematic::supertest]
fn request_round_trips_through_cbor(
    id: [u8; 16],
    job: [u8; 16],
    minimum: u16,
    maximum: u16,
    version: String,
) {
    use ManagementRequest::{Info, JobStatus, Redeploy, Repair, Resolve};
    use VersionTarget::{Exact, Latest};

    for request in [
        Info,
        Resolve { target: Latest },
        Resolve {
            target: Exact(version.clone()),
        },
        Redeploy { target: Latest },
        Redeploy {
            target: Exact(version.clone()),
        },
        JobStatus { job: JobId(job) },
        Repair,
    ] {
        let envelope = RequestEnvelope {
            request_id: RequestId(id),
            minimum_protocol_major: minimum,
            maximum_protocol_major: maximum,
            request,
        };
        let mut bytes = Vec::new();
        ciborium::into_writer(&envelope, &mut bytes).unwrap();
        if bytes.len() > MAX_FRAME_BYTES {
            assert!(matches!(
                encode(&envelope),
                Err(ManagementError::FrameTooLarge)
            ));
            continue;
        }
        let decoded: RequestEnvelope = decode(&encode(&envelope).unwrap()).unwrap();
        assert_eq!(decoded.request_id, envelope.request_id);
        assert_eq!(decoded.minimum_protocol_major, minimum);
        assert_eq!(decoded.maximum_protocol_major, maximum);
        assert_eq!(decoded.request, envelope.request);
    }
}

#[test]
fn id_lengths_and_alphabet() {
    for length in 0..=64 {
        job_ids_are_fixed_lowercase_hex("deadbeef".chars().cycle().take(length).collect());
    }
    for position in 0..32 {
        for byte in 0..=127 {
            let mut value = "0123456789abcdef".repeat(2);
            value.replace_range(position..=position, &char::from(byte).to_string());
            job_ids_are_fixed_lowercase_hex(value);
        }
    }
    job_ids_are_fixed_lowercase_hex("é".repeat(16));
}

#[test]
fn supported_request_frames() {
    for version in [
        String::new(),
        "1.2.3".into(),
        "β".repeat(32000),
        "x".repeat(MAX_FRAME_BYTES),
    ] {
        for (minimum, maximum) in [(0, u16::MAX), (PROTOCOL_MAJOR, PROTOCOL_MAJOR), (1, 3)] {
            request_round_trips_through_cbor(
                [0xde; 16],
                [0xad; 16],
                minimum,
                maximum,
                version.clone(),
            );
        }
    }
}
