use win_ipc::{
    internal_v2::{Install, InternalFrame, Operation},
    Frame, MAX_ENVELOPE_BYTES,
};

#[test]
fn t03_raw_install_roundtrip_and_oversize_refusal() {
    let mut frame = InternalFrame {
        correlation_id: vec![7; 16],
        op: Some(Operation::Install(Install {
            raw_envelope: vec![0xa5; MAX_ENVELOPE_BYTES],
        })),
    };
    let mut bytes = Vec::new();
    Frame::internal_v2(&frame)
        .unwrap()
        .write_to(&mut bytes)
        .unwrap();
    assert_eq!(
        Frame::read_internal_v2_from(bytes.as_slice())
            .unwrap()
            .decode_internal_v2()
            .unwrap(),
        frame
    );
    assert!(Frame::read_from(bytes.as_slice()).is_err());
    assert!(Frame::read_internal_v2_from(&bytes[..bytes.len() - 1]).is_err());
    if let Some(Operation::Install(ref mut install)) = frame.op {
        install.raw_envelope.push(0)
    }
    assert!(Frame::internal_v2(&frame).is_err());
}
