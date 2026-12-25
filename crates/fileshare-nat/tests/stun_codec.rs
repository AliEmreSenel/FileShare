use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

use fileshare_nat::{
    datagram::{DatagramSocket, NativeSocket},
    stun::{self, codec::*, Filtering, Mapping, StunClient},
};
use proptest::prelude::*;

#[test]
fn rfc5769_ipv6_response_vector() {
    // RFC 5769 section 2.3. Space padding is deliberate.
    let bytes = b"\x01\x01\x00\x48\x21\x12\xa4\x42\xb7\xe7\xa7\x01\xbc\x34\xd6\x86\xfa\x87\xdf\xae\
        \x80\x22\x00\x0btest vector \
        \x00\x20\x00\x14\x00\x02\xa1\x47\x01\x13\xa9\xfa\xa5\xd3\xf1\x79\xbc\x25\xf4\xb5\xbe\xd2\xb9\xd9\
        \x00\x08\x00\x14\xa3\x82\x95\x4e\x4b\xe6\x7b\xf1\x17\x84\xc9\x7c\x82\x92\xc2\x75\xbf\xe3\xed\x41\
        \x80\x28\x00\x04\xc8\xfb\x0b\x4c";
    let response = Message::parse(bytes).unwrap();
    assert_eq!(response.class, Class::Success);
    assert_eq!(response.method, BINDING);
    assert_eq!(
        response.address(XOR_MAPPED_ADDRESS).unwrap(),
        "[2001:db8:1234:5678:11:2233:4455:6677]:32853"
            .parse()
            .unwrap(),
    );
    response
        .verify(Integrity::Sha1, b"VOkJxbRl1RmTxUk/WvJxBt")
        .unwrap();
    assert!(response.verify(Integrity::Sha1, b"wrong key").is_err());
    let mut broken = bytes.to_vec();
    broken[42] ^= 1;
    assert!(Message::parse(&broken).is_err());
    for end in 0..bytes.len() {
        assert!(Message::parse(&bytes[..end]).is_err());
    }
}

#[test]
fn integrity_order_and_uncovered_attributes() {
    let mut builder = Builder::new(Class::Request, BINDING, [11; 12]).unwrap();
    builder.field(USERNAME, b"username").unwrap();
    builder.sign(Integrity::Sha1, b"key").unwrap();
    assert!(builder.field(REALM, b"wrong place").is_err());
    builder.sign(Integrity::Sha256, b"other key").unwrap();
    assert!(builder.sign(Integrity::Sha1, b"key").is_err());
    let bytes = builder.finish(true).unwrap();
    let message = Message::parse(&bytes).unwrap();
    message.verify(Integrity::Sha1, b"key").unwrap();
    message.verify(Integrity::Sha256, b"other key").unwrap();
    assert_eq!(message.fields().count(), 1);
    assert_eq!(message.attributes().count(), 4);

    let mut builder = Builder::new(Class::Request, BINDING, [11; 12]).unwrap();
    builder.sign(Integrity::Sha1, b"key").unwrap();
    let mut packet = builder.finish(false).unwrap();
    packet.extend_from_slice(b"\x00\x06\x00\x04evil");
    packet[2..4].copy_from_slice(&32u16.to_be_bytes());
    let decoded = Message::parse(&packet).unwrap();
    decoded.verify(Integrity::Sha1, b"key").unwrap();
    assert_eq!(decoded.field(USERNAME), None);
}

/// No part of a signed message can be changed or cut off on the way without
/// it being refused, by the signature alone.
#[test]
fn every_change_to_a_signed_message_is_refused() {
    for (kind, len) in [(Integrity::Sha1, 20), (Integrity::Sha256, 32)] {
        let mut builder = Builder::new(Class::Success, BINDING, [11; 12]).unwrap();
        builder.field(USERNAME, b"username").unwrap();
        let addr = "192.0.2.1:7777".parse().unwrap();
        builder.address(XOR_MAPPED_ADDRESS, addr).unwrap();
        builder.sign(kind, b"key").unwrap();
        let bytes = builder.finish(false).unwrap();
        let accepted = |b: &[u8]| Message::parse(b).is_ok_and(|m| m.verify(kind, b"key").is_ok());
        assert!(accepted(&bytes) && bytes.len() > HEADER + 4 + len);
        for bit in 0..bytes.len() * 8 {
            let mut other = bytes.clone();
            other[bit / 8] ^= 1 << (bit % 8);
            assert!(!accepted(&other), "{kind:?}: bit {bit}");
        }
        for end in (HEADER..bytes.len()).step_by(4) {
            let mut other = bytes[..end].to_vec();
            other[2..4].copy_from_slice(&((end - HEADER) as u16).to_be_bytes());
            assert!(!accepted(&other), "{kind:?}: {end} bytes");
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, ..ProptestConfig::default() })]
    #[test]
    fn addresses_and_types_round_trip(
        ip in any::<IpAddr>(),
        port in any::<u16>(),
        id in any::<[u8; 12]>(),
        typ in 0u16..=0xfff,
        class in 0u8..4,
        field in prop::collection::vec(any::<u8>(), 0..64),
    ) {
        let class = [Class::Request, Class::Indication, Class::Success, Class::Error][usize::from(class)];
        let addr = SocketAddr::new(ip, port);
        let mut builder = Builder::new(class, typ, id).unwrap();
        builder.field(0x8022, &field).unwrap();
        builder.address(XOR_MAPPED_ADDRESS, addr).unwrap();
        builder.address(MAPPED_ADDRESS, addr).unwrap();
        builder.sign(Integrity::Sha256, b"test").unwrap();
        let data = builder.finish(true).unwrap();
        let decoded = Message::parse(&data).unwrap();
        prop_assert_eq!(decoded.class, class);
        prop_assert_eq!(decoded.method, typ);
        prop_assert_eq!(decoded.transaction, id);
        prop_assert_eq!(decoded.field(0x8022), Some(field.as_slice()));
        prop_assert_eq!(decoded.address(XOR_MAPPED_ADDRESS), Some(addr));
        prop_assert_eq!(decoded.address(MAPPED_ADDRESS), Some(addr));
        prop_assert!(decoded.verify(Integrity::Sha256, b"test").is_ok());
    }

    #[test]
    fn malformed_packets_are_safe(mut bytes in prop::collection::vec(any::<u8>(), 0..4096)) {
        let _ = Message::parse(&bytes);
        bytes.resize(bytes.len().max(HEADER).next_multiple_of(4), 0);
        let len = (bytes.len() - HEADER) as u16;
        bytes[0] &= 0x3f;
        bytes[2..4].copy_from_slice(&len.to_be_bytes());
        bytes[4..8].copy_from_slice(&COOKIE.to_be_bytes());
        if let Ok(message) = Message::parse(&bytes) {
            for attr in message.attributes() {
                prop_assert!(attr.value.len() <= bytes.len() - HEADER);
                let _ = message.address(attr.kind);
            }
            let _ = message.verify(Integrity::Sha1, b"test");
            let _ = message.verify(Integrity::Sha256, b"test");
        }
        let _ = stun::binding_response(&bytes, "192.0.2.1:7777".parse().unwrap());
    }
}

#[tokio::test]
async fn binding_service_discovers_shared_source_port() {
    let local = "127.0.0.1:0".parse().unwrap();
    let one = Arc::new(NativeSocket::bind(local).unwrap());
    let two = Arc::new(NativeSocket::bind(local).unwrap());
    let servers = [one.local_addr().unwrap(), two.local_addr().unwrap()];
    let jobs = [
        tokio::spawn(stun::serve(one)),
        tokio::spawn(stun::serve(two)),
    ];
    let client = StunClient::bind(local).unwrap();
    let nat = client.classify(&servers).await;
    assert_eq!(nat.mapping, Mapping::Direct);
    assert_eq!(nat.filtering, Filtering::Unknown);
    assert_eq!(nat.observations.len(), 2);
    for observation in nat.observations {
        assert_eq!(observation.mapped, client.local_addr().unwrap());
    }
    for job in jobs {
        job.abort();
    }
}

#[tokio::test]
#[ignore = "set FILESHARE_STUN_SERVERS to comma-separated public UDP SocketAddr values"]
async fn public_stun() {
    let servers: Vec<SocketAddr> = std::env::var("FILESHARE_STUN_SERVERS")
        .expect("comma-separated resolved STUN server addresses")
        .split(',')
        .map(|s| s.trim().parse().expect("STUN server socket address"))
        .collect();
    let client = StunClient::bind("[::]:0".parse().unwrap()).unwrap();
    let found = client.classify(&servers).await;
    assert!(!found.observations.is_empty(), "{found:?}");
    eprintln!("{found:?}");
}
