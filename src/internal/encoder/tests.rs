use super::*;
use crate::rdata::Txt;
use crate::{DnsRecord, RData, UpdateMessageBuilder};
use std::net::Ipv4Addr;

#[test]
fn test_serializes_all_update_sections_before_appending_tsig() {
    let mut message = UpdateMessageBuilder::new("example.test")
        .add_record(
            "host.example.test",
            300,
            RData::A(Ipv4Addr::new(192, 0, 2, 1).into()),
        )
        .build()
        .unwrap();
    message.header.header_mut().set_id(0x1234);
    message.prerequisites.push(crate::UpdateRecord::Empty {
        owner: crate::parse_name("host.example.test.").unwrap(),
        rtype: crate::Rtype::A,
        class: crate::Class::NONE,
    });
    message.header.counts_mut().set_ancount(1);
    message.additional.push(DnsRecord::new(
        crate::parse_name("ns.example.test.").unwrap(),
        crate::Class::IN,
        crate::Ttl::from_secs(300),
        RData::A(Ipv4Addr::new(192, 0, 2, 53).into()),
    ));
    message.header.counts_mut().set_arcount(1);
    let unsigned = message.to_bytes().unwrap();
    let request = encode(&message, None).unwrap();
    assert_eq!(request.bytes, unsigned);
    assert!(request.mac.is_none());
    let signed = encode(
        &message,
        Some(&TsigKey::new("sha256", "test-key.", "dGVzdA==").unwrap()),
    )
    .unwrap();

    assert_eq!(
        &signed.bytes[..12],
        &[0x12, 0x34, 0x28, 0, 0, 1, 0, 1, 0, 1, 0, 2]
    );
    assert_eq!(&signed.bytes[12..unsigned.len()], &unsigned[12..]);
    assert!(signed.bytes[unsigned.len()..].starts_with(b"\x08test-key\x00\x00\xfa\x00\xff"));
    assert_eq!(message.header.counts().arcount(), 1);
}

#[test]
fn test_message_length_limit_includes_tsig() {
    let mut builder = UpdateMessageBuilder::new(".");
    for _ in 0..245 {
        builder = builder.add_record(".", 0, Txt::build_from_slice(&[b'x'; 255]).unwrap());
    }
    let mut message = builder
        .add_record(".", 0, Txt::build_from_slice(&[b'x'; 10]).unwrap())
        .build()
        .unwrap();
    // Unsigned: header + root zone + 245 full TXT records + one short TXT.
    // TSIG: 10-byte key name + 10-byte RR header + 61-byte SHA256 RDATA.
    assert_eq!(message.to_bytes().unwrap().len(), 65454);
    assert_eq!(
        encode(
            &message,
            Some(&TsigKey::new("sha256", "test-key.", "dGVzdA==").unwrap())
        )
        .unwrap()
        .bytes
        .len(),
        65535
    );

    replace_last_txt(
        &mut message,
        RData::Txt(Txt::build_from_slice(&[b'x'; 11]).unwrap()),
    );
    assert_eq!(message.to_bytes().unwrap().len(), 65455);
    assert!(matches!(
        encode(
            &message,
            Some(&TsigKey::new("sha256", "test-key.", "dGVzdA==").unwrap())
        ),
        Err(EncodeError::LengthExceeded {
            field: "DNS message",
            length: 65536,
            max: 65535
        })
    ));

    replace_last_txt(
        &mut message,
        RData::Txt(Txt::build_from_slice(&[b'x'; 91]).unwrap()),
    );
    assert_eq!(encode(&message, None).unwrap().bytes.len(), 65535);
    replace_last_txt(
        &mut message,
        RData::Txt(Txt::build_from_slice(&[b'x'; 92]).unwrap()),
    );
    assert!(matches!(
        encode(&message, None),
        Err(EncodeError::LengthExceeded {
            field: "DNS message",
            ..
        })
    ));
}

fn replace_last_txt(message: &mut crate::DnsUpdateMessage, value: RData) {
    let Some(crate::UpdateRecord::Value(rr)) = message.updates.last_mut() else {
        panic!("Expected a value update")
    };
    *rr.data_mut() = value;
}
