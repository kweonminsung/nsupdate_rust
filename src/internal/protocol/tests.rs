use super::*;
use crate::{Serial, rdata::*};
use std::net::{Ipv4Addr, Ipv6Addr};

#[test]
fn test_encodes_absolute_names_and_dns_escapes() {
    for (name, expected) in [
        (".", b"\x00".as_slice()),
        ("example.test", b"\x07example\x04test\x00"),
        ("example.test.", b"\x07example\x04test\x00"),
        (r"a\.b.test", b"\x03a.b\x04test\x00"),
        (r"a\046b.test.", b"\x03a.b\x04test\x00"),
        (r"last\.", b"\x05last.\x00"),
        (r"\000\255.test", b"\x02\x00\xff\x04test\x00"),
        (r"a\\b", b"\x03a\\b\x00"),
        ("_sip._tcp.*.test", b"\x04_sip\x04_tcp\x01*\x04test\x00"),
    ] {
        assert_eq!(parse_name(name).unwrap().as_slice(), expected, "{name}");
    }
}

#[test]
fn test_rejects_malformed_names_without_normalizing_them() {
    for name in [
        "",
        "..",
        ".test",
        "a..test",
        "a.test..",
        "a b",
        "a\0b",
        "한글.test",
        "a\\",
        r"\1",
        r"\12.",
        r"\1xx",
        r"\256",
    ] {
        assert!(
            matches!(parse_name(name), Err(EncodeError::InvalidDomainName(_))),
            "{name:?}"
        );
    }
}

#[test]
fn test_domain_length_limits_apply_to_decoded_wire_bytes() {
    assert!(parse_name(&"a".repeat(63)).is_ok());
    assert!(parse_name(&"a".repeat(64)).is_err());
    assert!(parse_name(&r"\097".repeat(63)).is_ok());
    assert!(parse_name(&r"\097".repeat(64)).is_err());
    let max_name = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61)
    );
    assert_eq!(parse_name(&max_name).unwrap().as_slice().len(), 255);
    assert_eq!(
        parse_name(&format!("{max_name}."))
            .unwrap()
            .as_slice()
            .len(),
        255
    );
    for oversized in [format!("{max_name}d"), format!("{max_name}d.")] {
        assert!(parse_name(&oversized).is_err());
    }
}

#[test]
fn test_zone_membership_uses_case_insensitive_label_boundaries() {
    let zone = parse_name("example.test").unwrap();
    for name in ["example.test", "a.EXAMPLE.test.", r"a.\101xample.test"] {
        assert!(parse_name(name).unwrap().ends_with(&zone));
    }
    for name in [
        "notexample.test",
        "example.test.evil",
        r"a\.example.test",
        ".",
    ] {
        assert!(!parse_name(name).unwrap().ends_with(&zone));
    }
    assert!(zone.ends_with(&DnsName::root_vec()));
}

#[test]
fn test_serializes_supported_rdata_in_network_byte_order() {
    let cases = [
        (1, RData::A(Ipv4Addr::new(192, 0, 2, 1).into()), b"\xc0\x00\x02\x01".to_vec()),
        (28, RData::Aaaa(Ipv6Addr::LOCALHOST.into()), vec![0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
        (5, RData::Cname(Cname::new(parse_name("target.test").unwrap())), b"\x06target\x04test\x00".to_vec()),
        (2, RData::Ns(Ns::new(parse_name("ns.test").unwrap())), b"\x02ns\x04test\x00".to_vec()),
        (12, RData::Ptr(Ptr::new(parse_name("ptr.test").unwrap())), b"\x03ptr\x04test\x00".to_vec()),
        (15, RData::Mx(Mx::new(10,parse_name("mx.test").unwrap())), b"\x00\x0a\x02mx\x04test\x00".to_vec()),
        (6, RData::Soa(Soa::new(parse_name("ns.test").unwrap(),parse_name("hostmaster.test").unwrap(),Serial::from(1), Ttl::from_secs(2),Ttl::from_secs(3),Ttl::from_secs(4),Ttl::from_secs(5))), b"\x02ns\x04test\x00\x0ahostmaster\x04test\x00\x00\x00\x00\x01\x00\x00\x00\x02\x00\x00\x00\x03\x00\x00\x00\x04\x00\x00\x00\x05".to_vec()),
        (33, RData::Srv(Srv::new(1,2,53, DnsName::root_vec())), b"\x00\x01\x00\x02\x00\x35\x00".to_vec()),
        (16, RData::Txt(Txt::build_from_slice("é".as_bytes()).unwrap()), b"\x02\xc3\xa9".to_vec()),
    ];
    for (rtype, rdata, expected_data) in cases {
        let record = DnsRecord::new(DnsName::root_vec(), Class::IN, Ttl::from_secs(300), rdata);
        let mut bytes = Vec::new();
        record.compose(&mut bytes).unwrap();
        assert_eq!(&bytes[..1], &[0]);
        assert_eq!(&bytes[1..3], &u16::try_from(rtype).unwrap().to_be_bytes());
        assert_eq!(&bytes[3..9], &[0, 1, 0, 0, 1, 44]);
        assert_eq!(
            usize::from(u16::from_be_bytes(bytes[9..11].try_into().unwrap())),
            expected_data.len()
        );
        assert_eq!(&bytes[11..], &expected_data, "TYPE {rtype}");
    }
}

#[test]
fn test_txt_preserves_bytes_across_character_strings() {
    for text in [
        String::new(),
        "x".repeat(255),
        "é".repeat(127),
        "x".repeat(256),
        "é".repeat(128),
    ] {
        let data = Txt::<Vec<u8>>::build_from_slice(text.as_bytes()).unwrap();
        let record = DnsRecord::new(DnsName::root_vec(), Class::IN, Ttl::ZERO, RData::Txt(data));
        let mut bytes = Vec::new();
        record.compose(&mut bytes).unwrap();
        let mut expected = Vec::new();
        if text.is_empty() {
            expected.push(0);
        }
        for part in text.as_bytes().chunks(255) {
            expected.push(part.len() as u8);
            expected.extend_from_slice(part);
        }
        assert_eq!(&bytes[11..], expected);
    }
}

#[test]
fn test_invalid_names_are_rejected_before_constructing_name_rdata() {
    for value in ["bad..test", "a b", "name\t", "bad\\", "한글.test"] {
        assert!(parse_name(value).is_err());
    }
    assert_eq!(parse_name(r"a\ b").unwrap().as_slice(), b"\x03a b\x00");
}

#[test]
fn test_count_and_message_length_boundaries_do_not_wrap() {
    assert_eq!(checked_count("count", 65535).unwrap(), 65535);
    assert!(matches!(
        checked_count("count", 65536),
        Err(EncodeError::LengthExceeded {
            length: 65536,
            max: 65535,
            ..
        })
    ));
    assert!(check_message_length(65535).is_ok());
    assert!(check_message_length(65536).is_err());
}
