use nsupdate::rdata::Txt;
use nsupdate::{
    Class, DnsRecord, DnsUpdateMessage, EncodeError, NsUpdateClient, NsUpdateError, RData, Rtype,
    Serial, TsigKey, Ttl, UpdateMessageBuilder, UpdateRecord, ZoneSection, parse_name, rdata::Soa,
};
use std::net::Ipv4Addr;

fn empty_update() -> DnsUpdateMessage {
    UpdateMessageBuilder::new("example.test").build().unwrap()
}

fn address_record() -> DnsRecord {
    DnsRecord::new(
        parse_name("host.example.test").unwrap(),
        Class::IN,
        Ttl::from_secs(300),
        RData::A(Ipv4Addr::new(192, 0, 2, 1).into()),
    )
}

fn soa(serial: u32) -> RData {
    RData::Soa(Soa::new(
        parse_name("ns.example.test").unwrap(),
        parse_name("hostmaster.example.test").unwrap(),
        Serial::from(serial),
        Ttl::from_secs(300),
        Ttl::from_secs(300),
        Ttl::from_secs(3600),
        Ttl::from_secs(300),
    ))
}

#[test]
fn test_soa_update_serial_must_be_nonzero() {
    assert!(matches!(
        UpdateMessageBuilder::new("example.test")
            .add_record("example.test", 300, soa(0))
            .build(),
        Err(EncodeError::InvalidRecord(_))
    ));
    for serial in [1, 1 << 31, u32::MAX] {
        assert!(
            UpdateMessageBuilder::new("example.test")
                .add_record("example.test", 300, soa(serial))
                .build()
                .is_ok()
        );
    }
    // Prerequisites and value deletions do not change the SOA serial.
    assert!(
        UpdateMessageBuilder::new("example.test")
            .require_rrset_equals("example.test", [soa(0)])
            .delete_record_value("example.test", soa(0))
            .build()
            .is_ok()
    );
}

#[tokio::test]
async fn test_revalidates_mutated_soa_serial_before_network_io() {
    let mut message = UpdateMessageBuilder::new("example.test")
        .add_record("example.test", 300, soa(1))
        .build()
        .unwrap();
    let UpdateRecord::Value(rr) = &mut message.updates[0] else {
        unreachable!()
    };
    *rr.data_mut() = soa(0);
    assert!(matches!(
        message.to_bytes(),
        Err(EncodeError::InvalidRecord(_))
    ));
    for key in [
        None,
        Some(TsigKey::new("sha256", "test-key.", "dGVzdA==").unwrap()),
    ] {
        assert!(matches!(
            NsUpdateClient::new("invalid server address", key)
                .send(&message)
                .await,
            Err(NsUpdateError::Encode(EncodeError::InvalidRecord(_)))
        ));
    }
}

#[test]
fn test_builder_preserves_interleaved_add_and_delete_order() {
    let message = UpdateMessageBuilder::new("example.test")
        .add_record(
            "host.example.test",
            100,
            RData::A(Ipv4Addr::new(192, 0, 2, 1).into()),
        )
        .delete_record("host.example.test", Rtype::A)
        .add_record(
            "host.example.test",
            200,
            RData::A(Ipv4Addr::new(192, 0, 2, 2).into()),
        )
        .delete_record("other.example.test", Rtype::ANY)
        .build()
        .unwrap();
    assert_eq!(message.header.counts().nscount(), 4);
    assert_eq!(
        message
            .updates
            .iter()
            .map(|rr| (rr.class().to_int(), rr.rtype().to_int(), rr.ttl().as_secs()))
            .collect::<Vec<_>>(),
        [(1, 1, 100), (255, 1, 0), (1, 1, 200), (255, 255, 0)]
    );
}

#[test]
fn test_builder_serializes_a_complete_update_packet() {
    let mut message = UpdateMessageBuilder::new("example.test")
        .delete_record("host.example.test", Rtype::A)
        .add_record(
            "host.example.test",
            300,
            RData::A(Ipv4Addr::new(192, 0, 2, 1).into()),
        )
        .build()
        .unwrap();
    message.header.header_mut().set_id(0x1234);
    let expected = [
        b"\x12\x34\x28\x00\x00\x01\x00\x00\x00\x02\x00\x00".as_slice(),
        b"\x07example\x04test\x00\x00\x06\x00\x01",
        b"\x04host\x07example\x04test\x00\x00\x01\x00\xff\x00\x00\x00\x00\x00\x00",
        b"\x04host\x07example\x04test\x00\x00\x01\x00\x01\x00\x00\x01\x2c\x00\x04\xc0\x00\x02\x01",
    ]
    .concat();
    assert_eq!(message.to_bytes().unwrap(), expected);
}

#[test]
fn test_empty_addition_returns_an_error_at_build_time() {
    let result = UpdateMessageBuilder::new("example.test")
        .add_record(
            "host.example.test",
            300,
            RData::Unknown(domain::base::UnknownRecordData::from_octets(Rtype::A, vec![]).unwrap()),
        )
        .add_record(
            "host.example.test",
            300,
            RData::A(Ipv4Addr::LOCALHOST.into()),
        )
        .build();
    assert!(matches!(result, Err(EncodeError::InvalidRecord(_))));
}

#[test]
fn test_builder_checks_zone_owner_and_rdata_names() {
    assert!(matches!(
        UpdateMessageBuilder::new("").build(),
        Err(EncodeError::InvalidDomainName(_))
    ));
    for owner in [
        "bad..example.test",
        "notexample.test",
        "example.test.other",
        r"host\.example.test",
    ] {
        assert!(
            UpdateMessageBuilder::new("example.test")
                .delete_record(owner, Rtype::A)
                .build()
                .is_err(),
            "{owner}"
        );
    }
    for owner in [
        "EXAMPLE.TEST.",
        "host.example.test",
        r"host.\101xample.test",
    ] {
        assert!(
            UpdateMessageBuilder::new("example.test")
                .delete_record(owner, Rtype::A)
                .build()
                .is_ok(),
            "{owner}"
        );
    }
    // Names in RDATA may reference a different zone.
    assert!(
        UpdateMessageBuilder::new("example.test")
            .add_record(
                "alias.example.test",
                300,
                RData::Cname(nsupdate::rdata::Cname::new(
                    parse_name("target.other.test").unwrap()
                ))
            )
            .build()
            .is_ok()
    );
    assert!(parse_name("target..test").is_err());
}

#[test]
fn test_rejects_reserved_and_meta_record_types_but_allows_unknown_rrset_deletion() {
    for rtype in [0, 41, 65535].into_iter().chain(128..=254) {
        assert!(
            UpdateMessageBuilder::new("example.test")
                .delete_record("host.example.test", Rtype::from_int(rtype))
                .build()
                .is_err(),
            "{rtype}"
        );
    }
    for rtype in [1, 127, 255, 256, 257, 61439, 65280, 65534] {
        assert!(
            UpdateMessageBuilder::new("example.test")
                .delete_record("host.example.test", Rtype::from_int(rtype))
                .build()
                .is_ok(),
            "{rtype}"
        );
    }
}

#[tokio::test]
async fn test_revalidates_mutated_meta_types_before_network_io() {
    for section in ["update", "exists", "absent"] {
        for rtype in [128, 248] {
            let mut message = UpdateMessageBuilder::new("example.test")
                .delete_record("host.example.test", Rtype::A)
                .require_rrset_exists("exists.example.test", Rtype::A)
                .require_rrset_absent("absent.example.test", Rtype::A)
                .build()
                .unwrap();
            let record = match section {
                "update" => &mut message.updates[0],
                "exists" => &mut message.prerequisites[0],
                "absent" => &mut message.prerequisites[1],
                _ => unreachable!(),
            };
            let UpdateRecord::Empty { rtype: value, .. } = record else {
                unreachable!()
            };
            *value = Rtype::from_int(rtype);
            for key in [
                None,
                Some(TsigKey::new("sha256", "test-key.", "dGVzdA==").unwrap()),
            ] {
                assert!(
                    matches!(
                        NsUpdateClient::new("invalid server address", key)
                            .send(&message)
                            .await,
                        Err(NsUpdateError::Encode(EncodeError::InvalidRecord(_)))
                    ),
                    "{section} TYPE{rtype}"
                );
            }
        }
    }
}

#[test]
fn test_ttl_boundaries() {
    for ttl in [0, 2147483647] {
        assert!(
            UpdateMessageBuilder::new("example.test")
                .add_record(
                    "host.example.test",
                    ttl,
                    RData::A(Ipv4Addr::LOCALHOST.into())
                )
                .build()
                .is_ok()
        );
    }
    for ttl in [2147483648, u32::MAX] {
        assert!(matches!(
            UpdateMessageBuilder::new("example.test")
                .add_record(
                    "host.example.test",
                    ttl,
                    RData::A(Ipv4Addr::LOCALHOST.into())
                )
                .build(),
            Err(EncodeError::InvalidRecord(_))
        ));
    }
}

#[test]
fn test_revalidates_public_header_and_zone_fields() {
    for flags in [0u16, 0xa800, 0x2801, 0x2900, 0x2a00] {
        let mut message = empty_update();
        let mut bytes = message.header.as_slice().to_vec();
        bytes[2..4].copy_from_slice(&flags.to_be_bytes());
        message.header = nsupdate::parse_header(&bytes).unwrap();
        assert!(matches!(
            message.to_bytes(),
            Err(EncodeError::InvalidMessage(_))
        ));
    }
    for index in 0..4 {
        let mut message = empty_update();
        let counts = message.header.counts_mut();
        match index {
            0 => counts.set_qdcount(2),
            1 => counts.set_ancount(1),
            2 => counts.set_nscount(1),
            _ => counts.set_arcount(1),
        }
        assert!(matches!(
            message.to_bytes(),
            Err(EncodeError::InvalidMessage(_))
        ));
    }
    let mut message = empty_update();
    let owner = message.zone.qname().clone();
    message.zone = ZoneSection::new(owner.clone(), Rtype::A, Class::IN);
    assert!(message.to_bytes().is_err());
    message.zone = ZoneSection::new(owner, Rtype::SOA, Class::ANY);
    assert!(message.to_bytes().is_err());
    assert!(parse_name("bad..test").is_err());
}

#[test]
fn test_revalidates_record_type_and_update_class_semantics() {
    for (rtype, rclass, ttl, empty, valid) in [
        (1, 1, 300, false, true),
        (1, 254, 0, false, true),
        (1, 255, 0, true, true),
        (255, 255, 0, true, true),
        (1, 1, 0, true, false),
        (1, 255, 0, false, false),
        (1, 254, 300, false, false),
        (1, 254, 0, true, false),
        (1, 3, 0, false, false),
    ] {
        let mut message = empty_update();
        let owner = parse_name("host.example.test").unwrap();
        let class = Class::from_int(rclass);
        let record = if empty {
            UpdateRecord::Empty {
                owner,
                rtype: Rtype::from_int(rtype),
                class,
            }
        } else {
            UpdateRecord::Value(DnsRecord::new(
                owner,
                class,
                Ttl::from_secs(ttl),
                address_record().into_data(),
            ))
        };
        message.updates.push(record);
        message.header.counts_mut().set_nscount(1);
        assert_eq!(
            message.to_bytes().is_ok(),
            valid,
            "{rtype} {rclass} {ttl} {empty}"
        );
    }
}

#[test]
fn test_checks_all_prerequisite_forms() {
    for (rtype, rclass, ttl, empty, valid) in [
        (1, 1, 0, false, true),
        (1, 255, 0, true, true),
        (1, 254, 0, true, true),
        (255, 255, 0, true, true),
        (255, 254, 0, true, true),
        (1, 1, 1, false, false),
        (1, 255, 0, false, false),
        (1, 254, 0, false, false),
        (1, 1, 0, true, false),
        (1, 3, 0, true, false),
    ] {
        let mut message = empty_update();
        let owner = parse_name("host.example.test").unwrap();
        let class = Class::from_int(rclass);
        let record = if empty {
            UpdateRecord::Empty {
                owner,
                rtype: Rtype::from_int(rtype),
                class,
            }
        } else {
            UpdateRecord::Value(DnsRecord::new(
                owner,
                class,
                Ttl::from_secs(ttl),
                address_record().into_data(),
            ))
        };
        message.prerequisites.push(record);
        message.header.counts_mut().set_ancount(1);
        assert_eq!(
            message.to_bytes().is_ok(),
            valid,
            "{rtype} {rclass} {ttl} {empty}"
        );
    }
    let mut message = empty_update();
    let record = DnsRecord::new(
        parse_name("other.test").unwrap(),
        Class::IN,
        Ttl::ZERO,
        address_record().into_data(),
    );
    message.prerequisites.push(UpdateRecord::Value(record));
    message.header.counts_mut().set_ancount(1);
    assert!(message.to_bytes().is_err());
}

#[test]
fn test_allows_out_of_zone_glue_but_rejects_caller_supplied_tsig() {
    let mut message = empty_update();
    let glue = DnsRecord::new(
        parse_name("ns.other.test").unwrap(),
        Class::IN,
        Ttl::from_secs(1),
        address_record().into_data(),
    );
    message.additional.push(glue);
    message.header.counts_mut().set_arcount(1);
    assert!(message.to_bytes().is_ok());
    *message.additional[0].data_mut() =
        RData::Unknown(domain::base::UnknownRecordData::from_octets(Rtype::TSIG, vec![]).unwrap());
    assert!(message.to_bytes().is_err());
}

#[test]
fn test_rejects_oversized_counts_and_packets() {
    let mut builder = UpdateMessageBuilder::new("example.test");
    for _ in 0..65536 {
        builder = builder.delete_record("example.test", Rtype::A);
    }
    assert!(matches!(
        builder.build(),
        Err(EncodeError::LengthExceeded {
            field: "Update count",
            length: 65536,
            max: 65535
        })
    ));
    let mut builder = UpdateMessageBuilder::new("example.test");
    for _ in 0..240 {
        builder = builder.add_record(
            "example.test",
            0,
            Txt::build_from_slice(&[b'x'; 255]).unwrap(),
        );
    }
    assert!(matches!(
        builder.build(),
        Err(EncodeError::LengthExceeded {
            field: "DNS message",
            max: 65535,
            ..
        })
    ));
    let mut message = empty_update();
    message.additional = (0..65536).map(|_| address_record()).collect();
    assert!(matches!(
        message.to_bytes(),
        Err(EncodeError::LengthExceeded {
            field: "Additional count",
            length: 65536,
            max: 65535
        })
    ));
}

#[test]
fn test_domain_values_can_be_passed_directly_and_round_trip_as_zone_records() {
    use domain::base::{ParsedRecord, Question, name::FlattenInto};
    use domain::dep::octseq::parse::Parser;
    use domain::rdata::{Dname, ZoneRecordData};
    let zone: domain::base::Name<Vec<u8>> = "example.test.".parse().unwrap();
    let owner = parse_name("child.example.test.").unwrap();
    let value: ZoneRecordData<Vec<u8>, _> = Dname::new(parse_name("target.test.").unwrap()).into();
    let multi = Txt::from_octets(b"\x03one\x03two".to_vec()).unwrap();
    let message = UpdateMessageBuilder::new(&zone)
        .add_record(&owner, 600, value.clone())
        .add_record(&zone, 10, multi.clone())
        .build()
        .unwrap();
    let bytes = message.to_bytes().unwrap();
    let mut parser = Parser::from_ref(bytes.as_slice());
    parser.advance(12).unwrap();
    let question = Question::parse(&mut parser).unwrap();
    assert_eq!(question.qname(), &zone);
    for (expected_owner, expected_value) in [(owner, value), (zone, multi.into())] {
        let rr: DnsRecord = ParsedRecord::parse(&mut parser)
            .unwrap()
            .into_record::<ZoneRecordData<_, _>>()
            .unwrap()
            .unwrap()
            .try_flatten_into()
            .unwrap();
        assert_eq!(rr.owner(), &expected_owner);
        assert_eq!(rr.data(), &expected_value);
    }
    assert_eq!(parser.remaining(), 0);
}

#[test]
fn test_opaque_values_cannot_bypass_validation_after_mutation() {
    let mut message = UpdateMessageBuilder::new("example.test")
        .add_record("host.example.test", 60, address_record().into_data())
        .build()
        .unwrap();
    let UpdateRecord::Value(value) = &mut message.updates[0] else {
        unreachable!()
    };
    *value.data_mut() = RData::Unknown(
        domain::base::UnknownRecordData::from_octets(Rtype::SOA, vec![0; 22]).unwrap(),
    );
    assert!(matches!(
        message.to_bytes(),
        Err(EncodeError::InvalidRecord(_))
    ));
}
