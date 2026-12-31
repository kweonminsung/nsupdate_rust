use super::{Class, DnsName, DnsRecord, DnsUpdateMessage, RData, Rtype, UpdateRecord};
use crate::EncodeError;

pub(crate) fn checked_count(field: &'static str, length: usize) -> Result<u16, EncodeError> {
    u16::try_from(length).map_err(|_| EncodeError::LengthExceeded {
        field,
        length,
        max: u16::MAX as usize,
    })
}

pub(crate) fn check_message_length(length: usize) -> Result<(), EncodeError> {
    checked_count("DNS message", length).map(|_| ())
}

fn validate_type(rtype: Rtype) -> Result<(), EncodeError> {
    if rtype == Rtype::OPT || matches!(rtype.to_int(), 0 | 128..=254 | 65535) {
        return Err(invalid("Reserved and meta types cannot be used in UPDATE"));
    }
    Ok(())
}

pub(super) fn validate_value(record: &DnsRecord) -> Result<(), EncodeError> {
    validate_type(record.rtype())?;
    if record.rtype() == Rtype::ANY {
        return Err(invalid("ANY cannot carry a record value"));
    }
    if record.ttl().as_secs() > i32::MAX as u32 {
        return Err(invalid("TTL must be in 0..=2147483647"));
    }
    if matches!(record.data(), RData::Txt(data) if data.iter().next().is_none()) {
        return Err(invalid("TXT requires at least one character-string"));
    }
    // Opaque bytes could bypass validation of known types such as SOA.
    if matches!(record.data(), RData::Unknown(_)) {
        return Err(invalid("Use typed zone data for record values"));
    }
    Ok(())
}

impl UpdateRecord {
    pub(super) fn validate_owner(&self, zone: &DnsName) -> Result<(), EncodeError> {
        if !self.owner().ends_with(zone) {
            return Err(invalid("Record owner is outside the update zone"));
        }
        validate_type(self.rtype())
    }

    pub(super) fn validate_prerequisite(&self) -> Result<(), EncodeError> {
        match self {
            Self::Value(rr) if rr.class() == Class::IN && rr.ttl().is_zero() => validate_value(rr),
            Self::Empty {
                class: Class::ANY | Class::NONE,
                ..
            } => Ok(()),
            _ => Err(invalid(
                "Prerequisites require TTL zero and IN values or empty ANY/NONE records",
            )),
        }
    }

    pub(super) fn validate_update(&self) -> Result<(), EncodeError> {
        match self {
            Self::Value(rr) if rr.class() == Class::IN => {
                if matches!(rr.data(), RData::Soa(soa) if soa.serial().into_int() == 0) {
                    return Err(invalid("SOA updates require a nonzero serial"));
                }
                validate_value(rr)
            }
            Self::Value(rr) if rr.class() == Class::NONE && rr.ttl().is_zero() => {
                validate_value(rr)
            }
            Self::Empty {
                class: Class::ANY, ..
            } => Ok(()),
            _ => Err(invalid(
                "Expected IN additions, ANY deletions or NONE value deletions with TTL zero",
            )),
        }
    }
}

impl DnsUpdateMessage {
    pub(super) fn validate_header(&self) -> Result<(), EncodeError> {
        if self.zone.qtype() != Rtype::SOA || self.zone.qclass() != Class::IN {
            return Err(EncodeError::InvalidMessage(
                "Zone must have type SOA and class IN".into(),
            ));
        }
        let mut expected = domain::base::Header::new();
        expected.set_opcode(domain::base::iana::Opcode::UPDATE);
        expected.set_id(self.header.header().id());
        if self.header.header() != &expected {
            return Err(EncodeError::InvalidMessage(
                "Expected an UPDATE request with zero reserved flags and RCODE".into(),
            ));
        }
        if self.header.counts().qdcount() != 1
            || self.header.counts().ancount()
                != checked_count("Prerequisite count", self.prerequisites.len())?
            || self.header.counts().nscount() != checked_count("Update count", self.updates.len())?
            || self.header.counts().arcount()
                != checked_count("Additional count", self.additional.len())?
        {
            return Err(EncodeError::InvalidMessage(
                "Header counts do not match the message sections".into(),
            ));
        }
        Ok(())
    }
}

fn invalid(reason: &str) -> EncodeError {
    EncodeError::InvalidRecord(reason.into())
}
