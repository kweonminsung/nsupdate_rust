mod name;
mod validation;

use crate::{Class, DnsHeader, DnsName, DnsRecord, EncodeError, RData, Rtype, Ttl, ZoneSection};
use domain::base::RecordHeader;

pub use name::parse_name;
pub(crate) use validation::{check_message_length, checked_count};

/// RFC 2136 uses zero-length RDATA for existence tests and whole-RRset deletions.
/// Empty entries carry a TYPE even when no value of that type is present.
#[derive(Debug, Clone)]
pub enum UpdateRecord {
    Value(DnsRecord),
    Empty {
        owner: DnsName,
        rtype: Rtype,
        class: Class,
    },
}

impl UpdateRecord {
    pub fn owner(&self) -> &DnsName {
        match self {
            Self::Value(rr) => rr.owner(),
            Self::Empty { owner, .. } => owner,
        }
    }

    pub fn rtype(&self) -> Rtype {
        match self {
            Self::Value(rr) => rr.rtype(),
            Self::Empty { rtype, .. } => *rtype,
        }
    }

    pub fn class(&self) -> Class {
        match self {
            Self::Value(rr) => rr.class(),
            Self::Empty { class, .. } => *class,
        }
    }

    pub fn ttl(&self) -> Ttl {
        match self {
            Self::Value(rr) => rr.ttl(),
            Self::Empty { .. } => Ttl::ZERO,
        }
    }

    fn compose(&self, bytes: &mut Vec<u8>) {
        match self {
            Self::Value(rr) => rr.compose(bytes).unwrap(),
            Self::Empty {
                owner,
                rtype,
                class,
            } => RecordHeader::new(owner, *rtype, *class, Ttl::ZERO, 0)
                .compose(bytes)
                .unwrap(),
        }
    }
}

/// An UPDATE response. Authentication depends on the client's TSIG configuration.
#[derive(Debug)]
pub struct UpdateResponse {
    pub header: DnsHeader,
    pub zone: Option<ZoneSection>,
    pub(crate) rcode: u16,
    pub(crate) authenticated: bool,
}

impl UpdateResponse {
    /// Whether the response passed TSIG verification.
    pub fn is_authenticated(&self) -> bool {
        self.authenticated
    }

    /// DNS response code, including the EDNS extended bits when present.
    pub fn rcode(&self) -> u16 {
        self.rcode
    }

    pub fn is_success(&self) -> bool {
        self.rcode == 0 && !self.header.header().tc()
    }
}

#[derive(Debug)]
pub struct DnsUpdateMessage {
    pub header: DnsHeader,
    pub zone: ZoneSection,
    pub prerequisites: Vec<UpdateRecord>,
    pub updates: Vec<UpdateRecord>,
    pub additional: Vec<DnsRecord>,
}

impl DnsUpdateMessage {
    /// Validate all public fields again before composing the unsigned request.
    pub fn to_bytes(&self) -> Result<Vec<u8>, EncodeError> {
        self.validate_header()?;
        let mut bytes = self.header.as_slice().to_vec();
        self.zone.compose(&mut bytes).unwrap();
        for record in &self.prerequisites {
            record.validate_owner(self.zone.qname())?;
            record.validate_prerequisite()?;
            record.compose(&mut bytes);
            check_message_length(bytes.len())?;
        }
        for record in &self.updates {
            record.validate_owner(self.zone.qname())?;
            record.validate_update()?;
            record.compose(&mut bytes);
            check_message_length(bytes.len())?;
        }
        for record in &self.additional {
            if record.class() != Class::IN {
                return Err(EncodeError::InvalidRecord(
                    "Additional records require class IN".into(),
                ));
            }
            validation::validate_value(record)?;
            record.compose(&mut bytes).unwrap();
            check_message_length(bytes.len())?;
        }
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests;
