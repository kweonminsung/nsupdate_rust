use crate::internal::protocol::checked_count;
use crate::{
    Class, DnsHeader, DnsName, DnsRecord, DnsUpdateMessage, EncodeError, RData, Rtype, Ttl,
    UpdateRecord, ZoneSection, parse_name,
};
use domain::base::{RecordData, iana::Opcode};

/// Accept owned domain names or ASCII presentation names at builder entry points.
pub trait IntoDnsName {
    fn into_dns_name(self) -> Result<DnsName, EncodeError>;
}

impl IntoDnsName for DnsName {
    fn into_dns_name(self) -> Result<DnsName, EncodeError> {
        Ok(self)
    }
}

impl IntoDnsName for &DnsName {
    fn into_dns_name(self) -> Result<DnsName, EncodeError> {
        Ok(self.clone())
    }
}

impl IntoDnsName for &str {
    fn into_dns_name(self) -> Result<DnsName, EncodeError> {
        parse_name(self)
    }
}

impl IntoDnsName for String {
    fn into_dns_name(self) -> Result<DnsName, EncodeError> {
        parse_name(&self)
    }
}

impl IntoDnsName for &String {
    fn into_dns_name(self) -> Result<DnsName, EncodeError> {
        parse_name(self)
    }
}

/// Build an IN-class UPDATE in call order. Input errors are returned by build().
pub struct UpdateMessageBuilder {
    zone: Result<DnsName, EncodeError>,
    prerequisites: Vec<UpdateRecord>,
    updates: Vec<UpdateRecord>,
}

impl UpdateMessageBuilder {
    pub fn new(zone: impl IntoDnsName) -> Self {
        Self {
            zone: zone.into_dns_name(),
            prerequisites: Vec::new(),
            updates: Vec::new(),
        }
    }

    fn owner(&mut self, name: impl IntoDnsName) -> Option<DnsName> {
        if self.zone.is_err() {
            return None;
        }
        match name.into_dns_name() {
            Ok(owner) => Some(owner),
            Err(error) => {
                self.zone = Err(error);
                None
            }
        }
    }

    /// Add an IN record with a TTL in seconds. The value determines the record type.
    pub fn add_record(mut self, name: impl IntoDnsName, ttl: u32, rdata: impl Into<RData>) -> Self {
        if let Some(owner) = self.owner(name) {
            self.updates.push(UpdateRecord::Value(DnsRecord::new(
                owner,
                Class::IN,
                Ttl::from_secs(ttl),
                rdata.into(),
            )));
        }
        self
    }

    /// Delete an RRset, or all RRsets at the owner for type ANY.
    pub fn delete_record(mut self, name: impl IntoDnsName, rtype: Rtype) -> Self {
        if let Some(owner) = self.owner(name) {
            self.updates.push(UpdateRecord::Empty {
                owner,
                rtype,
                class: Class::ANY,
            });
        }
        self
    }

    /// Delete only the supplied record value.
    pub fn delete_record_value(mut self, name: impl IntoDnsName, rdata: impl Into<RData>) -> Self {
        if let Some(owner) = self.owner(name) {
            self.updates.push(UpdateRecord::Value(DnsRecord::new(
                owner,
                Class::NONE,
                Ttl::ZERO,
                rdata.into(),
            )));
        }
        self
    }

    /// Require at least one record at this owner, regardless of type.
    pub fn require_name_exists(self, name: impl IntoDnsName) -> Self {
        self.require_empty(name, Rtype::ANY, Class::ANY)
    }

    /// Require the owner to have no records. Child names are independent.
    pub fn require_name_absent(self, name: impl IntoDnsName) -> Self {
        self.require_empty(name, Rtype::ANY, Class::NONE)
    }

    /// Require a specific RRset to exist. Use require_name_exists for ANY.
    pub fn require_rrset_exists(self, name: impl IntoDnsName, rtype: Rtype) -> Self {
        self.require_rrset_presence(name, rtype, Class::ANY)
    }

    /// Require a specific RRset to be absent. Use require_name_absent for ANY.
    pub fn require_rrset_absent(self, name: impl IntoDnsName, rtype: Rtype) -> Self {
        self.require_rrset_presence(name, rtype, Class::NONE)
    }

    /// Require an exact RRset match, ignoring order and TTL.
    pub fn require_rrset_equals(
        mut self,
        name: impl IntoDnsName,
        values: impl IntoIterator<Item = RData>,
    ) -> Self {
        let Some(owner) = self.owner(name) else {
            return self;
        };
        let mut values = values.into_iter();
        let Some(first) = values.next() else {
            self.zone = Err(EncodeError::InvalidRecord(
                "An RRset prerequisite needs at least one value".into(),
            ));
            return self;
        };
        let rtype = first.rtype();
        for value in std::iter::once(first).chain(values) {
            if value.rtype() != rtype {
                self.zone = Err(EncodeError::InvalidRecord(
                    "RRset values must have one type".into(),
                ));
                break;
            }
            self.prerequisites.push(UpdateRecord::Value(DnsRecord::new(
                owner.clone(),
                Class::IN,
                Ttl::ZERO,
                value,
            )));
        }
        self
    }

    fn require_rrset_presence(
        mut self,
        name: impl IntoDnsName,
        rtype: Rtype,
        class: Class,
    ) -> Self {
        if rtype == Rtype::ANY && self.zone.is_ok() {
            self.zone = Err(EncodeError::InvalidRecord(
                "Use a name prerequisite for type ANY".into(),
            ));
            return self;
        }
        self.require_empty(name, rtype, class)
    }

    fn require_empty(mut self, name: impl IntoDnsName, rtype: Rtype, class: Class) -> Self {
        if let Some(owner) = self.owner(name) {
            self.prerequisites.push(UpdateRecord::Empty {
                owner,
                rtype,
                class,
            });
        }
        self
    }

    /// Validate and build the unsigned request.
    pub fn build(self) -> Result<DnsUpdateMessage, EncodeError> {
        let zone = ZoneSection::new_in(self.zone?, Rtype::SOA);
        let mut header = DnsHeader::new();
        header.header_mut().set_id(rand::random());
        header.header_mut().set_opcode(Opcode::UPDATE);
        header.counts_mut().set_qdcount(1);
        header.counts_mut().set_ancount(checked_count(
            "Prerequisite count",
            self.prerequisites.len(),
        )?);
        header
            .counts_mut()
            .set_nscount(checked_count("Update count", self.updates.len())?);
        let message = DnsUpdateMessage {
            header,
            zone,
            prerequisites: self.prerequisites,
            updates: self.updates,
            additional: Vec::new(),
        };
        message.to_bytes()?;
        Ok(message)
    }
}
