mod reader;

use crate::{AuthError, DnsHeader, NsUpdateError, ParseError, UpdateResponse, ZoneSection};
use crate::{Class, DnsName, Rtype, Ttl};
use domain::base::iana::Opcode;
use domain::base::{Name, name::ParsedName};
use domain::dep::octseq::parse::{Parser, ShortInput};
use domain::rdata::Tsig;
use reader::read_name;

impl From<ShortInput> for ParseError {
    fn from(_: ShortInput) -> Self {
        Self::Incomplete
    }
}

/// Read the first twelve bytes of a DNS message.
pub fn parse_header(bytes: &[u8]) -> Result<DnsHeader, ParseError> {
    DnsHeader::parse(&mut Parser::from_ref(&bytes)).map_err(|_| ParseError::Incomplete)
}

pub(crate) struct ResponseTsig<'a> {
    pub start: usize,
    pub key_name: DnsName,
    pub data: Tsig<&'a [u8], ParsedName<&'a [u8]>>,
}

pub(crate) struct ParsedResponse<'a> {
    pub response: UpdateResponse,
    pub tsig: Option<ResponseTsig<'a>>,
}

impl ParsedResponse<'_> {
    pub(crate) fn validate_request(&self, id: u16, zone_name: &DnsName) -> Result<(), AuthError> {
        let response = &self.response;
        if response.header.header().id() != id {
            return Err(AuthError::ResponseMismatch("message ID"));
        }
        if !response.header.header().qr() || response.header.header().opcode() != Opcode::UPDATE {
            return Err(AuthError::ResponseMismatch("expected an UPDATE response"));
        }
        if let Some(zone) = &response.zone
            && (zone.qtype() != Rtype::SOA
                || zone.qclass() != Class::IN
                || zone.qname() != zone_name)
        {
            return Err(AuthError::ResponseMismatch("zone"));
        }
        Ok(())
    }
}

pub(crate) fn decode_unsigned_response(
    bytes: &[u8],
    id: u16,
    zone: &DnsName,
) -> Result<UpdateResponse, NsUpdateError> {
    let parsed = decode(bytes)?;
    parsed.validate_request(id, zone)?;
    if parsed.tsig.is_some() {
        return Err(AuthError::UnexpectedTsig.into());
    }
    if parsed.response.header.header().tc() {
        return Err(NsUpdateError::TruncatedResponse);
    }
    Ok(parsed.response)
}

// Scan all sections; TSIG must be unique, last, and cover the original bytes.
pub(crate) fn decode(bytes: &[u8]) -> Result<ParsedResponse<'_>, ParseError> {
    if bytes.len() > 65535 {
        return Err(ParseError::InvalidMessage("Packet exceeds 65535 bytes"));
    }
    let header = parse_header(bytes)?;
    let mut reader = Parser::from_ref(bytes);
    reader.advance(header.as_slice().len())?;
    if header.counts().qdcount() > 1 {
        return Err(ParseError::InvalidMessage("UPDATE has at most one zone"));
    }
    let zone = if header.counts().qdcount() == 1 {
        Some(ZoneSection::new(
            read_name(&mut reader)?,
            Rtype::from_int(reader.parse_u16_be()?),
            Class::from_int(reader.parse_u16_be()?),
        ))
    } else {
        None
    };
    let mut tsig = None;
    let mut extended_rcode = None;
    for (section, count) in [
        header.counts().ancount(),
        header.counts().nscount(),
        header.counts().arcount(),
    ]
    .into_iter()
    .enumerate()
    {
        for index in 0..count {
            let start = reader.pos();
            let name = read_name(&mut reader)?;
            let rtype = Rtype::from_int(reader.parse_u16_be()?);
            let class = Class::from_int(reader.parse_u16_be()?);
            let ttl = Ttl::from_secs(reader.parse_u32_be()?);
            let length = usize::from(reader.parse_u16_be()?);
            let mut data = reader.parse_parser(length)?;
            if rtype == Rtype::TSIG {
                if section != 2 || index + 1 != count || tsig.is_some() {
                    return Err(ParseError::InvalidMessage(
                        "TSIG must be unique and last in Additional",
                    ));
                }
                if class != Class::ANY || !ttl.is_zero() {
                    return Err(ParseError::InvalidMessage(
                        "TSIG requires class ANY and TTL zero",
                    ));
                }
                // The general DNS name parser permits compression. TSIG's Algorithm
                // Name is always an uncompressed absolute name.
                Name::parse(&mut data.clone()).map_err(|_| ParseError::InvalidDomainName)?;
                let fields = Tsig::parse(&mut data)
                    .map_err(|_| ParseError::InvalidMessage("Invalid TSIG fields"))?;
                if data.remaining() != 0 {
                    return Err(ParseError::InvalidMessage("Trailing TSIG bytes"));
                }
                let other_len = if fields.error().to_int() == 18 { 6 } else { 0 };
                if fields.other().len() != other_len {
                    return Err(ParseError::InvalidMessage("Invalid TSIG Other Data length"));
                }
                tsig = Some(ResponseTsig {
                    start,
                    key_name: name,
                    data: fields,
                });
            } else if rtype == Rtype::OPT {
                if section != 2 || !name.is_root() || extended_rcode.is_some() {
                    return Err(ParseError::InvalidMessage(
                        "Invalid or duplicate OPT record",
                    ));
                }
                extended_rcode = Some((ttl.as_secs() >> 24) as u16);
                while data.remaining() != 0 {
                    data.parse_u16_be()?; // option code
                    let option_length = usize::from(data.parse_u16_be()?);
                    data.parse_octets(option_length)?;
                }
            }
        }
    }
    if reader.remaining() != 0 {
        return Err(ParseError::InvalidMessage(
            "Trailing bytes after declared fields",
        ));
    }
    let rcode = (extended_rcode.unwrap_or(0) << 4) | u16::from(header.header().rcode().to_int());
    Ok(ParsedResponse {
        response: UpdateResponse {
            header,
            zone,
            rcode,
            authenticated: false,
        },
        tsig,
    })
}

#[cfg(test)]
mod tests;
