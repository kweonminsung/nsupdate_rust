use crate::internal::auth::{calculate_mac, canonical_name, unix_time, variables};
use crate::internal::constants::TsigAlg;
use crate::internal::protocol::{DnsUpdateMessage, check_message_length, checked_count};
use crate::{Class, DnsHeader, DnsName, EncodeError, TsigKey, Ttl};
use domain::base::{Record, iana::TsigRcode};
use domain::rdata::{Tsig, tsig::Time48};

pub(crate) struct EncodedRequest {
    pub bytes: Vec<u8>,
    pub mac: Option<Vec<u8>>,
    pub id: u16,
    pub zone: DnsName,
}

pub(crate) fn encode(
    message: &DnsUpdateMessage,
    key: Option<&TsigKey>,
) -> Result<EncodedRequest, EncodeError> {
    match key {
        Some(key) => encode_at(
            message,
            &key.name,
            &key.algorithm,
            &key.secret,
            unix_time()?,
        ),
        None => Ok(EncodedRequest {
            bytes: message.to_bytes()?,
            mac: None,
            id: message.header.header().id(),
            zone: message.zone.qname().clone(),
        }),
    }
}

pub(crate) fn encode_at(
    message: &DnsUpdateMessage,
    key_name: &DnsName,
    algorithm: &TsigAlg,
    key: &[u8],
    time: u64,
) -> Result<EncodedRequest, EncodeError> {
    if time >= 1 << 48 {
        return Err(EncodeError::InvalidMessage(
            "TSIG time exceeds the 48-bit range".into(),
        ));
    }
    let mut bytes = message.to_bytes()?;
    let mut key_name = key_name.clone();
    key_name.make_canonical();
    let algorithm_name = canonical_name(algorithm.to_name())?;
    let arcount = checked_count(
        "Additional count including TSIG",
        usize::from(message.header.counts().arcount()) + 1,
    )?;
    let fudge: u16 = 300;

    // Only responses include the request MAC prefix (RFC 8945 4.3.1).
    let unsigned_len = bytes.len();
    bytes.extend_from_slice(&variables(&key_name, &algorithm_name, time, fudge, 0, &[]));
    let mac = calculate_mac(algorithm, key, &bytes);
    bytes.truncate(unsigned_len);

    let tsig = Tsig::new(
        algorithm_name,
        Time48::from_u64(time),
        fudge,
        mac.as_slice(),
        message.header.header().id(),
        TsigRcode::NOERROR,
        &[][..],
    )
    .map_err(|err| EncodeError::InvalidRecord(err.to_string()))?;
    DnsHeader::for_message_slice_mut(&mut bytes)
        .counts_mut()
        .set_arcount(arcount);
    Record::new(key_name, Class::ANY, Ttl::ZERO, tsig)
        .compose(&mut bytes)
        .unwrap();
    check_message_length(bytes.len())?;
    Ok(EncodedRequest {
        bytes,
        mac: Some(mac),
        id: message.header.header().id(),
        zone: message.zone.qname().clone(),
    })
}

#[cfg(test)]
mod tests;
