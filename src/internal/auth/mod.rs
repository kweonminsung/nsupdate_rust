use crate::internal::{constants::TsigAlg, decoder, encoder::EncodedRequest};
use crate::{AuthError, DnsName, EncodeError, NsUpdateError, UpdateResponse, parse_name};
use hmac::{Hmac, KeyInit, Mac};
use md5::Md5;
use sha1::Sha1;
use sha2::{Sha224, Sha256, Sha384, Sha512};

pub(crate) fn unix_time() -> Result<u64, EncodeError> {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| EncodeError::InvalidMessage("System clock precedes the UNIX epoch".into()))?
        .as_secs();
    if seconds >= 1 << 48 {
        return Err(EncodeError::InvalidMessage(
            "System clock exceeds the TSIG 48-bit range".into(),
        ));
    }
    Ok(seconds)
}

pub(crate) fn canonical_name(name: &str) -> Result<DnsName, EncodeError> {
    let mut name = parse_name(name)?;
    name.make_canonical();
    Ok(name)
}

// TSIG variables exclude MAC Size and Original ID (RFC 8945 4.3.3).
pub(crate) fn variables(
    key_name: &DnsName,
    algorithm_name: &DnsName,
    time: u64,
    fudge: u16,
    error: u16,
    other: &[u8],
) -> Vec<u8> {
    use domain::base::name::ToName;
    let mut data = Vec::new();
    key_name.compose_canonical(&mut data).unwrap();
    data.extend_from_slice(&crate::Class::ANY.to_int().to_be_bytes());
    data.extend_from_slice(&0u32.to_be_bytes());
    algorithm_name.compose_canonical(&mut data).unwrap();
    data.extend_from_slice(&domain::rdata::tsig::Time48::from_u64(time).into_octets());
    data.extend_from_slice(&fudge.to_be_bytes());
    data.extend_from_slice(&error.to_be_bytes());
    // Parsed Other Data is bounded by its u16 length; outgoing data is empty.
    data.extend_from_slice(&(other.len() as u16).to_be_bytes());
    data.extend_from_slice(other);
    data
}

macro_rules! with_mac {
    ($algorithm:expr, $key:expr, $data:expr, $mac:ident, $operation:expr) => {{
        macro_rules! run {
            ($hash:ty) => {{
                let mut $mac =
                    Hmac::<$hash>::new_from_slice($key).expect("HMAC accepts any key size");
                $mac.update($data);
                $operation
            }};
        }
        match $algorithm {
            TsigAlg::MD5 => run!(Md5),
            TsigAlg::SHA1 => run!(Sha1),
            TsigAlg::SHA224 => run!(Sha224),
            TsigAlg::SHA256 => run!(Sha256),
            TsigAlg::SHA384 => run!(Sha384),
            TsigAlg::SHA512 => run!(Sha512),
        }
    }};
}

pub(crate) fn calculate_mac(algorithm: &TsigAlg, key: &[u8], data: &[u8]) -> Vec<u8> {
    with_mac!(
        algorithm,
        key,
        data,
        mac,
        mac.finalize().into_bytes().to_vec()
    )
}

fn verify_mac(
    algorithm: &TsigAlg,
    key: &[u8],
    data: &[u8],
    expected: &[u8],
) -> Result<(), AuthError> {
    // Require full-length response MACs to match the request strength.
    if expected.len() != algorithm.mac_length() {
        return Err(AuthError::InvalidMacLength);
    }
    with_mac!(
        algorithm,
        key,
        data,
        mac,
        mac.verify_slice(expected)
            .map_err(|_| AuthError::InvalidMac)
    )
}

pub(crate) fn verify_response(
    bytes: &[u8],
    request: &EncodedRequest,
    key_name: &DnsName,
    algorithm: &TsigAlg,
    key: &[u8],
    now: u64,
) -> Result<UpdateResponse, NsUpdateError> {
    let parsed = decoder::decode(bytes)?;
    parsed.validate_request(request.id, &request.zone)?;
    let tsig = parsed.tsig.ok_or(AuthError::MissingTsig)?;
    let mut response = parsed.response;
    let fields = tsig.data;
    if fields.original_id() != request.id {
        return Err(AuthError::ResponseMismatch("message ID").into());
    }
    let request_mac = request
        .mac
        .as_deref()
        .ok_or(AuthError::ResponseMismatch("request is unsigned"))?;
    if tsig.key_name != *key_name {
        return Err(AuthError::KeyMismatch.into());
    }
    let algorithm_name = canonical_name(algorithm.to_name())?;
    if fields.algorithm() != &algorithm_name {
        return Err(AuthError::AlgorithmMismatch.into());
    }

    let mut data = (request_mac.len() as u16).to_be_bytes().to_vec();
    data.extend_from_slice(request_mac);
    let offset = data.len();
    data.extend_from_slice(&bytes[..tsig.start]);
    let header = crate::DnsHeader::for_message_slice_mut(&mut data[offset..]);
    header.header_mut().set_id(fields.original_id());
    // The decoder requires TSIG to be the last Additional record.
    header.counts_mut().dec_arcount();
    let error = fields.error().to_int();
    data.extend_from_slice(&variables(
        &tsig.key_name,
        &algorithm_name,
        u64::from(fields.time_signed()),
        fields.fudge(),
        error,
        fields.other(),
    ));
    verify_mac(algorithm, key, &data, fields.mac_slice())?;
    if now.abs_diff(u64::from(fields.time_signed())) > u64::from(fields.fudge()) {
        return Err(AuthError::TimeOutsideWindow.into());
    }
    if error != 0 {
        let server_time = fields.other_time().map(u64::from);
        return Err(AuthError::ServerError {
            code: error,
            server_time,
        }
        .into());
    }
    if response.header.header().tc() {
        return Err(NsUpdateError::TruncatedResponse);
    }
    response.authenticated = true;
    Ok(response)
}

#[cfg(test)]
mod tests;
