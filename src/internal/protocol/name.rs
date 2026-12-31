use crate::{DnsName, EncodeError};

/// Parse an absolute ASCII name, with an optional trailing dot and DNS escapes.
pub fn parse_name(name: &str) -> Result<DnsName, EncodeError> {
    if name.is_empty() || !name.is_ascii() {
        return Err(EncodeError::InvalidDomainName(
            "Use a nonempty ASCII name (Punycode for IDNs)".into(),
        ));
    }
    // domain accepts literal spaces in presentation names. Require escapes.
    let mut chars = name.bytes();
    while let Some(byte) = chars.next() {
        if byte == b'\\' {
            chars.next();
        } else if !byte.is_ascii_graphic() {
            return Err(EncodeError::InvalidDomainName(
                "Whitespace and control bytes must be escaped".into(),
            ));
        }
    }
    name.parse::<DnsName>()
        .map_err(|err| EncodeError::InvalidDomainName(err.to_string()))
}
