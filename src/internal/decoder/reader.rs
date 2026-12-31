use crate::{DnsName, ParseError};
use domain::base::name::{Label, NameBuilder, SplitLabelError};
use domain::dep::octseq::parse::Parser;

/// Keep the existing pointer policy even for a TSIG owner. Pointers must
/// refer to earlier names outside the header and each jump reduces the limit.
pub(super) fn read_name(parser: &mut Parser<'_, [u8]>) -> Result<DnsName, ParseError> {
    let mut ceiling = parser.pos();
    let mut labels = &parser.octets_ref()[parser.pos()..parser.len()];
    let mut jumps = 0;
    let mut name = NameBuilder::new_vec();
    loop {
        match Label::split_from(labels) {
            Ok((label, rest)) => {
                if jumps == 0 {
                    parser.advance(labels.len() - rest.len())?;
                }
                if label.is_empty() {
                    return name.into_name().map_err(|_| ParseError::InvalidDomainName);
                }
                name.append_label(label.as_slice())
                    .map_err(|_| ParseError::InvalidDomainName)?;
                labels = rest;
            }
            Err(SplitLabelError::Pointer(offset)) => {
                let target = usize::from(offset);
                if target < 12 || target >= ceiling || jumps >= 128 {
                    return Err(ParseError::InvalidDomainName);
                }
                if jumps == 0 {
                    parser.advance(2)?;
                }
                labels = &parser.octets_ref()[target..ceiling];
                ceiling = target;
                jumps += 1;
            }
            Err(SplitLabelError::ShortInput) => return Err(ParseError::Incomplete),
            Err(_) => return Err(ParseError::InvalidDomainName),
        }
    }
}
