//! The statement object, `SQLSTT`: a statement's text as a command carries
//! it — a nullable mixed-character string with a four-byte length, in
//! UTF-8, then a null single-byte one (DRDA Version 5, Volume 1,
//! *SQLSTTGRP*). Written by the client, read by the far end.

use codec::writer::ByteWriter;
use transport::error::{Result, TransportError, protocol_error};

use crate::codepoint::SQLSTT;
use crate::ddm::Object;

/// `sql` as the statement object.
///
/// # Errors
/// A statement longer than its four-byte length says.
pub fn statement(sql: &str) -> Result<Object> {
    #[expect(
        clippy::map_err_ignore,
        reason = "a TryFromIntError says only that the number did not fit, as the message does"
    )]
    let length = u32::try_from(sql.len()).map_err(|_| {
        TransportError::permanent(format!(
            "a statement of {} bytes, more than its four-byte length says",
            sql.len()
        ))
    })?;
    // The null indicator and the length before, the null string after.
    let mut data = Vec::with_capacity(sql.len().saturating_add(6));
    data.byte(0).u32_be(length).bytes(sql.as_bytes()).byte(0xFF);
    Ok(Object::new(SQLSTT, data))
}

/// The text a statement object carries.
///
/// # Errors
/// Where it is not a mixed string of its stated length in UTF-8.
pub fn text(object: &Object) -> Result<String> {
    let data = &object.data;
    let length = data
        .split_first()
        .filter(|(null, _)| **null == 0)
        .and_then(|(_, rest)| rest.first_chunk::<4>())
        .map(|four| u32::from_be_bytes(*four))
        .and_then(|length| usize::try_from(length).ok())
        .ok_or_else(|| protocol_error("an SQLSTT without its mixed string"))?;
    let text = 5usize
        .checked_add(length)
        .and_then(|end| data.get(5..end))
        .ok_or_else(|| protocol_error("an SQLSTT shorter than its length"))?;
    std::str::from_utf8(text)
        .map(str::to_owned)
        .map_err(|error| protocol_error(format!("an SQLSTT that is not UTF-8: {error}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    #[test]
    fn a_statement_reads_back_as_written() {
        let written = statement("SELECT 'é'").expect("a statement");
        assert_eq!(&written.data[..5], &[0, 0, 0, 0, 11]);
        assert_eq!(written.data.last(), Some(&0xFF));
        assert_eq!(text(&written).expect("text"), "SELECT 'é'");
        assert_matches!(text(&Object::new(SQLSTT, vec![0xFF])), Err(_), "null");
        assert_matches!(
            text(&Object::new(SQLSTT, vec![0, 0, 0, 0, 9, b'x'])),
            Err(_),
            "shorter than its length"
        );
    }
}
