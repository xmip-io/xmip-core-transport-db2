//! What the far end answers a statement with: rows, done, or refused as
//! Db2 refuses one. What it reports the client did is every SQL far end's
//! (`transport::sql::Event`); the [`Session`](crate::Session) speaks in
//! both.

/// How a statement is answered.
pub type Answer = transport::sql::Answer<Refused>;

/// A statement refused: Db2's SQLCODE, its SQLSTATE and its message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    pub code: i32,
    pub state: String,
    pub message: String,
}
