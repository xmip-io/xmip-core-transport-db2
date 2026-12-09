//! What the far end answers a statement with, and what it reports the
//! client did: the two the [`Session`](crate::Session) speaks in.

use transport::Taken;
use transport::sql::Inserted;

use crate::row::Row;

/// What the client did, as [`Session::next_event`](crate::Session::next_event)
/// reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// The client ran a SELECT; here it is.
    Selected(String),
    /// The client inserted one value; here is the Stream.
    Inserted(Taken),
    /// The client ran something else; here it is.
    Executed(String),
}

impl Inserted for Event {
    fn inserted(self) -> Option<Taken> {
        match self {
            Self::Inserted(arrived) => Some(arrived),
            Self::Selected(_) | Self::Executed(_) => None,
        }
    }
}

/// How a statement is answered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    Rows {
        columns: Vec<String>,
        rows: Vec<Row>,
    },
    /// Done, with this many rows touched.
    Complete(u64),
    Error {
        code: i32,
        state: String,
        message: String,
    },
}
