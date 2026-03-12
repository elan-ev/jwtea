use std::borrow::Cow;

use serde::Deserialize;

use crate::{Alg, Error};


/// A JWT header.
///
/// Only few fields are "built-in". Additional fields that you are interested in
/// must be added via `extra_fields`. The most commonly used fields are `alg`,
/// `typ` and `kid`, which are used by most applications. All other fields are
/// way less common and rarely used. That's why `jwtea` does not include them
/// by default.
///
/// See RFC 7515, section 4.
#[derive(Debug, Deserialize)]
pub struct Header<'a, E = ()> {
    pub typ: Typ,
    pub alg: Alg<'a>,
    pub kid: Option<Cow<'a, str>>,

    #[serde(flatten)]
    pub extra_fields: E,
}

/// Marker type that (de)serialize as/from "JWT" and errors for anything else.
#[derive(Debug, Deserialize)]
pub enum Typ { JWT }

impl<'a, E> Header<'a, E> {
    /// Deserializes from a string containing JSON.
    pub fn from_str(s: &'a str) -> Result<Self, Error>
    where
        E: Deserialize<'a>,
    {
        serde_json::from_str(s).map_err(Error::InvalidJson)
    }
}
