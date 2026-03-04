use std::borrow::Cow;

use serde::Deserialize;

use crate::{Alg, Error};


/// Subset of JWT header fields.
///
/// The most commonly used fields are `alg`, `typ` and `kid`, which are used by
/// most applications. `typ` is basically always "JWT" and can be ignored by the
/// JWT implementation. All other fields are way less common and rarely used.
/// They can be added via `E`, but are not included by default to save struct
/// size, deserialize speed and compile time.
#[derive(Debug, Deserialize)]
pub struct Header<'a, E = ()> {
    pub typ: Typ,
    pub alg: Alg<'a>,
    pub kid: Option<Cow<'a, str>>,

    #[serde(flatten)]
    pub extra_fields: E,
}

#[derive(Debug, Deserialize)]
pub enum Typ { JWT }

impl<'a, E> Header<'a, E> {
    pub fn from_str<'de>(s: &'de str) -> Result<Self, Error>
    where
        E: Deserialize<'de>,
    {
        serde_json::from_str(s).map_err(Error::InvalidJson)
    }
}
