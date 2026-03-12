//! This will potentially become its own library to extract shared code between
//! Tobira and octoka.
//!
//! Unfortunately, JWT libraries in the Rust ecosystem aren't that great (or
//! maybe I'm too picky):
//! - `biscuit`: whole JOSE suite (more than we need), based on ring (deprecated),
//!   hasn't been updated in a few years.
//! - `jsonwebtoken`: supports way more than we need, API kinda meh, not
//!   performance-aware (lots of `String`s)
//! - `jwt-simple`: best one, but still: different Rust-based crypto providers,
//!   offers more than we need (no way to disable).
//!
//! And also, there is functionality that all these libraries don't offer, but
//! that I'd like to share between Tobira and octoka: clever JWKS fetching and
//! caching.

mod err;
mod header;
pub mod jwk;
mod key;
mod raw;

use std::{borrow::Cow, fmt, time::SystemTime};

use serde::Deserialize;

pub use self::{
    err::Error,
    header::Header,
    key::VerifyingKey,
    jwk::{Jwks, Jwk},
    raw::RawJwt,
};



/// Supported signature algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algo {
    ES256,
    ES384,
    EdDSA,
}

impl Algo {
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "ES256" => Some(Self::ES256),
            "ES384" => Some(Self::ES384),
            "EdDSA" => Some(Self::EdDSA),
            _ => None,
        }
    }
}


/// Values for the `alg` field of a JWT or JWK.
#[derive(Debug, Deserialize, PartialEq, Eq)]
pub enum Alg<'a> {
    HS256,
    HS384,
    HS512,
    RS256,
    RS384,
    RS512,
    PS256,
    PS384,
    PS512,
    ES256,
    ES384,
    ES512,
    ES256K,
    EdDSA,
    #[serde(untagged)] Other(Cow<'a, str>),
}

impl<'a> Alg<'a> {
    pub fn as_str(&self) -> &str {
        match self {
            Self::HS256 => "HS256",
            Self::HS384 => "HS384",
            Self::HS512 => "HS512",
            Self::RS256 => "RS256",
            Self::RS384 => "RS384",
            Self::RS512 => "RS512",
            Self::PS256 => "PS256",
            Self::PS384 => "PS384",
            Self::PS512 => "PS512",
            Self::ES256 => "ES256",
            Self::ES384 => "ES384",
            Self::ES512 => "ES512",
            Self::ES256K => "ES256K",
            Self::EdDSA => "EdDSA",
            Self::Other(cow) => cow,
        }
    }
}

impl fmt::Display for Alg<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_str().fmt(f)
    }
}

/// Validator for JWT claims.
pub trait Validator<H, P> {
    fn validate(&self, header: &Header<H>, payload: &Payload<P>) -> Result<(), Error>;
}

/// A [`Validator`] that checks `exp` and `nbf` claims.
///
/// The `exp` claim is required, as JWTs without it are valid forever and should
/// be avoided. `exp` and `nbf` are compared with the current time (with a
/// configurable `allowed_clock_skew`, defaulting to 3s).
pub struct BasicValidator {
    /// How much leeway to allow when doing time based comparisons (e.g. with
    /// `exp` or `nbf`). In seconds.
    pub allowed_clock_skew: u32,
}

impl Default for BasicValidator {
    fn default() -> Self {
        Self { allowed_clock_skew: 3 }
    }
}

impl<H, P> Validator<H, P> for BasicValidator {
    fn validate(&self, _header: &Header<H>, payload: &Payload<P>) -> Result<(), Error> {
        let now = NumericDate::now();
        let allowed_clock_skew = u64::from(self.allowed_clock_skew);

        let Some(exp) = payload.exp else {
            return Err(Error::ExpMissing);
        };
        if exp.0 + allowed_clock_skew < now.0 {
            return Err(Error::Expired);
        }
        if payload.nbf.is_some_and(|nbf| nbf.0 > now.0 + allowed_clock_skew) {
            return Err(Error::NotValidYet);
        }

        Ok(())
    }
}


/// ...
#[derive(Debug, Deserialize)]
pub struct Payload<E = ()> {
    pub exp: Option<NumericDate>,
    pub nbf: Option<NumericDate>,
    pub iat: Option<NumericDate>,

    #[serde(flatten)]
    pub extra_fields: E,
}

impl<E> Payload<E> {
    pub fn from_str<'de>(s: &'de str) -> Result<Self, Error>
    where
        E: Deserialize<'de>,
    {
        serde_json::from_str(s).map_err(Error::InvalidJson)
    }
}

/// A JWT `NumericDate` (see RFC 7519), e.g. used for `exp` and `nbf`.
#[derive(Debug, Clone, Copy, Deserialize)]
pub struct NumericDate(pub u64);

impl NumericDate {
    /// Returns the `NumericDate` representing now. Panics if system time is
    /// before the Unix epoch.
    pub fn now() -> Self {
        let secs = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .expect("system time is before unix epoch, interesting")
            .as_secs();
        Self(secs)
    }
}

/// A zero-sized type as a token to represent a valid signature check.
pub struct SignatureValid(());

impl SignatureValid {
    /// Returns a proof token. **Warning**: dangerous!
    ///
    /// Only use this function when you have actually performed a cryptographic
    /// signature check. Usually you don't need this function as
    /// `SignatureValid` is returned by `VerifyingKey::verify`, for example.
    pub fn unchecked_create_proof() -> Self {
        Self(())
    }
}

/// Something to verify a JWT's signature with.
///
/// This is implemented for `VerifyingKey` and `&[VerifyingKey]`. But it can be
/// implemented for custom types to implement custom logic, including `kid`
/// lookup and on-the-fly key fetching/refreshing.
///
/// **Warning**: incorrectly implementing this trait can lead to serious
/// security vulnerabilities! The API design, and in particular `SignatureValid`
/// should protect a bit.
pub trait SignatureVerifier<H> {
    /// Verifies the given signature.
    ///
    /// This function has access to the JWT's header, but it should take care
    /// to not fall for algorithm-downgrading attacks or similar bugs. Remember
    /// that the header cannot be trusted at this point and could be crafted by
    /// an attacker.
    // TODO: reconsider this lint. For now its fine.
    #[allow(async_fn_in_trait)]
    async fn verify(
        &self,
        header: &Header<'_, H>,
        message: &str,
        signature: &[u8],
    ) -> Result<SignatureValid, Error>;
}

impl<H> SignatureVerifier<H> for VerifyingKey {
    async fn verify(
        &self,
        header: &Header<'_, H>,
        message: &str,
        signature: &[u8],
    ) -> Result<SignatureValid, Error> {
        self.verify(header, message, signature)
    }
}

macro_rules! impl_signature_verifier_for_collection {
    ($ty:ty) => {
        impl<H> SignatureVerifier<H> for $ty {
            async fn verify(
                &self,
                header: &Header<'_, H>,
                message: &str,
                signature: &[u8],
            ) -> Result<SignatureValid, Error> {
                verify_with_key_iter(self, header, message, signature)
            }
        }
    };
}

impl_signature_verifier_for_collection!([VerifyingKey]);
impl_signature_verifier_for_collection!(Vec<VerifyingKey>);

fn verify_with_key_iter<'i, H, I: IntoIterator<Item = &'i VerifyingKey>>(
    keys: I,
    header: &Header<'_, H>,
    message: &str,
    signature: &[u8],
) -> Result<SignatureValid, Error> {
    let mut suitable_key_found = false;
    for key in keys {
        suitable_key_found |= key.supports_alg(&header.alg);
        if let Ok(proof) = key.verify(header, message, signature) {
            return Ok(proof);
        }
    }
    Err(if suitable_key_found { Error::InvalidSignature } else { Error::NoSuitableKey })
}


/// Decodes the given JWT, verifies its signature, validates its claims, and
/// finally giving you access to its payload.
///
/// If all checks pass, `callback` is called with the header and payload, and
/// its return value is returned by this function. The `signature_verifier` can
/// be a single [`VerifyingKey`], but see [`SignatureVerifier`] for more
/// information.
///
/// This function is a bit involved and doesn't work as one would intuitively
/// think for different reasons:
/// - There is a callback instead of returning the payload directly, as this can
///   be faster: the deserialized JSON can then borrow from function-local
///   buffers (the decoded base64).
/// - The API is designed in a way to be hard to misuse and introduce security
///   bugs. You only get access to the payload once everything about the JWT
///   is verified.
///
/// Also see [`RawJwt::decode`] if you already have a [`RawJwt`].
pub async fn decode<H, P, R>(
    jwt: &str,
    signature_verifier: &(impl ?Sized + SignatureVerifier<H>),
    validator: &impl Validator<H, P>,
    callback: impl FnOnce(Header<H>, Payload<P>) -> R,
) -> Result<R, Error>
where
    H: for<'de> Deserialize<'de>,
    P: for<'de> Deserialize<'de>,
{
    let raw = RawJwt::new(jwt)?;
    raw.decode(signature_verifier, validator, callback).await
}
