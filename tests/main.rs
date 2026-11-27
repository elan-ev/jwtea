use jwtea::{Header, Jwk, RawJwt, VerifyingKey};


mod data;


fn do_verify(jwt: &str, jwk: &str) {
    let raw = RawJwt::new(jwt).unwrap();
    let signature = raw.decode_signature().unwrap();
    let header_str = raw.decode_header().unwrap();
    let header = <Header>::from_str(&header_str).unwrap();
    let jwk: Jwk = serde_json::from_str(jwk).unwrap();
    let key = VerifyingKey::from_jwk(&jwk).unwrap();
    key.verify(&header, raw.raw_message(), &signature).unwrap();
}

#[test]
fn verify_ed25519() {
    do_verify(data::ed25519::JWT, data::ed25519::KEY_JWK);
}

#[test]
fn verify_es256() {
    do_verify(data::es256::JWT, data::es256::KEY_JWK);
}

#[test]
fn verify_es384() {
    do_verify(data::es384::JWT, data::es384::KEY_JWK);
}

#[test]
fn verify_es512() {
    do_verify(data::es512::JWT, data::es512::KEY_JWK);
}

#[test]
fn verify_rs256() {
    do_verify(data::rsa::JWT_RS256, data::rsa::KEY_JWK);
}

#[test]
fn verify_rs384() {
    do_verify(data::rsa::JWT_RS384, data::rsa::KEY_JWK);
}

#[test]
fn verify_rs512() {
    do_verify(data::rsa::JWT_RS512, data::rsa::KEY_JWK);
}

#[test]
fn verify_ps256() {
    do_verify(data::rsa::JWT_PS256, data::rsa::KEY_JWK);
}

#[test]
fn verify_ps384() {
    do_verify(data::rsa::JWT_PS384, data::rsa::KEY_JWK);
}

#[test]
fn verify_ps512() {
    do_verify(data::rsa::JWT_PS512, data::rsa::KEY_JWK);
}


/// Deserializes `json` as `T`, serializes it again and makes sure the result
/// is the same as the input.
#[track_caller]
fn assert_roundtrip<T>(json: serde_json::Value)
where
    T: serde::Serialize + for<'de> serde::Deserialize<'de>,
{
    let deserialized: T = serde_json::from_value(json.clone()).unwrap();
    assert_eq!(serde_json::to_value(&deserialized).unwrap(), json);
}

type JsonMap = serde_json::Map<String, serde_json::Value>;

#[test]
fn serde_roundtrip_payload() {
    use jwtea::Payload;
    use serde_json::json;

    // Optional fields that are not set must not be serialized at all.
    assert_roundtrip::<Payload>(json!({}));
    assert_roundtrip::<Payload>(json!({ "exp": 1761837241 }));
    assert_roundtrip::<Payload>(json!({ "exp": 1761837241, "nbf": 1761830000, "iat": 1761830000 }));

    // Extra fields are flattened into the same object.
    assert_roundtrip::<Payload<JsonMap>>(json!({ "sub": "peter" }));
    assert_roundtrip::<Payload<JsonMap>>(json!({
        "exp": 1761837241,
        "iat": 1761830000,
        "sub": "peter",
        "aud": ["foo", "bar"],
        "nested": { "a": 1, "b": [true, null] },
    }));
}

#[test]
fn serde_roundtrip_header() {
    use serde_json::json;

    assert_roundtrip::<Header>(json!({ "alg": "ES256" }));
    assert_roundtrip::<Header>(json!({ "alg": "EdDSA", "typ": "JWT", "kid": "my-key" }));

    // Unknown algorithms are kept as is.
    assert_roundtrip::<Header>(json!({ "alg": "FOO123" }));

    // Extra fields are flattened into the same object.
    assert_roundtrip::<Header<JsonMap>>(json!({
        "alg": "RS256",
        "kid": "my-key",
        "jku": "https://example.org/jwks.json",
        "crit": ["exp"],
    }));
}
