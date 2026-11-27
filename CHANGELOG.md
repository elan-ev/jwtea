# Changelog

All notable changes to this project will be documented in this file.


## [Unreleased]

## [0.1.1] - 2026-11-27
- Implement `Serialize` for `Payload`, `NumericDate`, `Header` and `Alg`
- Allow `NumericDate` to be deserialized from non-integer numbers (rounded to the nearest second). Previously, such JWTs were rejected as invalid JSON.
- Fix overflow in `BasicValidator` for `exp`/`nbf` values close to `u64::MAX`
  - Not a security issue: affected JWTs were never incorrectly accepted, only incorrectly rejected (or caused a panic in debug builds).
- Fix panic in `RawJwt::new` for JWTs larger than 4 GiB (now returns `Error::InvalidSyntax`)


## 0.1.0 - 2026-03-12
### Added
- Everything.


[Unreleased]: https://github.com/elan-ev/jwtea/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/elan-ev/jwtea/compare/v0.1.0...v0.1.1
