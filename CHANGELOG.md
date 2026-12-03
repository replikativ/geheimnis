# Change Log
All notable changes to this project will be documented in this file. This change log follows the conventions of [keepachangelog.com](http://keepachangelog.com/).

## [Unreleased][unreleased]
### Added
- Add portable ML-KEM-768 key encapsulation on JVM and ClojureScript with
  raw FIPS 203 public keys and ciphertexts for protocol integrations.
- Add `Noise_XXhfs_25519+MLKEM768_AESGCM_SHA256` for hybrid forward secrecy.
- Add a JVM/ClojureScript implementation of
  `Noise_XX_25519_AESGCM_SHA256`, including single-use handshake and transport
  states, rekeying, message bounds, and Cacophony reference-vector coverage.

### Changed
- `org.clojure/clojurescript` is no longer a runtime dependency (it is
  excluded from hasch as well), so JVM consumers no longer get the
  ClojureScript compiler and Closure (~25 MB) on their classpath. ClojureScript
  consumers provide the compiler themselves, as shadow-cljs and a declared
  `org.clojure/clojurescript` already do.
- Correct legacy package metadata to declare the repository's Apache-2.0
  license.

## [0.1.1] - 2016-04-05
### Changed
- Documentation on how to make the widgets.

### Removed
- `make-widget-sync` - we're all async, all the time.

### Fixed
- Fixed widget maker to keep working when daylight savings switches over.

## 0.1.0 - 2016-04-05
### Added
- Files from the new template.
- Widget maker public API - `make-widget-sync`.

[unreleased]: https://github.com/replikativ/geheimnis/compare/0.2.37...HEAD
[0.1.1]: https://github.com/replikativ/geheimnis/compare/0.1.0...0.1.1
