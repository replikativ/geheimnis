# geheimnis

[![Clojars Project](https://img.shields.io/clojars/v/org.replikativ/geheimnis.svg)](https://clojars.org/org.replikativ/geheimnis)
[![cljdoc badge](https://cljdoc.org/badge/org.replikativ/geheimnis)](https://cljdoc.org/d/org.replikativ/geheimnis/CURRENT)

Portable cryptography for Clojure **and** ClojureScript (browser + Node) — one
API, native on each platform.

---

> ## ⚠️ Security status — read this first
>
> **v1 (`geheimnis.aes`, `geheimnis.rsa`, `geheimnis.md5`) is deprecated and NOT
> safe for new use.** It provides unauthenticated AES-CBC (no integrity — a
> tampered ciphertext is undetectable), *textbook* RSA (no padding — malleable,
> unsafe), and an empty MD5. Do not use these for anything security-sensitive.
>
> **v2 (`org.replikativ.geheimnis.*`) is a ground-up modern rewrite in progress**
> — authenticated encryption (AES-256-GCM), Ed25519 signatures, X25519 key
> agreement, ML-KEM-768 key encapsulation, HMAC/HKDF, and a CSPRNG-only
> randomness source. See the runtime requirements below.

---

## Composite signatures

`org.replikativ.geheimnis.composite-sign` implements the RFC 10073
ML-DSA-65 + Ed25519 profile with an empty application context. It uses
independent key seeds and requires both components to verify. Use these keys
only for composite signatures.

`generate-keypair`, `sign`, and `verify` return channels. Keys and signatures
use the RFC's raw format (64-byte private key, 1,984-byte public key, and
3,373-byte signature). The JVM also provides synchronous operations through
Bouncy Castle. ClojureScript requires Web Crypto ML-DSA-65 with signature
context support, available in Node 24.8 and later. In browsers that lack it,
import `ml_dsa65` from `@noble/post-quantum/ml-dsa.js` and pass it to
`set-ml-dsa-implementation!` before using the composite API.

## v2 status

The v2 primitives — synchronous foundation, AES-256-GCM (AEAD), Ed25519
signatures, and X25519 key agreement — are landed and verified on JVM and Node
against NIST/RFC vectors and JVM↔Node interop KATs. The Noise transport is a
pre-release implementation and should receive independent security review
before production use.

| namespace | provides | sync? | status |
|---|---|---|---|
| `…geheimnis.core`  | `random-bytes` (CSPRNG), `ct-equal?` | sync | ✅ |
| `…geheimnis.codec` | base64url / hex / utf8, byte-array utils | sync | ✅ |
| `…geheimnis.hash`  | `hmac-sha256`, `hkdf`; `sha256`/`sha512` (via hasch) | sync | ✅ |
| `…geheimnis.aead`  | AES-256-GCM authenticated encryption | async | ✅ |
| `…geheimnis.sign`  | Ed25519 sign / verify | async | ✅ |
| `…geheimnis.dh`    | X25519 key agreement | async | ✅ |
| `…geheimnis.kem`   | ML-KEM-768 key generation, encapsulation, and decapsulation | async | ✅ |
| `…geheimnis.noise` | Noise XX and hybrid XXhfs handshakes and transport | async | 🧪 |

**Design principle — sync where possible, async only where forced.** Hashing,
HMAC and HKDF are synchronous on both platforms (`goog.crypt` / `java.security`),
so token verification (HS256) needs no async. AEAD and public-key operations
use the async tier (Web Crypto on CLJS, JCA on the JVM), returning
`core.async` channels.

**Randomness is CSPRNG-only** — `SecureRandom` on the JVM,
`crypto.getRandomValues` in the browser/Node; it throws loudly rather than fall
back to `Math.random`.

Raw SHA digests live in [hasch](https://github.com/replikativ/hasch) (the
content-hashing library) and are re-exported here — geheimnis owns the *keyed* /
secret crypto, hasch owns unkeyed content hashing.

## Usage

```clojure
;; deps.edn
org.replikativ/geheimnis {:mvn/version "…"}
```

```clojure
(require '[org.replikativ.geheimnis.core :as g]
         '[org.replikativ.geheimnis.hash :as h]
         '[org.replikativ.geheimnis.codec :as codec])

(g/random-bytes 32)                 ; 32 CSPRNG bytes
(h/hmac-sha256 key msg)             ; HMAC-SHA-256
(h/hkdf ikm salt info 32)           ; derive 32 bytes (RFC 5869)
(codec/bytes->b64url some-bytes)    ; unpadded base64url
```

A byte value is a JVM `byte[]` / CLJS `Uint8Array`; the `codec` helpers convert.

### ML-KEM-768 for protocol integrations

`org.replikativ.geheimnis.kem` provides three operations. Each returns a
`core.async` channel containing the result or an exception.

| Operation | Result |
|---|---|
| `(generate-keypair)` | `:public` is the 1,184-byte FIPS 203 encapsulation key. `:private` is DER PKCS#8. |
| `(encapsulate public-key)` | `:ciphertext` is 1,088 bytes. `:shared-secret` is 32 bytes. |
| `(decapsulate private-key ciphertext)` | The 32-byte shared secret. |

Send the raw public key and ciphertext as byte strings. Keep the private key
and shared secret local. An invalid ciphertext of the right length can
produce an unrelated secret without an error. Use an authenticated protocol
to confirm the exchange and derive its traffic keys.

ML-KEM requires a JDK with JCA ML-KEM support (JDK 24+ or a vendor backport)
or a JavaScript runtime with Web Crypto ML-KEM encapsulation (Node 24.7+ or
a supporting browser in a secure context). Older runtimes return an exception with `:type
:org.replikativ.geheimnis.kem/unsupported` when an ML-KEM operation is attempted.

### Noise XX transport

`org.replikativ.geheimnis.noise` implements the exact named Noise revision 34
suite `Noise_XX_25519_AESGCM_SHA256`. Create one state per connection with a
long-lived X25519 static keypair, then alternate `write-message` and
`read-message` according to XX's three-message handshake:

```text
initiator  -> e
responder  <- e, ee, s, es
initiator  -> s, se
```

Each operation returns a `core.async` channel containing its result or an
`ExceptionInfo`. Always replace a handshake or transport CipherState with the
returned next state; a state is deliberately single-use to prevent accidental
AES-GCM nonce reuse. `transport-ciphers` returns independent `:send` and
`:receive` states once both sides complete the handshake.

XX authenticates possession of the remote static X25519 key, not a user or
application identity by itself. Pin `remote-static-key` or bind it to the
application identity in an encrypted handshake payload before trusting the
peer. The initiator's first handshake payload is not encrypted. The `:prologue`
must be identical at both peers and should bind the carrier/application protocol
where appropriate.

Noise supplies messages, not stream framing. WebSocket message boundaries work
directly; byte-stream carriers must add an unambiguous length frame. Noise
messages are limited to 65,535 bytes.

### Hybrid Noise

Call `initialize-xxhfs` on **both peers** to use
`Noise_XXhfs_25519+MLKEM768_AESGCM_SHA256`. Pass the same roles, static
X25519 keys, and agreed prologue as for classical XX, then use the same
handshake and transport APIs.

```clojure
(require '[org.replikativ.geheimnis.noise :as noise])

(noise/initialize-xxhfs :initiator local-static-keypair {:prologue prologue})
```

The suite follows the [Noise HFS revision 1 draft](https://raw.githubusercontent.com/noiseprotocol/noise_hfs_spec/master/noise_hfs.md).
The initiator sends an ephemeral ML-KEM public key in message 1. The responder
sends an encrypted KEM ciphertext in message 2, and both peers mix the KEM
secret into the handshake before processing the responder's static key. The
first payload is still cleartext. Hybrid forward secrecy protects recorded
sessions against later breaks of the classical exchange. Static-key
authentication still uses X25519, so applications must keep their existing
peer identity checks.

XXhfs has a distinct transcript and wire format. Peers must agree on the
suite before starting the handshake. For a direct cutover, give the hybrid
profile its own carrier identifier or prologue and upgrade both endpoints
together.

## Development

```bash
# JVM
clojure -M:test -m kaocha.runner
# CLJS on Node
npx shadow-cljs compile node-test && node target/node-test.js
# format
clj -M:format   # check   ·   clj -M:ffix   # fix
```

## License

Copyright © 2016-2026 Christian Weilbach, Konrad Kühne

Licensed under the Apache License, Version 2.0 (the "License"); you may not use
this software except in compliance with the License. You may obtain a copy of
the License at http://www.apache.org/licenses/LICENSE-2.0. See `LICENSE` for
details.
