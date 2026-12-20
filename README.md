# rattle-security

Password hashing (PBKDF2-HMAC-SHA-256) and signed expiring tokens (HMAC-SHA-256) for Rattle; the caller supplies randomness and time; not audited

> **Unofficial, experimental, NOT AUDITED.** Not affiliated with Anthropic. Rattle is a research preview;
> nothing here is production ready or security audited.

## Status
| Part | What it is | What is established |
|---|---|---|
| `pbkdf2_hmac_sha256`, `hash_password`, `verify_password`, `needs_rehash` | PBKDF2-HMAC-SHA-256 (RFC 8018) and a self-describing string `pbkdf2-sha256$ITER$SALT$HASH` (URL-safe base64, no padding). Caller supplies the salt (>= 16 bytes) and iterations (>= 10 000); malformed or weak stored strings are errors, never `true`; passwords over 1024 bytes are refused | outputs equal Python's `hashlib.pbkdf2_hmac` (an independent implementation) on 6 inputs including two-block output, NUL bytes and an empty password; negative cases tested |
| `sign_token`, `verify_token` | `base64url(expiry || payload) . base64url(HMAC-SHA-256(purpose-length, purpose, expiry, payload))`; key >= 32 bytes; verification checks the tag in constant structure first, then the expiry against the caller's clock | a token equals the independent HMAC computation in Python; every single-byte change of the body is rejected; another purpose (also one of the same length), another key, a changed tag, an expired token, junk and oversized tokens are rejected. Mutation checks: dropping the expiry check and dropping the purpose from the MAC each failed tests. |
| all | | 40 checks pass (`rattle-package test`; resolves rattle-crypto and rattle-base64 from the public registry). `rattle-package verify` passes: **memory safety only**. |
| **not provided** | randomness (you pass salts and keys), a clock, sessions/cookies, login throttling, MFA, OAuth, argon2/scrypt/bcrypt, key rotation, token revocation, access-control policies (see `rattle_web::policy`) | – |
| **not established** | constant-time execution (inherited from rattle-crypto: not proved or measured), resistance to side channels, any property beyond the listed tests | – |

PBKDF2 at 10 000 iterations is a **floor** this library enforces, not a recommendation: current guidance asks for far more (hundreds of thousands for PBKDF2-HMAC-SHA-256) or a memory-hard function, which this library does not have. A program built without optimization is slow at high iteration counts.
cascabel's `authz/` has proved SHA-256/HMAC/PBKDF2 and sessions; this crate is independent and uses none of its code. Use a reviewed implementation for anything that matters.

## Use
```rust
let stored = rattle_security::hash_password("correct horse", &salt_from_your_rng, 600_000)?;
let ok = rattle_security::verify_password("correct horse", &stored)?;
let token = rattle_security::sign_token(&key, "session", now + 3600, b"user=42")?;
let payload = rattle_security::verify_token(&key, "session", now, &token);
```
## Develop (needs [rattle-package](https://github.com/rattle-tools/rattle-package), Docker and network access to the registry)
```sh
rattle-package test
rattle-package verify
```
Unofficial community project; Apache-2.0; see [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md).
