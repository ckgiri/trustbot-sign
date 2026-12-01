# Changelog

## 1.0.1 (2026-12-02)

- README: logo and screenshot.

## 1.0.0 (2026-12-02)

First release.

- `createSigner()`: sign requests with Web Bot Auth (HTTP Message Signatures, RFC 9421, Ed25519). Signed `fetch`, `sign(request)` and `headers()` for other HTTP clients.
- `keyDirectory()` and `directoryResponse()` for `/.well-known/http-message-signatures-directory`, with the directory response itself signed.
- `generateKeyPair()`, `parseKey()`, `thumbprint()`, and the low-level `signatureBase()` and `signBase()`.
- `trustbot-sign` command: `keygen`, `directory` and `check`.
- Reproduces the RFC 9421 Ed25519 test vector; every signature is checked with trustbot in the tests.
- Zero dependencies.
