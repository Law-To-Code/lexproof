# ADR-0004: Passphrase-encrypted private key storage

- Date: 2026-12-26
- Status: accepted
- Scope: `crates/lexproof-cli/src/keys.rs`, `<keyid>.key` private key files

## Context

`lexproof keygen` originally wrote the 32-byte Ed25519 seed as raw base64url with mode 0600. That
is fragile: a copied or backed-up file lets anyone sign as the key, and there is no passphrase
barrier at rest. The CLI wiring already accepts `--passphrase-file` and `--no-passphrase`.

## Decision

### Encrypted key file format

An encrypted private key is a JSON file named `<dir>/<keyid>.key`, written with mode 0600 on
Unix. The public record `<dir>/<keyid>.key.json` is unchanged (a `KeyRecord`). All binary fields
use base64url without padding.

```json
{
  "format": "lexproof-key",
  "version": 1,
  "kdf": {
    "algorithm": "argon2id",
    "version": 19,
    "m_cost_kib": 19456,
    "t_cost": 2,
    "p_cost": 1,
    "salt": "<32 random bytes, base64url>"
  },
  "cipher": {
    "algorithm": "xchacha20poly1305",
    "nonce": "<24 random bytes, base64url>"
  },
  "ciphertext": "<48 bytes: encrypted 32-byte seed || 16-byte tag, base64url>"
}
```

- **Plaintext**: the 32-byte Ed25519 seed (`SigningKey::to_bytes()`), nothing else.
- **KDF**: Argon2id, version `0x13` (19), output 32 bytes. Default/new-key parameters:
  `m_cost_kib = 19456` (19 MiB), `t_cost = 2`, `p_cost = 1` — the argon2 crate defaults and
  OWASP's minimum Argon2id profile. Parameters are stored in the file and used on decrypt after
  bounds checks.
- **Salt**: 32 random bytes from the operating system (`getrandom`), unique per encryption.
- **Cipher**: XChaCha20-Poly1305 with a 24-byte random nonce from the operating system; the
  32-byte seed is encrypted with a 16-byte Poly1305 tag appended.
- **AAD**: the constant ASCII bytes `lexproof-key.v1` (format id + version) are bound into the
  AEAD.
- **Header checks**: `format` must be `lexproof-key`, `version` must be `1`, KDF algorithm
  `argon2id`, KDF version `19`, cipher `xchacha20poly1305`. Unknown JSON fields are rejected.
- **Limits on decrypt** (fail closed before any expensive work): salt 16–64 bytes; nonce exactly
  24 bytes; ciphertext exactly 48 bytes; `m_cost_kib` 8–262144; `t_cost` 1–32; `p_cost` 1–16;
  `m_cost_kib >= 8 * p_cost`; passphrase 1–4096 bytes.
- KDF and derived keys are zeroized after use; the decrypted seed is zeroized after
  constructing the signing key.

Secrets are never written to logs or error messages. A decryption failure reports only
`could not decrypt private key …: wrong passphrase or corrupted file`; it does not distinguish a
wrong passphrase from tampering or expose ciphertext, key material or the passphrase.

### Passphrase sources

For `keygen` (new key), in priority order:

1. `--passphrase-file <PATH>`: first line of the file with trailing CR/LF removed (spaces are
   preserved); the file read is capped at 64 KiB.
2. Environment variable `LEXPROOF_PASSPHRASE` (used as-is).
3. Interactive prompt, twice, with `rpassword` (no echo). If stdin is not a terminal and neither
   of the first two sources exists, the command fails with an error naming both
   `--passphrase-file` and `LEXPROOF_PASSPHRASE`.

An empty passphrase is refused from every source; differing confirmation fails. `--passphrase-file`
and `--no-passphrase` together are an error. The passphrase is resolved and the key encrypted
before any key file is written, so a failed prompt leaves no partial key files.

`--no-passphrase` writes the raw base64url seed (mode 0600) as before and prints a clear warning
to stderr.

For `load_signer` (decrypting an existing encrypted key), in order: `LEXPROOF_PASSPHRASE`, then an
interactive `rpassword` prompt; if neither is available and stdin is not a terminal, it fails with
an error naming `LEXPROOF_PASSPHRASE`.

### Detecting legacy keys

If the trimmed private-key text starts with `{`, it is parsed as an encrypted key file. Otherwise
it is decoded as a legacy raw base64url 32-byte seed and a warning is printed to stderr advising
recreation with a passphrase. In both cases the private key is still checked against the public
key in the `KeyRecord`.

## Consequences

- Unlocking a key costs one Argon2id derivation (19 MiB, 2 passes by default).
- The encrypted file is a self-describing, versioned record; future formats bump `version`.
- Protection at rest only: it does not defend a running process or a compromised machine.
- Old raw key files keep working with a warning; users can migrate by generating a new key (or
  re-encrypting later; no migration command in this slice).
- Tests call helper functions with an explicit passphrase (and use a lower, still-valid Argon2
  cost for most cases) to avoid environment-variable races; the production parameters are
  exercised by the round-trip test.
