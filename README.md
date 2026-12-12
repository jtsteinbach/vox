# Vox Encryption Module v1.8.0

## Documentation and License

Vox is a pure-Python encryption module with two modes.

**Symmetric mode** (passkey) implements a misuse-resistant AEAD-style construction using:

* HMAC-SHA512 as the PRF
* PBKDF2-HMAC-SHA512 for passkey stretching
* HKDF-Expand, as defined in RFC 5869, for key separation
* A synthetic IV/SIV-style nonce derived from the plaintext and associated data

**Asymmetric mode** (`asym=True`) is a forward-secret, post-quantum public-key mode using:

* A hybrid KEM: X25519 (RFC 7748) combined with a code-based KEM using HQC's published parameter sets
* SHA-512 hash chains for per-epoch keys that can be permanently deleted
* A SHA-512 Merkle tree so a short identity can vouch for every epoch key

SHA-512 is the only hash function used anywhere in Vox. Vox has no dependencies outside the Python standard library.

Documentation: [jts.gg/vox](http://jts.gg/vox)
License: [r2.jts.gg/license](http://r2.jts.gg/license)

## Security Properties

### Symmetric mode

* AEAD-style confidentiality and authenticity
* SIV-style nonce misuse resistance
* Key separation between encryption and authentication material
* RNG failure resistance in symmetric encryption
* Authentication is verified before plaintext is returned
* Associated data is authenticated but not encrypted

### Asymmetric mode

* Hybrid post-quantum security: the shared secret stays safe as long as either X25519 or the code-based KEM is unbroken
* Security level 256 by default (NIST category 5); 128 and 192 are available, and 192 matches the level of TLS 1.3's X25519MLKEM768
* IND-CCA2 KEM: tampered ciphertexts decrypt to an unrelated key and are rejected
* Forward secrecy per epoch: after `ratchet()`, earlier epochs cannot be decrypted by anyone, including someone who later steals the secret key
* Epoch cards are verified against the recipient's identity, so a substituted public key is rejected
* No designer-chosen secret constants: X25519's constants are the smallest values that meet its design criteria, and each key's random code-based parameters come from its own seed

## Misuse Bounds and Limits

### Symmetric mode

* Confidentiality is preserved under arbitrary nonce reuse.
* Repeated encryption of identical plaintext with identical associated data under the same passkey reveals equality only.
* Authenticity is preserved through HMAC-SHA512 tag verification.
* Recommended maximum data encrypted per key: 2^40 bytes, or about 1 TB.
* Hard maximum data encrypted per key: 2^46 bytes, or about 64 TB.

### Asymmetric mode

* **Forward secrecy is not automatic.** Call `ratchet()` at least once per epoch and save its result over the old secret key. Past epochs stay readable to anyone holding an older copy of the secret key, so keep no old copies (backups, logs, old files).
* Compromise of the current secret key exposes the current epoch and all future epochs of that identity. Create a new `keypair()` after any compromise.
* **The sender is not authenticated.** Anyone with your identity can encrypt to you. Use a shared passkey or signatures if you need to know who sent a message.
* **Do not use asymmetric mode for long-term storage.** Once you ratchet past an epoch, data encrypted to it is gone for good, including for you.
* Each message carries a few KB of key-exchange overhead (see Data Format).

## Important Notes

Vox is a custom cryptographic construction, not AES-GCM, ChaCha20-Poly1305, TLS, or another standardized scheme. Its asymmetric mode follows HQC's published structure and parameters but is not byte-compatible with HQC or TLS.

Vox is pure Python. It is not constant-time and cannot wipe secrets from memory. It has not been independently reviewed.

**Breaking change in v1.8.0:** the v1.7 asymmetric mode has been removed. Its ciphertexts could be decrypted using only the public key. See Migrating from v1.7.3.

## Comparison to Standard Encryption

| Property                | Vox Symmetric                     | Standard AES-Based Encryption |
| ----------------------- | --------------------------------- | ----------------------------- |
| Construction            | HMAC-SHA512 PRF stream + HMAC tag | AES block cipher mode         |
| Default API             | Symmetric passkey encryption      | Usually key-based encryption  |
| Authentication          | Built in                          | Depends on mode               |
| Nonce Misuse Resistance | Yes, SIV-style                    | Depends on mode               |
| RNG Failure Resistance  | Stronger in symmetric mode        | Depends on mode               |
| Performance             | Slower                            | Usually faster                |
| Standardization         | Custom construction               | Standardized modes available  |

| Property                | Vox Asymmetric                         | TLS 1.3 (X25519MLKEM768)         |
| ----------------------- | -------------------------------------- | -------------------------------- |
| Key exchange            | X25519 + code-based KEM (hybrid)       | X25519 + ML-KEM-768 (hybrid)     |
| Post-quantum assumption | Decoding quasi-cyclic codes            | Module lattices                  |
| Default security level  | NIST category 5 (category 3 available) | NIST category 3                  |
| Forward secrecy         | Per epoch, via `ratchet()`             | Per connection                   |
| Works offline (no handshake) | Yes                               | No                               |
| Server authentication   | Identity + Merkle-verified cards       | Certificates                     |
| Key-exchange overhead   | ~14.5 KB per message (level 256)       | ~2.3 KB per handshake            |
| Standardization         | Custom construction                    | RFC 10024                        |

## Usage Guide

Vox requires Python 3.6 or later. The HTTP demo requires Python 3.7 or later.

### Symmetric Encryption

```python
from vox import encrypt, decrypt

passkey = "mysecretpassword"
plaintext = b"Hello, World"

ciphertext = encrypt(plaintext, passkey)
print(ciphertext)

decrypted = decrypt(ciphertext, passkey)
print(decrypted.decode())
```

### Using Associated Data

Associated data is authenticated but not encrypted. Decryption will fail if the associated data does not match. This works in every mode.

```python
from vox import encrypt, decrypt

passkey = "mysecretpassword"
plaintext = b"message body"
aad = b"user-id:12345"

ciphertext = encrypt(
    plaintext,
    passkey,
    associated_data=aad
)

decrypted = decrypt(
    ciphertext,
    passkey,
    associated_data=aad
)

print(decrypted)
```

### Asymmetric Encryption

Asymmetric mode lets anyone encrypt to you without a shared secret. It uses three things:

| Thing           | Size         | Who has it                                 | Changes                   |
| --------------- | ------------ | ------------------------------------------ | ------------------------- |
| **Identity**    | 116 chars    | Shared with everyone once                  | Never (until it expires)  |
| **Epoch card**  | 3.5–10 KB    | Published by you for each epoch            | Every epoch               |
| **Secret key**  | ~4.5 KB      | Only you                                   | Moves forward with each ratchet (size stays the same) |

The identity is like a phone number: share it once, and confirm it with `fingerprint()` over a separate channel (in person, by phone). A card is the public key for one epoch plus a proof that it belongs to your identity. Senders fetch your current card, and Vox verifies it against your identity on every `encrypt()`.

```python
from vox import keypair, fingerprint, epoch_card, ratchet, encrypt, decrypt

# recipient, once
identity, secret_key = keypair()            # level 256, 52 weekly epochs
print(fingerprint(identity))                # share identity + fingerprint

# recipient, each epoch
card = epoch_card(secret_key)               # publish this
secret_key = ratchet(secret_key)            # save over the old secret key

# sender
ciphertext = encrypt(
    b"Hello, asymmetric Vox",
    identity,
    asym=True,
    card=card
)

# recipient
plaintext = decrypt(
    ciphertext,
    secret_key,
    asym=True
)

print(plaintext.decode())
```

The same card can be reused for any number of messages until the epoch changes.

### Forward Secrecy and `ratchet()`

Your secret key holds a separate key for every epoch. `ratchet()` returns a new secret key with past epochs removed, and a one-way hash means they can never be rebuilt. It does not change anything already stored:

```python
secret_key = load("server.key")          # can open epochs 0..10
new_key = ratchet(secret_key)            # can open epochs 9..10 only
# server.key still holds the old key: a thief can still read epochs 0..8

save("server.key", new_key)              # old key overwritten
# epochs 0..8 are now unreadable by anyone, forever
```

By default `ratchet()` keeps one past epoch (`grace=1`) so late messages can still be read.

### Choosing Level and Epochs

```python
identity, secret_key = keypair(
    level=192,           # 128, 192 or 256 (default)
    epochs=720,          # number of epochs in this identity (max 65535)
    period=3600          # epoch length in seconds: here hourly, for 30 days
)
```

Shorter epochs give finer-grained forward secrecy but mean publishing cards more often. When an identity expires (`key_info(identity)["expired"]`), create a new one.

### Session Keys

`session_encrypt` and `session_decrypt` use a raw 64-byte random key, with no stretching and no caching. Use them for short-lived keys, such as a reply key carried inside an asymmetric message.

```python
import os
from vox import session_encrypt, session_decrypt

key = os.urandom(64)
ciphertext = session_encrypt(b"reply", key)
plaintext = session_decrypt(ciphertext, key)
```

### HTTP Traffic with Forward Secrecy

`vox_http_demo.py` is a complete example:

1. The server publishes its identity and serves its current card at `GET /vox/card`.
2. The client pins the identity's fingerprint and verifies each card against it.
3. Each request is sent as `encrypt(reply_key + request, identity, asym=True, card=card)`, with a fresh 64-byte reply key.
4. The server encrypts the response with `session_encrypt(response, reply_key)`.
5. Requests carry a timestamp and a random ID, so replays are rejected.
6. The server ratchets every epoch and overwrites its key file.

After a ratchet, a recorded request cannot be decrypted even with the stolen key file, and its response is protected by a reply key that only ever existed in memory.

```bash
python3 vox_http_demo.py
```

Run it behind ordinary HTTPS as well. Vox hides content, but URLs, message sizes and timing remain visible.

## API Reference

### `encrypt(plaintext, passkey, *, associated_data=b"", asym=False, card=None)`

Encrypts `plaintext` and returns ciphertext bytes.

Arguments:

* `plaintext`: bytes to encrypt
* `passkey`: password/passkey string, or the recipient's identity when `asym=True`
* `associated_data`: optional bytes that are authenticated but not encrypted
* `asym`: enables asymmetric mode when set to `True`
* `card`: the recipient's current epoch card (required when `asym=True`)

Returns:

* `bytes`: encrypted ciphertext

Raises:

* `ValueError` if the card does not match the identity, is for a past epoch, or the identity has expired

### `decrypt(ciphertext, passkey, *, associated_data=b"", asym=False)`

Authenticates and decrypts ciphertext.

Arguments:

* `ciphertext`: bytes returned by `encrypt`
* `passkey`: password/passkey string, or your current secret key when `asym=True`
* `associated_data`: optional bytes that must match the associated data used during encryption
* `asym`: enables asymmetric mode when set to `True`

Returns:

* `bytes`: decrypted plaintext

Raises:

* `ValueError("authentication failed")` if authentication fails
* `ValueError` if the message's epoch was deleted by `ratchet()`

### `session_encrypt(plaintext, key, *, associated_data=b"")` / `session_decrypt(ciphertext, key, *, associated_data=b"")`

Encrypts or decrypts with a raw 64-byte key. Keys are never cached. Raises `ValueError` if the key is not 64 bytes or authentication fails.

### `keypair(level=256, epochs=52, period=604800, start=None)`

Creates a new asymmetric identity.

Returns:

* `(identity, secret_key)` as base64-encoded strings

### `epoch_card(secret_key, epoch=None, now=None)`

Returns the card for the current epoch, or for `epoch` if given. Only epochs not yet deleted by `ratchet()` are available.

### `ratchet(secret_key, now=None, grace=1)`

Returns a new secret key with all epochs before `current - grace` deleted. Save the result over the old secret key.

### `fingerprint(identity)`

Returns a short code (e.g. `7da9-b238-5478-ca93-8462-0485-d338-3674`) for comparing identities over a separate channel.

### `identity_of(secret_key)`

Returns the identity belonging to a secret key.

### `key_info(key, now=None)`

Returns the status of an identity or secret key: `level`, `current_epoch`, `epochs`, `oldest_decryptable_epoch`, `expires` (Unix time), and `expired`.

## Data Format

In symmetric mode and session mode, ciphertext is encoded as:

```text
synthetic_nonce || ciphertext || authentication_tag
```

Where:

* Synthetic nonce length: 64 bytes
* Authentication tag length: 64 bytes
* Ciphertext length: same as plaintext length

Symmetric mode is unchanged from v1.7.3: ciphertexts are byte-for-byte identical.

In asymmetric mode, ciphertext is encoded as:

```text
"VXA1" || level (2) || epoch (2) || X25519 ciphertext (32) || code-based ciphertext || synthetic_nonce || ciphertext || authentication_tag
```

The header is authenticated as associated data.

| Level | NIST category | Card       | Overhead per message |
| ----- | ------------- | ---------- | -------------------- |
| 128   | 1             | 3,552 chars  | 4,586 bytes        |
| 192   | 3             | 6,584 chars  | 9,132 bytes        |
| 256   | 5 (default)   | 10,212 chars | 14,578 bytes       |

Identities are always 116 characters. Secret keys are about 4.5 KB for 52 epochs (64 bytes per epoch plus a small header). The size does not change when you ratchet: the key keeps every epoch's public leaf hash so it can still build cards, and only the secret seed and epoch index move forward.

## Migrating from v1.7.3

* **Symmetric mode:** no changes needed. Existing ciphertexts and passkeys work as before.
* **Asymmetric mode:** v1.7 keys and ciphertexts are not supported. Decrypt any v1.7 asymmetric data with v1.7.3, then create a new identity with `keypair()` and re-encrypt if needed. Treat everything ever encrypted with the old asymmetric mode as exposed, because it could be decrypted from the public key alone.
* `encrypt(..., asym=True)` now requires `card=`, and its `passkey` argument is the recipient's identity rather than a public key.

## Recommended Use

| Use                                            | Mode                          |
| ---------------------------------------------- | ----------------------------- |
| Encrypting files, fields, backups, config      | Symmetric                     |
| Messages between people who share a passkey    | Symmetric                     |
| HTTP / API traffic                             | Asymmetric + session keys     |
| Inboxes, contact forms, messages to a server   | Asymmetric                    |
| Short-lived keys you generate and discard      | Session                       |
| Data you need to read months from now          | Symmetric (not asymmetric)    |
| Proving who sent a message                     | Not supported (needs signatures or a shared passkey) |

```python
ciphertext = encrypt(b"data", "strong passkey")
plaintext = decrypt(ciphertext, "strong passkey")
```
