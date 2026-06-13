# Vox Encryption Module v1.7.3

## Documentation and License

Vox is a pure-Python encryption module that implements a misuse-resistant AEAD-style construction using:

* HMAC-SHA512 as the PRF
* PBKDF2-HMAC-SHA512 for passkey stretching
* HKDF-Expand, as defined in RFC 5869, for key separation
* A synthetic IV/SIV-style nonce derived from the plaintext and associated data

It is designed to provide confidentiality, authenticity, key separation, and resistance to nonce/RNG misuse in the default symmetric mode.

Documentation: [jts.gg/vox](http://jts.gg/vox)
License: [r2.jts.gg/license](http://r2.jts.gg/license)

## Security Properties

* AEAD-style confidentiality and authenticity
* SIV-style nonce misuse resistance
* Key separation between encryption and authentication material
* RNG failure resistance in symmetric encryption
* Authentication is verified before plaintext is returned
* Associated data is authenticated but not encrypted

## Misuse Bounds and Limits

* Confidentiality is preserved under arbitrary nonce reuse in the default symmetric mode.
* Repeated encryption of identical plaintext with identical associated data under the same passkey reveals equality only.
* Authenticity is preserved through HMAC-SHA512 tag verification.
* Recommended maximum data encrypted per key: 2^40 bytes, or about 1 TB.
* Hard maximum data encrypted per key: 2^46 bytes, or about 64 TB.

## Important Notes

Vox is a custom cryptographic construction, not AES-GCM, ChaCha20-Poly1305, or another standardized AEAD mode.

The default symmetric API is the recommended mode.

The `asym=True` mode is legacy and non-standard. It does not provide forward secrecy and is excluded from the main security claims. Use it only for compatibility with existing Vox data or workflows that explicitly require it.

## Comparison to Standard AES-Based Encryption

| Property                | Vox Encryption Module             | Standard AES-Based Encryption |
| ----------------------- | --------------------------------- | ----------------------------- |
| Construction            | HMAC-SHA512 PRF stream + HMAC tag | AES block cipher mode         |
| Default API             | Symmetric passkey encryption      | Usually key-based encryption  |
| Authentication          | Built in                          | Depends on mode               |
| Nonce Misuse Resistance | Yes, SIV-style                    | Depends on mode               |
| RNG Failure Resistance  | Stronger in symmetric mode        | Depends on mode               |
| Performance             | Slower                            | Usually faster                |
| Standardization         | Custom construction               | Standardized modes available  |

## Usage Guide

Vox requires Python 3.6 or later.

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

Associated data is authenticated but not encrypted. Decryption will fail if the associated data does not match.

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

### Legacy Asymmetric Mode

Vox also includes a legacy asymmetric mode using `keypair()` and `asym=True`.

This mode is non-standard, does not provide forward secrecy, and is excluded from the main security claims.

```python
from vox import keypair, encrypt, decrypt

public_key, private_key = keypair()

ciphertext = encrypt(
    b"Hello, asymmetric Vox",
    public_key,
    asym=True
)

plaintext = decrypt(
    ciphertext,
    private_key,
    asym=True
)

print(plaintext.decode())
```

## API Reference

### `encrypt(plaintext, passkey, *, associated_data=b"", asym=False)`

Encrypts `plaintext` and returns ciphertext bytes.

Arguments:

* `plaintext`: bytes to encrypt
* `passkey`: password/passkey string, or public key string when `asym=True`
* `associated_data`: optional bytes that are authenticated but not encrypted
* `asym`: enables legacy asymmetric mode when set to `True`

Returns:

* `bytes`: encrypted ciphertext

### `decrypt(ciphertext, passkey, *, associated_data=b"", asym=False)`

Authenticates and decrypts ciphertext.

Arguments:

* `ciphertext`: bytes returned by `encrypt`
* `passkey`: password/passkey string, or private key string when `asym=True`
* `associated_data`: optional bytes that must match the associated data used during encryption
* `asym`: enables legacy asymmetric mode when set to `True`

Returns:

* `bytes`: decrypted plaintext

Raises:

* `ValueError("authentication failed")` if authentication fails

### `keypair()`

Generates a legacy asymmetric keypair.

Returns:

* `(public_key, private_key)` as base64-encoded strings

## Data Format

In default symmetric mode, ciphertext is encoded as:

```text
synthetic_nonce || ciphertext || authentication_tag
```

Where:

* Synthetic nonce length: 64 bytes
* Authentication tag length: 64 bytes
* Ciphertext length: same as plaintext length

In legacy asymmetric mode, ciphertext is prefixed with a 64-byte encapsulated key component.

## Recommended Use

Use the default symmetric API unless you specifically need legacy asymmetric compatibility.

```python
ciphertext = encrypt(b"data", "strong passkey")
plaintext = decrypt(ciphertext, "strong passkey")
```
