#  Vox Encryption Module      v1.8.0
#  Documentation          jts.gg/vox
#  License         r2.jts.gg/license
#
#  this module implements a misuse-resistant AEAD using:
#    - HMAC-SHA512 (PRF)
#    - PBKDF2-HMAC-SHA512 (key stretching)
#    - HKDF-Expand (RFC 5869) (key separation)
#
#  a forward-secret asymmetric mode and an ephemeral KEM for handshakes using:
#    - X25519 (RFC 7748) (classical key agreement)
#    - quasi-cyclic code-based KEM, HQC parameter sets (post-quantum)
#    - SHA-512 hash chains and merkle trees (epoch keys and identities)
#
#  security properties:
#    - AEAD confidentiality and authenticity
#    - nonce misuse resistance (SIV)
#    - key separation
#    - RNG failure resistance
#    - asymmetric: hybrid post-quantum security (holds if either X25519
#      or the code-based KEM holds)
#    - asymmetric: forward secrecy per epoch (see ratchet)
#    - ephemeral KEM: forward secrecy per handshake (keys live in memory only)
#
#  misuse bounds and limits:
#  - repeated encryption of identical plaintext with identical
#    associated data reveals equality only
#  - authenticity is always preserved
#  - recommended maximum data encrypted per key: 2^40 bytes (1TB) - hard limit: 2^46 bytes (64TB)
#  - asymmetric: the recipient must call ratchet() regularly and overwrite
#    the stored secret key; forward secrecy only exists for epochs whose
#    old secret key strings are gone
#  - asymmetric: compromise of the current secret key exposes current and
#    future epochs of that identity; create a new keypair() after compromise
#  - asymmetric: SHA-512 is the only hash function used anywhere
#  - asymmetric: pure python, not constant-time; secrets in memory are not wiped

import os
import time
import struct
import hashlib
import hmac
import base64

SALT_LEN        = 64        # synthetic nonce length (SIV)
TAG_LEN         = 64        # AEAD authentication tag length
KDF_ITERS       = 300_000   # PBKDF2 work factor
KDF_KEY_LEN     = 64        # master key length
SESSION_KEY_LEN = 64        # raw session key length (session_encrypt)

ID_MAGIC        = b"VXID1"  # identity
SK_MAGIC        = b"VXSK1"  # secret key
CARD_MAGIC      = b"VXC1"   # epoch card
CT_MAGIC        = b"VXA1"   # asymmetric ciphertext
KEM_MAGIC       = b"VXK1"   # ephemeral KEM public key / ciphertext

DEFAULT_LEVEL   = 256       # KEM security level (128 / 192 / 256)
DEFAULT_EPOCHS  = 52        # epochs per identity
DEFAULT_PERIOD  = 604_800   # epoch length in seconds (one week)
DEFAULT_GRACE   = 1         # past epochs kept by ratchet for late messages

# internal context cache
# ensures PBKDF2 is executed once per key lifecycle
# never used by asymmetric or session keys (they must not outlive their use)

_CTX_CACHE = {}

# key setup context

class VoxContext:
    # holds stretched and separated keys

    def __init__(self, passkey: bytes):
        master = _kdf(passkey)

        self.enc_key = _hkdf_expand(master, b"vox enc", 64)
        self.mac_key = _hkdf_expand(master, b"vox mac", 64)


class _KeyContext:
    # holds separated keys for a high-entropy key; never cached

    def __init__(self, key: bytes, label: bytes):
        self.enc_key = _hkdf_expand(key, label + b" enc", 64)
        self.mac_key = _hkdf_expand(key, label + b" mac", 64)

# internal helper

def _get_context(passkey: bytes) -> VoxContext:
    ctx = _CTX_CACHE.get(passkey)
    if ctx is None:
        ctx = VoxContext(passkey)
        _CTX_CACHE[passkey] = ctx
    return ctx

# public API

def encrypt(
    plaintext: bytes,
    passkey: str,
    *,
    associated_data: bytes = b"",
    asym: bool = False,
    card: str = None
) -> bytes:
    # encrypts plaintext using AEAD
    # associated_data is authenticated but not encrypted
    # asym: passkey is the recipient identity, card is its current epoch card

    pt = plaintext

    if asym:
        if card is None:
            raise ValueError("asymmetric encryption requires the recipient's epoch card")
        return _asym_encrypt(pt, passkey, card, associated_data)

    ctx = _get_context(passkey.encode())
    return _aead_encrypt(ctx, pt, associated_data)


def decrypt(
    ciphertext: bytes,
    passkey: str,
    *,
    associated_data: bytes = b"",
    asym: bool = False
) -> bytes:
    # verifies authenticity before decryption
    # asym: passkey is the recipient's current secret key

    if asym:
        return _asym_decrypt(ciphertext, passkey, associated_data)

    ctx = _get_context(passkey.encode())
    pt = _aead_decrypt(ctx, ciphertext, associated_data)
    return pt


def session_encrypt(
    plaintext: bytes,
    key: bytes,
    *,
    associated_data: bytes = b""
) -> bytes:
    # encrypts with a raw 64-byte random key (no stretching, no caching)
    # for short-lived keys, e.g. a reply key carried inside an asym message

    if len(key) != SESSION_KEY_LEN:
        raise ValueError("session key must be 64 bytes")
    return _aead_encrypt(_KeyContext(key, b"vox session"), plaintext, associated_data)


def session_decrypt(
    ciphertext: bytes,
    key: bytes,
    *,
    associated_data: bytes = b""
) -> bytes:
    # verifies authenticity before decryption

    if len(key) != SESSION_KEY_LEN:
        raise ValueError("session key must be 64 bytes")
    return _aead_decrypt(_KeyContext(key, b"vox session"), ciphertext, associated_data)

# AEAD core

def _aead_encrypt(
    ctx: VoxContext,
    plaintext: bytes,
    associated_data: bytes
) -> bytes:
    # SIV-style AEAD construction

    salt = hmac.new(
        ctx.mac_key,
        associated_data + plaintext,
        hashlib.sha512
    ).digest()[:SALT_LEN]

    stream = _derive_keystream(ctx.enc_key, salt, len(plaintext))
    ciphertext = bytes(a ^ b for a, b in zip(plaintext, stream))

    tag = hmac.new(
        ctx.mac_key,
        salt + associated_data + ciphertext,
        hashlib.sha512
    ).digest()

    return salt + ciphertext + tag


def _aead_decrypt(
    ctx: VoxContext,
    data: bytes,
    associated_data: bytes
) -> bytes:
    # verifies authentication prior to decryption

    salt = data[:SALT_LEN]
    tag  = data[-TAG_LEN:]
    ct   = data[SALT_LEN:-TAG_LEN]

    expected = hmac.new(
        ctx.mac_key,
        salt + associated_data + ct,
        hashlib.sha512
    ).digest()

    if not hmac.compare_digest(tag, expected):
        raise ValueError("authentication failed")

    stream = _derive_keystream(ctx.enc_key, salt, len(ct))
    return bytes(a ^ b for a, b in zip(ct, stream))

# key derivation

def _kdf(passkey: bytes) -> bytes:
    # PBKDF2-HMAC-SHA512 is used solely for key stretching

    return hashlib.pbkdf2_hmac(
        "sha512",
        passkey,
        b"vox-static-salt-SS7419",
        KDF_ITERS,
        dklen=KDF_KEY_LEN
    )


def _hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    # HKDF-Expand as defined in RFC 5869

    out = b""
    t = b""
    counter = 1

    while len(out) < length:
        t = hmac.new(
            prk,
            t + info + bytes([counter]),
            hashlib.sha512
        ).digest()
        out += t
        counter += 1

    return out[:length]

# keystream generation

def _derive_keystream(
    key: bytes,
    nonce: bytes,
    length: int
) -> bytes:
    # PRF keystream generator

    out = bytearray()
    counter = 0

    while len(out) < length:
        block = hmac.new(
            key,
            nonce + counter.to_bytes(5, "big"),
            hashlib.sha512
        ).digest()
        out.extend(block)
        counter += 1

    return bytes(out[:length])

# asymmetric public API
#
# identity:  "VXID1" | level u16 | start u64 | period u32 | count u16 | merkle root
# secret:    "VXSK1" | level u16 | start u64 | period u32 | count u16 | index u16
#            | chain seed | leaf hashes (public data, kept to build cards)
# card:      "VXC1"  | epoch u16 | hybrid public key | merkle path
# message:   "VXA1"  | level u16 | epoch u16 | hybrid ciphertext | AEAD
#
# chain:     seed[i+1] = H("vox chain" | seed[i])   one-way, past seeds unrecoverable
# epoch i:   key pair  = hybrid_keygen(H("vox epoch" | seed[i]))

_IDH = struct.Struct(">HQIH")


def keypair(
    level: int = DEFAULT_LEVEL,
    epochs: int = DEFAULT_EPOCHS,
    period: int = DEFAULT_PERIOD,
    start: int = None
):
    # returns (identity, secret_key) as base64 strings
    # identity is short: share it once, confirm it with fingerprint()

    if level not in _PARAMS:
        raise ValueError("level must be 128, 192 or 256")
    if not 1 <= epochs <= 0xFFFF or period <= 0:
        raise ValueError("invalid epoch parameters")
    start = int(time.time()) if start is None else int(start)

    seed0 = os.urandom(32)
    seed, leaves = seed0, []
    for e in range(epochs):
        pk, _ = _hybrid_keygen(_epoch_seed(seed), level)
        leaves.append(_leaf(level, e, pk))
        seed = _chain_next(seed)

    identity = _identity_bytes(level, start, period, epochs, leaves)
    return _b64e(identity), _pack_secret(level, start, period, epochs, 0, seed0, leaves)


def identity_of(secret_key: str) -> str:
    # recovers the identity from a secret key

    level, start, period, count, _, _, leaves = _parse_secret(secret_key)
    return _b64e(_identity_bytes(level, start, period, count, leaves))


def fingerprint(identity: str) -> str:
    # short hash of an identity for out-of-band comparison

    h = hashlib.sha512(_b64d(identity)).hexdigest()[:32]
    return "-".join(h[i:i + 4] for i in range(0, 32, 4))


def epoch_card(secret_key: str, epoch: int = None, now: float = None) -> str:
    # the public key senders need for one epoch, with its merkle proof
    # publish the current card, and the next one before the epoch changes

    level, start, period, count, index, seed, leaves = _parse_secret(secret_key)
    if epoch is None:
        epoch = max(index, _epoch_at(start, period, now))
    if not index <= epoch < count:
        raise ValueError("epoch not available in this secret key")

    for _ in range(epoch - index):
        seed = _chain_next(seed)
    pk, _ = _hybrid_keygen(_epoch_seed(seed), level)

    path, pos = [], epoch
    for row in _tree_rows(leaves)[:-1]:
        path.append(row[pos ^ 1])
        pos //= 2
    return _b64e(CARD_MAGIC + struct.pack(">H", epoch) + pk + b"".join(path))


def ratchet(secret_key: str, now: float = None, grace: int = DEFAULT_GRACE) -> str:
    # moves the secret key to the current epoch (minus grace) and returns it
    # overwrite the stored secret key with the result: earlier epochs become
    # permanently undecryptable (forward secrecy)

    level, start, period, count, index, seed, leaves = _parse_secret(secret_key)
    target = min(max(index, _epoch_at(start, period, now) - grace), count)
    for _ in range(target - index):
        seed = _chain_next(seed)
    return _pack_secret(level, start, period, count, target, seed, leaves)


def key_info(key: str, now: float = None) -> dict:
    # epoch status of an identity or a secret key

    if _b64d(key).startswith(ID_MAGIC):
        _, level, start, period, count, _ = _parse_identity(key)
        oldest = 0
    else:
        level, start, period, count, oldest, _, _ = _parse_secret(key)
    current = _epoch_at(start, period, now)
    return {
        "level": level,
        "current_epoch": current,
        "epochs": count,
        "oldest_decryptable_epoch": oldest,
        "expires": start + count * period,
        "expired": current >= count,
    }

# ephemeral KEM
# one-time hybrid key pairs for interactive handshakes. no identity, no card,
# no ratchet: the secret key exists only in memory and is used once, so it
# gives forward secrecy as soon as it is dropped. authentication is up to the
# protocol around it (e.g. an HMAC over the transcript with a pre-shared key).
#
# public key:  "VXK1" | level u16 | hybrid public key
# ciphertext:  "VXK1" | level u16 | hybrid ciphertext
# secret key:  level u16 | seed (32)

def kem_keypair(level: int = DEFAULT_LEVEL):
    # returns (public_key, secret_key) as bytes; use the secret key once

    if level not in _PARAMS:
        raise ValueError("level must be 128, 192 or 256")
    pk, seed = _hybrid_keygen(os.urandom(32), level)
    return (
        KEM_MAGIC + struct.pack(">H", level) + pk,
        struct.pack(">H", level) + seed
    )


def kem_encapsulate(public_key: bytes, *, context: bytes = b""):
    # returns (ciphertext, shared_secret); shared_secret is 64 bytes
    # context binds the secret to the caller's transcript

    level = _kem_level(public_key, _hybrid_pk_len)
    ct, shared = _hybrid_encaps(public_key[6:], level, context)
    return KEM_MAGIC + struct.pack(">H", level) + ct, shared


def kem_decapsulate(ciphertext: bytes, secret_key: bytes, *, context: bytes = b"") -> bytes:
    # returns the 64-byte shared secret; a tampered ciphertext or a different
    # context yields an unrelated secret, so the next AEAD step fails

    level = _kem_level(ciphertext, _hybrid_ct_len)
    if len(secret_key) != 34 or struct.unpack(">H", secret_key[:2])[0] != level:
        raise ValueError("secret key does not match ciphertext")
    return _hybrid_decaps(ciphertext[6:], secret_key[2:], level, context)


def _kem_level(blob: bytes, length_of) -> int:
    if len(blob) < 6 or not blob.startswith(KEM_MAGIC):
        raise ValueError("not a vox KEM value")
    (level,) = struct.unpack(">H", blob[4:6])
    if level not in _PARAMS or len(blob) != 6 + length_of(level):
        raise ValueError("malformed vox KEM value")
    return level

# asymmetric core

def _asym_encrypt(
    plaintext: bytes,
    identity: str,
    card: str,
    associated_data: bytes,
    now: float = None
) -> bytes:
    # hybrid KEM to the card's epoch key, then AEAD under the shared secret

    id_raw, level, start, period, count, root = _parse_identity(identity)
    epoch, pk = _verify_card(card, level, count, root)

    current = _epoch_at(start, period, now)
    if current >= count:
        raise ValueError("recipient identity has expired")
    if epoch < current - 1:
        # an old epoch key may be deleted or stolen: never encrypt to it
        raise ValueError("card is for a past epoch; fetch the current card")

    kem_ct, shared = _hybrid_encaps(pk, level, _asym_context(id_raw, epoch))
    header = CT_MAGIC + struct.pack(">HH", level, epoch) + kem_ct
    ctx = _KeyContext(shared, b"vox asym")
    return header + _aead_encrypt(ctx, plaintext, header + associated_data)


def _asym_decrypt(
    data: bytes,
    secret_key: str,
    associated_data: bytes
) -> bytes:
    # rederives the epoch key from the chain, decapsulates, verifies, decrypts

    level, start, period, count, index, seed, leaves = _parse_secret(secret_key)
    header_len = len(CT_MAGIC) + 4 + _hybrid_ct_len(level)
    if len(data) < header_len + SALT_LEN + TAG_LEN or not data.startswith(CT_MAGIC):
        raise ValueError("not a vox asymmetric ciphertext")

    header, body = data[:header_len], data[header_len:]
    ct_level, epoch = struct.unpack_from(">HH", header, len(CT_MAGIC))
    if ct_level != level:
        raise ValueError("ciphertext level does not match this key")
    if epoch < index:
        raise ValueError(f"epoch {epoch} key was deleted by ratchet (forward secrecy)")
    if epoch >= count:
        raise ValueError("ciphertext epoch outside this key")

    for _ in range(epoch - index):
        seed = _chain_next(seed)
    id_raw = _identity_bytes(level, start, period, count, leaves)
    shared = _hybrid_decaps(
        header[len(CT_MAGIC) + 4:],
        _epoch_seed(seed),
        level,
        _asym_context(id_raw, epoch)
    )
    ctx = _KeyContext(shared, b"vox asym")
    return _aead_decrypt(ctx, body, header + associated_data)

# epoch chain and merkle identity

def _h(*parts: bytes) -> bytes:
    return hashlib.sha512(b"".join(parts)).digest()


def _chain_next(seed: bytes) -> bytes:
    return _h(b"vox chain", seed)[:32]


def _epoch_seed(seed: bytes) -> bytes:
    return _h(b"vox epoch", seed)[:32]


def _epoch_at(start: int, period: int, now: float) -> int:
    now = time.time() if now is None else now
    return (int(now) - start) // period


def _asym_context(id_raw: bytes, epoch: int) -> bytes:
    return _h(b"vox asym ctx", id_raw) + struct.pack(">H", epoch)


def _leaf(level: int, epoch: int, pk: bytes) -> bytes:
    return _h(b"vox leaf", struct.pack(">HH", level, epoch), pk)


def _tree_size(count: int) -> int:
    size = 1
    while size < count:
        size *= 2
    return size


def _tree_rows(leaves: list) -> list:
    # rows of the merkle tree, leaves first, root last

    size = _tree_size(len(leaves))
    row = leaves + [_h(b"vox empty", struct.pack(">H", i)) for i in range(len(leaves), size)]
    rows = [row]
    while len(row) > 1:
        row = [_h(b"vox node", row[i], row[i + 1]) for i in range(0, len(row), 2)]
        rows.append(row)
    return rows


def _identity_bytes(level: int, start: int, period: int, count: int, leaves: list) -> bytes:
    root = _tree_rows(leaves)[-1][0]
    return ID_MAGIC + _IDH.pack(level, start, period, count) + root


def _verify_card(card: str, level: int, count: int, root: bytes):
    # checks the card's merkle path against the identity root

    raw = _b64d(card)
    pk_len = _hybrid_pk_len(level)
    depth = (_tree_size(count) - 1).bit_length()
    if not raw.startswith(CARD_MAGIC) or len(raw) != len(CARD_MAGIC) + 2 + pk_len + 64 * depth:
        raise ValueError("card does not match this identity")

    off = len(CARD_MAGIC)
    (epoch,) = struct.unpack_from(">H", raw, off)
    pk = raw[off + 2:off + 2 + pk_len]
    if epoch >= count:
        raise ValueError("card does not match this identity")

    node, pos = _leaf(level, epoch, pk), epoch
    for i in range(depth):
        sibling = raw[off + 2 + pk_len + 64 * i:off + 2 + pk_len + 64 * (i + 1)]
        node = _h(b"vox node", sibling, node) if pos & 1 else _h(b"vox node", node, sibling)
        pos //= 2
    if not hmac.compare_digest(node, root):
        raise ValueError("card does not match this identity")
    return epoch, pk


def _b64d(s: str) -> bytes:
    return base64.b64decode(s, validate=True)


def _b64e(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _parse_identity(identity: str):
    raw = _b64d(identity)
    if not raw.startswith(ID_MAGIC) or len(raw) != len(ID_MAGIC) + _IDH.size + 64:
        raise ValueError("not a vox identity")
    level, start, period, count = _IDH.unpack_from(raw, len(ID_MAGIC))
    if level not in _PARAMS or count == 0 or period == 0:
        raise ValueError("malformed identity")
    return raw, level, start, period, count, raw[-64:]


def _parse_secret(secret_key: str):
    raw = _b64d(secret_key)
    if not raw.startswith(SK_MAGIC):
        raise ValueError("not a vox secret key")
    off = len(SK_MAGIC)
    level, start, period, count = _IDH.unpack_from(raw, off)
    off += _IDH.size
    (index,) = struct.unpack_from(">H", raw, off)
    seed = raw[off + 2:off + 34]
    leaf_bytes = raw[off + 34:]
    if level not in _PARAMS or len(seed) != 32 or len(leaf_bytes) != 64 * count:
        raise ValueError("malformed secret key")
    leaves = [leaf_bytes[i:i + 64] for i in range(0, len(leaf_bytes), 64)]
    return level, start, period, count, index, seed, leaves


def _pack_secret(level, start, period, count, index, seed, leaves) -> str:
    return _b64e(
        SK_MAGIC + _IDH.pack(level, start, period, count)
        + struct.pack(">H", index) + seed + b"".join(leaves)
    )

# hybrid KEM
# shared secret = H(code-based secret | X25519 secret | X25519 ciphertext |
#                   X25519 public key | context); secure if either part holds

def _hybrid_pk_len(level: int) -> int:
    return 32 + _PARAMS[level].PK_LEN


def _hybrid_ct_len(level: int) -> int:
    return 32 + _PARAMS[level].CT_LEN


def _hybrid_split(seed: bytes):
    return _h(b"vox hybrid x25519", seed)[:32], _h(b"vox hybrid qc", seed)[:32]


def _hybrid_keygen(seed: bytes, level: int):
    # deterministic: same seed, same key pair

    xs, qs = _hybrid_split(seed)
    return _x25519_base(xs) + _qc_keygen(qs, level), seed


def _hybrid_combine(ss_q, ss_x, ct_x, pk_x, context) -> bytes:
    return _h(
        b"vox hybrid", ss_q, ss_x, ct_x, pk_x,
        len(context).to_bytes(4, "big"), context
    )


def _hybrid_encaps(pk: bytes, level: int, context: bytes):
    if len(pk) != _hybrid_pk_len(level):
        raise ValueError("invalid public key")
    pk_x, pk_q = pk[:32], pk[32:]

    eph = os.urandom(32)
    ct_x = _x25519_base(eph)
    ss_x = _x25519(eph, pk_x)
    if ss_x == bytes(32):
        raise ValueError("invalid public key")
    ct_q, ss_q = _qc_encaps(pk_q, level)
    return ct_x + ct_q, _hybrid_combine(ss_q, ss_x, ct_x, pk_x, context)


def _hybrid_decaps(ct: bytes, seed: bytes, level: int, context: bytes) -> bytes:
    # a tampered ciphertext yields an unrelated secret (AEAD then fails)

    xs, qs = _hybrid_split(seed)
    pk_x = _x25519_base(xs)
    ct_x, ct_q = ct[:32], ct[32:]

    ss_x = _x25519(xs, ct_x)
    if ss_x == bytes(32):
        ss_x = _h(b"vox hybrid reject", seed, ct_x)[:32]
    ss_q = _qc_decaps(ct_q, qs, _qc_keygen(qs, level), level)
    return _hybrid_combine(ss_q, ss_x, ct_x, pk_x, context)

# X25519 (RFC 7748)
# p = 2^255 - 19, A = 486662, base point u = 9: each the smallest value
# meeting the curve's published design criteria

_P25519 = 2 ** 255 - 19
_A24    = 121_665           # (A - 2) / 4


def _x25519(scalar: bytes, u: bytes) -> bytes:
    # montgomery ladder

    k = bytearray(scalar)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    k = int.from_bytes(k, "little")

    p = _P25519
    x1 = int.from_bytes(u, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0

    for t in range(254, -1, -1):
        bit = (k >> t) & 1
        swap ^= bit
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = bit

        a = (x2 + z2) % p
        aa = a * a % p
        b = (x2 - z2) % p
        bb = b * b % p
        e = (aa - bb) % p
        c = (x3 + z3) % p
        d = (x3 - z3) % p
        da = d * a % p
        cb = c * b % p
        x3 = (da + cb) ** 2 % p
        z3 = x1 * (da - cb) ** 2 % p
        x2 = aa * bb % p
        z2 = e * (aa + _A24 * e) % p

    if swap:
        x2, z2 = x3, z3
    return (x2 * pow(z2, p - 2, p) % p).to_bytes(32, "little")


def _x25519_base(scalar: bytes) -> bytes:
    return _x25519(scalar, (9).to_bytes(32, "little"))

# code-based KEM
# ring GF(2)[X]/(X^N - 1), N prime with 2 primitive mod N
# public key: h, s = x + h*y    (x, y sparse secrets)
# ciphertext: u = r1 + h*r2, v = C(m) + s*r2 + e
# decryption: v + u*y = C(m) + sparse noise, removed by the code C
# C = reed-solomon over GF(256) concatenated with duplicated reed-muller RM(1,7)
# fujisaki-okamoto transform with implicit rejection (IND-CCA2)
# parameters are HQC's published sets; decryption failure rate < 2^-level

class _Params:
    # one security level

    def __init__(self, level, n, n1, n2, k, w, wr):
        self.level = level
        self.N, self.N1, self.N2, self.K = n, n1, n2, k
        self.W, self.WR, self.WE = w, wr, wr
        self.RS_R = n1 - k
        self.DUP = n2 // 128
        self.NBYTES = (n + 7) // 8
        self.MASK = (1 << n) - 1
        self.PK_LEN = 32 + self.NBYTES
        self.CT_LEN = 2 * self.NBYTES
        self.G = _rs_generator(self.RS_R)
        self.RM = [_rm_codeword(b, self.DUP) for b in range(256)]

# GF(256), primitive polynomial x^8 + x^4 + x^3 + x^2 + 1

_EXP = [0] * 512
_LOG = [0] * 256
_x = 1
for _i in range(255):
    _EXP[_i] = _x
    _LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _EXP[_i] = _EXP[_i - 255]


def _gmul(a: int, b: int) -> int:
    return 0 if a == 0 or b == 0 else _EXP[_LOG[a] + _LOG[b]]


def _ginv(a: int) -> int:
    return _EXP[255 - _LOG[a]]


def _poly_eval(p: list, x: int) -> int:
    y = 0
    for c in reversed(p):
        y = _gmul(y, x) ^ c
    return y


def _rs_generator(r: int) -> list:
    g = [1]
    for i in range(1, r + 1):
        nxt = [0] * (len(g) + 1)
        for j, c in enumerate(g):
            nxt[j] ^= _gmul(c, _EXP[i])
            nxt[j + 1] ^= c
        g = nxt
    return g


def _rm_codeword(byte: int, dup: int) -> int:
    b0, u = byte & 1, byte >> 1
    w = 0
    for j in range(128):
        if b0 ^ (bin(u & j).count("1") & 1):
            w |= 1 << j
    out = 0
    for d in range(dup):
        out |= w << (128 * d)
    return out


_PARAMS = {
    128: _Params(128, 17_669, 46, 384, 16, 66, 75),
    192: _Params(192, 35_851, 56, 640, 24, 100, 114),
    256: _Params(256, 57_637, 90, 640, 32, 131, 149),
}

# deterministic randomness: SHA-512 in counter mode

class _Stream:

    def __init__(self, seed: bytes):
        self._seed, self._ctr, self._buf = hashlib.sha512(seed).digest(), 0, b""

    def read(self, n: int) -> bytes:
        while len(self._buf) < n:
            self._buf += hashlib.sha512(
                b"vox-qc stream" + self._seed + self._ctr.to_bytes(8, "big")
            ).digest()
            self._ctr += 1
        out, self._buf = self._buf[:n], self._buf[n:]
        return out


def _sparse(P: _Params, st: _Stream, weight: int) -> set:
    # uniform set of `weight` distinct positions

    limit = (1 << 32) // P.N * P.N
    pos = set()
    while len(pos) < weight:
        x = int.from_bytes(st.read(4), "big")
        if x < limit:
            pos.add(x % P.N)
    return pos

# ring arithmetic: multiplying by a sparse polynomial is XOR of rotations

def _rot(P: _Params, a: int, k: int) -> int:
    k %= P.N
    return ((a << k) | (a >> (P.N - k))) & P.MASK if k else a


def _to_int(pos: set) -> int:
    out = 0
    for i in pos:
        out |= 1 << i
    return out


def _mul(P: _Params, dense: int, sparse: set) -> int:
    out = 0
    for k in sparse:
        out ^= _rot(P, dense, k)
    return out


def _expand_h(P: _Params, seed: bytes) -> int:
    raw = _Stream(b"vox-qc h" + P.level.to_bytes(2, "big") + seed).read(P.NBYTES)
    return int.from_bytes(raw, "little") & P.MASK


def _ib(P: _Params, a: int) -> bytes:
    return a.to_bytes(P.NBYTES, "little")

# reed-solomon

def _rs_encode(P: _Params, msg: bytes) -> list:
    R = P.RS_R
    r = [0] * R + list(msg)
    for i in range(P.N1 - 1, R - 1, -1):
        coef = r[i]
        if coef:
            for j in range(R + 1):
                r[i - R + j] ^= _gmul(coef, P.G[j])
    return r[:R] + list(msg)


def _rs_decode(P: _Params, c: list):
    # berlekamp-massey, chien search, forney; None if uncorrectable

    R = P.RS_R
    S = [_poly_eval(c, _EXP[j]) for j in range(1, R + 1)]
    if not any(S):
        return bytes(c[R:])

    C, B, L, m, b = [1], [1], 0, 1, 1
    for n in range(R):
        d = S[n]
        for i in range(1, L + 1):
            if i < len(C):
                d ^= _gmul(C[i], S[n - i])
        if d == 0:
            m += 1
            continue
        coef = _gmul(d, _ginv(b))
        T = C[:]
        C = C + [0] * max(0, len(B) + m - len(C))
        for i, bi in enumerate(B):
            C[i + m] ^= _gmul(coef, bi)
        if 2 * L <= n:
            L, B, b, m = n + 1 - L, T, d, 1
        else:
            m += 1
    C = C[:L + 1]
    if L > R // 2:
        return None

    errs = [i for i in range(P.N1) if _poly_eval(C, _EXP[(255 - i) % 255]) == 0]
    if len(errs) != L:
        return None

    omega = [0] * R
    for i, ci in enumerate(C):
        for j in range(R - i):
            omega[i + j] ^= _gmul(ci, S[j])
    dC = [C[i] if i % 2 == 1 else 0 for i in range(1, len(C))]

    out = list(c)
    for i in errs:
        xinv = _EXP[(255 - i) % 255]
        den = _poly_eval(dC, xinv)
        if den == 0:
            return None
        out[i] ^= _gmul(_poly_eval(omega, xinv), _ginv(den))
    if any(_poly_eval(out, _EXP[j]) for j in range(1, R + 1)):
        return None
    return bytes(out[R:])

# reed-muller RM(1,7), duplicated, decoded with a fast hadamard transform

def _rm_decode(P: _Params, chunk: int) -> int:
    F = [P.DUP] * 128
    for d in range(P.DUP):
        part = chunk >> (128 * d)
        for j in range(128):
            if (part >> j) & 1:
                F[j] -= 2

    h = 1
    while h < 128:
        for i in range(0, 128, 2 * h):
            for j in range(i, i + h):
                a, b = F[j], F[j + h]
                F[j], F[j + h] = a + b, a - b
        h *= 2

    best = max(range(128), key=lambda u: abs(F[u]))
    return (best << 1) | (1 if F[best] < 0 else 0)


def _code_encode(P: _Params, msg: bytes) -> int:
    out = 0
    for i, sym in enumerate(_rs_encode(P, msg)):
        out |= P.RM[sym] << (i * P.N2)
    return out


def _code_decode(P: _Params, word: int):
    mask = (1 << P.N2) - 1
    syms = [_rm_decode(P, (word >> (i * P.N2)) & mask) for i in range(P.N1)]
    return _rs_decode(P, syms)

# code-based PKE and KEM

def _pke_encrypt(P: _Params, h: int, s: int, msg: bytes, st: _Stream) -> bytes:
    r1, r2, e = _sparse(P, st, P.WR), _sparse(P, st, P.WR), _sparse(P, st, P.WE)
    u = _to_int(r1) ^ _mul(P, h, r2)
    v = _code_encode(P, msg) ^ _mul(P, s, r2) ^ _to_int(e)
    return _ib(P, u) + _ib(P, v)


def _pke_decrypt(P: _Params, y: set, ct: bytes):
    u = int.from_bytes(ct[:P.NBYTES], "little")
    v = int.from_bytes(ct[P.NBYTES:], "little")
    return _code_decode(P, v ^ _mul(P, u, y))


def _qc_secret(P: _Params, seed: bytes):
    st = _Stream(b"vox-qc keygen" + P.level.to_bytes(2, "big") + seed)
    h_seed = st.read(32)
    x, y = _sparse(P, st, P.W), _sparse(P, st, P.W)
    sigma = st.read(32)
    return h_seed, x, y, sigma


def _qc_keygen(seed: bytes, level: int) -> bytes:
    P = _PARAMS[level]
    h_seed, x, y, _ = _qc_secret(P, seed)
    s = _to_int(x) ^ _mul(P, _expand_h(P, h_seed), y)
    return h_seed + _ib(P, s)


def _qc_theta(msg: bytes, pk: bytes) -> _Stream:
    return _Stream(b"vox-qc theta" + msg + hashlib.sha512(pk).digest())


def _qc_encaps(pk: bytes, level: int):
    P = _PARAMS[level]
    h = _expand_h(P, pk[:32])
    s = int.from_bytes(pk[32:], "little")
    msg = os.urandom(P.K)
    ct = _pke_encrypt(P, h, s, msg, _qc_theta(msg, pk))
    return ct, _h(b"vox-qc K", msg, ct)


def _qc_decaps(ct: bytes, seed: bytes, pk: bytes, level: int) -> bytes:
    # re-encrypts and compares; mismatch returns a pseudorandom secret

    P = _PARAMS[level]
    _, _, y, sigma = _qc_secret(P, seed)
    if len(ct) == P.CT_LEN:
        msg = _pke_decrypt(P, y, ct)
        if msg is not None:
            h = _expand_h(P, pk[:32])
            s = int.from_bytes(pk[32:], "little")
            if hmac.compare_digest(_pke_encrypt(P, h, s, msg, _qc_theta(msg, pk)), ct):
                return _h(b"vox-qc K", msg, ct)
    return _h(b"vox-qc R", sigma, ct)
