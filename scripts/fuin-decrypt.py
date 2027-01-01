#!/usr/bin/env python3
"""
Standalone Open-Source Fuin Vault & Backup Decryptor + Independent RFC/NIST KAT Verifier.

Zero dependency on Node.js or Fuin application source code.
Implements the open vault specification documented in docs/VAULT_FORMAT.md:
  - Container: raw Base64 (fuin.enc / backups/*.bak) or JSON envelope (.fuin)
  - Binary layout: salt (32B) || iv (12B) || authTag (16B) || ciphertext (NB)
  - KDF: Argon2id (RFC 9106) — default argon2id-128m-4t-1p, mobile argon2id-64m-3t-1p
  - AEAD: AES-256-GCM (NIST SP 800-38D), empty AAD, 16B tag

Crypto backends (auto-detected, no pip install needed if OpenSSL 3.2+/4.x is present):
  - Argon2id: argon2-cffi -> OpenSSL libcrypto (ctypes EVP_KDF) -> pure-Python RFC 9106 (small-mem KAT)
  - AES-256-GCM: cryptography (AESGCM) -> OpenSSL libcrypto (ctypes EVP_aes_256_gcm)

Usage:
  python3 scripts/fuin-decrypt.py --self-test
  python3 scripts/fuin-decrypt.py --check-fast-backend
  python3 scripts/fuin-decrypt.py <file.fuin|fuin.enc> [--kdf argon2id-128m-4t-1p|argon2id-64m-3t-1p] [--out vault.json] [--password-stdin]
"""

import argparse
import base64
import ctypes
import ctypes.util
import getpass
import hashlib
import hmac
import json
import os
import struct
import sys

MAX_INPUT_BYTES = 50 * 1024 * 1024

KDF_PROFILES = {
    "argon2id-128m-4t-1p": (131072, 4, 1),
    "argon2id-64m-3t-1p": (65536, 3, 1),
}

# ── OpenSSL libcrypto ctypes bindings (zero-pip fallback) ────────────────────

_OSSL_PARAM_UNSIGNED_INTEGER = 2
_OSSL_PARAM_OCTET_STRING = 5
_EVP_CTRL_GCM_SET_IVLEN = 0x9
_EVP_CTRL_GCM_GET_TAG = 0x10
_EVP_CTRL_GCM_SET_TAG = 0x11


class _OSSLParam(ctypes.Structure):
    _fields_ = [
        ("key", ctypes.c_char_p),
        ("data_type", ctypes.c_uint),
        ("data", ctypes.c_void_p),
        ("data_size", ctypes.c_size_t),
        ("return_size", ctypes.c_size_t),
    ]


def _load_libcrypto():
    candidates = [
        "/opt/homebrew/opt/openssl/lib/libcrypto.dylib",
        "/opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib",
        "/usr/local/opt/openssl@3/lib/libcrypto.3.dylib",
        "/usr/local/opt/openssl/lib/libcrypto.dylib",
        "libcrypto.so.3",
    ]
    found = ctypes.util.find_library("crypto")
    if found:
        candidates.append(found)

    for path in candidates:
        if not path:
            continue
        try:
            lib = ctypes.CDLL(path)
            if hasattr(lib, "EVP_aes_256_gcm") and hasattr(lib, "EVP_CIPHER_CTX_new"):
                return lib, path
        except OSError:
            continue
    return None, None


_LIBCRYPTO, _LIBCRYPTO_PATH = _load_libcrypto()


def _openssl_has_argon2id() -> bool:
    if _LIBCRYPTO is None or not hasattr(_LIBCRYPTO, "EVP_KDF_fetch"):
        return False
    _LIBCRYPTO.EVP_KDF_fetch.restype = ctypes.c_void_p
    _LIBCRYPTO.EVP_KDF_fetch.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
    _LIBCRYPTO.EVP_KDF_free.argtypes = [ctypes.c_void_p]
    kdf = _LIBCRYPTO.EVP_KDF_fetch(None, b"ARGON2ID", None)
    if kdf:
        _LIBCRYPTO.EVP_KDF_free(kdf)
        return True
    return False


def _argon2id_openssl(
    password: bytes,
    salt: bytes,
    memory_kib: int,
    iterations: int,
    parallelism: int,
    hash_len: int = 32,
    secret: bytes = b"",
    ad: bytes = b"",
) -> bytes:
    lib = _LIBCRYPTO
    lib.EVP_KDF_fetch.restype = ctypes.c_void_p
    lib.EVP_KDF_fetch.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
    lib.EVP_KDF_CTX_new.restype = ctypes.c_void_p
    lib.EVP_KDF_CTX_new.argtypes = [ctypes.c_void_p]
    lib.EVP_KDF_CTX_free.argtypes = [ctypes.c_void_p]
    lib.EVP_KDF_free.argtypes = [ctypes.c_void_p]
    lib.EVP_KDF_derive.restype = ctypes.c_int
    lib.EVP_KDF_derive.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.POINTER(_OSSLParam)]

    kdf = lib.EVP_KDF_fetch(None, b"ARGON2ID", None)
    if not kdf:
        raise RuntimeError("OpenSSL libcrypto does not expose ARGON2ID")
    ctx = lib.EVP_KDF_CTX_new(kdf)
    if not ctx:
        lib.EVP_KDF_free(kdf)
        raise RuntimeError("EVP_KDF_CTX_new failed")

    # Keep ctypes buffers alive across EVP_KDF_derive
    pw_buf = ctypes.create_string_buffer(password, len(password))
    salt_buf = ctypes.create_string_buffer(salt, len(salt))
    c_iter = ctypes.c_uint32(iterations)
    c_mem = ctypes.c_uint32(memory_kib)
    c_lanes = ctypes.c_uint32(parallelism)
    # Use 1 worker thread for OpenSSL thread-pool compatibility; output depends only on `lanes`, not thread count.
    c_threads = ctypes.c_uint32(1)
    keepalive = [pw_buf, salt_buf, c_iter, c_mem, c_lanes, c_threads]

    param_list = [
        _OSSLParam(b"pass", _OSSL_PARAM_OCTET_STRING, ctypes.addressof(pw_buf), len(password), 0),
        _OSSLParam(b"salt", _OSSL_PARAM_OCTET_STRING, ctypes.addressof(salt_buf), len(salt), 0),
        _OSSLParam(b"iter", _OSSL_PARAM_UNSIGNED_INTEGER, ctypes.addressof(c_iter), ctypes.sizeof(c_iter), 0),
        _OSSLParam(b"memcost", _OSSL_PARAM_UNSIGNED_INTEGER, ctypes.addressof(c_mem), ctypes.sizeof(c_mem), 0),
        _OSSLParam(b"lanes", _OSSL_PARAM_UNSIGNED_INTEGER, ctypes.addressof(c_lanes), ctypes.sizeof(c_lanes), 0),
        _OSSLParam(b"threads", _OSSL_PARAM_UNSIGNED_INTEGER, ctypes.addressof(c_threads), ctypes.sizeof(c_threads), 0),
    ]
    if secret:
        sec_buf = ctypes.create_string_buffer(secret, len(secret))
        keepalive.append(sec_buf)
        param_list.append(_OSSLParam(b"secret", _OSSL_PARAM_OCTET_STRING, ctypes.addressof(sec_buf), len(secret), 0))
    if ad:
        ad_buf = ctypes.create_string_buffer(ad, len(ad))
        keepalive.append(ad_buf)
        param_list.append(_OSSLParam(b"ad", _OSSL_PARAM_OCTET_STRING, ctypes.addressof(ad_buf), len(ad), 0))
    param_list.append(_OSSLParam(None, 0, None, 0, 0))

    params = (_OSSLParam * len(param_list))(*param_list)
    out = ctypes.create_string_buffer(hash_len)
    try:
        rc = lib.EVP_KDF_derive(ctx, out, hash_len, params)
        if rc != 1:
            raise RuntimeError(f"OpenSSL EVP_KDF_derive(ARGON2ID) failed (rc={rc})")
        return bytes(out.raw[:hash_len])
    finally:
        ctypes.memset(pw_buf, 0, len(password))
        if secret:
            ctypes.memset(keepalive[6], 0, len(secret))
        lib.EVP_KDF_CTX_free(ctx)
        lib.EVP_KDF_free(kdf)


def _aes256gcm_openssl_encrypt(key: bytes, iv: bytes, plaintext: bytes, aad: bytes = b"") -> tuple[bytes, bytes]:
    lib = _LIBCRYPTO
    lib.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p
    lib.EVP_CIPHER_CTX_free.argtypes = [ctypes.c_void_p]
    lib.EVP_aes_256_gcm.restype = ctypes.c_void_p
    lib.EVP_EncryptInit_ex.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
    lib.EVP_CIPHER_CTX_ctrl.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
    lib.EVP_EncryptUpdate.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int), ctypes.c_char_p, ctypes.c_int]
    lib.EVP_EncryptFinal_ex.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int)]

    ctx = lib.EVP_CIPHER_CTX_new()
    if not ctx:
        raise RuntimeError("EVP_CIPHER_CTX_new failed")
    try:
        if lib.EVP_EncryptInit_ex(ctx, lib.EVP_aes_256_gcm(), None, None, None) != 1:
            raise RuntimeError("EVP_EncryptInit_ex failed")
        if lib.EVP_CIPHER_CTX_ctrl(ctx, _EVP_CTRL_GCM_SET_IVLEN, len(iv), None) != 1:
            raise RuntimeError("EVP_CTRL_GCM_SET_IVLEN failed")
        if lib.EVP_EncryptInit_ex(ctx, None, None, key, iv) != 1:
            raise RuntimeError("EVP_EncryptInit_ex key/iv failed")

        out_len = ctypes.c_int(0)
        if aad:
            if lib.EVP_EncryptUpdate(ctx, None, ctypes.byref(out_len), aad, len(aad)) != 1:
                raise RuntimeError("EVP_EncryptUpdate AAD failed")

        ct_buf = ctypes.create_string_buffer(len(plaintext) + 16)
        ct_len = 0
        if plaintext:
            if lib.EVP_EncryptUpdate(ctx, ct_buf, ctypes.byref(out_len), plaintext, len(plaintext)) != 1:
                raise RuntimeError("EVP_EncryptUpdate failed")
            ct_len += out_len.value

        fin_buf = ctypes.create_string_buffer(16)
        if lib.EVP_EncryptFinal_ex(ctx, fin_buf, ctypes.byref(out_len)) != 1:
            raise RuntimeError("EVP_EncryptFinal_ex failed")
        ct = ct_buf.raw[:ct_len] + fin_buf.raw[: out_len.value]

        tag_buf = ctypes.create_string_buffer(16)
        if lib.EVP_CIPHER_CTX_ctrl(ctx, _EVP_CTRL_GCM_GET_TAG, 16, tag_buf) != 1:
            raise RuntimeError("EVP_CTRL_GCM_GET_TAG failed")
        return ct, tag_buf.raw[:16]
    finally:
        lib.EVP_CIPHER_CTX_free(ctx)


def _aes256gcm_openssl_decrypt(key: bytes, iv: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
    lib = _LIBCRYPTO
    lib.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p
    lib.EVP_CIPHER_CTX_free.argtypes = [ctypes.c_void_p]
    lib.EVP_aes_256_gcm.restype = ctypes.c_void_p
    lib.EVP_DecryptInit_ex.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
    lib.EVP_CIPHER_CTX_ctrl.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
    lib.EVP_DecryptUpdate.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int), ctypes.c_char_p, ctypes.c_int]
    lib.EVP_DecryptFinal_ex.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int)]

    ctx = lib.EVP_CIPHER_CTX_new()
    if not ctx:
        raise RuntimeError("EVP_CIPHER_CTX_new failed")
    pt_buf = None
    fin_buf = None
    try:
        if lib.EVP_DecryptInit_ex(ctx, lib.EVP_aes_256_gcm(), None, None, None) != 1:
            raise RuntimeError("EVP_DecryptInit_ex failed")
        if lib.EVP_CIPHER_CTX_ctrl(ctx, _EVP_CTRL_GCM_SET_IVLEN, len(iv), None) != 1:
            raise RuntimeError("EVP_CTRL_GCM_SET_IVLEN failed")
        if lib.EVP_DecryptInit_ex(ctx, None, None, key, iv) != 1:
            raise RuntimeError("EVP_DecryptInit_ex key/iv failed")

        out_len = ctypes.c_int(0)
        if aad:
            if lib.EVP_DecryptUpdate(ctx, None, ctypes.byref(out_len), aad, len(aad)) != 1:
                raise RuntimeError("EVP_DecryptUpdate AAD failed")

        pt_buf = ctypes.create_string_buffer(len(ciphertext) + 16)
        pt_len = 0
        if ciphertext:
            if lib.EVP_DecryptUpdate(ctx, pt_buf, ctypes.byref(out_len), ciphertext, len(ciphertext)) != 1:
                raise RuntimeError("EVP_DecryptUpdate failed")
            pt_len += out_len.value

        tag_buf = ctypes.create_string_buffer(tag, len(tag))
        if lib.EVP_CIPHER_CTX_ctrl(ctx, _EVP_CTRL_GCM_SET_TAG, len(tag), tag_buf) != 1:
            raise RuntimeError("EVP_CTRL_GCM_SET_TAG failed")

        fin_buf = ctypes.create_string_buffer(16)
        rc = lib.EVP_DecryptFinal_ex(ctx, fin_buf, ctypes.byref(out_len))
        if rc != 1:
            raise ValueError("AES-256-GCM authentication failed (wrong password or corrupted data)")
        return pt_buf.raw[:pt_len] + fin_buf.raw[: out_len.value]
    finally:
        if pt_buf is not None:
            ctypes.memset(pt_buf, 0, len(pt_buf))
        if fin_buf is not None:
            ctypes.memset(fin_buf, 0, len(fin_buf))
        lib.EVP_CIPHER_CTX_free(ctx)


# ── Pure-Python RFC 9106 §3 Argon2id (stdlib-only reference for KAT) ─────────

_M64 = 0xFFFFFFFFFFFFFFFF


def _rotr64(x: int, n: int) -> int:
    return ((x >> n) | ((x << (64 - n)) & _M64)) & _M64


def _h_prime(data: bytes, tau: int) -> bytes:
    msg = struct.pack("<I", tau) + data
    if tau <= 64:
        return hashlib.blake2b(msg, digest_size=tau).digest()
    r = (tau + 31) // 32 - 2
    v = hashlib.blake2b(msg, digest_size=64).digest()
    out = bytearray(v[:32])
    for _ in range(r - 1):
        v = hashlib.blake2b(v, digest_size=64).digest()
        out.extend(v[:32])
    rem = tau - 32 * r
    out.extend(hashlib.blake2b(v, digest_size=rem).digest())
    return bytes(out)


def _gb(a: int, b: int, c: int, d: int) -> tuple[int, int, int, int]:
    a = (a + b + 2 * (a & 0xFFFFFFFF) * (b & 0xFFFFFFFF)) & _M64
    d = _rotr64(d ^ a, 32)
    c = (c + d + 2 * (c & 0xFFFFFFFF) * (d & 0xFFFFFFFF)) & _M64
    b = _rotr64(b ^ c, 24)
    a = (a + b + 2 * (a & 0xFFFFFFFF) * (b & 0xFFFFFFFF)) & _M64
    d = _rotr64(d ^ a, 16)
    c = (c + d + 2 * (c & 0xFFFFFFFF) * (d & 0xFFFFFFFF)) & _M64
    b = _rotr64(b ^ c, 63)
    return a, b, c, d


def _perm_16(v: list[int], idx: list[int]) -> None:
    i0, i1, i2, i3, i4, i5, i6, i7, i8, i9, i10, i11, i12, i13, i14, i15 = idx
    v[i0], v[i4], v[i8], v[i12] = _gb(v[i0], v[i4], v[i8], v[i12])
    v[i1], v[i5], v[i9], v[i13] = _gb(v[i1], v[i5], v[i9], v[i13])
    v[i2], v[i6], v[i10], v[i14] = _gb(v[i2], v[i6], v[i10], v[i14])
    v[i3], v[i7], v[i11], v[i15] = _gb(v[i3], v[i7], v[i11], v[i15])
    v[i0], v[i5], v[i10], v[i15] = _gb(v[i0], v[i5], v[i10], v[i15])
    v[i1], v[i6], v[i11], v[i12] = _gb(v[i1], v[i6], v[i11], v[i12])
    v[i2], v[i7], v[i8], v[i13] = _gb(v[i2], v[i7], v[i8], v[i13])
    v[i3], v[i4], v[i9], v[i14] = _gb(v[i3], v[i4], v[i9], v[i14])


def _compress_g(x: list[int], y: list[int]) -> list[int]:
    r = [x[i] ^ y[i] for i in range(128)]
    z = r[:]
    for row in range(8):
        base = 16 * row
        _perm_16(z, list(range(base, base + 16)))
    for col in range(8):
        c = 2 * col
        _perm_16(
            z,
            [
                c, c + 1, c + 16, c + 17,
                c + 32, c + 33, c + 48, c + 49,
                c + 64, c + 65, c + 80, c + 81,
                c + 96, c + 97, c + 112, c + 113,
            ],
        )
    return [z[i] ^ r[i] for i in range(128)]


def _argon2id_pure_python(
    password: bytes,
    salt: bytes,
    memory_kib: int,
    iterations: int,
    parallelism: int,
    hash_len: int = 32,
    secret: bytes = b"",
    ad: bytes = b"",
) -> bytes:
    """RFC 9106 §3 Argon2id (version 0x13, type=2) in pure Python stdlib."""
    p = parallelism
    m = memory_kib
    t = iterations
    tau = hash_len
    y = 2  # Argon2id
    version = 0x13

    h0_in = (
        struct.pack("<IIIIII", p, tau, m, t, version, y)
        + struct.pack("<I", len(password)) + password
        + struct.pack("<I", len(salt)) + salt
        + struct.pack("<I", len(secret)) + secret
        + struct.pack("<I", len(ad)) + ad
    )
    h0 = hashlib.blake2b(h0_in, digest_size=64).digest()

    q = (m // (4 * p)) * 4
    seg_len = q // 4
    m_prime = q * p
    zero_block = [0] * 128

    def bytes_to_block(b: bytes) -> list[int]:
        return list(struct.unpack("<128Q", b))

    def block_to_bytes(blk: list[int]) -> bytes:
        return struct.pack("<128Q", *blk)

    blocks = [[None] * q for _ in range(p)]
    for i in range(p):
        blocks[i][0] = bytes_to_block(_h_prime(h0 + struct.pack("<II", 0, i), 1024))
        blocks[i][1] = bytes_to_block(_h_prime(h0 + struct.pack("<II", 1, i), 1024))

    for r in range(t):
        for sl in range(4):
            for lane in range(p):
                data_indep = (r == 0 and sl < 2)
                addr_blk = None
                addr_counter = 0
                start_idx = 2 if (r == 0 and sl == 0) else 0
                for idx in range(start_idx, seg_len):
                    j = sl * seg_len + idx
                    prev_j = (j - 1) % q
                    prev_blk = blocks[lane][prev_j]

                    if data_indep:
                        if idx % 128 == 0:
                            addr_counter += 1
                            z_in = [r, lane, sl, m_prime, t, y, addr_counter] + [0] * 121
                            addr_blk = _compress_g(zero_block, _compress_g(zero_block, z_in))
                        w = addr_blk[idx % 128]
                        j1 = w & 0xFFFFFFFF
                        j2 = (w >> 32) & 0xFFFFFFFF
                    else:
                        j1 = prev_blk[0] & 0xFFFFFFFF
                        j2 = (prev_blk[0] >> 32) & 0xFFFFFFFF

                    ref_lane = lane if (r == 0 and sl == 0) else (j2 % p)
                    if r == 0:
                        if sl == 0:
                            w_size = idx - 1
                        elif ref_lane == lane:
                            w_size = sl * seg_len + idx - 1
                        else:
                            w_size = sl * seg_len - (1 if idx == 0 else 0)
                        start_pos = 0
                    else:
                        if ref_lane == lane:
                            w_size = q - seg_len + idx - 1
                        else:
                            w_size = q - seg_len - (1 if idx == 0 else 0)
                        start_pos = ((sl + 1) * seg_len) % q

                    x = (j1 * j1) >> 32
                    y_val = (w_size * x) >> 32
                    rel_pos = w_size - 1 - y_val
                    ref_j = (start_pos + rel_pos) % q

                    new_blk = _compress_g(prev_blk, blocks[ref_lane][ref_j])
                    if r == 0:
                        blocks[lane][j] = new_blk
                    else:
                        old_blk = blocks[lane][j]
                        blocks[lane][j] = [old_blk[k] ^ new_blk[k] for k in range(128)]

    c_blk = blocks[0][q - 1][:]
    for i in range(1, p):
        last = blocks[i][q - 1]
        c_blk = [c_blk[k] ^ last[k] for k in range(128)]
    return _h_prime(block_to_bytes(c_blk), tau)


# ── Backend Selection ────────────────────────────────────────────────────────

def detect_backends() -> dict:
    argon2_backend = None
    try:
        import argon2.low_level  # noqa: F401
        argon2_backend = "argon2-cffi"
    except ImportError:
        if _openssl_has_argon2id():
            argon2_backend = f"openssl-libcrypto ({_LIBCRYPTO_PATH})"

    aesgcm_backend = None
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: F401
        aesgcm_backend = "cryptography"
    except ImportError:
        if _LIBCRYPTO is not None:
            aesgcm_backend = f"openssl-libcrypto ({_LIBCRYPTO_PATH})"

    return {"argon2id": argon2_backend, "aes256gcm": aesgcm_backend}


def derive_argon2id(password: bytes, salt: bytes, memory_kib: int, iterations: int, parallelism: int, hash_len: int = 32) -> bytes:
    try:
        from argon2.low_level import hash_secret_raw, Type
        return hash_secret_raw(
            secret=password,
            salt=salt,
            time_cost=iterations,
            memory_cost=memory_kib,
            parallelism=parallelism,
            hash_len=hash_len,
            type=Type.ID,
        )
    except ImportError:
        pass

    if _openssl_has_argon2id():
        return _argon2id_openssl(password, salt, memory_kib, iterations, parallelism, hash_len)

    if memory_kib <= 1024:
        return _argon2id_pure_python(password, salt, memory_kib, iterations, parallelism, hash_len)

    raise RuntimeError(
        "No fast Argon2id backend found (needed for 64–128 MiB vaults). "
        "Install `pip install argon2-cffi cryptography` or OpenSSL 3.2+."
    )


def aes256gcm_decrypt(key: bytes, iv: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
    try:
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError:
        pass
    else:
        try:
            return AESGCM(key).decrypt(iv, ciphertext + tag, aad if aad else None)
        except InvalidTag as exc:
            raise ValueError("AES-256-GCM authentication failed (wrong password or corrupted data)") from exc

    if _LIBCRYPTO is not None:
        return _aes256gcm_openssl_decrypt(key, iv, ciphertext, tag, aad)

    raise RuntimeError(
        "No AES-256-GCM backend found. Install `pip install cryptography` or OpenSSL."
    )


def aes256gcm_encrypt(key: bytes, iv: bytes, plaintext: bytes, aad: bytes = b"") -> tuple[bytes, bytes]:
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        out = AESGCM(key).encrypt(iv, plaintext, aad if aad else None)
        return out[:-16], out[-16:]
    except ImportError:
        pass

    if _LIBCRYPTO is not None:
        return _aes256gcm_openssl_encrypt(key, iv, plaintext, aad)

    raise RuntimeError(
        "No AES-256-GCM backend found. Install `pip install cryptography` or OpenSSL."
    )


# ── Pure-Python RFC 6238 TOTP ────────────────────────────────────────────────

def generate_totp(secret_b32: str, timestamp_sec: int, digits: int = 8, period: int = 30, algorithm: str = "SHA-1") -> str:
    clean = "".join(secret_b32.upper().split())
    pad = (-len(clean)) % 8
    key = base64.b32decode(clean + ("=" * pad), casefold=True)
    digest_name = {"SHA-1": "sha1", "SHA-256": "sha256", "SHA-512": "sha512"}[algorithm.upper()]
    counter = timestamp_sec // period
    mac = hmac.new(key, struct.pack(">Q", counter), getattr(hashlib, digest_name)).digest()
    offset = mac[-1] & 0x0F
    code_int = struct.unpack(">I", mac[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code_int % (10 ** digits)).zfill(digits)


# ── KeePass KeyFile v2.0 (.keyx) Support ────────────────────────────────────

MAX_KEYFILE_BYTES = 65536
KEYFILE_SECRET_PREFIX = "fuin-kf1:"
KEYFILE_HMAC_DOMAIN = b"fuin-keyfile-v1:"


def parse_keyfile_bytes(raw: bytes) -> bytes:
    """Parse KeePass XML v2.0 (.keyx), v1.0 (.key), raw 32B, 64-hex, or legacy hashed keyfile."""
    import re
    if not raw:
        raise ValueError("Keyfile is empty")
    if len(raw) > MAX_KEYFILE_BYTES:
        raise ValueError(f"Keyfile exceeds {MAX_KEYFILE_BYTES} byte limit")
    if len(raw) == 32:
        return bytes(raw)

    text = raw.decode("utf-8", errors="replace").lstrip("\ufeff").strip()
    if text.startswith("<") and re.search(r"<!\s*(DOCTYPE|ENTITY)\b", text, re.IGNORECASE):
        raise ValueError("Unsafe XML declaration rejected in keyfile (XXE protection)")
    if text.startswith("<") and re.search(r"<KeyFile\b", text, re.IGNORECASE):
        v_match = re.search(r"<Version(?:\s[^>]*)?>([\s\S]*?)</Version>", text, re.IGNORECASE)
        version = v_match.group(1).strip() if v_match else ""
        d_match = re.search(r"<Data(\s[^>]*)?>([\s\S]*?)</Data>", text, re.IGNORECASE)
        if not d_match:
            raise ValueError("Malformed XML keyfile: missing <Data>")
        attrs = d_match.group(1) or ""
        body = re.sub(r"\s+", "", d_match.group(2))
        if version.startswith("2"):
            h_match = re.search(r'\bHash\s*=\s*["\']([0-9a-fA-F]{8})["\']', attrs, re.IGNORECASE)
            if not h_match or not re.fullmatch(r"[0-9a-fA-F]{64}", body):
                raise ValueError("Malformed .keyx (v2.0) keyfile")
            key_bytes = bytes.fromhex(body)
            actual = hashlib.sha256(key_bytes).digest()[:4].hex().upper()
            if not hmac.compare_digest(actual, h_match.group(1).upper()):
                raise ValueError("Corrupted .keyx file: SHA-256 Hash mismatch")
            return key_bytes
        if version.startswith("1") or (not version and body):
            if len(body) % 4 != 0 or not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", body):
                raise ValueError("Invalid base64 <Data> in keyfile")
            key_bytes = base64.b64decode(body)
            if len(key_bytes) != 32:
                raise ValueError("XML v1.0 keyfile must decode to 32 bytes")
            return key_bytes
        raise ValueError(f"Unsupported XML keyfile version: {version or 'unknown'}")
    if re.fullmatch(r"[0-9a-fA-F]{64}", text):
        return bytes.fromhex(text)
    return hashlib.sha256(raw).digest()


def combine_master_and_keyfile(password: str, key_bytes: bytes) -> str:
    if len(key_bytes) != 32:
        raise ValueError("Keyfile bytes must be exactly 32 bytes")
    mac = hmac.new(key_bytes, KEYFILE_HMAC_DOMAIN + password.encode("utf-8"), hashlib.sha256).hexdigest()
    return KEYFILE_SECRET_PREFIX + mac


# ── Fuin Container Parser & Decryptor ────────────────────────────────────────

def extract_ciphertext_and_kdf(raw_text: str) -> tuple[str, str | None]:
    trimmed = raw_text.strip()
    if not trimmed:
        raise ValueError("Empty input payload")

    kdf = None
    if trimmed.startswith("{") or trimmed.startswith('"'):
        parsed = json.loads(trimmed)
        if isinstance(parsed, str):
            ciphertext = parsed
        elif isinstance(parsed, dict) and isinstance(parsed.get("ciphertext"), str):
            ciphertext = parsed["ciphertext"]
            if isinstance(parsed.get("kdf"), str):
                kdf = parsed["kdf"]
        elif isinstance(parsed, dict) and isinstance(parsed.get("data"), str) and not parsed.get("iv"):
            ciphertext = parsed["data"]
            if isinstance(parsed.get("kdf"), str):
                kdf = parsed["kdf"]
        else:
            raise ValueError("Unrecognized .fuin JSON envelope structure")
    else:
        ciphertext = trimmed

    ciphertext = ciphertext.strip()
    if len(ciphertext) < 80:
        raise ValueError("Encrypted payload is too short")
    return ciphertext, kdf


V2_FORMAT_ID = "fuin-vault-v2"
V2_MIN_M, V2_MAX_M = 65536, 1048576
V2_MIN_T, V2_MAX_T = 3, 20
V2_MIN_P, V2_MAX_P = 1, 8


def is_vault_v2_object(obj) -> bool:
    return isinstance(obj, dict) and obj.get("format") == V2_FORMAT_ID and obj.get("version") == 2


def build_v2_aad(kdf: dict, keyfile: bool) -> bytes:
    salt_b64 = base64.b64encode(base64.b64decode(kdf["salt"], validate=True)).decode("ascii")
    return f"FUIN-VAULT-V2|argon2id|m={kdf['m']}|t={kdf['t']}|p={kdf['p']}|kf={1 if keyfile else 0}|salt={salt_b64}".encode("utf-8")


def _decode_strict_b64(val, expected_len: int | None, label: str) -> bytes:
    if not isinstance(val, str) or not val:
        raise ValueError(f"Invalid base64 for {label}")
    raw = base64.b64decode(val, validate=True)
    if expected_len is not None and len(raw) != expected_len:
        raise ValueError(f"Invalid byte length for {label}: {len(raw)} (expected {expected_len})")
    if base64.b64encode(raw).decode("ascii") != val:
        raise ValueError(f"Non-canonical base64 for {label}")
    return raw


def decrypt_vault_v2_object(env: dict, effective_password: str, has_keyfile: bool) -> dict:
    kdf = env.get("kdf")
    if not isinstance(kdf, dict) or kdf.get("alg") != "argon2id":
        raise ValueError("Unsupported Vault v2 KDF algorithm")
    m, t, p = kdf.get("m"), kdf.get("t"), kdf.get("p")
    if isinstance(m, bool) or not isinstance(m, int) or not (V2_MIN_M <= m <= V2_MAX_M):
        raise ValueError(f"Invalid Vault v2 Argon2id memoryCost: {m}")
    if isinstance(t, bool) or not isinstance(t, int) or not (V2_MIN_T <= t <= V2_MAX_T):
        raise ValueError(f"Invalid Vault v2 Argon2id timeCost: {t}")
    if isinstance(p, bool) or not isinstance(p, int) or not (V2_MIN_P <= p <= V2_MAX_P):
        raise ValueError(f"Invalid Vault v2 Argon2id parallelism: {p}")
    salt = _decode_strict_b64(kdf.get("salt"), 32, "kdf.salt")
    keyfile_flag = env.get("keyfile")
    if not isinstance(keyfile_flag, bool):
        raise ValueError("Invalid Vault v2 keyfile flag")
    if keyfile_flag and not has_keyfile:
        raise ValueError("This Vault v2 file requires --keyfile (.keyx)")

    aad = build_v2_aad(kdf, keyfile_flag)
    wrap = env.get("wrap")
    payload = env.get("payload")
    if not isinstance(wrap, dict) or not isinstance(payload, dict):
        raise ValueError("Missing wrap or payload block in Vault v2 envelope")
    wrap_iv = _decode_strict_b64(wrap.get("iv"), 12, "wrap.iv")
    wrap_tag = _decode_strict_b64(wrap.get("tag"), 16, "wrap.tag")
    wrap_ct = _decode_strict_b64(wrap.get("ct"), 32, "wrap.ct")
    pl_iv = _decode_strict_b64(payload.get("iv"), 12, "payload.iv")
    pl_tag = _decode_strict_b64(payload.get("tag"), 16, "payload.tag")
    pl_ct = _decode_strict_b64(payload.get("ct"), None, "payload.ct")
    if len(pl_ct) == 0:
        raise ValueError("Empty Vault v2 payload ciphertext")

    pw_buf = bytearray(effective_password.encode("utf-8"))
    kek_buf = bytearray()
    dek_buf = bytearray()
    pt_buf = bytearray()
    try:
        kek_buf = bytearray(derive_argon2id(bytes(pw_buf), salt, m, t, p, 32))
        dek_buf = bytearray(aes256gcm_decrypt(bytes(kek_buf), wrap_iv, wrap_ct, wrap_tag, aad))
        pt_buf = bytearray(aes256gcm_decrypt(bytes(dek_buf), pl_iv, pl_ct, pl_tag, aad))
        return json.loads(pt_buf.decode("utf-8"))
    finally:
        for b in (pw_buf, kek_buf, dek_buf, pt_buf):
            for i in range(len(b)):
                b[i] = 0


def decrypt_fuin_payload(
    raw_text: str,
    password: str,
    kdf_override: str | None = None,
    keyfile_bytes: bytes | None = None,
) -> dict:
    if len(raw_text) > MAX_INPUT_BYTES:
        raise ValueError("Input payload exceeds maximum allowed size (50 MiB)")
    if not password or len(password) > 1024:
        raise ValueError("Invalid password")
    effective_password = password
    if keyfile_bytes is not None:
        key_32 = parse_keyfile_bytes(keyfile_bytes)
        effective_password = combine_master_and_keyfile(password, key_32)

    trimmed = raw_text.strip()
    if trimmed.startswith("{"):
        try:
            parsed_top = json.loads(trimmed)
        except json.JSONDecodeError:
            parsed_top = None
        if is_vault_v2_object(parsed_top):
            return decrypt_vault_v2_object(parsed_top, effective_password, keyfile_bytes is not None)
        if isinstance(parsed_top, dict) and isinstance(parsed_top.get("ciphertext"), str) and parsed_top["ciphertext"].strip().startswith("{"):
            try:
                inner_v2 = json.loads(parsed_top["ciphertext"].strip())
            except json.JSONDecodeError:
                inner_v2 = None
            if is_vault_v2_object(inner_v2):
                return decrypt_vault_v2_object(inner_v2, effective_password, keyfile_bytes is not None)

    ciphertext_b64, envelope_kdf = extract_ciphertext_and_kdf(raw_text)
    selected_profile = kdf_override or envelope_kdf or "argon2id-128m-4t-1p"
    if selected_profile not in KDF_PROFILES:
        raise ValueError(f"Unsupported KDF profile: {selected_profile}")

    packet = base64.b64decode(ciphertext_b64, validate=False)
    if len(packet) < 60:
        raise ValueError("Decoded binary packet is shorter than the 60-byte header")

    salt = packet[0:32]
    iv = packet[32:44]
    tag = packet[44:60]
    ct = packet[60:]

    memory_kib, iterations, parallelism = KDF_PROFILES[selected_profile]
    pw_buf = bytearray(effective_password.encode("utf-8"))
    key_buf = bytearray()
    pt_buf = bytearray()
    try:
        key_buf = bytearray(derive_argon2id(bytes(pw_buf), salt, memory_kib, iterations, parallelism, 32))
        pt_buf = bytearray(aes256gcm_decrypt(bytes(key_buf), iv, ct, tag))
        return json.loads(pt_buf.decode("utf-8"))
    finally:
        for b in (pw_buf, key_buf, pt_buf):
            for i in range(len(b)):
                b[i] = 0


# ── Self-Test (Official RFC 9106, NIST SP 800-38D, RFC 6238 Vectors) ─────────

def run_self_test() -> int:
    passed = 0
    failed = 0

    def check(label: str, fn):
        nonlocal passed, failed
        try:
            fn()
            print(f"  ✓ [PASS] {label}")
            passed += 1
        except Exception as exc:
            print(f"  ✗ [FAIL] {label}: {exc}", file=sys.stderr)
            failed += 1

    backends = detect_backends()
    print(f"Detected backends: argon2id={backends['argon2id'] or 'pure-python'}, aes256gcm={backends['aes256gcm'] or 'missing'}")

    # 1. RFC 9106 §5.3 Argon2id Official Vector
    expected_argon2 = "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"

    def _check_rfc9106_pure():
        got = _argon2id_pure_python(
            password=bytes([0x01]) * 32,
            salt=bytes([0x02]) * 16,
            memory_kib=32,
            iterations=3,
            parallelism=4,
            hash_len=32,
            secret=bytes([0x03]) * 8,
            ad=bytes([0x04]) * 12,
        ).hex()
        assert got == expected_argon2, f"got {got}, expected {expected_argon2}"

    check("RFC 9106 §5.3 Argon2id (pure Python stdlib, m=32, t=3, p=4)", _check_rfc9106_pure)

    if _openssl_has_argon2id():
        def _check_rfc9106_openssl():
            got = _argon2id_openssl(
                password=bytes([0x01]) * 32,
                salt=bytes([0x02]) * 16,
                memory_kib=32,
                iterations=3,
                parallelism=4,
                hash_len=32,
                secret=bytes([0x03]) * 8,
                ad=bytes([0x04]) * 12,
            ).hex()
            assert got == expected_argon2, f"got {got}, expected {expected_argon2}"

        check("RFC 9106 §5.3 Argon2id (OpenSSL libcrypto cross-check)", _check_rfc9106_openssl)

    # 2. NIST SP 800-38D AES-256-GCM Test Cases 1, 2, 15, 16
    nist_cases = [
        ("NIST SP 800-38D Case 1 (empty PT)", "00" * 32, "00" * 12, "", "", "", "530f8afbc74536b9a963b4f1c4cb738b"),
        ("NIST SP 800-38D Case 2 (16B zero PT)", "00" * 32, "00" * 12, "00" * 16, "", "cea7403d4d606b6e074ec5d3baf39d18", "d0d1c8a799996bf0265b98b5d48ab919"),
        (
            "NIST SP 800-38D Case 15 (64B PT, no AAD)",
            "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
            "cafebabefacedbaddecaf888",
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
            "",
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad",
            "b094dac5d93471bdec1a502270e3cc6c",
        ),
        (
            "NIST SP 800-38D Case 16 (64B PT, 20B AAD)",
            "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
            "cafebabefacedbaddecaf888",
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
            "feedfacedeadbeeffeedfacedeadbeefabaddadb",
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad",
            "0adb21a13b23bad4143bb6faccd00a5f",
        ),
    ]
    for label, k_hex, iv_hex, pt_hex, aad_hex, ct_hex, tag_hex in nist_cases:
        def _run_case(k=k_hex, iv=iv_hex, pt=pt_hex, aad=aad_hex, ct_exp=ct_hex, tag_exp=tag_hex):
            key_b, iv_b, pt_b, aad_b = bytes.fromhex(k), bytes.fromhex(iv), bytes.fromhex(pt), bytes.fromhex(aad)
            ct_got, tag_got = aes256gcm_encrypt(key_b, iv_b, pt_b, aad_b)
            assert ct_got.hex() == ct_exp, f"ct mismatch: {ct_got.hex()}"
            assert tag_got.hex() == tag_exp, f"tag mismatch: {tag_got.hex()}"
            pt_rec = aes256gcm_decrypt(key_b, iv_b, ct_got, tag_got, aad_b)
            assert pt_rec == pt_b, "decrypted plaintext mismatch"
            bad_tag = bytearray(tag_got)
            bad_tag[0] ^= 0x01
            try:
                aes256gcm_decrypt(key_b, iv_b, ct_got, bytes(bad_tag), aad_b)
                raise AssertionError("Tampered tag was accepted!")
            except ValueError:
                pass

        check(label, _run_case)

    # 3. RFC 6238 Appendix B TOTP — All 18 Official Vectors
    seeds = {
        "SHA-1": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        "SHA-256": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA====",
        "SHA-512": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA=",
    }
    rfc6238_vectors = [
        (59, "94287082", "46119246", "90693936"),
        (1111111109, "07081804", "68084774", "25091201"),
        (1111111111, "14050471", "67062674", "99943326"),
        (1234567890, "89005924", "91819424", "93441116"),
        (2000000000, "69279037", "90698825", "38618901"),
        (20000000000, "65353130", "77737706", "47863826"),
    ]

    def _check_rfc6238():
        for ts, exp_sha1, exp_sha256, exp_sha512 in rfc6238_vectors:
            for alg, exp in [("SHA-1", exp_sha1), ("SHA-256", exp_sha256), ("SHA-512", exp_sha512)]:
                got = generate_totp(seeds[alg], ts, digits=8, period=30, algorithm=alg)
                assert got == exp, f"{alg} t={ts}: got {got}, expected {exp}"

    check("RFC 6238 Appendix B TOTP (all 18 vectors: SHA-1/SHA-256/SHA-512)", _check_rfc6238)

    # 4. KeePass .keyx v2.0 Parser & Vault Key Mixing
    def _check_keyx():
        sample_key = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
        sample_hint = hashlib.sha256(sample_key).digest()[:4].hex().upper()
        sample_xml = (
            f'<?xml version="1.0" encoding="utf-8"?><KeyFile><Meta><Version>2.0</Version></Meta>'
            f'<Key><Data Hash="{sample_hint}">{sample_key.hex().upper()}</Data></Key></KeyFile>'
        ).encode("utf-8")
        assert parse_keyfile_bytes(sample_xml) == sample_key
        mixed = combine_master_and_keyfile("test-password", sample_key)
        expected_mac = hmac.new(sample_key, b"fuin-keyfile-v1:test-password", hashlib.sha256).hexdigest()
        assert mixed == "fuin-kf1:" + expected_mac
        try:
            parse_keyfile_bytes(sample_xml.replace(sample_hint.encode(), b"DEADBEEF"))
            raise AssertionError("Corrupted .keyx Hash was accepted!")
        except ValueError:
            pass
        try:
            parse_keyfile_bytes(b'<!DOCTYPE foo [<!ENTITY xxe "bad">]><KeyFile/>')
            raise AssertionError("XXE keyfile was accepted!")
        except ValueError:
            pass

    check("KeePass .keyx v2.0 parser, Hash integrity, XXE guard & key mixing", _check_keyx)

    # 5. Vault Format v2 AAD-bound KEK/DEK envelope round-trip & tamper rejection
    def _check_v2_envelope():
        salt = bytes(range(32))
        salt_b64 = base64.b64encode(salt).decode("ascii")
        kdf = {"alg": "argon2id", "m": 65536, "t": 3, "p": 1, "salt": salt_b64}
        aad = build_v2_aad(kdf, False)
        assert aad.decode("utf-8") == f"FUIN-VAULT-V2|argon2id|m=65536|t=3|p=1|kf=0|salt={salt_b64}"
        kek = bytes([0x11]) * 32
        dek = bytes([0x22]) * 32
        w_iv, p_iv = bytes([0x33]) * 12, bytes([0x44]) * 12
        w_ct, w_tag = aes256gcm_encrypt(kek, w_iv, dek, aad)
        pt = b'{"type":"fuin/vault","entries":[]}'
        p_ct, p_tag = aes256gcm_encrypt(dek, p_iv, pt, aad)
        # Verify decryption succeeds with exact AAD and fails if m/t/p/kf changes
        assert aes256gcm_decrypt(kek, w_iv, w_ct, w_tag, aad) == dek
        assert aes256gcm_decrypt(dek, p_iv, p_ct, p_tag, aad) == pt
        bad_aad = build_v2_aad({**kdf, "t": 4}, False)
        try:
            aes256gcm_decrypt(kek, w_iv, w_ct, w_tag, bad_aad)
            raise AssertionError("Tampered V2 AAD accepted on wrap!")
        except ValueError:
            pass
        try:
            aes256gcm_decrypt(dek, p_iv, p_ct, p_tag, bad_aad)
            raise AssertionError("Tampered V2 AAD accepted on payload!")
        except ValueError:
            pass

    check("Vault Format v2 canonical AAD binding & wrap/payload tamper rejection", _check_v2_envelope)

    print(f"\nPYTHON SELF-TEST SUMMARY: {passed} PASSED, {failed} FAILED")
    return 0 if failed == 0 else 1


def write_private_file(path: str, content: str) -> None:
    if os.name == "posix":
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, content.encode("utf-8"))
        finally:
            os.close(fd)
        os.chmod(path, 0o600)
    else:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content)


def main() -> int:
    parser = argparse.ArgumentParser(description="Standalone Fuin Vault Decryptor & RFC/NIST KAT Verifier")
    parser.add_argument("file", nargs="?", help="Path to fuin.enc, backups/*.bak, or .fuin backup file")
    parser.add_argument("--kdf", choices=sorted(KDF_PROFILES.keys()), help="Override KDF profile")
    parser.add_argument("--keyfile", "-k", help="Optional KeePass .keyx / .key keyfile for 2FA-protected vaults")
    parser.add_argument("--out", "-o", help="Write decrypted JSON to file (0600 on POSIX)")
    parser.add_argument("--password-stdin", action="store_true", help="Read master password from stdin")
    parser.add_argument("--self-test", action="store_true", help="Verify RFC 9106, NIST SP 800-38D, and RFC 6238 KAT vectors")
    parser.add_argument("--check-fast-backend", action="store_true", help="Check whether fast C backends are available for 64–128 MiB vaults")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    if args.check_fast_backend:
        b = detect_backends()
        print(json.dumps(b))
        return 0 if (b["argon2id"] and b["aes256gcm"]) else 2

    if not args.file:
        parser.error("Provide a vault file path, --self-test, or --check-fast-backend")

    try:
        in_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        in_fd = os.open(args.file, in_flags)
    except OSError:
        print(f"Error: File not found or invalid path (symlinks rejected): {args.file}", file=sys.stderr)
        return 1
    try:
        import stat as _stat
        in_st = os.fstat(in_fd)
        if not _stat.S_ISREG(in_st.st_mode):
            print("Error: Input path must be a regular file", file=sys.stderr)
            return 1
        if in_st.st_size > MAX_INPUT_BYTES:
            print("Error: File exceeds maximum allowed size (50 MiB)", file=sys.stderr)
            return 1
        with os.fdopen(in_fd, "r", encoding="utf-8") as fh:
            in_fd = -1
            raw_text = fh.read()
    finally:
        if in_fd != -1:
            os.close(in_fd)

    keyfile_bytes = None
    if args.keyfile:
        try:
            open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(args.keyfile, open_flags)
        except OSError:
            print(f"Error: Invalid keyfile path (symlinks rejected): {args.keyfile}", file=sys.stderr)
            return 1
        try:
            import stat as _stat
            st = os.fstat(fd)
            if not _stat.S_ISREG(st.st_mode) or st.st_size > MAX_KEYFILE_BYTES:
                print(f"Error: Keyfile invalid or exceeds {MAX_KEYFILE_BYTES} byte limit", file=sys.stderr)
                return 1
            with os.fdopen(fd, "rb") as kf:
                fd = -1
                keyfile_bytes = kf.read(MAX_KEYFILE_BYTES + 1)
        finally:
            if fd != -1:
                os.close(fd)
        if len(keyfile_bytes) > MAX_KEYFILE_BYTES:
            print(f"Error: Keyfile exceeds {MAX_KEYFILE_BYTES} byte limit", file=sys.stderr)
            return 1

    if args.password_stdin:
        password = sys.stdin.read().rstrip("\r\n")
    else:
        if not sys.stdin.isatty():
            print("Error: No TTY available. Pass --password-stdin and pipe the password via stdin.", file=sys.stderr)
            return 1
        password = getpass.getpass("Fuin master password: ")

    try:
        vault = decrypt_fuin_payload(raw_text, password, kdf_override=args.kdf, keyfile_bytes=keyfile_bytes)
    except Exception as exc:
        print(f"Decryption failed: {exc}", file=sys.stderr)
        return 1

    output_json = json.dumps(vault, ensure_ascii=False, indent=2) + "\n"
    if args.out:
        write_private_file(args.out, output_json)
        print(f"Decrypted vault written to {args.out}", file=sys.stderr)
    else:
        sys.stdout.write(output_json)
    return 0


if __name__ == "__main__":
    sys.exit(main())
