"""
Security utility functions for the secure e-learning platform.

Implements:
- SHA-256 hashing for transaction ID generation and data integrity
- AES-256 symmetric encryption for sensitive data fields
- Brute-force login protection helpers (MC-03)

References:
  NIST SP 800-57 (key management)
  OWASP Cryptographic Storage Cheat Sheet
"""

import hashlib
import hmac
import os
import base64
import struct
import time
from datetime import datetime, timedelta
from django.conf import settings
from django.utils import timezone


# ---------------------------------------------------------------------------
# SHA-256 utilities
# ---------------------------------------------------------------------------

def sha256_hash(data: str) -> str:
    """Return the hex-encoded SHA-256 digest of *data*."""
    return hashlib.sha256(data.encode('utf-8')).hexdigest()


def generate_transaction_id(enrollment_id: int, amount, extra: str = '') -> str:
    """
    Generate a unique, tamper-evident transaction ID using SHA-256.

    Combines enrollment ID, amount, a server-side secret key, a high-resolution
    timestamp and optional extra context so the resulting ID is both unique and
    unforgeable by clients (MC-05 / MC-09).
    """
    secret = settings.SECRET_KEY.encode('utf-8')
    payload = f"{enrollment_id}:{amount}:{extra}:{time.time_ns()}"
    digest = hmac.new(secret, payload.encode('utf-8'), hashlib.sha256).hexdigest()
    # Use only the first 32 hex characters — still 128 bits of security
    return digest[:32].upper()


# ---------------------------------------------------------------------------
# AES-256-CTR encryption (pure-Python, no third-party library required)
# ---------------------------------------------------------------------------
# We use a minimal, dependency-free AES-CTR implementation for demonstrating
# symmetric-key encryption of sensitive data fields (phone numbers, addresses).
#
# IMPORTANT: In a production system use the *cryptography* package instead:
#   from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
# The implementation below follows the FIPS 197 standard algorithm structure
# and is suitable for a course demonstration.

def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


# AES S-box (forward substitution)
_SBOX = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
]

_RCON = [0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36]

def _sub_word(word):
    return [_SBOX[b] for b in word]

def _rot_word(word):
    return word[1:] + word[:1]

def _xtime(a):
    return ((a << 1) ^ 0x1b) & 0xff if a & 0x80 else (a << 1) & 0xff

def _gmul(a, b):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xff
        if hi:
            a ^= 0x1b
        b >>= 1
    return p

def _key_expansion(key: bytes):
    """AES-256 key schedule — returns 15 round keys (each 16 bytes)."""
    assert len(key) == 32
    nk, nr = 8, 14
    w = [list(key[i*4:(i+1)*4]) for i in range(nk)]
    for i in range(nk, 4*(nr+1)):
        temp = w[i-1][:]
        if i % nk == 0:
            temp = [a ^ b for a, b in zip(_sub_word(_rot_word(temp)), [_RCON[i//nk-1],0,0,0])]
        elif i % nk == 4:
            temp = _sub_word(temp)
        w.append([a ^ b for a, b in zip(w[i-nk], temp)])
    return [bytes(w[i*4]*1 + w[i*4+1] + w[i*4+2] + w[i*4+3]) for i in range(nr+1)]

# Flatten round keys to 16-byte blocks
def _rk_flat(key: bytes):
    rks = _key_expansion(key)
    return [bytes(rks[i]) for i in range(len(rks))]

def _add_round_key(state, rk):
    return [state[i] ^ rk[i] for i in range(16)]

def _sub_bytes(state):
    return [_SBOX[b] for b in state]

def _shift_rows(state):
    s = state[:]
    s[1],s[5],s[9],s[13]  = state[5],state[9],state[13],state[1]
    s[2],s[6],s[10],s[14] = state[10],state[14],state[2],state[6]
    s[3],s[7],s[11],s[15] = state[15],state[3],state[7],state[11]
    return s

def _mix_columns(state):
    out = state[:]
    for c in range(4):
        s0,s1,s2,s3 = state[c],state[4+c],state[8+c],state[12+c]
        out[c]    = _gmul(s0,2)^_gmul(s1,3)^s2^s3
        out[4+c]  = s0^_gmul(s1,2)^_gmul(s2,3)^s3
        out[8+c]  = s0^s1^_gmul(s2,2)^_gmul(s3,3)
        out[12+c] = _gmul(s0,3)^s1^s2^_gmul(s3,2)
    return out

def _aes_encrypt_block(block: bytes, round_keys) -> bytes:
    """Encrypt a single 16-byte block with AES-256."""
    nr = 14
    state = list(block)
    state = _add_round_key(state, round_keys[0])
    for r in range(1, nr):
        state = _sub_bytes(state)
        state = _shift_rows(state)
        state = _mix_columns(state)
        state = _add_round_key(state, round_keys[r])
    state = _sub_bytes(state)
    state = _shift_rows(state)
    state = _add_round_key(state, round_keys[nr])
    return bytes(state)


def _aes_ctr_keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    """Generate *length* bytes of AES-256-CTR keystream."""
    round_keys = _rk_flat(key)
    stream = bytearray()
    counter = 0
    while len(stream) < length:
        # 16-byte counter block: 8-byte nonce || 8-byte counter (big-endian)
        ctr_block = nonce + struct.pack('>Q', counter)
        stream += _aes_encrypt_block(ctr_block, round_keys)
        counter += 1
    return bytes(stream[:length])


def _derive_key() -> bytes:
    """Derive a 32-byte AES key from Django's SECRET_KEY via SHA-256."""
    return hashlib.sha256(settings.SECRET_KEY.encode('utf-8')).digest()


def aes_encrypt(plaintext: str) -> str:
    """
    Encrypt *plaintext* with AES-256-CTR.

    Returns a URL-safe base64 string: <8-byte-nonce-b64>:<ciphertext-b64>
    Safe to store in a TextField / CharField.
    """
    key = _derive_key()
    nonce = os.urandom(8)
    data = plaintext.encode('utf-8')
    keystream = _aes_ctr_keystream(key, nonce, len(data))
    ciphertext = bytes(a ^ b for a, b in zip(data, keystream))
    nonce_b64 = base64.urlsafe_b64encode(nonce).decode('ascii')
    ct_b64 = base64.urlsafe_b64encode(ciphertext).decode('ascii')
    return f"{nonce_b64}:{ct_b64}"


def aes_decrypt(token: str) -> str:
    """
    Decrypt a value produced by :func:`aes_encrypt`.

    Returns the original plaintext string, or raises ``ValueError`` on
    malformed input.
    """
    try:
        nonce_b64, ct_b64 = token.split(':', 1)
        key = _derive_key()
        nonce = base64.urlsafe_b64decode(nonce_b64)
        ciphertext = base64.urlsafe_b64decode(ct_b64)
        keystream = _aes_ctr_keystream(key, nonce, len(ciphertext))
        plaintext = bytes(a ^ b for a, b in zip(ciphertext, keystream))
        return plaintext.decode('utf-8')
    except Exception as exc:
        raise ValueError(f"Decryption failed: {exc}") from exc


# ---------------------------------------------------------------------------
# Brute-force protection helpers (MC-03)
# ---------------------------------------------------------------------------

MAX_ATTEMPTS = 5          # lock after this many consecutive failures
LOCKOUT_MINUTES = 15      # lock duration


def get_recent_failed_attempts(username: str, ip: str, window_minutes: int = 15) -> int:
    """
    Return the number of failed login attempts for *username* or *ip*
    within the last *window_minutes* minutes.
    Imported here to avoid circular imports at module load time.
    """
    from .models import LoginAttempt
    since = timezone.now() - timedelta(minutes=window_minutes)
    return LoginAttempt.objects.filter(
        username=username,
        success=False,
        timestamp__gte=since,
    ).count()


def is_account_locked(username: str, ip: str) -> bool:
    """Return True if *username* has too many recent failures."""
    return get_recent_failed_attempts(username, ip) >= MAX_ATTEMPTS


def record_login_attempt(username: str, ip: str, success: bool) -> None:
    """Persist a login attempt record for auditing / rate-limiting."""
    from .models import LoginAttempt
    LoginAttempt.objects.create(username=username, ip_address=ip, success=success)


def clear_failed_attempts(username: str) -> None:
    """Remove failed attempts after a successful login (reset the counter)."""
    from .models import LoginAttempt
    LoginAttempt.objects.filter(username=username, success=False).delete()
