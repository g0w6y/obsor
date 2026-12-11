#!/usr/bin/env python3
import hashlib
import os
import sys
import uuid

SCRYPT_N = 1 << 17
SCRYPT_R = 8
SCRYPT_P = 1
DKLEN = 32
MAXMEM = 256 * 1024 * 1024
MIN_SECRET_LEN = 12


def _machine_secret() -> bytes:
    parts = [
        str(uuid.getnode()),
        os.environ.get("HOSTNAME", ""),
        sys.platform,
    ]
    return hashlib.sha256("|".join(parts).encode()).digest()


def _warn_if_weak(secret: str) -> None:
    if len(secret) < MIN_SECRET_LEN:
        print(f"[obsor] WARNING: secret is {len(secret)} chars; use >= "
              f"{MIN_SECRET_LEN} (a passphrase, not a word). A short secret is "
              f"brute-forceable offline despite scrypt.", file=sys.stderr)


def resolve_secret(mode: str, passphrase: str | None = None) -> bytes:
    if mode == "pass":
        if not passphrase:
            raise ValueError("pass mode needs a passphrase (-k/--key)")
        _warn_if_weak(passphrase)
        return passphrase.encode("utf-8")
    if mode == "machine":
        return _machine_secret()
    if mode == "license":
        if not passphrase:
            raise ValueError("license mode needs a token (-k/--key)")
        _warn_if_weak(passphrase)
        return passphrase.encode("utf-8")
    raise ValueError(f"unknown key mode: {mode}")


def derive_key(secret: bytes, salt: bytes) -> bytes:
    return hashlib.scrypt(
        secret, salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P,
        dklen=DKLEN, maxmem=MAXMEM
    )


RUNTIME_KEYDERIVE = r'''
import hashlib as _hl, os as _os, sys as _sys, uuid as _uuid
def _obsor_machine_secret():
    _p = [str(_uuid.getnode()), _os.environ.get("HOSTNAME",""), _sys.platform]
    return _hl.sha256("|".join(_p).encode()).digest()
def _obsor_secret(_mode, _envpass, _envlic):
    if _mode == "pass":
        if not _envpass: raise SystemExit("OBSOR_KEY not set")
        return _envpass.encode("utf-8")
    if _mode == "machine":
        return _obsor_machine_secret()
    if _mode == "license":
        if not _envlic: raise SystemExit("OBSOR_LICENSE not set")
        return _envlic.encode("utf-8")
    raise SystemExit("bad key mode")
def _obsor_derive(_secret, _salt):
    return _hl.scrypt(_secret, salt=_salt, n=%(N)d, r=%(R)d, p=%(P)d, dklen=%(DK)d, maxmem=%(MM)d)
''' % {"N": SCRYPT_N, "R": SCRYPT_R, "P": SCRYPT_P, "DK": DKLEN, "MM": MAXMEM}
