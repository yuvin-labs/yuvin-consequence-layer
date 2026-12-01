"""Local encrypted secret envelopes.

Windows company pilots use DPAPI so secrets are bound to the current Windows
user profile. Legacy plaintext strings are still accepted on read for
compatibility with existing local setups.
"""
from __future__ import annotations

import base64
import ctypes
import os
from typing import Any


LOCAL_SECRET_SCHEMA_VERSION = "yuvin.local_secret.v1"
TRUE_VALUES = {"1", "true", "yes", "on"}


def plaintext_local_secrets_allowed() -> bool:
    return (
        os.environ.get("YUVIN_ALLOW_PLAINTEXT_LOCAL_SECRETS", "").strip().lower()
        in TRUE_VALUES
    )


def local_secret_backend() -> str:
    if os.name == "nt" and not plaintext_local_secrets_allowed():
        return "windows_dpapi"
    return "plaintext_compat"


def is_protected_secret(value: Any) -> bool:
    return (
        isinstance(value, dict)
        and value.get("schema_version") == LOCAL_SECRET_SCHEMA_VERSION
        and bool(value.get("backend"))
    )


def protect_secret(value: str, *, purpose: str = "local_secret") -> Any:
    text = str(value or "")
    if not text:
        return ""
    backend = local_secret_backend()
    if backend == "windows_dpapi":
        return {
            "schema_version": LOCAL_SECRET_SCHEMA_VERSION,
            "backend": backend,
            "purpose": str(purpose or "local_secret"),
            "ciphertext": base64.b64encode(_dpapi_protect(text.encode("utf-8"))).decode("ascii"),
        }
    return text


def unprotect_secret(value: Any, *, purpose: str = "local_secret") -> str:
    if not value:
        return ""
    if is_protected_secret(value):
        backend = str(value.get("backend") or "")
        if backend == "windows_dpapi":
            ciphertext = str(value.get("ciphertext") or "")
            if not ciphertext:
                return ""
            return _dpapi_unprotect(base64.b64decode(ciphertext.encode("ascii"))).decode("utf-8")
        if backend == "plaintext_compat":
            return str(value.get("value") or "")
        return ""
    if isinstance(value, str):
        return value.strip()
    return ""


class _DataBlob(ctypes.Structure):
    _fields_ = [
        ("cbData", ctypes.c_ulong),
        ("pbData", ctypes.POINTER(ctypes.c_ubyte)),
    ]


def _blob_from_bytes(data: bytes) -> tuple[_DataBlob, Any]:
    buf = ctypes.create_string_buffer(data)
    blob = _DataBlob(
        len(data),
        ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte)),
    )
    return blob, buf


def _dpapi_protect(data: bytes) -> bytes:
    if os.name != "nt":
        raise RuntimeError("Windows DPAPI is only available on Windows")
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    in_blob, in_buf = _blob_from_bytes(data)
    out_blob = _DataBlob()
    ok = crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        None,
        None,
        None,
        None,
        0,
        ctypes.byref(out_blob),
    )
    _ = in_buf
    if not ok:
        raise ctypes.WinError()
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


def _dpapi_unprotect(data: bytes) -> bytes:
    if os.name != "nt":
        raise RuntimeError("Windows DPAPI is only available on Windows")
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    in_blob, in_buf = _blob_from_bytes(data)
    out_blob = _DataBlob()
    ok = crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        None,
        None,
        None,
        0,
        ctypes.byref(out_blob),
    )
    _ = in_buf
    if not ok:
        raise ctypes.WinError()
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


__all__ = [
    "LOCAL_SECRET_SCHEMA_VERSION",
    "is_protected_secret",
    "local_secret_backend",
    "plaintext_local_secrets_allowed",
    "protect_secret",
    "unprotect_secret",
]
