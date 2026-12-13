"""One-shot AES-256-GCM decryption via Windows CNG. No software fallback."""

import ctypes as ct
from functools import lru_cache


_U32 = ct.c_uint32
_P = ct.c_void_p
_AAD = b'VirusWise/v2'


class _AuthInfo(ct.Structure):
    # BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO, including native pointer alignment.
    _fields_ = [('size', _U32), ('version', _U32),
                ('nonce', _P), ('nonce_len', _U32), ('aad', _P), ('aad_len', _U32),
                ('tag', _P), ('tag_len', _U32), ('mac', _P), ('mac_len', _U32),
                ('aad_processed', _U32), ('data_processed', ct.c_uint64), ('flags', _U32)]


@lru_cache(maxsize=1)
def _api():
    if not hasattr(ct, 'WinDLL'):
        raise OSError('Windows BCrypt is required')
    api = ct.WinDLL('bcrypt.dll', winmode=0x800)  # LOAD_LIBRARY_SEARCH_SYSTEM32
    handle_out = ct.POINTER(_P)
    api.BCryptOpenAlgorithmProvider.argtypes = [handle_out, ct.c_wchar_p, ct.c_wchar_p, _U32]
    api.BCryptSetProperty.argtypes = [_P, ct.c_wchar_p, _P, _U32, _U32]
    api.BCryptGenerateSymmetricKey.argtypes = [_P, handle_out, _P, _U32, _P, _U32, _U32]
    api.BCryptDecrypt.argtypes = [_P, _P, _U32, ct.POINTER(_AuthInfo), _P, _U32,
                                  _P, _U32, ct.POINTER(_U32), _U32]
    api.BCryptDestroyKey.argtypes = [_P]
    api.BCryptCloseAlgorithmProvider.argtypes = [_P, _U32]
    return api


def _check(status):
    if status != 0:
        raise OSError('Windows BCrypt operation failed')


def decrypt_event(key: bytes, iv: bytes, box: bytes) -> bytes:
    if len(key) != 32 or len(iv) != 12 or not 16 < len(box) <= 8192 + 16:
        raise ValueError('Invalid encrypted event')
    api = _api()
    provider, handle = _P(), _P()
    _check(api.BCryptOpenAlgorithmProvider(ct.byref(provider), 'AES', None, 0))
    try:
        mode = ct.create_unicode_buffer('ChainingModeGCM')
        _check(api.BCryptSetProperty(provider, 'ChainingMode', mode, ct.sizeof(mode), 0))
        _check(api.BCryptGenerateSymmetricKey(provider, ct.byref(handle), None, 0, key, 32, 0))
        body, tag = box[:-16], ct.create_string_buffer(box[-16:])
        nonce, aad = ct.create_string_buffer(iv), ct.create_string_buffer(_AAD)
        info = _AuthInfo(ct.sizeof(_AuthInfo), 1, ct.addressof(nonce), len(iv),
                         ct.addressof(aad), len(_AAD), ct.addressof(tag), 16)
        out, size = ct.create_string_buffer(len(body)), _U32()
        try:
            status = api.BCryptDecrypt(handle, body, len(body), ct.byref(info), None, 0,
                                       out, len(body), ct.byref(size), 0)
            if status or size.value != len(body):
                raise ValueError('Event authentication failed')
            return out.raw
        finally:
            ct.memset(out, 0, len(body))
    finally:
        if handle.value:
            api.BCryptDestroyKey(handle)
        api.BCryptCloseAlgorithmProvider(provider, 0)
