"""Primitives d'identité locale : TOTP RFC 6238, anti-rejeu et validation des comptes."""
import base64
import hashlib
import hmac
import re
import secrets
import struct
import time

NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@+-]{0,63}")

def username(value):
    if not isinstance(value, str) or not NAME.fullmatch(value):
        raise ValueError("Identifiant invalide (1 à 64 caractères ASCII).")
    return value.lower()

def totp_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii")

def totp_code(secret, step):
    key = base64.b32decode(secret, casefold=False)
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 15
    value = struct.unpack(">I", digest[offset:offset+4])[0] & 0x7fffffff
    return f"{value % 1000000:06d}"

def totp_match(secret, code, last=None, now=None):
    if not isinstance(code, str) or not re.fullmatch(r"[0-9]{6}", code):
        return None
    step = int(time.time() if now is None else now)//30
    for candidate in (step, step-1, step+1):
        if candidate >= 0 and (last is None or candidate > last) and hmac.compare_digest(totp_code(secret,candidate),code):
            return candidate
    return None

def fresh(at, now=None, seconds=300):
    now = time.time() if now is None else now
    return isinstance(at,(int,float)) and 0 <= now-at <= seconds
