"""Format de sauvegarde commun AKBK1, issu du chiffrement par blocs ARP/ACM.

Les fichiers sont traités en flux. Seule la clé publique est persistée par le produit.
Le contexte du produit est authentifié et distinct du format ARP/ACM historique.
"""
import base64
import hashlib
import json
import os
import re
import struct
from pathlib import Path
from .system import TaskError

MAGIC = b"AKBK1\n"
CHUNK = 1024 * 1024
MAX_HEADER = 8192
KEY_RE = re.compile(r"AKBK1-([A-Za-z0-9_-]{43})")


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def raw(value):
    return base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)


def key_id(public):
    return "ak-" + hashlib.sha256(public).hexdigest()[:16]


def public_record(public):
    return {"key_id": key_id(public), "public": b64(public)}


def private_key(text):
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    m = KEY_RE.fullmatch(text.strip()) if isinstance(text, str) else None
    if not m:
        raise TaskError("Clé de sauvegarde AKBK1 invalide.")
    key = X25519PrivateKey.from_private_bytes(raw(m.group(1)))
    return key, key.public_key().public_bytes_raw()


def generate():
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    key = X25519PrivateKey.generate()
    return public_record(key.public_key().public_bytes_raw()), "AKBK1-" + b64(key.private_bytes_raw())


def public_bytes(record):
    try:
        value = raw(record["public"])
        if len(value) != 32 or record["key_id"] != key_id(value):
            raise ValueError()
        return value
    except (ValueError, TypeError, KeyError):
        raise TaskError("Clé publique de sauvegarde absente ou invalide.") from None


def cipher(private, ephemeral, public, *, encrypt):
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.primitives import hashes
    peer = public if encrypt else ephemeral
    key = HKDF(hashes.SHA256(), 32, ephemeral + public, b"akronym-backup-v1").derive(
        private.exchange(X25519PublicKey.from_public_bytes(peer)))
    return AESGCM(key)


def read_header(handle):
    if handle.read(len(MAGIC)) != MAGIC:
        raise TaskError("Format de sauvegarde AKBK1 attendu.")
    line = handle.readline(MAX_HEADER + 1)
    if len(line) > MAX_HEADER or not line.endswith(b"\n"):
        raise TaskError("En-tête de sauvegarde invalide.")
    head = line[:-1]
    try:
        header = json.loads(head)
        if (not isinstance(header, dict) or header.get("format") != 1
                or not re.fullmatch(r"ak-[a-f0-9]{16}", header["key_id"])
                or len(raw(header["ephemeral"])) != 32):
            raise ValueError()
        return header, head
    except (KeyError, ValueError, TypeError):
        raise TaskError("En-tête de sauvegarde invalide.") from None


def encrypt_file(source, target, record, metadata):
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    public = public_bytes(record)
    ephemeral = X25519PrivateKey.generate()
    eph = ephemeral.public_key().public_bytes_raw()
    aes = cipher(ephemeral, eph, public, encrypt=True)
    metadata = dict(metadata, format=1, key_id=key_id(public), ephemeral=b64(eph))
    head = json.dumps(metadata, sort_keys=True, ensure_ascii=True).encode("ascii")
    if len(head) > MAX_HEADER:
        raise TaskError("Métadonnées trop volumineuses.")
    with open(source, "rb") as inp, open(target, "xb") as out:
        os.chmod(target, 0o600)
        out.write(MAGIC + head + b"\n")
        counter = 0
        block = inp.read(CHUNK)
        while True:
            following = inp.read(CHUNK)
            final = not following
            sealed = aes.encrypt(struct.pack(">4xQ", counter), block, head + struct.pack(">QB", counter, final))
            out.write(struct.pack(">I", len(sealed)) + sealed)
            if final:
                break
            block = following
            counter += 1
        out.flush()
        os.fsync(out.fileno())
    return metadata


def decrypt_file(source, target, key_text, product, max_size):
    from cryptography.exceptions import InvalidTag
    private, public = private_key(key_text)
    with open(source, "rb") as inp:
        header, head = read_header(inp)
        if header.get("product") != product or header["key_id"] != key_id(public):
            raise TaskError("Archive d'un autre produit ou clé de sauvegarde incorrecte.")
        aes = cipher(private, raw(header["ephemeral"]), public, encrypt=False)
        created = False
        try:
            with open(target, "xb") as out:
                created = True
                os.chmod(target, 0o600)
                total = counter = 0
                while True:
                    length = inp.read(4)
                    if len(length) != 4:
                        raise TaskError("Sauvegarde tronquée.")
                    n, = struct.unpack(">I", length)
                    if not 16 <= n <= CHUNK + 16:
                        raise TaskError("Bloc de sauvegarde invalide.")
                    data = inp.read(n)
                    if len(data) != n:
                        raise TaskError("Sauvegarde tronquée.")
                    for final in (False, True):
                        try:
                            block = aes.decrypt(struct.pack(">4xQ", counter), data,
                                                head + struct.pack(">QB", counter, final))
                            break
                        except InvalidTag:
                            continue
                    else:
                        raise TaskError("Sauvegarde altérée ou mauvaise clé.")
                    total += len(block)
                    if total > max_size or (not final and len(block) != CHUNK):
                        raise TaskError("Sauvegarde trop volumineuse ou bloc invalide.")
                    out.write(block)
                    if final:
                        if inp.read(1):
                            raise TaskError("Données après la fin de la sauvegarde.")
                        break
                    counter += 1
                out.flush()
                os.fsync(out.fileno())
        except BaseException:
            if created:
                Path(target).unlink(missing_ok=True)
            raise
    return header, public_record(public)
