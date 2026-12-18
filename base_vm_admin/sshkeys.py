"""Génération d'une paire de clés SSH ed25519 pour un administrateur, téléchargée une seule fois.

Exécuté par l'application (compte de service, pas root) : ssh-keygen dans un dossier temporaire privé, lecture
des fichiers, suppression immédiate. Aucune clé privée n'est conservée sur le serveur.

Formats rendus :
  - OpenSSH (Linux, macOS, Windows 10+ : ssh -i fichier) ;
  - PuTTY (.ppk, format 3, non chiffré) pour PuTTY / WinSCP.
La clé est remise sans phrase de passe (ssh-keygen ne la lit pas autrement qu'en argument, visible dans la liste
des processus) : l'administrateur en pose une à réception (ssh-keygen -p, ou PuTTYgen › Key passphrase).
"""
import base64
import hashlib
import hmac
import os
import re
import struct
import subprocess
import tempfile

COMMENT_RE = re.compile(r"^[A-Za-z0-9._@:+-]{1,80}$")


class KeyError_(ValueError):
    pass


def _string(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def _read_string(buf: bytes, pos: int):
    (n,) = struct.unpack(">I", buf[pos:pos + 4])
    return buf[pos + 4:pos + 4 + n], pos + 4 + n


def parse_openssh_ed25519(private_text: str):
    """(clé publique 32 octets, graine privée 32 octets, commentaire) d'une clé OpenSSH ed25519 non chiffrée."""
    body = "".join(l for l in private_text.strip().splitlines() if not l.startswith("-----"))
    raw = base64.b64decode(body)
    magic = b"openssh-key-v1\0"
    if not raw.startswith(magic):
        raise KeyError_("format de clé OpenSSH inattendu")
    pos = len(magic)
    cipher, pos = _read_string(raw, pos)
    kdf, pos = _read_string(raw, pos)
    _kdfopts, pos = _read_string(raw, pos)
    if cipher != b"none" or kdf != b"none":
        raise KeyError_("clé chiffrée inattendue")
    (count,) = struct.unpack(">I", raw[pos:pos + 4])
    pos += 4
    if count != 1:
        raise KeyError_("une seule clé attendue")
    _pub, pos = _read_string(raw, pos)
    priv, pos = _read_string(raw, pos)
    check1, check2 = struct.unpack(">II", priv[:8])
    if check1 != check2:
        raise KeyError_("clé OpenSSH incohérente")
    p = 8
    keytype, p = _read_string(priv, p)
    if keytype != b"ssh-ed25519":
        raise KeyError_("clé ed25519 attendue")
    pub, p = _read_string(priv, p)
    secret, p = _read_string(priv, p)        # graine (32) + clé publique (32)
    comment, p = _read_string(priv, p)
    return pub, secret[:32], comment.decode("utf-8", "replace")


def ppk_v3(pub: bytes, seed: bytes, comment: str) -> str:
    """Fichier PuTTY (PPK 3, sans chiffrement) d'une clé ed25519."""
    algorithm = "ssh-ed25519"
    public_blob = _string(algorithm.encode()) + _string(pub)
    # PuTTY range la graine ed25519 en « mpint » (entier positif, octet nul de tête si le bit de poids fort est à 1)
    seed_int = seed.lstrip(b"\0")
    if seed_int and seed_int[0] & 0x80:
        seed_int = b"\0" + seed_int
    private_blob = _string(seed_int)
    mac_data = (_string(algorithm.encode()) + _string(b"none") + _string(comment.encode())
                + _string(public_blob) + _string(private_blob))
    mac = hmac.new(b"", mac_data, hashlib.sha256).hexdigest()

    def lines(blob):
        text = base64.b64encode(blob).decode()
        return [text[i:i + 64] for i in range(0, len(text), 64)]
    pub_lines, priv_lines = lines(public_blob), lines(private_blob)
    return "\n".join([f"PuTTY-User-Key-File-3: {algorithm}", "Encryption: none", f"Comment: {comment}",
                      f"Public-Lines: {len(pub_lines)}", *pub_lines, f"Private-Lines: {len(priv_lines)}", *priv_lines,
                      f"Private-MAC: {mac}"]) + "\n"


def generate(comment: str, keygen: str = "ssh-keygen") -> dict:
    """Nouvelle paire ed25519 : {"public", "private_openssh", "ppk", "fingerprint", "comment"}."""
    if not COMMENT_RE.match(comment):
        raise KeyError_("commentaire de clé invalide (lettres, chiffres, . _ @ : + -)")
    with tempfile.TemporaryDirectory(prefix="bva-key-") as folder:
        os.chmod(folder, 0o700)
        path = os.path.join(folder, "id_ed25519")
        result = subprocess.run([keygen, "-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", path],
                                capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
        if result.returncode:
            raise KeyError_("ssh-keygen : " + (result.stderr or result.stdout).strip()[-200:])
        with open(path, encoding="ascii") as f:
            private = f.read()
        with open(path + ".pub", encoding="ascii") as f:
            public = f.read().strip()
        fp = subprocess.run([keygen, "-l", "-E", "sha256", "-f", path + ".pub"], capture_output=True, text=True,
                            timeout=30).stdout.split()
    pub, seed, _ = parse_openssh_ed25519(private)
    return {"public": public, "private_openssh": private, "ppk": ppk_v3(pub, seed, comment),
            "fingerprint": fp[1] if len(fp) > 1 else "", "comment": comment}
