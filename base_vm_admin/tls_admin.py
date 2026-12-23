"""Validation TLS commune. L'orchestration et les chemins restent propres au produit."""
import re
import ssl
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from .system import TaskError

CERT = re.compile(r"-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+?-----END CERTIFICATE-----")
KEY = re.compile(r"-----BEGIN (PRIVATE KEY|RSA PRIVATE KEY|EC PRIVATE KEY)-----\s+[A-Za-z0-9+/=\s]+?-----END \1-----")
HOST = re.compile(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?")

def openssl(*args):
    try:
        p = subprocess.run(["openssl", *args], stdin=subprocess.DEVNULL, capture_output=True,
                           text=True, timeout=15, check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise TaskError("OpenSSL indisponible.") from None
    if p.returncode:
        # Ne jamais renvoyer du contenu de clé ou un détail de parsing.
        raise TaskError("Certificat, clé ou chaîne TLS invalide.") from None
    return p.stdout

def split_chain(pem):
    if not isinstance(pem, str) or not 1 <= len(pem) <= 65536:
        raise TaskError("Chaîne PEM absente ou trop volumineuse.")
    found = CERT.findall(pem)
    if not found or len(found) > 10 or CERT.sub("", pem).strip():
        raise TaskError("Certificats PEM attendus, feuille puis intermédiaires.")
    return [c.strip() + "\n" for c in found]

def validate(pem, key, hostname):
    """Renvoie une paire normalisée uniquement après validation de la clé, du nom et de la chaîne."""
    if not isinstance(hostname, str) or len(hostname) > 253 or not all(HOST.fullmatch(x) for x in hostname.split(".")):
        raise TaskError("Nom DNS du service invalide.")
    chain = split_chain(pem)
    if not isinstance(key, str) or len(key) > 32768 or not KEY.fullmatch(key.strip()):
        raise TaskError("Clé privée PEM non chiffrée attendue (RSA, EC ou PKCS#8).")
    key = key.strip() + "\n"
    cert = "".join(chain)
    with tempfile.TemporaryDirectory(prefix="akronym-tls-") as work:
        d = Path(work)
        leaf = d / "leaf.pem"; leaf.write_text(chain[0], encoding="ascii")
        bundle = d / "fullchain.pem"; bundle.write_text(cert, encoding="ascii")
        secret = d / "key.pem"; secret.touch(mode=0o600); secret.write_text(key, encoding="ascii")
        try:
            ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(bundle, secret, password=lambda: b"")
        except (OSError, ValueError, ssl.SSLError):
            raise TaskError("La clé ne correspond pas au certificat ou la paire TLS est invalide.") from None
        # Nom et usage serveur, dates de validité, chaîne. Une CA privée fournie est
        # autorisée explicitement ; elle n'est jamais ajoutée au trust store global.
        verify = ["verify", "-purpose", "sslserver", "-verify_hostname", hostname]
        if len(chain) > 1:
            anchor = d / "anchor.pem"; anchor.write_text(chain[-1], encoding="ascii")
            intermediates = d / "intermediates.pem"; intermediates.write_text("".join(chain[1:-1]), encoding="ascii")
            verify += ["-no-CAfile", "-no-CApath", "-no-CAstore", "-partial_chain", "-trusted", str(anchor)]
            if len(chain) > 2:
                verify += ["-untrusted", str(intermediates)]
        else:
            subject = openssl("x509", "-in", str(leaf), "-noout", "-subject", "-nameopt", "RFC2253").partition("=")[2].strip()
            issuer = openssl("x509", "-in", str(leaf), "-noout", "-issuer", "-nameopt", "RFC2253").partition("=")[2].strip()
            if subject == issuer:
                verify += ["-no-CAfile", "-no-CApath", "-no-CAstore", "-check_ss_sig", "-trusted", str(leaf)]
        san = openssl("x509", "-in", str(leaf), "-noout", "-ext", "subjectAltName")
        if "DNS:" not in san:
            raise TaskError("Le certificat doit contenir un SAN DNS.")
        openssl(*verify, str(leaf))
        openssl("x509", "-in", str(leaf), "-noout", "-checkend", "86400")
    return cert, key

def summary(output):
    """Champs lisibles de « openssl x509 -subject -issuer -dates -fingerprint » (écran Certificat HTTPS)."""
    found = {}
    for line in output.splitlines():
        key, _, value = line.partition("=")
        name = {"subject": "subject", "issuer": "issuer", "notAfter": "expires"}.get(key.strip())
        if name:
            found[name] = value.strip()
        elif key.strip().lower().endswith("fingerprint"):
            found["fingerprint"] = value.strip()
    try:
        end = datetime.strptime(" ".join(found["expires"].split()), "%b %d %H:%M:%S %Y GMT").replace(tzinfo=timezone.utc)
        found.update(expires=end.isoformat(), days=(end - datetime.now(timezone.utc)).days)
    except (KeyError, ValueError):
        found.pop("expires", None)
    return found

def describe(path):
    """Seulement le certificat public, jamais la clé."""
    pem = Path(path).read_text(encoding="ascii")
    chain = split_chain(pem)
    output = openssl("x509", "-in", str(path), "-noout", "-subject", "-issuer", "-dates",
                     "-fingerprint", "-sha256", "-ext", "subjectAltName")
    return {**summary(output), "details": output.strip(), "pem": pem, "chain_length": len(chain)}
