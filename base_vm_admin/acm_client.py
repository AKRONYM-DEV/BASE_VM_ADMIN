"""Client du protocole ACM web-tls, extrait du connecteur ARP.

Le produit gère la persistance du jeton et le déploiement transactionnel de la paire.
"""
import hashlib
import json
import re
import ssl
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener
from urllib.error import HTTPError, URLError

from . import tls_admin
from .system import TaskError

IDENT = r"[a-z0-9][a-z0-9-]{0,47}"
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
FINGERPRINT = re.compile(r"[a-f0-9]{64}")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def configuration(values, current=None):
    current = current or {}
    url = values.get("url", "").strip()
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise TaskError("URL ACM invalide.") from None
    if (len(url) > 1024 or parts.scheme != "https" or not parts.hostname or parts.username is not None
            or parts.query or parts.fragment or not re.fullmatch(rf"/api/web-tls/{IDENT}/{IDENT}", parts.path)
            or (port is not None and not 1 <= port <= 65535)):
        raise TaskError("URL attendue : https://acm/api/web-tls/client/fiche.")
    token = values.get("token", "").strip() or (current.get("token", "") if url == current.get("url") else "")
    if not TOKEN.fullmatch(token):
        raise TaskError("Jeton ACM de 43 caractères requis.")
    host = values.get("host", "").strip().lower()
    if not re.fullmatch(r"(?:\*\.)?[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?", host) or ".." in host:
        raise TaskError("Nom DNS de la fiche ACM invalide.")
    ca = values.get("acm_ca", "").strip()
    if ca:
        tls_admin.split_chain(ca)
        try:
            ssl.create_default_context(cadata=ca)
        except (ValueError, ssl.SSLError):
            raise TaskError("CA HTTPS ACM invalide.") from None
    return {"url": url, "host": host, "token": token, "acm_ca": ca, "enabled": values.get("enabled") is True}


def fingerprint(pem):
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(tls_admin.split_chain(pem)[0])).hexdigest()


def fetch(config, hostname, known=None, *, agent="AKRONYM"):
    """Vérifie transport, identité de fiche, empreinte, nom réellement servi et paire TLS."""
    headers = {"Authorization": "Bearer " + config["token"], "Accept": "application/json", "User-Agent": agent}
    if known and FINGERPRINT.fullmatch(known):
        headers["If-None-Match"] = '"' + known + '"'
    context = ssl.create_default_context(cadata=config.get("acm_ca") or None)
    if config.get("acm_ca"):
        # Conserver aussi les CA système (comme ARP).
        context.load_default_certs()
    opener = build_opener(ProxyHandler({}), HTTPSHandler(context=context), NoRedirect())
    try:
        with opener.open(Request(config["url"], headers=headers), timeout=15) as result:
            raw = result.read(512 * 1024 + 1)
    except HTTPError as exc:
        if exc.code == 304 and known:
            return None
        raise TaskError(f"ACM : HTTP {exc.code}. Vérifier la fiche et le jeton.") from None
    except (URLError, OSError, ValueError):
        raise TaskError("ACM injoignable ou certificat HTTPS non vérifiable.") from None
    if len(raw) > 512 * 1024:
        raise TaskError("Réponse ACM trop volumineuse.")
    try:
        result = json.loads(raw)
        if (result["status"] != "available" or result["host"] != config["host"]
                or not FINGERPRINT.fullmatch(result["fingerprint"])):
            raise ValueError()
        cert, key = tls_admin.validate(result["fullchain"], result["key"], hostname)
        if fingerprint(cert) != result["fingerprint"]:
            raise ValueError()
    except (ValueError, TypeError, KeyError, UnicodeError):
        raise TaskError("Réponse ACM invalide : fiche ou empreinte incohérente.") from None
    return cert, key, result["fingerprint"]
