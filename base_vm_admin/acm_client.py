"""Client des certificats délivrés par ACM, extrait du connecteur ARP.

Deux types de fiches ACM sont acceptés :
    /api/web-tls/<client>/<fiche>   un certificat (fiche Nginx, Apache...)
    /api/arp/<client>/<fiche>       plusieurs sources permanentes (fiche ARP) : la source qui couvre le nom de la VM est retenue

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
LABEL = re.compile(r"[a-z0-9][a-z0-9_.-]{0,62}")
HOST = re.compile(r"(?:\*\.)?[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?")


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
            or parts.query or parts.fragment or not re.fullmatch(rf"/api/(?:web-tls|arp)/{IDENT}/{IDENT}", parts.path)
            or (port is not None and not 1 <= port <= 65535)):
        raise TaskError("URL attendue : https://acm/api/web-tls/client/fiche ou https://acm/api/arp/client/fiche.")
    token = values.get("token", "").strip() or (current.get("token", "") if url == current.get("url") else "")
    if not TOKEN.fullmatch(token):
        raise TaskError("Jeton ACM de 43 caractères requis.")
    host = values.get("host", "").strip().lower()
    if is_sources(url):
        if host and not LABEL.fullmatch(host) and (not HOST.fullmatch(host) or ".." in host):
            raise TaskError("Nom de la source ACM invalide.")
    elif not HOST.fullmatch(host) or ".." in host:
        raise TaskError("Nom DNS de la fiche ACM requis (celui affiché dans ACM, wildcard accepté).")
    ca = values.get("acm_ca", "").strip()
    if ca:
        tls_admin.split_chain(ca)
        try:
            ssl.create_default_context(cadata=ca)
        except (ValueError, ssl.SSLError):
            raise TaskError("CA HTTPS ACM invalide.") from None
    return {"url": url, "host": host, "token": token, "acm_ca": ca, "enabled": values.get("enabled") is True}


def is_sources(url):
    return urlsplit(url).path.startswith("/api/arp/")


def covers(name, host):
    """Un nom de certificat couvre l'hôte : égalité, ou wildcard sur un seul niveau."""
    name, host = str(name).lower().rstrip("."), host.lower().rstrip(".")
    return name == host or (name.startswith("*.") and host.partition(".")[2] == name[2:])


def choose(sources, wanted, hostname):
    """Source d'une fiche ARP : celle demandée (nom de la source, ou nom DNS couvert, wildcard compris), sinon celle qui couvre le nom de la VM."""
    names = ", ".join(str(item["label"]) for item in sources)[:200]
    if not sources:
        raise TaskError("Aucune source cochée dans la fiche ARP d'ACM.")
    if wanted:
        found = [item for item in sources if item["label"].lower() == wanted] or [
            item for item in sources if wanted in [str(name).lower() for name in item["sans"]]] or [
            item for item in sources if any(covers(name, wanted) for name in item["sans"])]
        if not found:
            raise TaskError(f"Aucune source ACM ne s'appelle « {wanted} » ni ne couvre ce nom. Sources délivrées : {names}. "
                            "Laisser le champ vide pour un choix automatique.")
    else:
        found = [item for item in sources if any(covers(name, hostname) for name in item["sans"])]
        exact = [item for item in found if hostname.lower() in [str(name).lower() for name in item["sans"]]]
        found = exact or found
        if not found:
            raise TaskError(f"Aucune source ACM ne couvre {hostname}. Sources délivrées : {names}.")
    if len(found) > 1:
        raise TaskError("Plusieurs sources ACM conviennent : indiquer le nom de la source à utiliser ("
                        + ", ".join(item["label"] for item in found)[:150] + ").")
    if found[0].get("status") != "available":
        raise TaskError(f"Source ACM « {found[0]['label']} » indisponible : {str(found[0].get('reason') or 'voir ACM')[:120]}.")
    return found[0]


def fingerprint(pem):
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(tls_admin.split_chain(pem)[0])).hexdigest()


def _get(config, url, known, agent):
    headers = {"Authorization": "Bearer " + config["token"], "Accept": "application/json", "User-Agent": agent}
    if known and FINGERPRINT.fullmatch(known):
        headers["If-None-Match"] = '"' + known + '"'
    context = ssl.create_default_context(cadata=config.get("acm_ca") or None)
    if config.get("acm_ca"):
        # Conserver aussi les CA système (comme ARP).
        context.load_default_certs()
    opener = build_opener(ProxyHandler({}), HTTPSHandler(context=context), NoRedirect())
    try:
        with opener.open(Request(url, headers=headers), timeout=15) as result:
            raw = result.read(512 * 1024 + 1)
    except HTTPError as exc:
        if exc.code == 304 and known:
            return None
        reason = {404: "fiche inconnue, ou jeton révoqué ou remplacé", 503: "coffre scellé, bascule en cours ou aucun certificat valide",
                  403: "accès refusé, autoriser l'adresse de cette VM dans ACM (Accès HTTPS)"}.get(exc.code, "vérifier la fiche et le jeton")
        raise TaskError(f"ACM a répondu HTTP {exc.code} : {reason}.") from None
    except (URLError, OSError, ValueError) as exc:
        if isinstance(getattr(exc, "reason", exc), ssl.SSLCertVerificationError):
            raise TaskError("Certificat HTTPS d'ACM non vérifiable : renseigner la CA HTTPS d'ACM.") from None
        raise TaskError("ACM injoignable depuis cette VM : vérifier le DNS, le pare-feu et l'accès HTTPS d'ACM.") from None
    if len(raw) > 512 * 1024:
        raise TaskError("Réponse ACM trop volumineuse.")
    try:
        reply = json.loads(raw)
    except ValueError:
        reply = None
    if not isinstance(reply, dict):
        raise TaskError("Réponse ACM illisible.")
    return reply


def fetch(config, hostname, known=None, *, agent="AKRONYM"):
    """Vérifie transport, identité de la fiche ou de la source, empreinte, nom réellement servi et paire TLS."""
    url, source = config["url"], None
    if is_sources(url):
        index = _get(config, url, None, agent)
        sources = index.get("sources")
        if (index.get("status") != "index" or not isinstance(sources, list) or not all(
                isinstance(item, dict) and type(item.get("id")) is int and item["id"] > 0 and isinstance(item.get("label"), str)
                and isinstance(item.get("sans"), list) for item in sources)):
            raise TaskError("Réponse ACM inattendue : vérifier que la fiche est de type ARP.")
        source = choose(sources, config.get("host", ""), hostname)
        url = url.rstrip("/") + "/" + str(source["id"])
    result = _get(config, url, known, agent)
    if result is None:
        return None
    try:
        same = (result["source"] == source["id"] and result["label"] == source["label"]) if source else result["host"] == config["host"]
        if result["status"] != "available" or not same or not FINGERPRINT.fullmatch(result["fingerprint"]):
            raise ValueError()
        cert, key = tls_admin.validate(result["fullchain"], result["key"], hostname)
        if fingerprint(cert) != result["fingerprint"]:
            raise ValueError()
    except (ValueError, TypeError, KeyError, UnicodeError):
        raise TaskError("Réponse ACM invalide : fiche ou empreinte incohérente.") from None
    return cert, key, result["fingerprint"]
