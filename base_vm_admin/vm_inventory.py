"""Inventaire d'une VM AKRONYM pour la recherche de CVE faite par AkroSOC.

collect() lit les paquets RPM, les bibliothèques Python du produit, le noyau et le redémarrage en attente. Ni adresse, ni compte,
ni configuration. check() valide un inventaire reçu ; send() le transmet à AkroSOC avec le jeton de la VM."""
import importlib.metadata
import json
import os
import re
import socket
import ssl
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request

from . import os_updates

SCHEMA = 1
MAX_BYTES = 1024 * 1024
INTERVAL = 3 * 3600                    # un envoi toutes les trois heures suffit : AkroSOC cherche les CVE sans la VM
PRODUCTS = ("ACM", "ARP", "AKROSOC", "AKROKET")
QUERY = "%{SOURCERPM}|%{EPOCHNUM}|%{VENDOR}|%{NAME}|%{VERSION}-%{RELEASE}\\n"
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}")
VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+~^!:-]{0,127}")
LINK = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,79}")
LIMITS = {"rpm": 5000, "other": 1000, "python": 500}


class InventoryError(ValueError):
    """Message rédigé ici, affichable."""


def parse_rpm(text, kernel):
    """([source, epoch:version-révision] des paquets Rocky, [nom, version] des autres).

    Rocky publie ses avis par paquet source. Un ancien noyau resté installé n'est pas signalé : seul celui en cours compte."""
    rocky, other = set(), set()
    for line in text.splitlines():
        parts = line.strip().split("|")
        if len(parts) != 5 or parts[3] == "gpg-pubkey":
            continue
        source, epoch, vendor, name, version = parts
        if re.fullmatch(r"kernel(?:-(?:core|modules|modules-core|modules-extra|devel|uki-virt.*))?", name) and not kernel.startswith(version):
            continue
        found = re.fullmatch(r"(.+)-([^-]+)-([^-]+)\.(?:no)?src\.rpm", source)
        if "rocky" in vendor.lower() and found and epoch.isdecimal():
            rocky.add((found[1], "%s:%s-%s" % (epoch, found[2], found[3])))
        else:
            other.add((name, version))
    return sorted(map(list, rocky)), sorted(map(list, other))


def libraries(folders):
    """Bibliothèques Python des environnements du produit, nom normalisé comme sur PyPI."""
    found = set()
    for item in importlib.metadata.distributions(path=[str(f) for f in folders]):
        name, version = item.metadata["Name"], item.version
        if name and version:
            found.add((re.sub(r"[-_.]+", "-", name).lower(), version))
    return sorted(map(list, found))


def site_packages(venv):
    root = os.path.join(str(venv), "lib")
    try:
        return [os.path.join(root, name, "site-packages") for name in os.listdir(root) if name.startswith("python")]
    except OSError:
        return []


def os_release(path="/etc/os-release"):
    values = {}
    try:
        with open(path, encoding="utf-8") as handle:
            for line in handle:
                key, _, value = line.strip().partition("=")
                values[key] = value.strip("\"'")
    except OSError:
        pass
    return {"id": values.get("ID", ""), "version": values.get("VERSION_ID", "")}


def collect(product, version, venv, node=""):
    kernel = os.uname().release
    try:
        reply = subprocess.run(["rpm", "-qa", "--qf", QUERY], capture_output=True, text=True, timeout=120, check=False)
        text = reply.stdout if reply.returncode == 0 else ""
    except (OSError, subprocess.TimeoutExpired):
        text = ""
    rocky, other = parse_rpm(text, kernel)
    try:
        reboot = bool(os_updates.reboot_required()[0])
    except Exception:                       # noqa: BLE001 - information facultative
        reboot = False
    return check({"schema_version": SCHEMA, "product": product, "version": version, "node": node or socket.gethostname(), "os": os_release(),
                  "kernel": kernel, "reboot": reboot, "at": int(time.time()), "rpm": rocky, "other": other,
                  "python": libraries(site_packages(venv))})


def check(data):
    """Inventaire validé et réduit aux champs attendus, ou InventoryError."""
    def text(value, size, empty=False):
        if not isinstance(value, str) or len(value) > size or not (value or empty) or not value.isprintable():
            raise InventoryError("Inventaire invalide : champ texte.")
        return value

    def pairs(key):
        rows = data.get(key)
        if not isinstance(rows, list) or len(rows) > LIMITS[key]:
            raise InventoryError("Inventaire invalide : liste %s." % key)
        for row in rows:
            if not isinstance(row, list) or len(row) != 2 or not all(isinstance(x, str) for x in row) or not NAME.fullmatch(row[0]) or not VERSION.fullmatch(row[1]):
                raise InventoryError("Inventaire invalide : paquet.")
        return rows
    if not isinstance(data, dict) or data.get("schema_version") != SCHEMA:
        raise InventoryError("Format d'inventaire non pris en charge.")
    system = data.get("os")
    if data.get("product") not in PRODUCTS or not isinstance(system, dict) or type(data.get("reboot")) is not bool or type(data.get("at")) is not int:
        raise InventoryError("Inventaire invalide.")
    return {"schema_version": SCHEMA, "product": data["product"], "version": text(data.get("version"), 40), "node": text(data.get("node"), 128),
            "os": {"id": text(system.get("id"), 40, True), "version": text(system.get("version"), 40, True)}, "kernel": text(data.get("kernel"), 128),
            "reboot": data["reboot"], "at": data["at"], "rpm": pairs("rpm"), "other": pairs("other"), "python": pairs("python")}


# ------------------------------------------------------------------ transmission
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def link(values, previous=None):
    """Réglages vérifiés de la liaison : {url, link, token, ca}. Un secret vide conserve le précédent, sauf si l'adresse change."""
    previous = previous or {}
    url = str(values.get("url") or "").strip().rstrip("/")
    try:
        parts = urllib.parse.urlsplit(url)
        valid = parts.scheme == "https" and parts.hostname and parts.username is None and parts.password is None and not parts.path and not parts.query \
            and not parts.fragment and 1 <= (parts.port or 443) <= 65535 and not re.search(r"[\s\\\x00-\x1f]", url)
    except ValueError:
        valid = False
    if not valid or len(url) > 255:
        raise InventoryError("Adresse d'AkroSOC attendue : https://nom:8443, sans chemin.")
    ident = str(values.get("link") or "").strip()
    if not LINK.fullmatch(ident):
        raise InventoryError("Identifiant invalide : le copier depuis AkroSOC.")
    token = str(values.get("token") or "").strip()
    if not token:
        if not previous.get("token") or previous.get("url") != url or previous.get("link") != ident:
            raise InventoryError("Jeton obligatoire pour une nouvelle liaison.")
        token = previous["token"]
    if not re.fullmatch(r"[\x21-\x7e]{16,512}", token):
        raise InventoryError("Jeton invalide.")
    ca = str(values.get("ca") or "").strip() or ("" if values.get("clear_ca") == "on" else previous.get("ca", ""))
    try:
        if len(ca) > 32768:
            raise ValueError
        ssl.create_default_context(cadata=ca or None)
    except (ssl.SSLError, ValueError):
        raise InventoryError("Certificat de confiance invalide (PEM attendu).") from None
    return {"url": url, "link": ident, "token": token, "ca": ca}


def send(settings, data, timeout=20):
    """Transmet un inventaire. Lève InventoryError avec une cause lisible ; jamais le jeton."""
    exchange(settings, "/api/v1/appliance/inventory", data, timeout, "AkroSOC est trop ancien, le mettre à jour en 0.8.0 ou plus")


def exchange(settings, path, data, timeout=20, missing="AkroSOC est trop ancien pour cette demande", limit=16 * 1024 * 1024):
    """Demande à AkroSOC avec la liaison de la VM ; renvoie sa réponse JSON."""
    body = json.dumps(data, ensure_ascii=True, separators=(",", ":")).encode()
    if len(body) > MAX_BYTES:
        raise InventoryError("Envoi trop volumineux.")
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                             urllib.request.HTTPSHandler(context=ssl.create_default_context(cadata=settings.get("ca") or None)), NoRedirect())
        request = urllib.request.Request(settings["url"] + path, body, {
            "Content-Type": "application/json", "X-Appliance": settings["link"], "Authorization": "Bearer " + settings["token"]}, method="POST")
        with opener.open(request, timeout=timeout) as reply:
            if reply.status != 200:
                raise InventoryError("AkroSOC a répondu HTTP %d." % reply.status)
            raw = reply.read(limit + 1)
        if len(raw) > limit:
            raise InventoryError("Réponse d'AkroSOC trop volumineuse.")
        return json.loads(raw) if raw else None
    except urllib.error.HTTPError as error:
        reasons = {401: "identifiant ou jeton refusé", 404: missing, 400: "données refusées"}
        raise InventoryError("AkroSOC : %s (HTTP %d)." % (reasons.get(error.code, "envoi refusé"), error.code)) from None
    except InventoryError:
        raise
    except ssl.SSLCertVerificationError:
        raise InventoryError("Certificat HTTPS d'AkroSOC non reconnu : ajouter son certificat ou sa CA.") from None
    except json.JSONDecodeError:
        raise InventoryError("Réponse d'AkroSOC illisible.") from None
    except (OSError, ValueError) as error:
        if isinstance(getattr(error, "reason", None), ssl.SSLCertVerificationError):
            raise InventoryError("Certificat HTTPS d'AkroSOC non reconnu : ajouter son certificat ou sa CA.") from None
        raise InventoryError("AkroSOC injoignable : DNS, pare-feu ou certificat TLS.") from None
