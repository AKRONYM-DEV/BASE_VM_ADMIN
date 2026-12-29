"""États du menu Administration : une seule règle et un seul vocabulaire pour ACM, ARP et AkroSOC.

    ok   (vert)  : en ordre            todo (jaune) : à regarder
    err  (rouge) : ne fonctionne pas   info (gris)  : fonction facultative non utilisée, ou simple information

Le produit fournit des faits (nombres, dates, booléens) ; ce module choisit la couleur et le texte. Une lecture
impossible n'est jamais verte. collect() isole chaque lecture : une erreur ne casse pas la page.
"""
import time
from datetime import datetime

CERT_WARN_DAYS, CERT_CRIT_DAYS = 30, 7
BACKUP_MAX_DAYS = 3
UNREADABLE = ("err", "État illisible")


def collect(readers):
    """{clé: fonction sans argument renvoyant un état, ou None pour n'en afficher aucun} -> {clé: état}."""
    states = {}
    for key, read in readers.items():
        try:
            value = read()
        except Exception:                       # noqa: BLE001 - une lecture en échec ne doit pas masquer le menu
            value = UNREADABLE
        if value:
            states[key] = value
    return states


def _n(count, one, many=""):
    return str(count) + " " + (one if count < 2 else many or one + "s")


def _epoch(value):
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        return float(value)
    return datetime.fromisoformat(str(value).replace("Z", "+00:00")).timestamp()


def _day(at):
    return datetime.fromtimestamp(at).strftime("%d/%m/%Y %H:%M")


def https(name="", expires=None, *, self_signed=False, now=None):
    """Certificat de l'interface. expires : époque ou date ISO."""
    if not name:
        return "err", "Aucun certificat"
    at = _epoch(expires)
    if at is not None:
        days = int((at - (now or time.time())) // 86400)
        if days < 0:
            return "err", "Certificat expiré"
        if days < CERT_WARN_DAYS:
            return "err" if days < CERT_CRIT_DAYS else "todo", "Expire dans " + _n(days, "jour")
    if self_signed:
        return "todo", "Certificat autosigné"
    return "ok", name + (", jusqu’au " + datetime.fromtimestamp(at).strftime("%d/%m/%Y") if at is not None else "")


def feature(on, label=""):
    """Fonction facultative : activée ou non."""
    return ("ok", label or "Activé") if on else ("info", "Désactivé")


def acm(count, failed=0):
    if failed:
        return "err", _n(failed, "abonnement") + " en échec"
    return ("ok", _n(count, "abonnement")) if count else ("info", "Aucun abonnement")


def access(networks, *, opened=False):
    """Réseaux d'administration autorisés (nombre)."""
    if opened or not networks:
        return "todo", "Ouvert à tous les réseaux"
    return "ok", _n(networks, "réseau autorisé", "réseaux autorisés")


def network(address, *, pending=False):
    return ("todo", "Modification à confirmer") if pending else ("ok", address)


def users(total, without):
    """Comptes locaux actifs ; without : administrateurs sans 2FA."""
    if without:
        names = ", ".join(sorted(without))
        return "todo", "Sans 2FA : " + (names if len(names) <= 60 else _n(len(without), "compte"))
    return "ok", _n(total, "compte") + ", 2FA active"


def security(required, without, extra=None):
    """required : 2FA imposée à tous les admins ; extra : état propre au produit (ex. secrets au repos), prioritaire s'il est mauvais."""
    if extra and extra[0] in ("err", "todo"):
        return extra
    if not required and without:
        return "todo", "2FA facultative"
    return "ok", "2FA " + ("obligatoire" if required else "active") + (", " + extra[1] if extra else "")


def ssh(key_only):
    return ("ok", "Clé uniquement") if key_only else ("todo", "Mot de passe accepté")


def alerts(channels, severities=()):
    """channels : libellés des canaux actifs ; severities : gravité de chaque alerte en cours."""
    severities = list(severities)
    if severities:
        serious = any(s in ("critical", "crit", "error") for s in severities)
        return "err" if serious else "todo", _n(len(severities), "alerte") + " en cours"
    return ("ok", "Aucune alerte · " + ", ".join(channels)) if channels else ("todo", "Aucun canal de notification")


def backups(key, last_ok=None, *, failed=False, now=None):
    if not key:
        return "todo", "Clé de sauvegarde à générer"
    if failed:
        return "err", "Dernière sauvegarde en échec"
    at = _epoch(last_ok)
    if at is None:
        return "todo", "Aucune sauvegarde"
    if (now or time.time()) - at > BACKUP_MAX_DAYS * 86400:
        return "todo", "Dernière le " + _day(at) + " : trop ancienne"
    return "ok", "Dernière le " + _day(at)


def updates(version, *, available="", checked=True, reboot=False, security=0, count=0, running=False, failed=False):
    version = str(version or "").lstrip("v")
    if failed:
        return "err", "Dernière opération en échec"
    if running:
        return "info", "Mise à jour en cours"
    if reboot:
        return "todo", "Redémarrage nécessaire"
    if available:
        return "todo", "Version " + str(available).lstrip("v") + " disponible"
    if security:
        return "todo", _n(security, "correctif") + " de sécurité du système"
    if not checked:
        return "todo", "Version " + version + " · jamais vérifié"
    return "ok", "À jour (" + version + ")" + (" · " + _n(count, "mise") + " à jour du système" if count else "")


def cleanup(count, *, running=False, failed=False):
    """Composants Rocky inutiles encore présents."""
    if running:
        return "info", "Nettoyage en cours"
    if failed:
        return "err", "Dernier nettoyage en échec"
    return ("todo", _n(count, "composant") + " à retirer") if count else ("ok", "Aucun")


def cortex(installed="", *, failed=False, running=False):
    if running:
        return "info", "Installation en cours"
    if not installed:
        return "info", "Non installé"
    return ("err", "Service arrêté") if failed else ("ok", str(installed)[:60])


def vault(sealed, *, reachable=True, automatic=False):
    if not reachable:
        return "err", "Injoignable"
    if sealed:
        return "err", "Scellé"
    return "ok", "Déverrouillé" + (" par le vTPM" if automatic else "")


def info(label):
    return "info", label
