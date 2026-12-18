"""Mises à jour du système Rocky Linux (dnf) : recherche avec avis de sécurité, installation, redémarrage.

Exécution root (outil privilégié du produit). Le produit garde l'orchestration qui lui est propre (mode
maintenance, verrou du cluster, unité et journal) et passe ses chemins et noms d'unités.

    check(state_path)                      recherche (dépôts rafraîchis, 3 essais), état écrit en JSON 0644
    status(state_path, log, unit)          dernier état, mise à jour en cours, redémarrage nécessaire, journal
    start_upgrade(scope, unit, log, recheck_command, before=())    dnf upgrade [--security] en tâche de fond
    reboot(log, busy_units=())             redémarrage dans 10 secondes
"""
import json
import os
import re
import time
from datetime import datetime

from .system import TaskError, run, tail_lines, transient, unit_active, write_json_atomic

DNF = ["dnf", "-q", "--setopt=timeout=20", "--setopt=retries=1"]
SCOPES = {"tout": "toutes", "securite": "sécurité"}
ADVISORY = re.compile(r"^[A-Z]{2,6}-\d{4}:\d+")
RETRY_DELAY = 60        # secondes entre deux essais de « dnf makecache » (dnf occupé, réseau pas prêt au démarrage)
DEV_PACKAGES = [
    {"name": "openssl", "arch": "x86_64", "evr": "1:3.2.2-6.el10_1", "repo": "baseos", "advisory": "RLSA-2026:0001",
     "severity": "Important/Sec.", "security": True},
    {"name": "tzdata", "arch": "noarch", "evr": "2026c-1.el10", "repo": "baseos", "advisory": "", "severity": "",
     "security": False}]


def nevra_name(nevra):
    """openssl-1:3.2.2-6.el10_0.x86_64 -> openssl"""
    base = nevra.rsplit(".", 1)[0]
    return base.rsplit("-", 2)[0] if base.count("-") >= 2 else base


def reboot_required(dev=False):
    """(nécessaire, raison) : dnf needs-restarting -r, sinon comparaison du noyau installé et du noyau en cours."""
    if dev:
        return False, ""
    code, out = run(["dnf", "-q", "needs-restarting", "-r"], 120)
    if code == 1:
        lines = [x.strip() for x in out.splitlines() if x.strip() and not x.startswith("Reboot")]
        return True, ", ".join(lines)[:300] or "redémarrage conseillé"
    if code == 0:
        return False, ""
    code, latest = run(["rpm", "-q", "--last", "kernel-core"], 60)
    latest = latest.split()[0].replace("kernel-core-", "") if code == 0 and latest.strip() else ""
    running = os.uname().release
    return bool(latest) and latest != running, ("noyau %s installé, %s en cours" % (latest, running) if latest else "")


def parse_upgrades(text):
    packages = {}
    for line in text.splitlines():
        parts = line.strip().split("|")
        if len(parts) == 4:
            packages[(parts[0], parts[1])] = {"name": parts[0], "arch": parts[1], "evr": parts[2], "repo": parts[3],
                                              "advisory": "", "severity": "", "security": False}
    return packages


def apply_advisories(packages, text):
    """Lignes de « dnf updateinfo list --updates » : avis, gravité, paquet."""
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 3 or not ADVISORY.match(parts[0]):
            continue
        name, arch = nevra_name(parts[-1]), parts[-1].rsplit(".", 1)[-1]
        for key in ((name, arch), (name, "noarch")):
            if key in packages:
                security = "Sec" in parts[1] or parts[0][2:4] == "SA"
                packages[key].update(advisory=parts[0], severity=parts[1],
                                     security=security or packages[key]["security"])


def check(state_path, retries=3, retry_delay=None, dev=False):
    """Mises à jour disponibles. security vaut None si les avis sont illisibles (security_error renseigné)."""
    result = {"checked": int(time.time()), "packages": [], "error": ""}
    if dev:
        result["packages"] = [dict(p) for p in DEV_PACKAGES]
    else:
        delay = RETRY_DELAY if retry_delay is None else retry_delay
        for attempt in range(max(1, retries)):
            code, out = run(DNF + ["makecache", "--refresh"], 300)
            if code == 0 or attempt == retries - 1:
                break
            time.sleep(delay)
        if code != 0:
            result["error"] = "dépôts injoignables : " + " ".join(out.strip().splitlines()[-2:])[:300]
        else:
            code, out = run(DNF + ["repoquery", "--upgrades", "--latest-limit=1",
                                   "--qf", "%{name}|%{arch}|%{evr}|%{repoid}"], 300)
            if code != 0:
                result["error"] = "dnf repoquery : " + out.strip()[-300:]
            packages = parse_upgrades(out)
            code, out = run(DNF + ["updateinfo", "list", "--updates"], 300)
            if code != 0:
                result["security_error"] = "dnf updateinfo : " + out.strip()[-300:]
            else:
                apply_advisories(packages, out)
            result["packages"] = sorted(packages.values(), key=lambda item: (not item["security"], item["name"]))
    result["count"] = len(result["packages"])
    result["security"] = (None if result.get("security_error")
                          else sum(1 for item in result["packages"] if item["security"]))
    result["kernel"] = any(item["name"].startswith("kernel") for item in result["packages"])
    write_json_atomic(state_path, json.dumps(result))
    return result


def os_name(path="/etc/os-release"):
    try:
        with open(path, encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("PRETTY_NAME="):
                    return line.split("=", 1)[1].strip().strip('"')
    except OSError:
        pass
    return ""


def status(state_path, log, unit, dev=False):
    """unit : unité de la mise à jour (sans .service). log : liste des dernières lignes du journal."""
    try:
        with open(state_path, encoding="utf-8") as handle:
            last = json.load(handle)
    except (OSError, ValueError):
        last = None
    need, why = reboot_required(dev)
    try:
        with open("/proc/uptime") as handle:
            uptime = int(float(handle.read().split()[0]))
    except (OSError, ValueError):
        uptime = 0
    return {"last": last, "running": False if dev else unit_active(unit + ".service"), "reboot": need,
            "reboot_reason": why, "kernel": os.uname().release, "uptime": uptime, "os": os_name(),
            "log": tail_lines(log)}


def upgrade_script(scope, recheck_command, before=()):
    """Script de la mise à jour : `before` (ex. mode maintenance), dnf, redémarrage nécessaire, nouvelle recherche."""
    if scope not in SCOPES:
        raise TaskError("Portée inconnue.")
    dnf = "dnf -y --setopt=timeout=30 upgrade" + (" --security" if scope == "securite" else "")
    return "; ".join([
        "set -o pipefail", 'echo "=== $(date -Is) mise à jour du système (%s)"' % SCOPES[scope], *before,
        dnf + "; rc=$?", 'echo "=== $(date -Is) dnf terminé (code $rc)"',
        "if dnf -q needs-restarting -r >/dev/null 2>&1; then echo '=== pas de redémarrage nécessaire'; "
        "else echo '=== REDÉMARRAGE NÉCESSAIRE (noyau ou bibliothèques système)'; fi",
        recheck_command + " >/dev/null 2>&1 || true", "exit $rc"])


def start_upgrade(scope, unit, log, recheck_command, before=(), busy_units=(), dev=False):
    """busy_units : unités qui interdisent la mise à jour (ex. mise à jour du produit en cours)."""
    script = upgrade_script(scope, recheck_command, before)
    for busy in busy_units:
        if not dev and unit_active(busy):
            raise TaskError("Une autre opération est en cours (%s)." % busy)
    if dev:
        with open(log, "a", encoding="utf-8") as handle:
            handle.write("=== mise à jour simulée (développement) : %s\n" % SCOPES[scope])
        return {"started": scope}
    transient(unit, log, script)
    return {"started": scope}


def reboot(log, busy_units=(), unit="", dev=False):
    """Redémarrage dans 10 secondes (le temps de répondre à l'interface), noté dans le journal."""
    for busy in busy_units:
        if not dev and unit_active(busy):
            raise TaskError("Opération en cours : attendre la fin.")
    if dev:
        return {"reboot": True, "dev": True}
    with open(log, "a", encoding="utf-8") as handle:
        handle.write("=== %s redémarrage demandé depuis l'interface\n" % datetime.now().isoformat(timespec="seconds"))
    code, out = run(["systemd-run"] + (["--unit=" + unit] if unit else []) +
                    ["--on-active=10", "--collect", "--quiet", "systemctl", "reboot"], 20)
    if code != 0:
        raise TaskError("Redémarrage impossible : " + out.strip()[-200:])
    return {"reboot": True}
