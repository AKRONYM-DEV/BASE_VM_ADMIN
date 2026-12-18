"""Outils système communs (root) : commandes, unités systemd transitoires, journaux, empreintes.

Bibliothèque standard uniquement. Utilisé par os_updates et cortex ; les produits peuvent s'en servir aussi.
"""
import hashlib
import os
import subprocess

ENV = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin", "LANG": "C.UTF-8"}


class TaskError(Exception):
    """Refus ou échec présentable tel quel à l'administrateur."""


def run(argv, timeout=300, stdin=None):
    """(code, sortie standard + erreur). 124 : délai dépassé ; 127 : commande absente."""
    try:
        p = subprocess.run(argv, input=stdin, capture_output=True, text=True, timeout=timeout, env=ENV, check=False)
    except subprocess.TimeoutExpired:
        return 124, "délai dépassé"
    except (FileNotFoundError, PermissionError) as error:
        return 127, str(error)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def unit_active(unit):
    """Unité systemd active ou en démarrage (nom complet, ex. acm-os-upgrade.service)."""
    _, out = run(["systemctl", "is-active", unit], 10)
    return out.strip() in ("active", "activating")


def transient(unit, log, script, max_seconds=3600):
    """Script bash dans une unité transitoire (survit à l'interface), sortie ajoutée au journal `log`."""
    if unit_active(unit + ".service"):
        raise TaskError("Une opération est déjà en cours.")
    code, out = run(["systemd-run", "--unit=" + unit, "--collect", "--quiet", "--property=UMask=0077",
                     "--property=StandardOutput=append:" + log, "--property=StandardError=append:" + log,
                     "--property=RuntimeMaxSec=%d" % max_seconds, "/usr/bin/bash", "-c", script], 30)
    if code != 0:
        raise TaskError("Lancement impossible : " + out.strip()[-200:])


def tail_lines(path, lines=120):
    """Dernières lignes d'un journal (64 Kio lus au plus) ; [] s'il est absent."""
    try:
        with open(path, "rb") as handle:
            handle.seek(0, 2)
            handle.seek(max(0, handle.tell() - 64 * 1024))
            data = handle.read().decode("utf-8", "replace")
    except OSError:
        return []
    return data.splitlines()[-lines:]


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def write_json_atomic(path, text, mode=0o644):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as handle:
        handle.write(text)
    os.chmod(tmp, mode)
    os.replace(tmp, path)
