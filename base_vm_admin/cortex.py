"""Agent Cortex XDR : contrôle d'une archive .tar.gz (un paquet .rpm et cortex.conf), installation, état.

Exécution root. L'archive est déposée par l'interface du produit ; ici, rien de l'archive n'est exécuté avant
contrôle : fichiers ordinaires seulement, chemins relatifs, un .rpm au nom sûr et un cortex.conf, tailles
bornées, empreintes internes du paquet (rpm -K). Extraction dans un dossier root 0700 propre au produit.

    check(archive, expected_sha256, workdir)       contrôle + extraction ; informations du paquet (paquet.json)
    prepared(workdir)                              paquet prêt, sinon None
    start_install(workdir, unit, log)              /etc/panw/cortex.conf puis rpm -i (rpm -U si déjà installé)
    status(workdir, unit, log)                     paquets installés, services, cytool, journal

dev=True (tests du produit sans root) : pas d'appel à rpm ni systemd, état simulé dans dev_file.
"""
import json
import os
import re
import shutil
import tarfile
import time

from .system import TaskError, run, sha256_file, tail_lines, transient, unit_active

MAX_SIZE = 2 * 1024 ** 3
RPM_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,200}\.rpm")
PACKAGE_NAME = re.compile(r"[A-Za-z0-9._+-]{1,100}")
CONF_TARGET = "/etc/panw/cortex.conf"


class CortexError(TaskError):
    pass


def prepared(workdir):
    try:
        with open(os.path.join(workdir, "paquet.json"), encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return None


def _members(archive, max_size):
    members = archive.getmembers()
    if len(members) > 50:
        raise CortexError("Archive inattendue : plus de 50 éléments.")
    rpm = conf = None
    total = 0
    for member in members:
        name = os.path.basename(member.name.rstrip("/"))
        if member.isdir():
            continue
        if not member.isfile():
            raise CortexError("Élément refusé (lien ou fichier spécial) : %s" % member.name[:100])
        if member.name.startswith("/") or ".." in member.name.split("/"):
            raise CortexError("Chemin refusé : %s" % member.name[:100])
        total += member.size
        if name.lower().endswith(".rpm"):
            if rpm:
                raise CortexError("Plusieurs paquets .rpm dans l'archive.")
            if not RPM_NAME.fullmatch(name):
                raise CortexError("Nom de paquet refusé : %s" % name[:100])
            rpm = member
        elif name == "cortex.conf":
            if conf:
                raise CortexError("Plusieurs cortex.conf dans l'archive.")
            conf = member
    if not rpm or not conf:
        raise CortexError("L'archive doit contenir un paquet .rpm et cortex.conf.")
    if total > max_size or conf.size > 1024 * 1024:
        raise CortexError("Archive trop grande.")
    if conf.size == 0 or rpm.size == 0:
        raise CortexError("cortex.conf ou le paquet .rpm est vide.")
    return rpm, conf


def check(archive_path, expected, workdir, max_size=MAX_SIZE, dev=False):
    """Contrôle et extraction. version = « version-release » du paquet (comparée aux paquets installés)."""
    if not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise CortexError("Empreinte invalide.")
    if not os.path.isfile(archive_path) or os.path.islink(archive_path):
        raise CortexError("Aucune archive reçue.")
    digest = sha256_file(archive_path)
    if digest != expected:
        raise CortexError("Archive altérée depuis l'envoi (empreinte différente).")
    try:
        with tarfile.open(archive_path, "r:gz") as archive:
            rpm, conf = _members(archive, max_size)
            if os.path.isdir(workdir):
                shutil.rmtree(workdir)
            os.makedirs(workdir, mode=0o700)
            os.chmod(workdir, 0o700)
            rpm_name = os.path.basename(rpm.name)
            for member, target in ((rpm, rpm_name), (conf, "cortex.conf")):
                source = archive.extractfile(member)
                path = os.path.join(workdir, target)
                with open(path, "wb") as handle:
                    shutil.copyfileobj(source, handle, 1024 * 1024)
                os.chmod(path, 0o600)
    except (tarfile.TarError, EOFError, OSError) as error:
        raise CortexError("Archive illisible (.tar.gz attendu) : %s" % error) from None
    rpm_path = os.path.join(workdir, rpm_name)
    conf_path = os.path.join(workdir, "cortex.conf")
    info = {"rpm": rpm_name, "sha256": digest, "size": os.path.getsize(archive_path),
            "conf_sha256": sha256_file(conf_path), "conf_size": os.path.getsize(conf_path),
            "checked": int(time.time()), "machine": os.uname().machine}
    if dev:
        fields = ["cortex-agent", "0.0.dev", "1", "x86_64", "(développement)"]
    else:
        code, out = run(["rpm", "-qp", "--nosignature", "--qf", "%{NAME}|%{VERSION}|%{RELEASE}|%{ARCH}|%{SUMMARY}",
                         rpm_path], 120)
        fields = out.strip().splitlines()[-1].split("|") if code == 0 and out.strip() else []
        if len(fields) != 5:
            shutil.rmtree(workdir)
            raise CortexError("Paquet .rpm illisible : " + out.strip()[-200:])
        code, _ = run(["rpm", "-K", "--nosignature", rpm_path], 120)
        if code != 0:
            shutil.rmtree(workdir)
            raise CortexError("Paquet .rpm corrompu (empreintes internes incorrectes).")
    info.update(name=fields[0], version="%s-%s" % (fields[1], fields[2]), release=fields[2], arch=fields[3],
                summary=fields[4][:200], digests_ok=True)
    if fields[3] not in ("noarch", os.uname().machine):
        info["warning"] = "Paquet %s pour une machine %s." % (fields[3], os.uname().machine)
    with open(os.path.join(workdir, "paquet.json"), "w", encoding="utf-8") as handle:
        json.dump(info, handle)
    return info


def installed(dev=False, dev_file=None):
    """Paquets cortex* / traps* installés : [{name, version (version-release), installed (horodatage)}]."""
    if dev:
        try:
            with open(dev_file, encoding="utf-8") as handle:
                return json.load(handle)
        except (OSError, ValueError, TypeError):
            return []
    _, out = run(["rpm", "-qa", "--qf", "%{NAME}|%{VERSION}-%{RELEASE}|%{INSTALLTIME}\n"], 120)
    found = []
    for line in out.splitlines():
        parts = line.split("|")
        if len(parts) == 3 and parts[0].startswith(("cortex", "traps")):
            found.append({"name": parts[0], "version": parts[1], "installed": int(parts[2]) if parts[2].isdigit() else 0})
    return found


def install_script(package, workdir):
    path, conf = os.path.join(workdir, package["rpm"]), os.path.join(workdir, "cortex.conf")
    return "; ".join([
        "set -e", 'echo "=== $(date -Is) installation de %s"' % package["rpm"],
        "install -d -m 755 -o root -g root /etc/panw",
        "install -m 640 -o root -g root %s %s" % (conf, CONF_TARGET),
        "restorecon -R /etc/panw || true", "echo '%s en place'" % CONF_TARGET,
        "if rpm -q %(n)s >/dev/null 2>&1; then rpm -Uvh %(p)s; else rpm -ivh %(p)s; fi" % {"n": package["name"], "p": path},
        'echo "=== $(date -Is) installation terminée"', "rpm -q %s" % package["name"]])


def start_install(workdir, unit, log, dev=False, dev_file=None):
    package = prepared(workdir)
    if not package:
        raise CortexError("Aucun paquet prêt : envoyer d'abord l'archive.")
    path, conf = os.path.join(workdir, package.get("rpm", "")), os.path.join(workdir, "cortex.conf")
    if not (RPM_NAME.fullmatch(package.get("rpm", "")) and PACKAGE_NAME.fullmatch(package.get("name", ""))
            and os.path.isfile(path) and os.path.isfile(conf)):
        raise CortexError("Paquet préparé incomplet : renvoyer l'archive.")
    if any(item["name"] == package["name"] and item["version"] == package["version"]
           for item in installed(dev, dev_file)):
        raise CortexError("Cette version (%s) est déjà installée." % package["version"])
    if dev:
        with open(dev_file, "w", encoding="utf-8") as handle:
            json.dump([{"name": package["name"], "version": package["version"], "installed": int(time.time())}], handle)
        with open(log, "a", encoding="utf-8") as handle:
            handle.write("=== installation simulée (développement) %s\n" % package["rpm"])
        return {"started": package["rpm"]}
    transient(unit, log, install_script(package, workdir), 1800)
    return {"started": package["rpm"]}


def status(workdir, unit, log, dev=False, dev_file=None, conf_path=CONF_TARGET):
    services = []
    cytool = ""
    if not dev:
        _, out = run(["systemctl", "list-units", "--type=service", "--all", "--no-legend", "--plain",
                      "traps*", "cortex*"], 30)
        for line in out.splitlines():
            parts = line.split(None, 4)
            if len(parts) >= 4:
                services.append({"unit": parts[0], "load": parts[1], "active": parts[2], "sub": parts[3]})
        if os.path.exists("/opt/traps/bin/cytool"):
            _, cytool = run(["/opt/traps/bin/cytool", "runtime", "query"], 30)
            cytool = cytool.strip()[-3000:]
    return {"installed": installed(dev, dev_file), "services": services,
            "running": False if dev else unit_active(unit + ".service"), "package": prepared(workdir),
            "log": tail_lines(log, 80), "cytool": cytool, "conf_present": os.path.exists(conf_path)}
