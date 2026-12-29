"""Composants Rocky Linux inutiles sur une appliance : recherche, simulation et désinstallation. Exécuté par root.

    status(state, unit)            simulation complète (rien n'est modifié) et résultat du dernier nettoyage
    count()                        nombre de composants présents, sans simulation (menu)
    start(digest, ...)             désinstallation en tâche de fond de ce qui a été affiché, et de rien d'autre

La liste est fermée : un paquet qui n'y figure pas ne part que comme dépendance devenue inutile. Un retrait qui emporterait un
paquet protégé, installé volontairement ou venant d'un autre éditeur est abandonné pour tout son composant.
La simulation utilise la bibliothèque de dnf avec le Python du système, hors ligne.
"""
import fnmatch
import hashlib
import json
import os
import re
import shlex
import sys
import time
from pathlib import Path

if __package__:
    from . import firewall
    from .system import TaskError, run, transient, unit_active, write_json_atomic
else:                                   # tâche de fond : python3 -I .../base_vm_admin/cleanup.py run
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from base_vm_admin import firewall
    from base_vm_admin.system import TaskError, run, transient, unit_active, write_json_atomic

# (clé, nom, raison, paquets). Les bibliothèques partagées ne sont pas listées : dnf retire celles qui ne servent plus.
COMPONENTS = (
    ("cockpit", "Cockpit", "Administration à distance de la VM, ouverte sur le port 9090", ("cockpit", "cockpit-*")),
    ("legacy", "Anciens services réseau", "Échanges en clair ou accès sans contrôle",
     ("telnet-server", "telnet", "rsh", "rsh-server", "ypserv", "ypbind", "tftp-server", "vsftpd", "xinetd", "talk-server")),
    ("discovery", "Annonce sur le réseau", "Avahi et WSDD font connaître la VM au voisinage", ("avahi", "avahi-tools", "wsdd")),
    ("containers", "Conteneurs", "Podman et Buildah ne servent à aucun de nos produits",
     ("podman", "podman-*", "buildah", "skopeo", "netavark", "aardvark-dns", "passt", "passt-selinux", "catatonit")),
    ("desktop", "Bureau graphique", "Bureau, navigateur et partage d'écran sur un serveur",
     ("gdm", "gnome-*", "firefox", "mutter", "nautilus*", "xorg-x11-server-Xwayland", "flatpak*", "xdg-desktop-portal*", "orca", "ptyxis",
      "papers*", "loupe", "snapshot", "baobab", "yelp*", "evolution-data-server*", "gvfs*", "tracker*", "ibus*", "open-vm-tools-desktop",
      "spice-vdagent", "speech-dispatcher*", "brltty", "pipewire*", "wireplumber*", "switcheroo-control", "tuned-ppd", "nm-connection-editor",
      "rocky-backgrounds", "PackageKit-gtk3-module", "PackageKit-gstreamer-plugin")),
    ("printing", "Impression et numérisation", "Aucune imprimante ni scanner sur une appliance",
     ("cups", "cups-browsed", "cups-client", "cups-filters*", "cups-ipptool", "cups-pk-helper", "sane-*", "libsane-*", "hplip*", "ipp-usb",
      "gutenprint*", "foomatic*", "system-config-printer*", "ghostscript*", "enscript", "paps")),
    ("radio", "Bluetooth, Wi-Fi et modem", "Matériel absent d'une VM",
     ("bluez", "bluez-obexd", "ModemManager", "NetworkManager-wifi", "NetworkManager-wwan", "NetworkManager-bluetooth", "NetworkManager-adsl",
      "wpa_supplicant")),                # pas « iw » : tuned en dépend
    ("packagekit", "PackageKit", "Installe des paquets à la demande de Cockpit ou du bureau", ("PackageKit", "PackageKit-*")),
)
# Jamais retirés, même comme dépendance : démarrage, accès, réseau, sécurité, hyperviseur et composants des produits.
PROTECTED = re.compile(
    r"(kernel|systemd|openssh|openssl|firewalld|selinux-policy|policycoreutils|libselinux|dnf|libdnf|yum|rpm|nginx|postgresql|keepalived|git|sudo|"
    r"polkit|dbus|audit|rsyslog|chrony|cronie|crontabs|lvm2|device-mapper|cryptsetup|clevis|luksmeta|tpm2-|mdadm|iscsi-initiator-utils|xfsprogs|"
    r"e2fsprogs|grub2|grubby|shim|efibootmgr|dracut|microcode_ctl|hyperv|sssd|authselect|pam|shadow-utils|bash|coreutils|util-linux|procps-ng|"
    r"iproute|iputils|kexec-tools|kdump-utils|gcc|glibc|crypto-policies|ca-certificates|python3-(libs|dnf|firewall|pip|nftables|rpm)|rocky-)"
    r".*|python3|curl|tar|tcpdump|nftables|iptables-nft|NetworkManager(-libnm|-tui|-config-server)?|open-vm-tools|qemu-guest-agent|make|.*-devel|"
    r".*-firmware|setroubleshoot-server|tuned|wget|jq")
CONTAINERS = Path("/var/lib/containers/storage/overlay-containers")
PYTHON = "/usr/bin/python3"
# Lit des groupes [noms, retirer les dépendances inutiles] sur l'entrée standard ; rend pour chacun la transaction complète calculée par dnf.
SOLVER = r"""
import json, sys
import dnf
result = []
for names, clean in json.load(sys.stdin):
    base = dnf.Base()
    try:
        base.conf.read()
        base.conf.clean_requirements_on_remove = clean
        base.fill_sack(load_system_repo=True, load_available_repos=False)
        for name in names:
            base.remove(name)
        base.resolve(allow_erasing=True)
        gone = [{"name": p.name, "size": p.installsize, "user": p.reason == "user", "vendor": p.vendor or ""}
                for p in (base.transaction.remove_set if base.transaction else ())]
        result.append({"remove": sorted(gone, key=lambda p: p["name"])})
    except Exception as error:
        result.append({"error": " ".join(str(error).split())[:300] or type(error).__name__})
    finally:
        base.close()
print(json.dumps(result))
"""


def installed():
    code, text = run(["rpm", "-qa", "--qf", "%{NAME}\\n"], 60)
    if code:
        raise TaskError("Liste des paquets illisible.")
    return sorted(set(text.split()))


def present(names=None):
    """{clé: paquets de la liste réellement installés}."""
    names = installed() if names is None else names
    found = {key: [n for n in names if any(fnmatch.fnmatchcase(n, p) for p in patterns)] for key, _, _, patterns in COMPONENTS}
    # PackageKit-gtk3-module appartient au bureau : un paquet n'est compté qu'une fois.
    seen, result = set(), {}
    for key, items in found.items():
        items = [n for n in items if n not in seen]
        seen.update(items)
        if items:
            result[key] = items
    return result


def count():
    return len([key for key in present() if key != "containers" or not in_use()])


def in_use():
    """Des conteneurs existent sur cette VM : ne rien retirer."""
    try:
        return any(p.is_dir() for p in CONTAINERS.iterdir())
    except OSError:
        return False


def solve(groups):
    code, text = run([PYTHON, "-I", "-c", SOLVER], 120, stdin=json.dumps(groups))
    try:
        result = json.loads(text.strip().splitlines()[-1])
        if code or len(result) != len(groups):
            raise ValueError
        return result
    except (ValueError, IndexError, TypeError):
        raise TaskError("Simulation impossible : dnf ne répond pas ou est déjà utilisé.") from None


def unsafe(package):
    """Paquet hors liste qui ne doit pas partir : protégé, installé volontairement ou d'un autre éditeur."""
    return bool(PROTECTED.fullmatch(package["name"]) or package["user"] or (package["vendor"] and "rocky" not in package["vendor"].lower()))


def simulate(groups):
    """Une transaction par groupe : les paquets visés et leurs dépendances devenues inutiles, sauf les paquets à garder.

    La seconde passe vérifie que cette liste exacte ne force aucun autre départ ; sinon, seuls les paquets visés sont retenus."""
    if not groups:
        return []
    result = solve([[names, True] for names in groups])
    wanted = [sorted({p["name"] for p in answer.get("remove", []) if p["name"] in names or not unsafe(p)} | set(names))
              for names, answer in zip(groups, result)]
    result = solve([[names, False] for names in wanted])
    again = [i for i, names in enumerate(groups) if refused(result[i], names)]
    if again:
        for i, answer in zip(again, solve([[groups[i], False] for i in again])):
            result[i] = answer
    return result


def refused(answer, targets):
    """Raison de ne pas appliquer cette transaction, ou ''."""
    if answer.get("error"):
        return "dnf refuse ce retrait : " + answer["error"]
    kept = [p["name"] for p in answer["remove"] if p["name"] not in targets and unsafe(p)]
    if kept:
        return "retirerait aussi " + ", ".join(kept[:6]) + (" et " + str(len(kept) - 6) + " autres" if len(kept) > 6 else "")
    missing = [t for t in targets if t not in {p["name"] for p in answer["remove"]}]
    return "dnf ne retire pas " + ", ".join(missing[:6]) if missing else ""


def plan():
    """Ce qui serait retiré. {"components": [{key, label, reason, packages, blocked}], "remove", "extra", "size", "digest"}."""
    found, rows = present(), []
    for key, label, reason, _ in COMPONENTS:
        if key in found:
            rows.append({"key": key, "label": label, "reason": reason, "packages": found[key],
                         "blocked": "des conteneurs existent sur cette VM" if key == "containers" and in_use() else ""})

    def together():
        targets = sorted({p for row in rows if not row["blocked"] for p in row["packages"]})
        return targets, simulate([targets])[0] if targets else {"remove": []}
    targets, answer = together()
    why = refused(answer, targets)
    if why:                             # un composant pose problème : les examiner un par un, puis garder les autres
        open_rows = [row for row in rows if not row["blocked"]]
        for row, single in zip(open_rows, simulate([row["packages"] for row in open_rows])):
            row["blocked"] = refused(single, row["packages"])
        targets, answer = together()
        why = refused(answer, targets)
        if why:
            for row in rows:
                row["blocked"] = row["blocked"] or why
            targets, answer = [], {"remove": []}
    names = [p["name"] for p in answer["remove"]]
    return {"components": rows, "remove": names, "extra": [n for n in names if n not in targets],
            "size": sum(p["size"] for p in answer["remove"]), "digest": hashlib.sha256("\n".join(names).encode()).hexdigest() if names else ""}


def read(state):
    try:
        value = json.loads(Path(state).read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def status(state, unit):
    running = unit_active(unit + ".service")
    result = {"running": running, "last": read(state)}
    if not running:
        try:
            result["plan"] = plan()
        except (TaskError, OSError) as error:
            result["error"] = str(error)[:300]
    return result


def start(digest, *, state, unit, log, services, busy_units=()):
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise TaskError("Actualiser la page avant de confirmer.")
    for busy in busy_units:
        if unit_active(busy):
            raise TaskError("Une autre opération est en cours (%s)." % busy)
    command = [PYTHON, "-I", os.path.abspath(__file__), "run", digest, state, ",".join(services)]
    transient(unit, log, " ".join(shlex.quote(part) for part in command), 1800)
    return {"started": True}


def active(services):
    return [s for s in services if unit_active(s)]


def apply(digest, state, services):
    """Tâche de fond : recalcule, compare à ce qui a été confirmé, désinstalle, puis contrôle les services du produit."""
    result = {"at": int(time.time()), "removed": [], "size": 0, "error": ""}
    try:
        current = plan()
        if current["digest"] != digest:
            raise TaskError("Les paquets ont changé depuis l'affichage. Rien n'a été retiré : actualiser la page et recommencer.")
        names, before = current["remove"], active(services)
        if "gdm" in names:
            run(["systemctl", "set-default", "multi-user.target"], 30)
        print("Désinstallation de", len(names), "paquets :", " ".join(names), flush=True)
        code, text = run(["dnf", "-y", "--disablerepo=*", "--setopt=clean_requirements_on_remove=False", "remove", *names], 1500)
        print(text[-6000:], flush=True)
        left = set(installed())
        result["removed"] = [n for n in names if n not in left]
        if code:
            raise TaskError("dnf a échoué (code %d) : voir le journal." % code)
        result["size"] = current["size"]
        run(["systemctl", "daemon-reload"], 60)
        if "cockpit" in names or "cockpit-ws" in names:
            close_port()
        stopped = [s for s in before if not unit_active(s)]
        for service in stopped:
            run(["systemctl", "start", service], 120)
        failed = [s for s in stopped if not unit_active(s)]
        if failed:
            raise TaskError("Service arrêté après le retrait : " + ", ".join(failed) + ".")
        print("Terminé, services contrôlés :", ", ".join(before) or "aucun", flush=True)
    except (TaskError, OSError) as error:
        result["error"] = str(error)[:300]
        print("Échec :", result["error"], flush=True)
    write_json_atomic(state, json.dumps(result, ensure_ascii=False), mode=0o600)
    return 1 if result["error"] else 0


def close_port():
    """Retire l'ouverture de Cockpit laissée dans firewalld ; un pare-feu arrêté n'est pas une erreur."""
    try:
        if firewall.running():
            zone = "--zone=" + firewall.zone()
            for mode in ((), ("--permanent",)):
                run(["firewall-cmd", *mode, zone, "--remove-service=cockpit"], 20)
    except TaskError as error:
        print("Règle Cockpit du pare-feu conservée :", error, flush=True)


if __name__ == "__main__":
    if os.geteuid() != 0 or len(sys.argv) != 5 or sys.argv[1] != "run":
        sys.exit("Usage réservé à la tâche de fond (root).")
    os.umask(0o077)
    sys.exit(apply(sys.argv[2], sys.argv[3], [s for s in sys.argv[4].split(",") if s]))
