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

# (clé, nom, raison, paquets). Un paquet listé dont un paquet conservé a besoin est gardé sans être signalé (exemple : iw pour tuned).
COMPONENTS = (
    ("cockpit", "Cockpit", "Administration à distance de la VM, ouverte sur le port 9090", ("cockpit", "cockpit-*")),
    ("legacy", "Anciens services réseau", "Échanges en clair ou accès sans contrôle",
     ("telnet-server", "telnet", "rsh", "rsh-server", "ypserv", "ypbind", "tftp-server", "vsftpd", "xinetd", "talk-server")),
    ("discovery", "Annonce sur le réseau", "Avahi et WSDD font connaître la VM au voisinage", ("avahi", "avahi-tools", "wsdd")),
    ("directory", "Active Directory et annuaires", "Cette VM n'est rattachée à aucun domaine",
     ("sssd", "sssd-*", "libsss_*", "libipa_hbac", "adcli", "adcli-selinux", "realmd", "oddjob*", "samba-common", "samba-common-tools", "samba-client",
      "samba-winbind*", "python3-sss*")),
    ("containers", "Conteneurs", "Podman et Buildah ne servent à aucun de nos produits",
     ("podman", "podman-*", "buildah", "skopeo", "netavark", "aardvark-dns", "passt", "passt-selinux", "catatonit", "containers-common",
      "containers-common-extra", "container-selinux", "conmon", "crun", "runc", "criu", "criu-libs")),
    ("desktop", "Bureau graphique, son et polices", "Bureau, navigateur et partage d'écran sur un serveur",
     ("gdm", "gnome-*", "firefox", "mutter", "mutter-*", "nautilus*", "xorg-x11-server-Xwayland", "flatpak*", "xdg-desktop-portal*", "orca", "ptyxis",
      "papers*", "loupe", "snapshot", "baobab", "yelp*", "evolution-data-server*", "gvfs*", "tracker*", "ibus*", "open-vm-tools-desktop",
      "spice-vdagent", "speech-dispatcher*", "brltty", "pipewire*", "wireplumber*", "switcheroo-control", "tuned-ppd", "nm-connection-editor",
      "rocky-backgrounds", "PackageKit-gtk3-module", "PackageKit-gstreamer-plugin", "accountsservice*", "adwaita-*", "alsa-*", "brlapi", "colord*",
      "espeak-ng", "freerdp-libs", "gcr", "gcr-libs", "gcr3*", "geoclue2*", "gjs", "gstreamer1*", "gtk3", "gtk4", "gtkmm*", "gtksourceview*",
      "iio-sensor-proxy", "low-memory-monitor", "mesa-*", "osinfo-db*", "pinentry-gnome3", "poppler*", "rtkit", "sound-theme-*", "upower*", "vte*",
      "vulkan-loader", "xdg-user-dirs*", "python3-brlapi", "python3-louis", "python3-pyatspi", "python3-speechd", "startup-notification",
      "default-fonts-*", "*-fonts", "urw-base35-*", "google-noto-*", "hunspell*", "enchant2")),
    ("printing", "Impression et numérisation", "Aucune imprimante ni scanner sur une appliance",
     ("cups", "cups-browsed", "cups-client", "cups-filesystem", "cups-filters*", "cups-ipptool", "cups-pk-helper", "sane-*", "libsane-*", "hplip*",
      "ipp-usb", "gutenprint*", "foomatic*", "system-config-printer*", "ghostscript*", "enscript", "paps", "pnm2ppa", "python3-cups")),
    ("radio", "Bluetooth, Wi-Fi et modem", "Matériel absent d'une VM",
     ("bluez", "bluez-obexd", "ModemManager", "ModemManager-glib", "NetworkManager-wifi", "NetworkManager-wwan", "NetworkManager-bluetooth",
      "NetworkManager-adsl", "wpa_supplicant", "iw", "wireless-regdb", "mobile-broadband-provider-info")),
    ("fingerprint", "Lecteur d'empreintes", "Connexion par empreinte digitale, sans objet sur une VM", ("fprintd", "fprintd-pam")),
    ("hardware", "Surveillance de matériel physique", "Disques, baies et processeur gérés par l'hyperviseur",
     ("smartmontools", "smartmontools-selinux", "mcelog", "rasdaemon", "ledmon", "ledmon-libs", "libstoragemgmt", "python3-libstoragemgmt", "fwupd",
      "fwupd-*", "bolt")),
    ("firmware", "Micrologiciels Wi-Fi, vidéo et audio", "Matériel absent d'une VM",
     ("amd-gpu-firmware", "nvidia-gpu-firmware", "intel-gpu-firmware", "intel-audio-firmware", "intel-vsc-firmware", "cirrus-audio-firmware",
      "atheros-firmware", "brcmfmac-firmware", "iwlwifi-*-firmware", "mt7xxx-firmware", "nxpwireless-firmware", "tiwilink-firmware")),
    ("tasks", "Services annexes", "Tâches ponctuelles (at) et comptabilité des processus, jamais utilisées", ("at", "psacct")),
    ("packagekit", "PackageKit", "Installe des paquets à la demande de Cockpit ou du bureau", ("PackageKit", "PackageKit-*")),
)
VM_ONLY = ("fingerprint", "hardware", "firmware")          # rien à retirer sur une machine physique
# Ouvertures livrées avec Rocky : service firewalld -> (paquet qui l'utilise, libellé)
OPENINGS = {"cockpit": ("cockpit-ws", "Cockpit (9090)"), "mdns": ("avahi", "Annonce mDNS (5353/udp)"), "ipp": ("cups", "Impression (631)"),
            "ipp-client": ("cups", "Client d'impression (631/udp)"), "samba-client": ("samba-client", "Client Samba (137, 138/udp)"),
            "dhcpv6-client": ("", "Client DHCPv6 (546/udp)")}
SPOOL = Path("/var/spool/at")
RPM_DATABASES = (Path("/usr/lib/sysimage/rpm/rpmdb.sqlite"), Path("/var/lib/rpm/rpmdb.sqlite"))
COUNT_CACHE = Path("/run/bva-cleanup.json")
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

# Paquets installés avec leurs dépendances réelles : [[nom, raison, éditeur, [noms requis]]].
GRAPH = r"""
import json
import dnf
base = dnf.Base()
base.conf.read()
base.fill_sack(load_system_repo=True, load_available_repos=False)
every = base.sack.query().installed().run()
known, result = {}, []
def providers(need):
    text = str(need)
    if text not in known:
        found = {p.name for p in base.sack.query().installed().filter(provides=need)}
        if not found and text.startswith("/"):
            found = {p.name for p in base.sack.query().installed().filter(file=text)}
        known[text] = found
    return known[text]
for p in every:
    needs = set()
    for need in p.requires:
        if not str(need).startswith("rpmlib("):
            needs |= providers(need)
    result.append([p.name, p.reason, p.vendor or "", sorted(needs - {p.name})])
base.close()
print(json.dumps(result))
"""


def installed():
    code, text = run(["rpm", "-qa", "--qf", "%{NAME}\\n"], 60)
    if code:
        raise TaskError("Liste des paquets illisible.")
    return sorted(set(text.split()))


def matching(names):
    """{clé: paquets de la liste présents}. Un paquet n'est compté qu'une fois (PackageKit-gtk3-module appartient au bureau)."""
    seen, result = set(), {}
    for key, _, _, patterns in COMPONENTS:
        items = [n for n in names if n not in seen and any(fnmatch.fnmatchcase(n, p) for p in patterns)]
        seen.update(items)
        if items and (key not in VM_ONLY or virtual()):
            result[key] = items
    return result


def graph():
    code, text = run([PYTHON, "-I", "-c", GRAPH], 120)
    try:
        if code:
            raise ValueError
        return [(name, reason, vendor, needs) for name, reason, vendor, needs in json.loads(text.strip().splitlines()[-1])]
    except (ValueError, IndexError, TypeError):
        raise TaskError("Lecture des dépendances impossible : dnf ne répond pas ou est déjà utilisé.") from None


def present(packages=None):
    """{clé: paquets à retirer} : la liste, moins tout ce dont un paquet conservé a besoin, directement ou non."""
    packages = graph() if packages is None else packages
    found = matching(sorted({p[0] for p in packages}))
    held = {key for key in found if blocked(key)}
    targets = {n for key, items in found.items() if key not in held for n in items}
    needs = {}
    for name, _, _, required in packages:
        needs.setdefault(name, set()).update(required)
    queue = [name for name, reason, vendor, _ in packages
             if name not in targets and (reason != "dependency" or unsafe({"name": name, "user": False, "vendor": vendor}))]
    kept = set(queue)
    while queue:
        for name in needs.get(queue.pop(), ()):
            if name not in kept:
                kept.add(name)
                queue.append(name)
    result = {}
    for key, items in found.items():
        items = items if key in held else [n for n in items if n not in kept]
        if items:
            result[key] = items
    return result


def stamp():
    for path in RPM_DATABASES:
        try:
            info = path.stat()
            return [info.st_mtime_ns, info.st_size]
        except OSError:
            continue
    return []


def count():
    """Pour le menu : les dépendances ne sont relues que si la base RPM a changé."""
    current, cache = stamp(), read(COUNT_CACHE)
    if not current or cache.get("stamp") != current or cache.get("list") != listed():
        found = present() if matching(installed()) else {}
        cache = {"stamp": current, "list": listed(), "keys": list(found)}
        try:
            write_json_atomic(str(COUNT_CACHE), json.dumps(cache), mode=0o600)
        except OSError:                 # /run en lecture seule pour ce service : recalculer la prochaine fois
            pass
    return len([key for key in cache["keys"] if not blocked(key)]) + bool(openings(installed()))


def listed():
    return hashlib.sha256(repr(COMPONENTS).encode()).hexdigest()[:16]


def virtual():
    return run(["systemd-detect-virt", "--vm", "--quiet"], 10)[0] == 0


def blocked(key):
    """Raison de garder tout un composant, ou ''."""
    if key == "containers" and in_use():
        return "des conteneurs existent sur cette VM"
    if key == "directory":
        return directory_used()
    if key == "tasks" and pending_tasks():
        return "des tâches « at » sont en attente"
    return ""


def pending_tasks():
    try:
        return any(p.is_file() and p.name[0] in "a=" for p in SPOOL.iterdir() if p.name != ".SEQ")
    except OSError:
        return False


def authselect():
    """[profil, options...] ; vide si authselect n'est pas utilisé."""
    code, text = run(["authselect", "current", "--raw"], 15)
    return text.split() if code == 0 else []


def directory_used():
    """La VM est membre d'un domaine, ou la connexion passe par sssd : ne rien retirer."""
    if Path("/etc/krb5.keytab").exists():
        return "cette VM est membre d'un domaine"
    for path in (Path("/etc/sssd/sssd.conf"), *sorted(Path("/etc/sssd/conf.d").glob("*.conf"))):
        try:
            if re.search(r"^\s*(domains\s*=\s*\S|\[domain/)", path.read_text(encoding="utf-8", errors="replace"), re.M):
                return "un annuaire est configuré dans sssd"
        except OSError:
            continue
    profile = authselect()
    if profile and profile[0] != "local":
        return "la connexion Linux passe par le profil authselect « " + profile[0][:40] + " »"
    return ""


def openings(names):
    """Services ouverts dans firewalld et sans usage une fois ces seuls paquets installés : [{service, label}]."""
    try:
        if not firewall.running():
            return []
        at = "--zone=" + firewall.zone()
        opened = set(firewall.call(at, "--list-services").split()) | set(firewall.call("--permanent", at, "--list-services").split())
    except TaskError:
        return []
    names = set(names)
    return [{"service": service, "label": label} for service, (package, label) in OPENINGS.items()
            if service in opened and (package not in names if package else not dhcpv6())]


def dhcpv6():
    """Une adresse ou des options sont reçues en DHCPv6 (ou l'état est illisible : garder la règle)."""
    code, text = run(["nmcli", "-t", "-f", "DHCP6", "device", "show"], 15)
    return bool(code) or "DHCP6.OPTION" in text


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
            rows.append({"key": key, "label": label, "reason": reason, "packages": found[key], "blocked": blocked(key)})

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
    closing = openings(set(installed()) - set(names))
    return {"components": rows, "remove": names, "openings": closing, "extra": [n for n in names if n not in targets],
            "size": sum(p["size"] for p in answer["remove"]), "digest": hashlib.sha256(
                "\n".join(names + ["firewalld:" + o["service"] for o in closing]).encode()).hexdigest() if names or closing else ""}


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
    result = {"at": int(time.time()), "removed": [], "closed": [], "size": 0, "error": ""}
    try:
        current = plan()
        if current["digest"] != digest:
            raise TaskError("Les paquets ont changé depuis l'affichage. Rien n'a été retiré : actualiser la page et recommencer.")
        names, before = current["remove"], active(services)
        if names:
            uninstall(names, result)
            result["size"] = current["size"]
        for item in current["openings"]:
            close(item["service"])
            result["closed"].append(item["label"])
            print("Pare-feu : ouverture retirée,", item["label"], flush=True)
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


def uninstall(names, result):
    if "gdm" in names:
        run(["systemctl", "set-default", "multi-user.target"], 30)
    if "fprintd-pam" in names and "with-fingerprint" in authselect():      # avant le retrait : PAM ne doit pas appeler un module absent
        code, text = run(["authselect", "disable-feature", "with-fingerprint"], 60)
        if code:
            raise TaskError("Connexion par empreinte non désactivée, rien n'a été retiré : " + " ".join(text.split())[-160:])
    print("Désinstallation de", len(names), "paquets :", " ".join(names), flush=True)
    code, text = run(["dnf", "-y", "--disablerepo=*", "--setopt=clean_requirements_on_remove=False", "remove", *names], 1500)
    print(text[-6000:], flush=True)
    left = set(installed())
    result["removed"] = [n for n in names if n not in left]
    if code:
        raise TaskError("dnf a échoué (code %d) : voir le journal." % code)
    run(["systemctl", "daemon-reload"], 60)


def close(service):
    """Retire un service de la zone, tout de suite et après redémarrage."""
    at = "--zone=" + firewall.zone()
    for mode in ((), ("--permanent",)):
        if service in firewall.call(*mode, at, "--list-services").split():
            firewall.call(*mode, at, "--remove-service=" + service)


if __name__ == "__main__":
    if os.geteuid() != 0 or len(sys.argv) != 5 or sys.argv[1] != "run":
        sys.exit("Usage réservé à la tâche de fond (root).")
    os.umask(0o077)
    sys.exit(apply(sys.argv[2], sys.argv[3], [s for s in sys.argv[4].split(",") if s]))
