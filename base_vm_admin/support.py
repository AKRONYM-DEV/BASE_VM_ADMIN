"""Support et diagnostic local d'une VM (Administration › Support et diagnostic), commun à ACM et ARP.

Exécution root (outil privilégié du produit, ou unité systemd lancée par lui). Bibliothèque standard uniquement.
  - archive de diagnostic : commandes fixes en lecture seule, journaux bornés, masquage prudent, rapport de
    constats ; le produit ajoute ses commandes, journaux, fichiers et constats (Profile) ;
  - mode debug temporaire (30 minutes) : le produit lit debug.json pour tracer ses requêtes sans corps ni secrets ;
  - capture PCAP locale : interface, filtre BPF, 1/5/15 minutes, 100 Mio, enregistrements complets seulement.

Aucune commande arbitraire, aucun export de clé privée, de secret ou de base, aucun transfert vers le pair. Les
fichiers vivent sous un dossier de /run (effacé au redémarrage) et expirent après une heure.

    engine = Support(Profile(...))
    engine.dispatch(action, demande)        status | clean | debug | bundle | capture-start | capture-stop | delete
    engine.open_export(kind)                (flux, taille) d'un fichier prêt (noms fixes, sans lien, non expiré)
    main(engine, argv)                      commande du produit (support.py) : actions, get, *-worker
"""
import fcntl
import grp
import io
import json
import os
import pwd
import re
import resource
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

ENV = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin", "LANG": "C.UTF-8"}
RETENTION = 3600
DEBUG_SECONDS = 1800
MAX_CAPTURE = 100 * 1024 * 1024
MAX_TEXT = 512 * 1024
DURATIONS = (60, 300, 900)
PERIODS = (1, 24, 168)
FILES = {"bundle": ("diagnostic.tar.gz", "application/gzip"),
         "capture": ("capture.pcap", "application/vnd.tcpdump.pcap")}
IFACE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,31}$")
SECRET_LINE = re.compile(
    r"(?i)password|passwd|passphrase|mot de passe|secret|token|authorization|cookie|"
    r"private[ _-]?key|cl[eé][ _-]?priv[eé]e|auth_pass|shamir|unseal|seal_key|client[_-]?key|"
    r"api[_-]?key|credential|bearer|basic\s+[A-Za-z0-9+/=]+|ciphertext|"
    r"\bstatement:|\bparameters:|\bdetail:\s*parameters|\b(?:insert into|update .+ set)\b|"
    r"https?://[^\s]+@|[?&][\w%-]+=|\bkey\s*[:=]|\b(?:hvs|hvb|s)\.[A-Za-z0-9_-]{12,}|"
    r"[A-Za-z0-9+/=_-]{40,}|-----BEGIN|-----END")

# Commandes communes, en lecture seule. Le produit ajoute les siennes (Profile.probes).
COMMON_PROBES = (
    ("systeme", ["uname", "-a"]),
    ("os", ["cat", "/etc/os-release"]),
    ("uptime", ["uptime"]),
    ("memoire", ["free", "-m"]),
    ("disques", ["df", "-hT", "-x", "tmpfs", "-x", "devtmpfs"]),
    ("interfaces", ["ip", "-brief", "address"]),
    ("routes", ["ip", "route", "show", "table", "all"]),
    ("routes-ipv6", ["ip", "-6", "route", "show"]),
    ("voisins", ["ip", "neigh", "show"]),
    ("ecoutes", ["ss", "-ltnup"]),
    ("connexions", ["ss", "-s"]),
    ("dns", ["cat", "/etc/resolv.conf"]),
    ("ntp", ["chronyc", "tracking"]),
    ("ntp-sources", ["chronyc", "sources"]),
    ("pare-feu", ["firewall-cmd", "--list-all-zones"]),
    ("selinux", ["getenforce"]),
    ("selinux-refus", ["ausearch", "-m", "AVC,USER_AVC", "-ts", "recent", "-i"]),
    ("tpm", ["ls", "-l", "/dev/tpm0", "/dev/tpmrm0"]),
    ("services-en-echec", ["systemctl", "--failed", "--no-pager", "--plain"]),
)


class SupportError(Exception):
    pass


class Profile:
    """Ce qui est propre au produit. Tous les chemins sont absolus (préfixés en mode test par Support).

    name, version_file        manifeste (ex. « ACM », /opt/akronym-cm/VERSION)
    root                      dossier de travail (ex. /run/acm-support)
    unit_prefix               unités transitoires <prefix>-bundle / <prefix>-capture
    worker                    commande du produit qui lance support.py (ex. ["/usr/bin/python3", "-I", ".../support.py"])
    reader_group              groupe du compte de l'interface autorisé à lire les fichiers prêts et debug.json
                              (ACM : « acm ») ; None : fichiers prêts réservés à root, lus par l'outil privilégié
    schedule_clean            purge programmée à l'échéance après chaque publication (sans minuteur du produit)
    probes                    commandes ajoutées à COMMON_PROBES : ((libellé, argv), ...)
    journals                  journaux systemd : ((libellé, [unités]), ...) ; syslog_tags : identifiants syslog
    logs                      fins de fichiers : ((libellé, chemin), ...)
    packages, optional        paquets attendus ; facultatifs {nom: conséquence de l'absence}
    services                  services dont l'arrêt est une alerte (libellé « services » de probes)
    findings(label, code, out)  constats du produit pour une commande, ou None pour les constats communs
    extra(bundle)             ajouts du produit à l'archive (fichiers, constats), après les commandes
    journal_findings(label, out)  constats tirés d'un journal systemd
    manifest_note, report_footer  textes du manifeste et du rapport
    """

    def __init__(self, name, version_file, root, unit_prefix, worker, reader_group=None, schedule_clean=False,
                 probes=(), journals=(), syslog_tags=(), logs=(), packages=(), optional=None, services=(),
                 findings=None, extra=None, journal_findings=None, manifest_note="", report_footer=""):
        self.name, self.version_file, self.root, self.unit_prefix = name, version_file, root, unit_prefix
        self.worker, self.reader_group, self.schedule_clean = list(worker), reader_group, schedule_clean
        self.probes, self.journals, self.syslog_tags, self.logs = tuple(probes), tuple(journals), tuple(syslog_tags), tuple(logs)
        self.packages, self.optional, self.services = tuple(packages), dict(optional or {}), tuple(services)
        self.findings, self.extra, self.journal_findings = findings, extra, journal_findings
        self.manifest_note, self.report_footer = manifest_note, report_footer


def redact(text):
    """Masquage prudent, non exhaustif : lignes sensibles, lignes très longues et blocs PEM complets."""
    lines, pem = [], False
    for line in text.splitlines():
        if "-----BEGIN" in line:
            pem = True
        if pem or SECRET_LINE.search(line) or len(line) > 4000:
            lines.append("[ligne masquée]")
        else:
            lines.append(line)
        if "-----END" in line:
            pem = False
    return "\n".join(lines) + "\n"


def read_json(path):
    try:
        data = json.loads(Path(path).read_text(encoding="ascii"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def debug_active(root):
    """Mode debug en cours (borné en temps monotone et en heure murale) ; lecture seule de debug.json."""
    state = read_json(Path(root) / "debug.json")
    try:
        return (0 < float(state.get("monotonic_until", 0)) - time.monotonic() <= DEBUG_SECONDS
                and float(state.get("until", 0)) > time.time())
    except (ValueError, TypeError):
        return False


def tail_file(path, limit=MAX_TEXT):
    """Fin d'un fichier ordinaire (pas de lien, pas de fichier spécial), coupée à une fin de ligne."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as handle:
            meta = os.fstat(handle.fileno())
            if not stat.S_ISREG(meta.st_mode):
                return ""
            handle.seek(max(0, meta.st_size - limit))
            content = handle.read(limit)
            if meta.st_size > limit:
                content = content.partition(b"\n")[2]
            return content.decode("utf-8", "replace")
    except OSError:
        return ""


def read_env(path, keys, limit=65536):
    """Valeurs d'un fichier KEY=valeur limitées à une liste de clés sûres (jamais le fichier entier)."""
    values = {}
    for line in tail_file(path, limit).splitlines():
        key, _, value = line.partition("=")
        key, value = key.strip(), value.strip()
        if key in keys and re.fullmatch(r"[A-Za-z0-9 .:_/,\"-]{0,253}", value):
            values[key] = value.strip('"')
    return values


def common_findings(label, code, output, profile=None):
    """Constats communs ; [] quand la commande n'appelle pas de remarque."""
    services = profile.services if profile else ()
    optional = profile.optional if profile else {}
    if label == "selinux" and code == 0 and output.strip() != "Enforcing":
        return ["ALERTE SELinux : mode " + output.strip()[:20] + " ; vérifier la protection."]
    if label == "selinux-refus":
        if code == 0 and "avc:" in output and "denied" in output:
            return ["ALERTE SELinux : refus AVC récents ; voir diagnostic/selinux-refus.txt."]
        return ["SELinux : aucun refus AVC récent." if code in (0, 1) else
                "SELinux : refus non vérifiables (ausearch indisponible)."]
    if label == "ntp" and "Not synchronised" in output:
        return ["ALERTE NTP : horloge non synchronisée."]
    if label == "ntp" and code != 0:
        return ["ALERTE NTP : chronyc injoignable ; vérifier chronyd."]
    if label == "services-en-echec" and code == 0:
        units = [line.split()[0] for line in output.splitlines()
                 if re.search(r"\bfailed\b", line) and line.split() and re.match(r"[\w@.\\:-]+\.\w+$", line.split()[0])]
        if units:
            return ["ALERTE systemd : unités en échec : " + ", ".join(units[:8]) + ("…" if len(units) > 8 else "")
                    + " (systemctl status <unité>, puis systemctl reset-failed une fois corrigé)."]
        return []
    if label == "tpm":
        return ["vTPM présent."] if code == 0 else ["vTPM absent de la VM."]
    if label == "paquets":
        missing = re.findall(r"package (\S+) is not installed", output)
        notes = [f"{p} absent ({optional[p]})" for p in missing if p in optional]
        required = [p for p in missing if p not in optional]
        result = ["ALERTE paquets : " + ", ".join(required) + " absent(s)."] if required else []
        return result + (["Paquets facultatifs : " + " ; ".join(notes) + "."] if notes else [])
    if label == "disques" and code == 0:
        full = [line.split()[-1] for line in output.splitlines()[1:]
                if len(line.split()) >= 7 and line.split()[-2].rstrip("%").isdigit()
                and int(line.split()[-2].rstrip("%")) >= 90]
        if full:
            return ["ALERTE disque : occupation ≥ 90 % sur " + ", ".join(full) + "."]
        return []
    if label == "services" and code == 0:
        down, unit = [], None
        for line in output.splitlines():
            if line.startswith("Id="):
                unit = line[3:]
            elif line.startswith("ActiveState=") and unit and unit.endswith(".service") \
                    and line[12:] not in ("active", "activating", "reloading"):
                down.append(unit)
        down = [u for u in down if u in services]
        if down:
            return ["ALERTE services : inactifs " + ", ".join(down) + "."]
        return ["Services surveillés actifs : " + ", ".join(s.removesuffix(".service") for s in services) + "."] \
            if services else []
    if code != 0:
        return [f"{label} : code {code} ; voir diagnostic/{label}.txt (commande absente, erreur ou état à examiner)."]
    return []


def write_pcap(source, target, maximum=MAX_CAPTURE):
    """Ne copie que des enregistrements PCAP complets ; jamais de paquet partiel publié."""
    header = source.read(24)
    endian = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">",
              b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\x3c\x4d": ">"}.get(header[:4])
    if len(header) != 24 or endian is None:
        raise SupportError("En-tête PCAP invalide.")
    target.write(header)
    size = 24
    try:
        while True:
            record = source.read(16)
            if not record:
                return "finished"
            if len(record) != 16:
                return "interrupted"
            _, _, captured, _ = struct.unpack(endian + "IIII", record)
            if captured > 262144:
                raise SupportError("Paquet PCAP invalide.")
            if size + 16 + captured > maximum:
                return "size-limit"
            packet = source.read(captured)
            if len(packet) != captured:
                return "interrupted"
            data = record + packet
            if target.write(data) != len(data):
                raise OSError("Écriture PCAP incomplète.")
            size += len(data)
    except InterruptedError:
        target.truncate(size)
        target.seek(size)
        return "stopped"


def tcpdump_args(options):
    return ["tcpdump", "-i", options["interface"], "-nn", "-p", "-s", "262144" if options["full"] else "96"]


class Bundle:
    """Archive en cours de construction, passée aux crochets du produit."""

    def __init__(self, engine, archive, hours):
        self.engine, self.archive, self.hours = engine, archive, hours
        self.findings, self.outputs, self.codes = [], {}, {}

    def add_text(self, name, content):
        self.engine.add_text(self.archive, name, content)

    def command(self, argv, timeout=12, limit=MAX_TEXT):
        return self.engine.command(argv, timeout, limit)

    def probe(self, label, argv, timeout=12):
        """Commande consignée dans diagnostic/<libellé>.txt, avec ses constats ; renvoie (code, sortie)."""
        code, out = self.command(argv, timeout)
        self.outputs[label], self.codes[label] = out, code
        self.findings.extend(self.engine.findings_for(label, code, out))
        self.add_text("diagnostic/" + label + ".txt", f"Code retour : {code}\n{out}")
        return code, out

    def path(self, path):
        return self.engine.P(path)


class Support:
    def __init__(self, profile, prefix="/"):
        self.profile = profile
        self.set_prefix(prefix)

    # ----- chemins et droits -------------------------------------------------------------------------
    def set_prefix(self, prefix):
        """Racine de test (sans root ni systemd) quand prefix n'est pas « / »."""
        self.prefix, self.dev = prefix, prefix != "/"
        self.root = self.P(self.profile.root)

    def P(self, path):
        return Path(os.path.join(self.prefix, str(path).lstrip("/")))

    @property
    def units(self):
        return {kind: self.profile.unit_prefix + "-" + kind + ".service" for kind in FILES}

    def private(self):
        return self.root / "private"

    def exports(self):
        return self.root / "exports"

    def _gid(self):
        return grp.getgrnam(self.profile.reader_group).gr_gid if self.profile.reader_group and not self.dev else None

    def ensure(self):
        """Dossiers propres à root : private 0700 ; racine et exports lisibles par le groupe de l'interface
        (0750) ou réservés (exports 0700, racine 0755 pour debug.json)."""
        gid = self._gid()
        shared = self.profile.reader_group is not None
        for path, mode, group in ((self.root, 0o750 if shared else 0o755, gid), (self.private(), 0o700, None),
                                  (self.exports(), 0o750 if shared else 0o700, gid)):
            path.mkdir(mode=mode, parents=self.dev, exist_ok=True)
            st = path.lstat()
            if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid():
                raise SupportError("Répertoire de support non sûr.")
            if group is not None:
                os.chown(path, 0, group)
            os.chmod(path, mode)

    def atomic_json(self, path, data, public=False):
        fd, name = tempfile.mkstemp(prefix=".state-", dir=path.parent)
        try:
            with os.fdopen(fd, "w", encoding="ascii") as handle:
                json.dump(data, handle, ensure_ascii=True)
                if public:
                    gid = self._gid()
                    if gid is not None:
                        os.fchown(handle.fileno(), 0, gid)
                    os.fchmod(handle.fileno(), 0o640 if self.profile.reader_group else 0o644)
            os.replace(name, path)
        finally:
            Path(name).unlink(missing_ok=True)

    def debug_active(self):
        return debug_active(self.root)

    @staticmethod
    def interfaces():
        return ["any"] + sorted(name for _, name in socket.if_nameindex() if name != "any" and IFACE_RE.match(name))

    def command(self, argv, timeout=12, limit=MAX_TEXT):
        """Sortie bornée en durée et sur disque ; jamais de shell ni d'environnement hérité."""
        def bound():
            resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        with tempfile.TemporaryFile(dir=self.private()) as out:
            try:
                result = subprocess.run(argv, stdout=out, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                        timeout=timeout, env=ENV, check=False, preexec_fn=bound)
                code = result.returncode
            except subprocess.TimeoutExpired:
                code = 124
            except OSError:
                return 127, "Commande indisponible."
            out.seek(0)
            data = out.read(limit)
            return code, data.decode("utf-8", "replace") + ("\n[sortie limitée]" if len(data) == limit else "")

    def active(self, kind):
        if self.dev:
            return False
        code, out = self.command(["systemctl", "is-active", self.units[kind]], timeout=5, limit=4096)
        return code == 0 or out.strip() in ("activating", "deactivating", "reloading")

    # ----- fichiers prêts ------------------------------------------------------------------------------
    def open_export(self, kind):
        """(flux, taille). Noms fixes, appartenant à root, pas de lien, pas de fichier expiré ou vide."""
        if kind not in FILES:
            raise SupportError("Fichier inconnu.")
        path = self.exports() / FILES[kind][0]
        mask = 0o027 if self.profile.reader_group else 0o077
        owner = os.geteuid() if self.dev else 0
        fd = None
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner or info.st_mode & mask
                    or not 0 <= time.time() - info.st_mtime < RETENTION or info.st_size <= 0):
                raise SupportError("Fichier expiré ou indisponible.")
            stream = os.fdopen(fd, "rb")
            fd = None
            return stream, info.st_size
        except OSError as error:
            raise SupportError("Fichier expiré ou indisponible.") from error
        finally:
            if fd is not None:
                os.close(fd)

    @staticmethod
    def download_name(kind):
        return re.sub(r"[^A-Za-z0-9._-]", "_", socket.gethostname())[:100] + "-" + FILES[kind][0]

    def publish(self, kind, source):
        gid = self._gid()
        if gid is not None:
            os.chown(source, 0, gid)
        os.chmod(source, 0o640 if self.profile.reader_group else 0o600)
        os.utime(source, None)
        os.replace(source, self.exports() / FILES[kind][0])
        if self.profile.schedule_clean and not self.dev:
            # Purge à l'échéance même si personne n'ouvre la page entre-temps.
            self.command(["systemd-run", "--quiet", "--collect", "--on-active=%d" % (RETENTION + 60),
                          *self.profile.worker, "clean"], timeout=20, limit=8192)

    def set_result(self, kind, result, detail=""):
        self.atomic_json(self.private() / (kind + ".json"),
                         {"result": result, "detail": detail[:200], "at": int(time.time())})

    def status(self):
        state = read_json(self.root / "debug.json")
        result = {"node": socket.gethostname(), "interfaces": self.interfaces(), "debug": self.debug_active(),
                  "debug_until": state.get("until") if self.debug_active() else None,
                  "tcpdump": bool(shutil.which("tcpdump", path=ENV["PATH"])), "free": shutil.disk_usage(self.root).free}
        for kind in FILES:
            record = read_json(self.private() / (kind + ".json"))
            record["running"] = self.active(kind)
            if not record["running"] and record.get("result") == "running":
                record.update(result="error", detail="Opération interrompue ; relancer.")
            try:
                stream, size = self.open_export(kind)
                stream.close()
                record.update(available=True, size=size,
                              expires=int((self.exports() / FILES[kind][0]).stat().st_mtime + RETENTION))
            except (SupportError, OSError):
                record["available"] = False
            result[kind] = record
        return result

    def clean(self):
        if not self.debug_active():
            (self.root / "debug.json").unlink(missing_ok=True)
        for kind, (name, _) in FILES.items():
            path = self.exports() / name
            try:
                if not 0 <= time.time() - path.stat().st_mtime < RETENTION:
                    path.unlink(missing_ok=True)
            except FileNotFoundError:
                pass
            if not self.active(kind):
                (self.private() / (kind + ".part")).unlink(missing_ok=True)
                (self.private() / (kind + "-request.json")).unlink(missing_ok=True)

    # ----- opérations ----------------------------------------------------------------------------------
    def launch(self, kind, request, seconds):
        if self.active(kind):
            raise SupportError("Opération déjà en cours.")
        needed = (MAX_CAPTURE if kind == "capture" else 16 * 1024 * 1024) + 16 * 1024 * 1024
        if shutil.disk_usage(self.root).free < needed:
            raise SupportError("Espace libre insuffisant dans /run pour le diagnostic.")
        (self.exports() / FILES[kind][0]).unlink(missing_ok=True)
        self.atomic_json(self.private() / (kind + "-request.json"), request)
        self.set_result(kind, "running")
        if self.dev:
            return {"started": kind}
        code, _ = self.command(["systemd-run", "--quiet", "--collect",
                                "--unit=" + self.units[kind].removesuffix(".service"),
                                "--property=Type=exec", "--property=UMask=0077", "--property=LimitCORE=0",
                                "--property=KillMode=mixed", "--property=TimeoutStopSec=10s",
                                "--property=RuntimeMaxSec=" + str(seconds), *self.profile.worker, kind + "-worker"],
                               timeout=20, limit=8192)
        if code:
            self.set_result(kind, "error", "Lancement systemd impossible.")
            raise SupportError("Lancement impossible ; consulter le journal systemd.")
        return {"started": kind}

    def capture_options(self, request):
        iface = request.get("interface")
        duration = request.get("duration")
        expression = request.get("filter", "")
        full = request.get("full", False)
        if not isinstance(iface, str) or iface not in self.interfaces() or iface.startswith("-"):
            raise SupportError("Interface invalide.")
        if type(duration) is not int or duration not in DURATIONS or type(full) is not bool:
            raise SupportError("Durée ou longueur de capture invalide.")
        if not isinstance(expression, str) or len(expression) > 240 or not re.fullmatch(r"[ -~]*", expression):
            raise SupportError("Filtre invalide.")
        expression = expression.strip()
        if expression.startswith("-"):
            raise SupportError("Filtre invalide.")
        return {"interface": iface, "duration": duration, "filter": expression, "full": full}

    def lock(self):
        engine = self

        class Lock:
            def __enter__(self):
                engine.ensure()
                self.handle = open(engine.private() / "lock", "a", encoding="ascii")
                fcntl.flock(self.handle, fcntl.LOCK_EX)

            def __exit__(self, *exc):
                self.handle.close()
        return Lock()

    def dispatch(self, action, request):
        """Opérations sérialisées entre sessions parallèles, suppression et purge comprises."""
        with self.lock():
            return self.operate(action, request)

    def operate(self, action, request):
        if action == "status":
            self.clean()
            return self.status()
        if action == "clean":
            self.clean()
            return {}
        if action == "debug":
            enabled = request.get("enabled")
            if type(enabled) is not bool:
                raise SupportError("Mode debug invalide.")
            if enabled:
                self.atomic_json(self.root / "debug.json", {"until": int(time.time()) + DEBUG_SECONDS,
                                                            "monotonic_until": time.monotonic() + DEBUG_SECONDS},
                                 public=True)
            else:
                (self.root / "debug.json").unlink(missing_ok=True)
            return {"debug": enabled}
        if action == "bundle":
            hours = request.get("hours")
            if type(hours) is not int or hours not in PERIODS:
                raise SupportError("Période invalide.")
            return self.launch("bundle", {"hours": hours}, 420)
        if action == "capture-start":
            options = self.capture_options(request)
            if not shutil.which("tcpdump", path=ENV["PATH"]):
                raise SupportError("tcpdump absent (dnf install tcpdump).")
            cmd = tcpdump_args(options) + ["-d"]
            if options["filter"]:
                cmd += ["--", options["filter"]]
            code, _ = self.command(cmd, timeout=10)
            if code:
                raise SupportError("Interface ou filtre BPF refusé par tcpdump.")
            return self.launch("capture", options, options["duration"] + 15)
        if action == "capture-stop":
            code, _ = self.command(["systemctl", "stop", self.units["capture"]], timeout=20)
            if code:
                raise SupportError("Arrêt impossible ; consulter le journal systemd.")
            return {"stopped": True}
        if action == "delete":
            kind = request.get("kind")
            if kind not in FILES or self.active(kind):
                raise SupportError("Fichier inconnu ou opération en cours.")
            (self.exports() / FILES[kind][0]).unlink(missing_ok=True)
            (self.private() / (kind + ".json")).unlink(missing_ok=True)
            return {}
        raise SupportError("Action de support inconnue.")

    # ----- archive -------------------------------------------------------------------------------------
    def add_text(self, archive, name, content):
        data = redact(content).encode("utf-8")
        info = tarfile.TarInfo(name)
        info.size = len(data)
        info.mode = 0o600
        info.mtime = int(time.time())
        archive.addfile(info, io.BytesIO(data))

    def findings_for(self, label, code, output):
        if self.profile.findings:
            specific = self.profile.findings(label, code, output)
            if specific is not None:
                return specific
        return common_findings(label, code, output, self.profile)

    def probes(self):
        probes = list(COMMON_PROBES) + list(self.profile.probes)
        if self.profile.packages:
            probes.append(("paquets", ["rpm", "-q", *self.profile.packages, *self.profile.optional]))
        if self.profile.services:
            probes.append(("services", ["systemctl", "show", "-p",
                                        "Id,LoadState,ActiveState,SubState,Result,ActiveEnterTimestamp",
                                        *self.profile.services]))
        return probes

    def bundle_worker(self):
        hours = read_json(self.private() / "bundle-request.json").get("hours")
        if hours not in PERIODS:
            raise SupportError("Période invalide.")
        part = self.private() / "bundle.part"
        profile = self.profile
        with tarfile.open(part, "w:gz") as archive:
            bundle = Bundle(self, archive, hours)
            version = tail_file(self.P(profile.version_file), 256).strip()
            bundle.add_text("manifest.txt",
                            f"{profile.name} {version}\nNœud : {socket.gethostname()}\n"
                            f"UTC : {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}\n"
                            f"Journal systemd : {hours} heure(s), borné par source. Aucune clé privée, aucun secret, "
                            "aucune base.\nMasquage prudent mais non exhaustif : vérifier avant partage. Les fichiers "
                            "de logs sont des fins de fichiers.\n" + profile.manifest_note)
            for label, argv in self.probes():
                bundle.probe(label, argv)
            if profile.extra:
                profile.extra(bundle)
            for label, units in profile.journals:
                argv = ["journalctl", "--since", f"{hours} hours ago", "-n", "3000", "--no-pager", "-o", "short-iso"]
                for unit in units:
                    argv += ["-u", unit]
                code, out = self.command(argv, timeout=20)
                bundle.add_text("journaux/" + label + ".log", f"Code retour : {code}\n{out}")
                if profile.journal_findings:
                    bundle.findings.extend(profile.journal_findings(label, out))
            code, out = self.command(["journalctl", "-k", "--since", f"{hours} hours ago", "-n", "1000",
                                      "--no-pager", "-o", "short-iso"], timeout=15)
            bundle.add_text("journaux/noyau.log", f"Code retour : {code}\n{out}")
            for tag in profile.syslog_tags:
                code, out = self.command(["journalctl", "-t", tag, "--since", f"{hours} hours ago", "-n", "3000",
                                          "--no-pager", "-o", "short-iso"], timeout=15)
                bundle.add_text(f"journaux/{tag}-syslog.log", f"Code retour : {code}\n{out}")
            for label, path in profile.logs:
                bundle.add_text("journaux/" + label + ".log", tail_file(self.P(path)))
            bundle.add_text("rapport.txt", "Constats\n========\n" + "\n".join(bundle.findings) + "\n\n"
                            + (profile.report_footer or "Aucun changement appliqué."))
        self.publish("bundle", part)
        self.set_result("bundle", "ready")

    # ----- capture -------------------------------------------------------------------------------------
    def capture_worker(self):
        options = self.capture_options(read_json(self.private() / "capture-request.json"))
        argv = tcpdump_args(options) + ["-U", "-w", "-"]
        try:
            pwd.getpwnam("tcpdump")
            argv += ["-Z", "tcpdump"]
        except KeyError:
            pass
        if options["filter"]:
            argv += ["--", options["filter"]]
        part = self.private() / "capture.part"

        def stop(signum, frame):
            raise InterruptedError()
        previous = signal.signal(signal.SIGTERM, stop)
        previous_alarm = signal.signal(signal.SIGALRM, stop)
        result = "finished"
        try:
            with open(part, "wb", buffering=0) as target:
                # Arrêt : seul ce superviseur reçoit le signal (KillMode=mixed) ; tcpdump est arrêté ensuite.
                child = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=ENV)
                try:
                    signal.alarm(options["duration"])
                    result = write_pcap(child.stdout, target)
                except InterruptedError:
                    result = "stopped"
                finally:
                    signal.alarm(0)
                    signal.signal(signal.SIGTERM, signal.SIG_IGN)
                    if child.poll() is None:
                        child.terminate()
                        try:
                            child.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            child.kill()
                            child.wait()
                    child.stdout.close()
                if target.tell() < 24:
                    raise SupportError("Aucune capture valide ; vérifier l'interface et tcpdump.")
        finally:
            signal.signal(signal.SIGTERM, previous)
            signal.signal(signal.SIGALRM, previous_alarm)
        self.publish("capture", part)
        self.set_result("capture", "ready", result)

    # ----- commande -----------------------------------------------------------------------------------
    def stream_export(self, kind, out=None):
        with self.lock():
            stream, _ = self.open_export(kind)
        out = out or sys.stdout.buffer
        with stream:
            try:
                shutil.copyfileobj(stream, out, 1024 * 1024)
                out.flush()
            except BrokenPipeError:
                os._exit(0)

    def cli(self, argv, stdin=None):
        """<status|clean|bundle H|debug on|off|capture-start IF DUREE 0|1|capture-stop|delete KIND> ;
        filtre BPF de capture-start sur l'entrée standard."""
        if argv == ["status"]:
            return self.dispatch("status", {})
        if argv == ["clean"]:
            return self.dispatch("clean", {})
        if len(argv) == 2 and argv[0] == "bundle" and argv[1] in ("1", "24", "168"):
            return self.dispatch("bundle", {"hours": int(argv[1])})
        if len(argv) == 2 and argv[0] == "debug" and argv[1] in ("on", "off"):
            return self.dispatch("debug", {"enabled": argv[1] == "on"})
        if len(argv) == 4 and argv[0] == "capture-start" and argv[2] in ("60", "300", "900") and argv[3] in ("0", "1"):
            stdin = stdin if stdin is not None else sys.stdin
            raw = stdin.read(242) if not stdin.isatty() else ""
            if len(raw) > 241:
                raise SupportError("Filtre invalide.")
            return self.dispatch("capture-start", {"interface": argv[1], "duration": int(argv[2]),
                                                   "filter": raw.rstrip("\n"), "full": argv[3] == "1"})
        if argv == ["capture-stop"]:
            return self.dispatch("capture-stop", {})
        if len(argv) == 2 and argv[0] == "delete":
            return self.dispatch("delete", {"kind": argv[1]})
        raise SupportError("Commande de support inconnue.")


def main(engine, args, allow_root_option=False):
    """Commande du produit : [--root R] action | get KIND | bundle-worker | capture-worker."""
    if allow_root_option and args[:1] == ["--root"] and len(args) >= 2:
        engine.set_prefix(args[1])
        args = args[2:]
    if os.geteuid() != 0 and not engine.dev:
        sys.stderr.write("Root requis.\n")
        sys.exit(77)
    if len(args) == 2 and args[0] == "get" and args[1] in FILES:
        try:
            engine.stream_export(args[1])
        except SupportError as error:
            sys.stderr.write(str(error) + "\n")
            sys.exit(66)
        return
    if args in (["bundle-worker"], ["capture-worker"]):
        engine.ensure()
        kind = args[0].removesuffix("-worker")
        try:
            (engine.bundle_worker if kind == "bundle" else engine.capture_worker)()
        except Exception as error:
            # Ni le contenu de la demande ni la sortie des commandes ne sont journalisés.
            engine.set_result(kind, "error", type(error).__name__)
            (engine.private() / (kind + ".part")).unlink(missing_ok=True)
            raise SystemExit("Support : " + type(error).__name__) from None
        return
    try:
        result = engine.cli(args)
    except SupportError as error:
        sys.stderr.write(str(error) + "\n")
        sys.exit(65)
    sys.stdout.write(json.dumps(result, ensure_ascii=False) + "\n")
