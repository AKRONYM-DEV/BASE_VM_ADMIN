"""Configuration autonome sur NetworkManager avec retour arrière persistant."""
import hashlib
import json
import os
import re
import subprocess
import time
from pathlib import Path
from . import network
from .system import TaskError, write_json_atomic

UUID=re.compile(r"[0-9a-fA-F-]{36}")
TIMEOUT=300

def run(*args):
    p=subprocess.run(args,capture_output=True,text=True,timeout=40)
    if p.returncode:
        raise TaskError("Échec de "+args[0]+".")
    return p.stdout.strip()

class Standalone:
    def __init__(self,directory,chrony="/etc/chrony.conf"):
        self.directory=Path(directory); self.pending=self.directory/"network-pending.json"
        self.chrony=Path(chrony)

    def profile(self):
        routes=json.loads(run("ip","-j","-4","route","show","default"))
        devices={r["dev"] for r in routes if r.get("dev")}
        if len(devices)!=1:
            raise TaskError("Une interface avec route IPv4 par défaut est nécessaire.")
        dev=next(iter(devices))
        matches=[row.split(":",1)[0] for row in run("nmcli","-t","--escape","no","-f","UUID,DEVICE","connection","show","--active").splitlines() if row.partition(":")[2]==dev]
        if len(matches)!=1 or not UUID.fullmatch(matches[0]):
            raise TaskError("Profil NetworkManager unique introuvable.")
        return matches[0],dev

    def snapshot(self):
        con,dev=self.profile()
        saved={field:run("nmcli","--escape","no","-g",field,"connection","show","uuid",con) for field in network.NM_FIELDS}
        saved={key:("" if value=="--" else value) for key,value in saved.items()}
        text=self.chrony.read_text()
        return {"uuid":con,"device":dev,"fields":saved,"chrony":text}

    def save_pending(self,data):
        # Durability matters: the rollback state must survive a reboot.
        write_json_atomic(str(self.pending),json.dumps(data),mode=0o600)
        with self.pending.open("rb") as f:os.fsync(f.fileno())
        self.sync_directory()

    def sync_directory(self):
        fd=os.open(self.directory,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)

    def remove_pending(self):
        self.pending.unlink()
        self.sync_directory()

    def pending_state(self):
        try: return json.loads(self.pending.read_text())
        except FileNotFoundError: return None

    def state(self):
        saved=self.snapshot()
        stamp=hashlib.sha256(json.dumps(saved,sort_keys=True).encode()).hexdigest()
        pending=self.pending_state()
        fields=dict(saved["fields"])
        if fields.get("ipv4.method")=="auto":
            # Présenter l'adresse réellement obtenue par DHCP, sans modifier le profil.
            for field,nm in (("ipv4.addresses","IP4.ADDRESS"),("ipv4.gateway","IP4.GATEWAY"),("ipv4.dns","IP4.DNS")):
                live=run("nmcli","--escape","no","-g",nm,"device","show",saved["device"])
                if live and live!="--":fields[field]=live.replace("\n",",")
        return {"device":saved["device"],"fields":fields,"ntp":self.ntp(saved["chrony"]),"stamp":stamp,"live":self.live(),
                "pending":{"expires":pending["expires"],"id":pending["id"],"new":pending["new"]} if pending else None}

    @staticmethod
    def live():
        """État affiché seulement : une commande indisponible ne bloque pas l'écran."""
        def show(*args):
            try:return run(*args)
            except (TaskError,OSError,subprocess.SubprocessError):return "indisponible"
        try:resolv=Path("/etc/resolv.conf").read_text(errors="replace")[:2000]
        except OSError:resolv="indisponible"
        return {"addresses":show("ip","-br","address","show","scope","global"),"resolv":resolv,"ntp":show("chronyc","-n","sources"),
                "routes":(show("ip","-4","route","show","default")+"\n"+show("ip","-6","route","show","default")).strip()}

    @staticmethod
    def ntp(text):
        return [m.group(1) for m in re.finditer(r"(?m)^server\s+(\S+)\s+.*# akronym-admin\s*$",text)]

    def prepare(self,values,stamp,now=None):
        if self.pending_state():
            raise TaskError("Une modification réseau attend déjà confirmation.")
        saved=self.snapshot()
        if stamp!=hashlib.sha256(json.dumps(saved,sort_keys=True).encode()).hexdigest():
            raise TaskError("Configuration modifiée entre-temps.")
        try: cfg=network.validate(values,False)
        except (ValueError,TypeError) as exc: raise TaskError(str(exc)) from None
        import secrets
        p={"id":secrets.token_hex(16),"expires":int(time.time() if now is None else now)+TIMEOUT,"old":saved,"new":cfg}
        self.save_pending(p)
        return p["id"]

    def write_chrony(self,text):
        # Dédié à cette appliance. Remplacement atomique sans toucher à la configuration SSH.
        path=self.chrony
        import tempfile
        fd,tmp=tempfile.mkstemp(prefix=".akronym-chrony-",dir=path.parent)
        try:
            with os.fdopen(fd,"w") as f: f.write(text);f.flush();os.fsync(f.fileno())
            os.chmod(tmp,path.stat().st_mode & 0o777)
            os.replace(tmp,path)
            if Path("/usr/sbin/restorecon").exists(): run("restorecon",str(path))
            run("systemctl","restart","chronyd.service")
        finally:
            Path(tmp).unlink(missing_ok=True)

    @staticmethod
    def render_chrony(text,servers):
        lines=[line for line in text.splitlines() if not line.endswith("# akronym-admin")]
        if servers:
            lines=["# akronym-original "+line if re.match(r"^\s*(server|pool)\s+",line) else line for line in lines]
            lines.extend(f"server {s} iburst # akronym-admin" for s in servers)
        else:
            lines=[line.removeprefix("# akronym-original ") for line in lines]
        return "\n".join(lines)+"\n"

    def activate(self,ident):
        p=self.pending_state()
        if not p or p["id"]!=ident: raise TaskError("Modification réseau inconnue.")
        try:
            for cmd in network.nm_commands(p["old"]["uuid"],p["new"],1): run(*cmd)
            self.write_chrony(self.render_chrony(p["old"]["chrony"],p["new"]["ntp"]))
            run("nmcli","connection","up","uuid",p["old"]["uuid"])
            p["applied"]=True
            self.save_pending(p)
        except BaseException:
            self.rollback(ident)
            raise

    def confirm(self,ident,now=None):
        p=self.pending_state()
        if not p or p["id"]!=ident or not p.get("applied") or p["expires"]<=int(time.time() if now is None else now):
            raise TaskError("Modification non appliquée ou expirée.")
        self.remove_pending()

    def rollback(self,ident=None,now=None):
        p=self.pending_state()
        if not p or (ident is not None and ident!=p["id"]): return False
        if ident is None and p["expires"]>int(time.time() if now is None else now): return False
        for cmd in network.nm_restore_commands(p["old"]["uuid"],p["old"]["fields"]): run(*cmd)
        self.write_chrony(p["old"]["chrony"])
        run("nmcli","connection","up","uuid",p["old"]["uuid"])
        self.remove_pending()
        return True
