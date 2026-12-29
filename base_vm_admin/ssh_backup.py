"""Accès SSH dans la sauvegarde chiffrée : comptes d'administration et clés autorisées, durcissement, réseaux autorisés, identité SSH
de la VM et clé de déploiement GitHub. Exécuté par root.

Restauré seulement sur une AUTRE machine : sur la même VM, une ancienne archive ferait revenir des clés retirées depuis. Rien n'est jamais
enlevé à la VM d'arrivée, chaque étape est indépendante et les données du produit restent restaurées même si l'une échoue.

Le produit décrit ses chemins dans un profil : {"hardening": fichier sshd_config.d, "deploy_key": clé de déploiement,
"access": [fichier, table nftables] ou None, "cluster": True si une archive peut venir de l'autre nœud}.

    collect(profil)                      -> dictionnaire JSON, à placer dans l'archive CHIFFRÉE
    restore(données, profil, client)     -> lignes de compte rendu
    python3 -I ssh_backup.py restore PROFIL_JSON < données    même chose hors du bac à sable d'un service (sortie JSON)
"""
import hashlib
import ipaddress
import json
import os
import pwd
import re
import subprocess
import sys
import tempfile
from pathlib import Path

if __package__:
    from . import firewall, ssh_admin
    from .system import ENV, TaskError, run
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent.parent))
    from base_vm_admin import firewall, ssh_admin
    from base_vm_admin.system import ENV, TaskError, run

HOST_KEYS=Path("/etc/ssh")
HOST_KEY=re.compile(r"ssh_host_(?:rsa|ecdsa|ed25519)_key")
MACHINE=Path("/etc/machine-id")
HASH=re.compile(r"\$[A-Za-z0-9./$,=_-]{10,250}")
PRIVATE="PRIVATE KEY-----"

# Exécuté avec les droits du compte, jamais root dans un dossier personnel : un lien symbolique ne peut rien détourner.
ADD_KEY="""import json,sys
code,user=sys.argv[1:3]; module={"__name__":"ssh_admin"}; exec(compile(code,"ssh_admin","exec"),module)
try: print(json.dumps(module["key_add"](user,sys.stdin.read())))
except (module["SshError"],OSError) as exc: print(json.dumps({"error":str(exc)[:240]}))
"""

def add_key(user,line):
    code=Path(ssh_admin.__file__).read_text(encoding="utf-8")
    result=subprocess.run(["runuser","-u",user,"--","/usr/bin/python3","-I","-c",ADD_KEY,code,user],input=line,text=True,capture_output=True,
                          timeout=60,check=False,env=ENV,cwd="/")
    try: data=json.loads(result.stdout)
    except ValueError: raise TaskError("écriture de clé SSH impossible.") from None
    if not data.get("ok"): raise TaskError(data.get("error") or "écriture de clé SSH impossible.")
    return data

def atomic(path,data,mode=0o600,owner=None):
    fd,temp=tempfile.mkstemp(prefix=".ssh-backup-",dir=path.parent)
    try:
        with os.fdopen(fd,"wb") as file:
            os.fchmod(file.fileno(),mode)
            if owner: os.fchown(file.fileno(),*owner)
            file.write(data); file.flush(); os.fsync(file.fileno())
        os.replace(temp,path); run(["restorecon",str(path)],20)
    finally: Path(temp).unlink(missing_ok=True)

def host():
    return os.uname().nodename.split(".")[0].lower()

def machine():
    try: return hashlib.sha256(MACHINE.read_bytes().strip()).hexdigest()
    except OSError: return ""

def text(path):
    try: return path.read_text(encoding="utf-8")
    except (OSError,UnicodeError): return ""

def administrators():
    """Comptes nominatifs pouvant se connecter et utiliser sudo. Ni root, ni compte de service."""
    return [a for a in ssh_admin.accounts(ssh_admin.shadow_states(),ssh_admin.sudo_users()) if a["login"] and a["sudo"] and a["uid"]>=1000]

def password_hashes():
    result={}
    for line in text(Path("/etc/shadow")).splitlines():
        name,_,rest=line.partition(":"); value=rest.split(":")[0]
        if HASH.fullmatch(value): result[name]=value
    return result

def collect(profile):
    hashes=password_hashes(); people=[]
    for account in administrators():
        lines=[x.strip() for x in ssh_admin._current_lines(pwd.getpwnam(account["name"])) if (ssh_admin.parse_key(x) or {}).get("fingerprint")]
        people.append({"name":account["name"],"password":hashes.get(account["name"],""),"keys":lines[:50]})
    policy=None
    if profile.get("access"):
        try: policy=json.loads(text(Path(profile["access"][0])))
        except ValueError: pass
    return {"machine":machine(),"host":host(),"accounts":people,"hardened":Path(profile["hardening"]).is_file(),"access":policy,
            "host_keys":{p.name:text(p) for p in sorted(HOST_KEYS.glob("ssh_host_*_key")) if HOST_KEY.fullmatch(p.name)},
            "host_public":{p.name:text(p) for p in sorted(HOST_KEYS.glob("ssh_host_*_key.pub")) if HOST_KEY.fullmatch(p.stem)},
            "deploy_key":text(Path(profile["deploy_key"]))}

def restore(data,profile,client=None):
    """Applique l'accès SSH de l'archive. Renvoie les lignes de compte rendu ; ne lève jamais d'erreur."""
    if not isinstance(data,dict) or not data: return []
    if data.get("machine") and data["machine"]==machine(): return ["Accès SSH inchangé : même VM."]
    notes=[]; steps=[lambda:people(data.get("accounts")),lambda:hardening(data.get("hardened"),Path(profile["hardening"])),
                     lambda:access(data.get("access"),profile.get("access"),client)]
    # L'autre nœud d'un cluster garde son identité et sa propre clé de déploiement.
    if profile.get("cluster") and data.get("host")!=host(): notes.append("Archive d'un autre nœud : empreinte SSH et clé de déploiement conservées")
    else: steps+=[lambda:identity(data.get("host_keys"),data.get("host_public")),lambda:deploy(data.get("deploy_key"),Path(profile["deploy_key"]))]
    for step in steps:
        try: notes+=step()
        except (TaskError,ssh_admin.SshError,OSError,ValueError,TypeError,KeyError,AttributeError) as exc:
            notes.append("SSH, étape non restaurée : "+(str(exc)[:160] if isinstance(exc,(TaskError,ssh_admin.SshError)) else type(exc).__name__))
    return notes

def people(accounts):
    notes=[]
    for account in accounts or []:
        name,keys=account["name"],account.get("keys") or []
        if not isinstance(name,str) or not ssh_admin.USER_RE.fullmatch(name): raise TaskError("compte SSH invalide dans l'archive.")
        try: known=pwd.getpwnam(name)
        except KeyError: known=None
        if known is None:
            if not keys: continue
            create(name,account.get("password") or ""); notes.append("Compte Linux "+name+" recréé")
        elif name not in {a["name"] for a in administrators()}:
            notes.append("Compte "+name+" non administrateur sur cette VM : clés non restaurées"); continue
        count=0
        for line in keys:
            if not isinstance(line,str) or "\n" in line or PRIVATE in line: raise TaskError("clé SSH invalide dans l'archive.")
            try: count+=not add_key(name,line).get("already")
            except TaskError as exc: notes.append("Clé de "+name+" refusée : "+str(exc)[:100])
        if keys: ssh_admin.ensure_access(name)
        if count: notes.append(str(count)+(" clé SSH restaurée" if count==1 else " clés SSH restaurées")+" pour "+name)
    return notes

def create(name,password):
    code,_=run(["useradd","-m","-s","/bin/bash","-G","wheel",name],30)
    if code: raise TaskError("création du compte "+name+" impossible.")
    if HASH.fullmatch(password):
        code,_=run(["chpasswd","-e"],30,stdin=name+":"+password+"\n")
        if code: raise TaskError("mot de passe Linux de "+name+" non restauré.")

def hardening(wanted,target):
    # Régénéré pour cette VM, avec le garde-fou du socle : refusé si aucun administrateur n'a de clé.
    if not wanted or target.is_file(): return []
    ssh_admin.harden("on",str(target),force=True)
    return ["Connexion SSH par clé uniquement"]

def access(policy,target,client):
    if not target or not isinstance(policy,dict) or policy.get("mode")!="restricted": return []
    engine=firewall.ssh_access(*target); current=engine.status()
    nets=[str(ipaddress.ip_network(n)) for n in policy["networks"]]
    if current["mode"]=="restricted": nets+=[n for n in current["networks"] if n not in nets]
    poste=client if client and not ipaddress.ip_address(client).is_loopback else str(ipaddress.ip_network(nets[0]).network_address)
    if not any(ipaddress.ip_address(poste) in ipaddress.ip_network(n) for n in nets): nets.append(str(ipaddress.ip_network(poste)))
    engine.change("restricted","\n".join(nets),poste,current["stamp"])
    return ["Réseaux autorisés en SSH restaurés"]

def identity(private,public):
    """Même empreinte SSH que l'ancienne VM : les postes ne signalent pas de changement d'identité. Refus de sshd : retour aux clés actuelles."""
    files={}
    for name,value in (private or {}).items():
        other=(public or {}).get(name+".pub","")
        if not HOST_KEY.fullmatch(name) or PRIVATE not in value or not other.startswith(("ssh-","ecdsa-")): raise TaskError("identité SSH invalide dans l'archive.")
        files[HOST_KEYS/name]=(value,0o600); files[HOST_KEYS/(name+".pub")]=(other,0o644)
    if not files: return []
    old={}
    for path in files:
        try: info=path.stat(); old[path]=(path.read_bytes(),info.st_mode&0o777,(info.st_uid,info.st_gid))
        except FileNotFoundError: old[path]=None
    try:
        for path,(value,mode) in files.items():
            before=old[path]; atomic(path,value.encode(),before[1] if before else mode,before[2] if before else None)
        if run(["sshd","-t"],30)[0]: raise TaskError("identité SSH de l'archive refusée par sshd.")
    except BaseException:
        for path,before in old.items():
            if before: atomic(path,*before)
            else: path.unlink(missing_ok=True)
        raise
    run(["systemctl","reload","sshd"],30)
    return ["Empreinte SSH de l'ancienne VM restaurée"]

def deploy(key,target):
    if not key: return []
    if PRIVATE not in key: raise TaskError("clé de déploiement invalide dans l'archive.")
    current=text(target)
    if current==key: return []
    target.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    if current: atomic(target.with_name(target.name+".avant-restauration"),current.encode())
    atomic(target,key.encode()); target.with_name(target.name+".pub").unlink(missing_ok=True)
    return ["Clé de déploiement GitHub restaurée"]

if __name__=="__main__":
    if os.geteuid()!=0 or len(sys.argv)!=3 or sys.argv[1]!="restore": sys.exit("Usage : ssh_backup.py restore PROFIL_JSON (root)")
    os.umask(0o077)
    print(json.dumps(restore(json.load(sys.stdin),json.loads(sys.argv[2])),ensure_ascii=False))
