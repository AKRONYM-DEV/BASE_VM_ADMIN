"""Politique HTTPS autonome. Ne modifie que sa propre table nftables."""
import hashlib
import ipaddress
import json
import re
import subprocess
from pathlib import Path
from .access_policy import parse_networks
from .system import TaskError, write_json_atomic

class Access:
    def __init__(self,path,table,port):
        self.path=Path(path)
        if not re.fullmatch(r"[a-z][a-z0-9_]{0,40}",table) or not 1<=port<=65535:
            raise ValueError("Profil invalide")
        self.table,self.port=table,port

    def get(self):
        try:
            state=json.loads(self.path.read_text())
        except FileNotFoundError:
            state={"mode":"open","networks":[]}
        if not isinstance(state,dict) or state.get("mode") not in ("open","restricted") or not isinstance(state.get("networks"),list):
            raise TaskError("Fichier de politique HTTPS invalide.")
        try: nets=parse_networks(state["networks"])
        except (ValueError,TypeError) as exc: raise TaskError("Réseaux de politique HTTPS invalides.") from None
        if state["mode"]=="restricted" and not nets:raise TaskError("Politique HTTPS sans réseau autorisé.")
        return {"mode":state["mode"],"networks":nets if state["mode"]=="restricted" else []}

    def status(self):
        state=self.get()
        return {**state,"stamp":hashlib.sha256(json.dumps(state,sort_keys=True).encode()).hexdigest()}

    def normalize(self,mode,networks,client):
        if mode not in ("open","restricted") or not isinstance(networks,str) or len(networks)>1024:
            raise TaskError("Politique HTTPS invalide.")
        try:
            nets=parse_networks(networks)
            ip=ipaddress.ip_address(client)
        except ValueError as exc:
            raise TaskError(str(exc)) from None
        if mode=="restricted" and (not nets or not any(ip in ipaddress.ip_network(n) for n in nets if ip.version==ipaddress.ip_network(n).version)):
            raise TaskError("Ajouter le réseau ou l'adresse du poste actuel pour éviter de perdre l'accès.")
        return {"mode":mode,"networks":nets if mode=="restricted" else []}

    def program(self,state,exists):
        lines=[f"delete table inet {self.table}"] if exists else []
        if state["mode"]=="restricted":
            lines += [f"add table inet {self.table}", f"add chain inet {self.table} ingress {{ type filter hook input priority -10; policy accept; }}"]
            for version,family in ((4,"ip"),(6,"ip6")):
                nets=[str(ipaddress.ip_network(n)) for n in state["networks"] if ipaddress.ip_network(n).version==version]
                if nets:
                    lines.append(f"add rule inet {self.table} ingress {family} saddr {{ {', '.join(nets)} }} tcp dport {self.port} return")
            lines.append(f"add rule inet {self.table} ingress iifname lo tcp dport {self.port} return")
            lines.append(f"add rule inet {self.table} ingress tcp dport {self.port} drop")
        return "\n".join(lines)+"\n" if lines else ""

    def apply(self,state):
        exists=subprocess.run(["nft","list","table","inet",self.table],capture_output=True,timeout=10).returncode==0
        script=self.program(state,exists)
        if script:
            p=subprocess.run(["nft","-f","-"],input=script.encode("ascii"),capture_output=True,timeout=10)
            if p.returncode:
                raise TaskError("Impossible d'appliquer la politique HTTPS nftables.")

    def change(self,mode,networks,client,stamp):
        old=self.status()
        if stamp!=old["stamp"]:
            raise TaskError("Configuration modifiée entre-temps. Actualiser.")
        new=self.normalize(mode,networks,client)
        self.apply(new)
        try:
            write_json_atomic(str(self.path),json.dumps(new),mode=0o600)
        except BaseException:
            self.apply(old)
            raise
        return self.status()
