"""Actions de l'écran SSH commun : clés nominatives et mode « clé uniquement ». Exécuté par root, repris d'AkroSOC.

Les clés sont écrites avec les droits du compte concerné : un lien symbolique posé dans son dossier personnel ne mène jamais à un fichier de root."""
import json
import os
import re
from pathlib import Path

from . import ssh_admin, sshkeys
from .system import TaskError, run

OPERATIONS = ("add", "remove", "generate", "harden-on", "harden-off")
FINGERPRINT = re.compile(r"SHA256:[A-Za-z0-9+/=]{20,100}")
WRITER = """import json, sys
sys.path.insert(0, sys.argv[1])
from base_vm_admin import ssh_admin
try:
    print(json.dumps((ssh_admin.key_add if sys.argv[3] == "add" else ssh_admin.key_remove)(sys.argv[2], sys.stdin.read())))
except (ssh_admin.SshError, OSError) as error:
    print(json.dumps({"error": str(error)[:240]}))
"""


def write_key(user, operation, value):
    root = str(Path(__file__).resolve().parent.parent)
    _, text = run(["runuser", "-u", user, "--", "/usr/bin/python3", "-I", "-c", WRITER, root, user, operation], 60, stdin=value)
    try:
        data = json.loads(text.strip().splitlines()[-1])
    except (ValueError, IndexError):
        raise TaskError("Écriture de la clé SSH impossible.") from None
    if not data.get("ok"):
        raise TaskError(data.get("error") or "Écriture de la clé SSH impossible.")
    return data


def perform(request, config_file, product):
    """request : {"operation", "user", "public_key", "fingerprint", "tested"}. generate rend la clé privée, jamais gardée sur la VM."""
    operation = request.get("operation")
    if operation not in OPERATIONS:
        raise TaskError("Action SSH inconnue.")
    try:
        if operation.startswith("harden-"):
            if operation == "harden-on" and request.get("tested") is not True:
                raise TaskError("Tester une clé SSH nominative avant de couper les mots de passe.")
            return ssh_admin.harden(operation.removeprefix("harden-"), config_file)
        user, inventory = request.get("user"), ssh_admin.inventory(config_file)
        # Jamais root ni un compte de service : seulement un administrateur Linux nominatif, déjà créé.
        account = next((a for a in inventory["accounts"] if a["name"] == user and a.get("login") and a.get("sudo") and a.get("uid", 0) >= 1000), None)
        if not account:
            raise TaskError("Compte d'administration Linux nominatif requis.")
        if operation == "remove":
            fingerprint = request.get("fingerprint")
            if not isinstance(fingerprint, str) or not FINGERPRINT.fullmatch(fingerprint):
                raise TaskError("Empreinte SSH invalide.")
            if inventory.get("hardening") and len(ssh_admin.admin_keys(account)) <= 1:
                raise TaskError("Dernière clé de ce compte : désactiver d'abord le mode clé uniquement.")
            return write_key(user, "remove", fingerprint)
        if operation == "generate":
            key = sshkeys.generate("%s:%s@%s" % (product.lower(), user, os.uname().nodename.split(".")[0]))
            write_key(user, "add", key["public"])
            ssh_admin.ensure_access(user)
            return {"fingerprint": key["fingerprint"], "files": {"openssh": key["private_openssh"], "ppk": key["ppk"]}}
        value = request.get("public_key")
        if not isinstance(value, str) or len(value) > 8192 or re.search(r"[\r\n]", value.strip()) or "PRIVATE KEY" in value:
            raise TaskError("Une seule clé publique SSH attendue.")
        result = write_key(user, "add", value)
        ssh_admin.ensure_access(user)
        return result
    except (ssh_admin.SshError, sshkeys.KeyError_) as error:
        raise TaskError(str(error)) from None
