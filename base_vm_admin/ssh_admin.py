#!/usr/bin/python3 -I
"""Inventaire et sécurisation de l'accès SSH d'une VM d'administration (ACM, ARP…).

Python standard uniquement, exécuté en root par l'outil privilégié du produit (helper). Sortie JSON.

    ssh_admin.py [--root R] inventory
    ssh_admin.py [--root R] key-add COMPTE            clé publique sur l'entrée standard
    ssh_admin.py [--root R] key-remove COMPTE EMPREINTE
    ssh_admin.py [--root R] harden on|off|status FICHIER [force]

Inventaire : configuration effective de sshd (sshd -T), comptes pouvant se connecter, mot de passe, droits sudo,
clés autorisées (type, taille, empreinte, clé posée par le produit ou non), dernières connexions et échecs
(journal), constats classés par gravité avec la correction proposée.

Durcissement (« clé uniquement ») : fichier sshd_config.d du produit (root interdit, mots de passe interdits,
essais limités…). Garde-fou contre le blocage : refusé si aucun compte du groupe wheel n'a de clé, ou — sauf
« force » — si aucune connexion par clé d'un tel compte n'apparaît dans le journal des 30 derniers jours.
Le même fichier retire les algorithmes faibles de ceux que la VM accepte et limite SSH aux groupes qui
l'utilisent déjà (admins et comptes de service). sshd -t valide avant rechargement ; en cas de refus, l'état
précédent est rétabli.
"""
import json
import os
import pwd
import grp
import re
import subprocess
import sys
import tempfile
import time

PREFIX = "/"
DEV = False
ENV = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin", "LANG": "C.UTF-8"}
MANAGED_TAG = "bva:"                 # commentaire des clés posées par le produit : « bva:<compte>@<date> »
USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
FP_RE = re.compile(r"^SHA256:[A-Za-z0-9+/]{43}$")
KEY_TYPES = {"ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
             "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com", "ssh-dss"}
HARDENING_TEXT = """# Posé par l'interface d'administration (Administration › SSH) : connexion SSH par clé uniquement.
# Nommé 00- pour être lu avant les fichiers de la distribution (première valeur lue = valeur retenue).
PermitRootLogin no
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
MaxAuthTries 3
LoginGraceTime 30
X11Forwarding no
AllowTcpForwarding no
PermitTunnel no
"""
WEAK_ALGOS = re.compile(r"(-cbc$|^3des|arcfour|hmac-md5|hmac-sha1(-|$)|diffie-hellman-group1-|diffie-hellman-group14-sha1|ssh-dss)")
ALGO_KEYS = (("ciphers", "Ciphers"), ("macs", "MACs"), ("kexalgorithms", "KexAlgorithms"),
             ("hostkeyalgorithms", "HostKeyAlgorithms"))
GROUPS_NOTE = "# Groupes autorisés : admins (sudo) et comptes ayant des clés, comptes de service compris.\n"
GROUP_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,63}$")


class SshError(Exception):
    pass


def P(path):
    return os.path.join(PREFIX, path.lstrip("/"))


def run(argv, stdin=None, timeout=30):
    try:
        r = subprocess.run(argv, input=stdin, capture_output=True, text=True, timeout=timeout, env=ENV)
        return r.returncode, r.stdout + r.stderr
    except (OSError, subprocess.TimeoutExpired) as e:
        return 127, str(e)


# ---------------------------------------------------------------------------------------------- lecture
def sshd_settings(text=None):
    """Configuration effective : sshd -T (clés en minuscules)."""
    if text is None:
        code, text = run(["sshd", "-T"], timeout=20)
        if code:
            return {"_error": text.strip()[-300:]}
    conf = {}
    for line in text.splitlines():
        key, _, value = line.strip().partition(" ")
        if key and not key.startswith("#"):
            key, value = key.lower(), value.strip()
            if key in ("allowusers", "allowgroups") and key in conf:
                conf[key] += " " + value                    # sshd -T : une ligne par valeur
            conf.setdefault(key, value)
    return conf


def shadow_states():
    """compte -> "défini" | "verrouillé" | "vide" (lecture de /etc/shadow, root)."""
    states = {}
    try:
        with open(P("/etc/shadow"), encoding="utf-8") as f:
            for line in f:
                parts = line.rstrip("\n").split(":")
                if len(parts) < 2:
                    continue
                pw = parts[1]
                states[parts[0]] = "vide" if pw == "" else ("verrouillé" if pw.startswith(("!", "*")) else "défini")
    except OSError:
        pass
    return states


def sudo_users():
    """Comptes ayant sudo : groupe wheel et entrées nominatives de /etc/sudoers(.d)."""
    users = set()
    try:
        users |= set(grp.getgrnam("wheel").gr_mem)
    except KeyError:
        pass
    files = [P("/etc/sudoers")]
    folder = P("/etc/sudoers.d")
    if os.path.isdir(folder):
        files += [os.path.join(folder, f) for f in sorted(os.listdir(folder))]
    for path in files:
        try:
            with open(path, encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    # Seules les règles « tout autoriser » font un administrateur : une règle limitée à une
                    # commande (compte de service, ex. rpadmin -> rpadmin-helper) n'en fait pas un.
                    m = re.match(r"^([a-z_][a-z0-9_-]*)\s+\S+\s*=\s*(?:\([^)]*\)\s*)?(?:\w+:\s*)*ALL\s*$", line)
                    if m and m.group(1) not in ("Defaults", "root"):
                        users.add(m.group(1))
        except OSError:
            pass
    return users


def sudo_groups():
    """Groupes ayant sudo sans restriction : wheel et règles « %groupe … ALL » (groupes d'annuaire compris)."""
    groups = {"wheel"}
    folder = P("/etc/sudoers.d")
    files = [P("/etc/sudoers")] + ([os.path.join(folder, f) for f in sorted(os.listdir(folder))] if os.path.isdir(folder) else [])
    for path in files:
        try:
            with open(path, encoding="utf-8") as f:
                for line in f:
                    m = re.match(r"^%((?:\\.|[^\s\\])+)\s+\S+\s*=\s*(?:\([^)]*\)\s*)?(?:\w+:\s*)*ALL\s*$", line.strip())
                    if m:
                        groups.add(re.sub(r"\\(.)", r"\1", m.group(1)))
        except OSError:
            pass
    return groups


def access_groups(conf, sudo, events):
    """Groupes à autoriser en SSH pour ne bloquer personne qui s'en sert, ou None si la liste ne peut pas être établie.

    Retenus : groupes sudo, groupe principal des comptes sudo, des comptes ayant un fichier de clés (dont les
    comptes de service, ex. liaison entre nœuds) et des comptes connectés par clé depuis 30 jours."""
    if any(conf.get(k, "none") not in ("none", "") for k in ("authorizedkeyscommand", "trustedusercakeys")):
        return None                                         # clés ou certificats gérés ailleurs : comptes inconnus ici
    if conf.get("gssapiauthentication") == "yes" and os.path.exists(P("/etc/krb5.keytab")):
        return None                                         # connexions Kerberos possibles sans clé
    names = set(sudo) | {n for n, e in events.items() if e.get("ok")}
    for p in pwd.getpwall():
        if any(os.path.exists(os.path.join(P(p.pw_dir), ".ssh", f)) for f in ("authorized_keys", "authorized_keys2")):
            names.add(p.pw_name)
    groups = set()
    for g in sudo_groups():
        try:
            groups.add(grp.getgrnam(g).gr_name)
        except KeyError:
            pass
    for name in names - {"root"}:
        try:
            groups.add(grp.getgrgid(pwd.getpwnam(name).pw_gid).gr_name)
        except KeyError:
            pass
    if not groups or not all(GROUP_RE.match(g) for g in groups):
        return None
    return sorted(groups)


def parse_key(line):
    """Ligne d'authorized_keys -> dict (ou None si vide/commentaire)."""
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    tokens = line.split()
    idx = next((i for i, t in enumerate(tokens) if t in KEY_TYPES), None)
    if idx is None or idx + 1 >= len(tokens):
        return {"type": "?", "line": line[:80], "fingerprint": "", "bits": 0, "comment": "", "options": "", "forced": False,
                "managed": False}
    ktype, blob = tokens[idx], tokens[idx + 1]
    comment = " ".join(tokens[idx + 2:])
    code, out = run(["ssh-keygen", "-l", "-E", "sha256", "-f", "-"], stdin=f"{ktype} {blob}\n", timeout=10)
    parts = out.split()
    bits = int(parts[0]) if code == 0 and parts and parts[0].isdigit() else 0
    return {"type": ktype, "bits": bits, "fingerprint": parts[1] if code == 0 and len(parts) > 1 else "",
            "comment": comment[:120], "options": " ".join(tokens[:idx])[:120],
            "managed": comment.startswith(MANAGED_TAG), "forced": is_forced(tokens[:idx])}


def is_forced(options):
    """Clé de service : commande forcée (command="…"), pas une connexion interactive d'administrateur."""
    return any(o.startswith("command=") for o in ",".join(options).split(","))


def authorized_keys(home):
    keys = []
    for name in ("authorized_keys", "authorized_keys2"):
        path = os.path.join(P(home), ".ssh", name)
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                keys += [k for k in (parse_key(l) for l in f) if k]
        except OSError:
            pass
    return keys


def login_events(days=30):
    """compte -> {"last_ok": date, "method", "from", "ok": n, "failed": n} sur la période (journal de sshd)."""
    code, out = run(["journalctl", "-u", "sshd", "-u", "ssh", "--since", f"-{days}d", "--no-pager", "-o", "short-iso"],
                    timeout=30)
    events = {}
    if code not in (0, 1):
        return events
    for line in out.splitlines():
        m = re.search(r"^(\S+) .*Accepted (\w+) for (\S+) from (\S+)", line)
        if m:
            e = events.setdefault(m.group(3), {"ok": 0, "failed": 0})
            e.update(last_ok=m.group(1), method=m.group(2), source=m.group(4))
            e["ok"] += 1
            continue
        m = re.search(r"Failed \w+ for (?:invalid user )?(\S+) from", line)
        if m:
            events.setdefault(m.group(1), {"ok": 0, "failed": 0})["failed"] += 1
    return events


def accounts(shadow, sudo):
    res = []
    for p in pwd.getpwall() if not DEV else []:
        shell_ok = p.pw_shell and not p.pw_shell.endswith(("nologin", "false", "sync", "shutdown", "halt"))
        keys = authorized_keys(p.pw_dir)
        if not shell_ok and not keys:
            continue
        res.append({"name": p.pw_name, "uid": p.pw_uid, "shell": p.pw_shell, "login": bool(shell_ok),
                    "password": shadow.get(p.pw_name, "inconnu"), "sudo": p.pw_name in sudo or p.pw_uid == 0,
                    "keys": keys})
    return res


# -------------------------------------------------------------------------------------------- constats
def admin_keys(account):
    return [k for k in account["keys"] if k["fingerprint"] and not k.get("forced")]


def finding(level, title, fix="", auto=False):
    """auto : corrigé par « Clé uniquement » / « Appliquer les bonnes pratiques »."""
    return {"level": level, "title": title, "fix": fix, **({"auto": True} if auto else {})}


def findings_for(conf, accts, events, hardening_file, restrict=True):
    f = []
    action = ("« Appliquer les bonnes pratiques »" if hardening_file and os.path.exists(P(hardening_file))
              else "« Clé uniquement »")
    if conf.get("_error"):
        return [finding("crit", "Configuration de sshd illisible : " + conf["_error"], "sshd -t")]
    root = conf.get("permitrootlogin", "?")
    if root == "yes":
        f.append(finding("crit", "Connexion directe de root autorisée, mot de passe compris",
                         "Passer en « clé uniquement » (root interdit) après avoir donné une clé à un compte d'admin."))
    elif root in ("prohibit-password", "without-password"):
        f.append(finding("warn", "Connexion directe de root autorisée par clé",
                         "Se connecter avec un compte nominatif puis sudo ; « clé uniquement » interdit root."))
    if conf.get("passwordauthentication") == "yes":
        f.append(finding("warn", "Connexion par mot de passe autorisée (exposée au cassage de mot de passe)",
                         "Générer une clé pour chaque admin, tester, puis « clé uniquement »."))
    if conf.get("kbdinteractiveauthentication") == "yes":
        f.append(finding("warn", "Authentification interactive (clavier) autorisée", "« Clé uniquement » la désactive."))
    if conf.get("permitemptypasswords") == "yes":
        f.append(finding("crit", "Mots de passe vides acceptés par sshd", "« Clé uniquement » l'interdit."))
    for key, _ in ALGO_KEYS:
        weak = [a for a in conf.get(key, "").split(",") if a and WEAK_ALGOS.search(a)]
        if weak:
            f.append(finding("warn", f"Algorithmes faibles acceptés ({key}) : " + ", ".join(weak[:6]),
                             action + " les retire.", auto=True))
    try:
        if int(conf.get("maxauthtries", "6")) > 4:
            f.append(finding("info", f"Essais d'authentification par connexion : {conf.get('maxauthtries')}",
                             "« Clé uniquement » limite à 3."))
    except ValueError:
        pass
    if conf.get("x11forwarding") == "yes":
        f.append(finding("info", "Redirection X11 autorisée", "« Clé uniquement » la désactive."))
    if conf.get("allowtcpforwarding") not in (None, "no"):
        f.append(finding("info", "Tunnels TCP autorisés (ssh -L / -R)", "« Clé uniquement » les désactive."))
    if not conf.get("allowusers") and not conf.get("allowgroups"):
        f.append(finding("info", "Aucune restriction AllowUsers / AllowGroups",
                         action + " limite SSH aux admins et aux comptes de service." if restrict else
                         "Clés gérées par un annuaire ou nom de groupe non pris en charge : à régler à la main.", auto=restrict))
    passwords_on = conf.get("passwordauthentication") == "yes" or conf.get("kbdinteractiveauthentication") == "yes"
    for a in accts:
        if a["login"] and a["password"] == "vide":
            f.append(finding("crit", f"Compte {a['name']} sans mot de passe avec un shell de connexion",
                             f"passwd {a['name']} ou passwd -l {a['name']}"))
        if a["name"] == "root" and a["keys"]:
            f.append(finding("warn", f"{len(a['keys'])} clé(s) autorisée(s) pour root",
                             "Préférer des clés nominatives sur des comptes d'admin ; les retirer de root."))
        if a["name"] == "root" and a["password"] == "défini" and root == "yes" and passwords_on:
            f.append(finding("crit", "root a un mot de passe et peut se connecter en SSH avec",
                             "Interdire root en SSH (« clé uniquement »)."))
        for k in a["keys"]:
            if k["type"] == "ssh-dss":
                f.append(finding("crit", f"Clé DSA (obsolète) pour {a['name']} : {k['comment'] or k['fingerprint']}",
                                 "Retirer la clé et en générer une nouvelle."))
            elif k["type"] == "ssh-rsa" and 0 < k["bits"] < 3072:
                f.append(finding("warn", f"Clé RSA {k['bits']} bits pour {a['name']} : {k['comment'] or k['fingerprint']}",
                                 "Remplacer par une clé ed25519."))
            elif k["type"] == "?":
                f.append(finding("warn", f"Ligne illisible dans authorized_keys de {a['name']}", "Vérifier le fichier."))
        if a["keys"] and not a["login"]:
            f.append(finding("info", f"{a['name']} a des clés mais pas de shell de connexion", ""))
    failed = sum(e.get("failed", 0) for e in events.values())
    if failed > 200:
        f.append(finding("warn", f"{failed} échecs de connexion SSH en 30 jours",
                         "Restreindre SSH aux réseaux d'administration (pare-feu) et passer en « clé uniquement »."))
    admins_with_keys = [a["name"] for a in accts if a["sudo"] and a["name"] != "root" and admin_keys(a)]
    if not admins_with_keys:
        f.append(finding("warn", "Aucun compte d'administration (sudo) n'a de clé SSH",
                         "Générer une clé pour un compte d'admin avant tout durcissement."))
    return f


def inventory(hardening_file=None):
    conf = sshd_settings() if not DEV else sshd_settings(_dev_sshd())
    shadow = shadow_states()
    sudo = sudo_users()
    accts = accounts(shadow, sudo) if not DEV else _dev_accounts()
    events = login_events() if not DEV else {}
    for a in accts:
        a["logins"] = events.get(a["name"], {})
    keep = ("permitrootlogin", "passwordauthentication", "kbdinteractiveauthentication", "pubkeyauthentication",
            "permitemptypasswords", "maxauthtries", "logingracetime", "x11forwarding", "allowtcpforwarding",
            "permittunnel", "allowusers", "allowgroups", "port", "listenaddress", "ciphers", "macs", "kexalgorithms")
    found = findings_for(conf, accts, events, hardening_file, access_groups(conf, sudo, events) is not None)
    order = {"crit": 0, "warn": 1, "info": 2}
    found.sort(key=lambda x: order[x["level"]])
    return {"sshd": {k: conf.get(k) for k in keep if conf.get(k) is not None}, "error": conf.get("_error"),
            "accounts": accts, "findings": found,
            "hardening": bool(hardening_file and os.path.exists(P(hardening_file))),
            "fixable": any(x.get("auto") for x in found),
            "failed_30d": sum(e.get("failed", 0) for e in events.values()),
            "score": max(0, 100 - 30 * sum(x["level"] == "crit" for x in found) - 10 * sum(x["level"] == "warn" for x in found))}


def _dev_sshd():
    return "permitrootlogin yes\npasswordauthentication yes\nkbdinteractiveauthentication no\nmaxauthtries 6\n"


def _dev_accounts():
    return [{"name": "root", "uid": 0, "shell": "/bin/bash", "login": True, "password": "défini", "sudo": True, "keys": []},
            {"name": "admin", "uid": 1000, "shell": "/bin/bash", "login": True, "password": "défini", "sudo": True,
             "keys": []}]


# --------------------------------------------------------------------------------------------- écriture
def _account(user):
    if not USER_RE.match(user):
        raise SshError("nom de compte invalide")
    try:
        p = pwd.getpwnam(user)
    except KeyError:
        raise SshError(f"compte inconnu : {user}") from None
    if p.pw_uid == 0:
        raise SshError("pas de clé pour root : utiliser un compte d'administration nominatif")
    if not p.pw_shell or p.pw_shell.endswith(("nologin", "false")):
        raise SshError(f"{user} n'a pas de shell de connexion")
    return p


def _write_keys(p, lines):
    ssh_dir = os.path.join(P(p.pw_dir), ".ssh")
    os.makedirs(ssh_dir, mode=0o700, exist_ok=True)
    os.chown(ssh_dir, p.pw_uid, p.pw_gid)
    os.chmod(ssh_dir, 0o700)
    path = os.path.join(ssh_dir, "authorized_keys")
    fd, tmp = tempfile.mkstemp(prefix=".authorized_keys-", dir=ssh_dir)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write("".join(l if l.endswith("\n") else l + "\n" for l in lines))
    os.chown(tmp, p.pw_uid, p.pw_gid)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    if not DEV:
        run(["restorecon", "-R", ssh_dir], timeout=20)      # contexte SELinux ssh_home_t
    return path


def _current_lines(p):
    path = os.path.join(P(p.pw_dir), ".ssh", "authorized_keys")
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.readlines()
    except OSError:
        return []


def key_add(user, pubkey):
    p = _account(user)
    line = pubkey.strip().splitlines()[0] if pubkey.strip() else ""
    k = parse_key(line)
    if not k or k["type"] in ("?", "ssh-dss") or not k["fingerprint"]:
        raise SshError("clé publique invalide")
    if k["type"] == "ssh-rsa" and k["bits"] < 3072:
        raise SshError("clé RSA trop courte (3072 bits au moins, ed25519 recommandé)")
    lines = _current_lines(p)
    if any((parse_key(l) or {}).get("fingerprint") == k["fingerprint"] for l in lines):
        return {"ok": True, "fingerprint": k["fingerprint"], "already": True}
    _write_keys(p, lines + [line])
    if os.geteuid() == 0:
        ensure_access(user)
    return {"ok": True, "fingerprint": k["fingerprint"]}


def ensure_access(user):
    """Compte qui reçoit une clé alors que SSH est limité à des groupes : ajoute son groupe à la liste (root)."""
    p = pwd.getpwnam(user)
    try:
        names = {grp.getgrgid(g).gr_name for g in os.getgrouplist(user, p.pw_gid)}
        primary = grp.getgrgid(p.pw_gid).gr_name
    except KeyError:
        return False
    folder, changed = P("/etc/ssh/sshd_config.d"), False
    for name in sorted(os.listdir(folder)) if os.path.isdir(folder) else ():
        path = os.path.join(folder, name)
        if not name.endswith(".conf"):
            continue
        with open(path, encoding="utf-8", errors="replace") as f:
            old = f.read()
        head, sep, rest = old.partition(GROUPS_NOTE)
        if not sep or not rest.startswith("AllowGroups ") or not GROUP_RE.match(primary):
            continue
        line, _, tail = rest.partition("\n")
        if names & set(line.split()[1:]):
            continue
        _apply(path, head + sep + line + " " + primary + "\n" + tail, old)
        changed = True
    return changed


def key_remove(user, fingerprint):
    if not FP_RE.match(fingerprint):
        raise SshError("empreinte invalide")
    p = pwd.getpwnam(user) if USER_RE.match(user) else None
    if p is None:
        raise SshError("compte inconnu")
    lines = _current_lines(p)
    target = [k for k in map(parse_key, lines) if k and k.get("fingerprint") == fingerprint]
    if not target:
        raise SshError("clé introuvable")
    if any(k["forced"] for k in target):
        raise SshError("clé de service à commande forcée : non retirée ici (elle sert à un outil, pas à un administrateur)")
    kept = [l for l in lines if (parse_key(l) or {}).get("fingerprint") != fingerprint]
    _write_keys(p, kept)
    return {"ok": True, "removed": len(lines) - len(kept)}


def _write_config(target, text):
    os.makedirs(os.path.dirname(target), mode=0o755, exist_ok=True)
    with open(target + ".tmp", "w", encoding="utf-8") as f:
        f.write(text)
    os.chmod(target + ".tmp", 0o600)
    os.replace(target + ".tmp", target)


def _restore(target, old):
    if old is not None:
        _write_config(target, old)
    elif os.path.exists(target):
        os.unlink(target)


def _apply(target, text, old):
    """Écrit (ou retire si None), valide avec sshd -t, recharge ; un refus rétablit l'état précédent."""
    _restore(target, text)
    if DEV:
        return
    code, txt = run(["sshd", "-t"], timeout=30)
    if code != 0:
        _restore(target, old)
        raise SshError("sshd -t refuse la configuration : " + txt.strip()[-300:])
    if os.path.exists(target):
        run(["restorecon", target], timeout=20)
    run(["systemctl", "reload", "sshd"], timeout=30)


def hardening_text(conf, groups):
    """Fichier complet. conf : réglages effectifs de la VM sans ce fichier ; seuls les algorithmes faibles sont ôtés."""
    text = HARDENING_TEXT
    for key, option in ALGO_KEYS:
        values = [a for a in conf.get(key, "").split(",") if a]
        kept = [a for a in values if not WEAK_ALGOS.search(a)]
        if kept and kept != values:
            text += option + " " + ",".join(kept) + "\n"
    if groups and not conf.get("allowusers") and not conf.get("allowgroups"):
        text += GROUPS_NOTE + "AllowGroups " + " ".join(groups) + "\n"
    return text


def harden(state, path, force=False):
    if state not in ("on", "off", "status"):
        raise SshError("on, off ou status")
    if not path.startswith("/etc/ssh/sshd_config.d/") or not path.endswith(".conf") or ".." in path:
        raise SshError("fichier de durcissement invalide")
    target = P(path)
    old = None
    if os.path.exists(target):
        with open(target, encoding="utf-8") as f:
            old = f.read()
    if state == "on":
        sudo = sudo_users()
        accts = accounts(shadow_states(), sudo) if not DEV else _dev_accounts()
        admins = [a["name"] for a in accts if a["sudo"] and a["name"] != "root" and a["login"] and admin_keys(a)]
        if not admins:
            raise SshError("aucun compte d'administration (sudo) n'a de clé SSH : connexion impossible après le "
                           "durcissement. Générer d'abord une clé pour un compte d'admin.")
        events = login_events() if not DEV else {}
        tested = [u for u in admins if events.get(u, {}).get("method") == "publickey"]
        if not tested and not force:
            raise SshError("aucune connexion par clé d'un compte d'administration dans le journal des 30 derniers "
                           f"jours ({', '.join(admins)}) : se connecter une fois avec la clé, puis recommencer.")
        # Réglages de la VM seuls (politique crypto comprise) : lus sans notre fichier, sshd n'est pas rechargé ici.
        try:
            _restore(target, None)
            conf = sshd_settings() if not DEV else sshd_settings(_dev_sshd())
        finally:
            _restore(target, old)
        if conf.get("_error"):
            raise SshError("configuration de sshd illisible : " + conf["_error"])
        _apply(target, hardening_text(conf, access_groups(conf, sudo, events)), old)
    elif state == "off":
        _apply(target, None, old)
    return {"ok": True, "hardening": os.path.exists(target)}


# ----------------------------------------------------------------------------------------------- entrée
def main(argv):
    global PREFIX, DEV
    if argv[:1] == ["--root"]:
        PREFIX, DEV = argv[1], argv[1] != "/"
        argv = argv[2:]
    if os.geteuid() != 0 and not DEV:
        raise SystemExit("root requis")
    try:
        if argv[:1] == ["inventory"] and len(argv) <= 2:
            res = inventory(argv[1] if len(argv) == 2 else None)
        elif argv[:1] == ["key-add"] and len(argv) == 2:
            res = key_add(argv[1], sys.stdin.read(16384))
        elif argv[:1] == ["key-remove"] and len(argv) == 3:
            res = key_remove(argv[1], argv[2])
        elif argv[:1] == ["harden"] and len(argv) in (3, 4):
            res = harden(argv[1], argv[2], force=argv[3:] == ["force"])
        else:
            raise SshError("usage : inventory [FICHIER] | key-add COMPTE | key-remove COMPTE EMPREINTE | "
                           "harden on|off|status FICHIER [force]")
    except SshError as e:
        sys.stdout.write(json.dumps({"ok": False, "error": str(e)}, ensure_ascii=False) + "\n")
        sys.exit(65)
    sys.stdout.write(json.dumps(res, ensure_ascii=False) + "\n")


if __name__ == "__main__":
    main(sys.argv[1:])
