"""Pare-feu de la VM (firewalld) : lecture commune à ACM, ARP et AkroSOC, et ouverture du port d'une console. Exécuté par root.

Chaque produit garde son moteur pour les réseaux autorisés ; ici, ce que la VM laisse réellement passer."""
import re
from pathlib import Path
from . import appliance_access
from .system import TaskError, run

NAME = re.compile(r"[A-Za-z0-9_-]{1,40}")
ROUTES = Path("/proc/net/route")
MAX_RULES = 100
BUILTIN = ("allow-host-ipv6",)          # politique livrée avec firewalld


def call(*args):
    code, text = run(["firewall-cmd", *args], timeout=15)
    if code:
        raise TaskError("firewalld ne répond pas correctement (" + args[-1].lstrip("-").split("=")[0] + ").")
    return text.strip()


def running():
    return run(["firewall-cmd", "--state"], timeout=10)[0] == 0


def interface():
    """Interface de la route IPv4 par défaut, lue dans /proc : aucun droit réseau nécessaire."""
    try:
        rows = [line.split() for line in ROUTES.read_text(encoding="ascii").splitlines()[1:]]
    except (OSError, ValueError):
        return ""
    rows = [r for r in rows if len(r) > 7 and r[1] == r[7] == "00000000"]
    return min(rows, key=lambda r: int(r[6]))[0] if rows else ""


def zone():
    """Zone de l'interface principale, sinon zone par défaut."""
    device, name = interface(), ""
    if device:
        code, text = run(["firewall-cmd", "--get-zone-of-interface=" + device], timeout=10)
        name = "" if code else text.strip()
    name = name if NAME.fullmatch(name) else call("--get-default-zone")
    if not NAME.fullmatch(name):
        raise TaskError("Zone firewalld inconnue.")
    return name


def covers(ports, port):
    """Le port TCP est-il dans la liste firewalld (« 443/tcp 8000-9000/tcp ») ?"""
    for item in ports:
        match = re.fullmatch(r"(\d+)(?:-(\d+))?/tcp", item)
        if match and int(match[1]) <= port <= int(match[2] or match[1]):
            return True
    return False


def lines(text):
    return [x.strip() for x in text.splitlines() if x.strip()]


def status(port=None):
    """{"running", "zone", "services", "ports", "rules"} ; avec port : {"port", "state": open|rules|closed, "kept"}."""
    if not running():
        return {"running": False}
    name = zone()
    at = "--zone=" + name
    ports, rules = call(at, "--list-ports").split(), lines(call(at, "--list-rich-rules"))
    target = call("--permanent", at, "--get-target")
    result = {"running": True, "zone": name, "services": call(at, "--list-services").split(), "ports": ports, "everything": target == "ACCEPT"}
    shown = list(rules)
    for policy in call("--get-policies").split():
        if NAME.fullmatch(policy) and policy not in BUILTIN:
            shown += lines(call("--policy=" + policy, "--list-rich-rules"))
    result.update(rules=shown[:MAX_RULES], hidden=max(0, len(shown) - MAX_RULES))
    if port:
        full = result["everything"] or covers(ports, port)
        result.update(port=port, state="open" if full else "rules" if any('port="%d"' % port in x for x in shown) else "closed",
                      kept=result["everything"] or covers(call("--permanent", at, "--list-ports").split(), port))
    return result


def snapshot(port=None):
    """status(), avec {"error"} si firewalld est illisible : l'écran du produit reste utilisable."""
    try:
        return status(port)
    except (TaskError, OSError, ValueError) as error:
        return {"error": str(error)[:200] or type(error).__name__}


def open_port(port):
    """Ouvre le port tout de suite et après redémarrage. Faux si firewalld est arrêté. Poser d'abord le filtre du produit."""
    if not running():
        return False
    at = "--zone=" + zone()
    for mode in ((), ("--permanent",)):
        call(*mode, at, "--add-port=%d/tcp" % port)
    return True


def ssh_access(path, table):
    """Réseaux autorisés en SSH : même moteur que l'accès HTTPS, dans sa propre table. Port lu dans la configuration de sshd."""
    match = re.search(r"^port (\d{1,5})$", run(["sshd", "-T"], timeout=10)[1], re.M)
    port = int(match[1]) if match else 22
    return appliance_access.Access(path, table, port if 1 <= port <= 65535 else 22)
