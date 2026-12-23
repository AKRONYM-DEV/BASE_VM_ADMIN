"""Contrôles communs en lecture seule. Pas de modification réseau, pare-feu, service ou secrets.

Le profil (et donc les unités) est une constante du produit. Le broker contrôle
l'authentification ; seuls les trois modes fermés ci-dessous sont acceptés.
"""
from pathlib import Path
from .system import TaskError
from .support import redact

NETWORK = (
    ("Interfaces", ("ip", "-brief", "address")),
    ("Routes IPv4", ("ip", "-4", "route", "show")),
    ("Routes IPv6", ("ip", "-6", "route", "show")),
    ("DNS", ("cat", "/etc/resolv.conf")),
    ("NTP", ("chronyc", "tracking")),
)
SECURITY = (
    ("SELinux", ("getenforce",), "Enforcing"),
    ("Pare-feu", ("firewall-cmd", "--state"), "running"),
)
MODES = ("network", "security", "verify")


def snapshot(engine, mode, *, services=()):
    if mode not in MODES:
        raise TaskError("Diagnostic inconnu.")
    rows = []
    def probe(label, args, expected=None):
        code, data = engine.command(list(args), timeout=3, limit=8192)
        clean = redact(data).strip()
        if code:
            state = "unknown" if code in (124, 127) else "warn"
        else:
            state = "info" if expected is None else "ok" if data.strip() == expected else "warn"
        rows.append({"label": label, "state": state, "detail": clean or "—", "code": code})
    with engine.lock():
        if mode == "network":
            for label, args in NETWORK:
                probe(label, args)
        else:
            for label, args, expected in SECURITY:
                probe(label, args, expected)
            if mode == "security":
                present = Path("/dev/tpmrm0").exists()
                rows.append({"label": "vTPM " + ("présent" if present else "absent"), "key": "vtpm", "state": "ok" if present else "info",
                             "detail": "", "code": None})
            if mode == "verify":
                for unit in services:
                    probe(unit, ("systemctl", "is-active", unit), "active")
                probe("Espace disque", ("df", "-hT", "-x", "tmpfs", "-x", "devtmpfs"))
                probe("Horloge", ("chronyc", "tracking"))
    return rows
