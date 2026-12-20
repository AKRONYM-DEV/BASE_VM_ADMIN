"""Validation IPv4/IPv6, DNS, NTP et paramètres NetworkManager communs.
Le module ne modifie aucun fichier ni interface. Le produit orchestre
l'application, les snapshots, la confirmation et la restauration.
"""
import ipaddress
import re

HOST_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?)*$")
NM_FIELDS = ("ipv4.method", "ipv4.addresses", "ipv4.gateway", "ipv4.dns", "ipv4.ignore-auto-dns",
             "ipv6.method", "ipv6.addresses", "ipv6.gateway", "ipv6.dns", "ipv6.ignore-auto-dns")

class NetError(ValueError):
    pass


def _v4(value, what, required=True):
    value = (value or "").strip()
    if not value:
        if required:
            raise NetError(f"{what} : adresse IPv4 obligatoire")
        return ""
    try:
        return str(ipaddress.IPv4Address(value))
    except ValueError:
        raise NetError(f"{what} : adresse IPv4 invalide ({value[:45]})") from None


def _v6(value, what, required=True):
    value = (value or "").strip()
    if not value:
        if required:
            raise NetError(f"{what} : adresse IPv6 obligatoire")
        return ""
    try:
        return str(ipaddress.IPv6Address(value))
    except ValueError:
        raise NetError(f"{what} : adresse IPv6 invalide ({value[:45]})") from None


def _host(value, what):
    value = (value or "").strip()
    if not value:
        return ""
    for kind in (ipaddress.IPv4Address, ipaddress.IPv6Address):
        try:
            return str(kind(value))
        except ValueError:
            pass
    if not HOST_RE.fullmatch(value):
        raise NetError(f"{what} : nom ou adresse invalide ({value[:60]})")
    return value.lower()


def validate(form, two_nodes):
    """Contrôle et normalise le formulaire. Lève NetError avec un message lisible."""
    try:
        prefix = int(str(form.get("prefix", "")).strip().lstrip("/"))
    except ValueError:
        raise NetError("Masque : longueur de préfixe de 8 à 30 (24 pour 255.255.255.0)") from None
    if not 8 <= prefix <= 30:
        raise NetError("Masque : longueur de préfixe de 8 à 30 (24 pour 255.255.255.0)")
    n1 = _v4(form.get("node1_ip"), "Adresse du nœud 1")
    n2 = _v4(form.get("node2_ip"), "Adresse du nœud 2") if two_nodes else ""
    gw = _v4(form.get("gateway"), "Passerelle")
    vip = _v4(form.get("vip"), "VIP") if two_nodes else ""
    net = ipaddress.IPv4Interface(f"{n1}/{prefix}").network
    for label, ip in (("Adresse du nœud 2", n2), ("Passerelle", gw), ("VIP", vip)):
        if ip and ipaddress.IPv4Address(ip) not in net:
            raise NetError(f"{label} {ip} hors du réseau {net} des nœuds")
    used = [x for x in (n1, n2, gw, vip) if x]
    if len(set(used)) != len(used):
        raise NetError("Les adresses des nœuds, la passerelle et la VIP doivent être différentes")
    for ip in used:
        if prefix < 31 and ipaddress.IPv4Address(ip) in (net.network_address, net.broadcast_address):
            raise NetError(f"{ip} est l'adresse de réseau ou de diffusion de {net}")
    dns = [x for x in (_v4(form.get("dns1"), "DNS 1"), _v4(form.get("dns2"), "DNS 2", required=False)) if x]
    ntp = [x for x in (_host(form.get("ntp1"), "NTP 1"), _host(form.get("ntp2"), "NTP 2")) if x]
    result = {"two_nodes": two_nodes, "node1_ip": n1, "node2_ip": n2, "prefix": prefix, "gateway": gw, "vip": vip,
              "dns": list(dict.fromkeys(dns)), "ntp": list(dict.fromkeys(ntp)), "ipv6": "disabled",
              "node1_ip6": "", "node2_ip6": "", "prefix6": 64, "gateway6": "", "vip6": "", "dns6": []}
    mode = form.get("ipv6") or "disabled"
    if mode not in ("disabled", "static"):
        raise NetError("IPv6 : désactivé ou statique")
    if mode == "static":
        try:
            prefix6 = int(str(form.get("prefix6", "")).strip().lstrip("/"))
        except ValueError:
            raise NetError("Préfixe IPv6 : de 48 à 127 (64 en général)") from None
        if not 48 <= prefix6 <= 127:
            raise NetError("Préfixe IPv6 : de 48 à 127 (64 en général)")
        a1 = _v6(form.get("node1_ip6"), "Adresse IPv6 du nœud 1")
        a2 = _v6(form.get("node2_ip6"), "Adresse IPv6 du nœud 2") if two_nodes else ""
        g6 = _v6(form.get("gateway6"), "Passerelle IPv6")
        v6 = _v6(form.get("vip6"), "VIP IPv6", required=False) if two_nodes else ""
        for ip in (a1, a2, v6):
            if ip and (ipaddress.IPv6Address(ip).is_link_local or ipaddress.IPv6Address(ip).is_multicast):
                raise NetError(f"{ip} : adresse de lien local ou multicast interdite pour un nœud ou la VIP")
        net6 = ipaddress.IPv6Interface(f"{a1}/{prefix6}").network
        for label, ip in (("Adresse IPv6 du nœud 2", a2), ("VIP IPv6", v6)):
            if ip and ipaddress.IPv6Address(ip) not in net6:
                raise NetError(f"{label} {ip} hors du réseau {net6}")
        gw6 = ipaddress.IPv6Address(g6)
        if not gw6.is_link_local and gw6 not in net6:
            raise NetError(f"Passerelle IPv6 {g6} : dans {net6} ou adresse de lien local (fe80::…)")
        used6 = [x for x in (a1, a2, g6, v6) if x]
        if len(set(used6)) != len(used6):
            raise NetError("Les adresses IPv6 des nœuds, la passerelle et la VIP doivent être différentes")
        dns6 = [x for x in (_v6(form.get("dns6_1"), "DNS IPv6 1", required=False),
                            _v6(form.get("dns6_2"), "DNS IPv6 2", required=False)) if x]
        result.update(ipv6="static", node1_ip6=a1, node2_ip6=a2, prefix6=prefix6, gateway6=g6, vip6=v6,
                      dns6=list(dict.fromkeys(dns6)))
    return result


def node_view(cfg, index):
    """Adresses propres au nœud `index` (1 ou 2) et à son pair."""
    peer = "2" if str(index) == "1" else "1"
    return {"ip": cfg[f"node{index}_ip"], "peer_ip": cfg[f"node{peer}_ip"], "ip6": cfg[f"node{index}_ip6"]}


# ----------------------------------------------------------------------------------------------- fichiers
def nm_commands(con, cfg, index):
    view = node_view(cfg, index)
    cmd = ["nmcli", "connection", "modify", con,
           "ipv4.method", "manual", "ipv4.addresses", f"{view['ip']}/{cfg['prefix']}", "ipv4.gateway", cfg["gateway"],
           "ipv4.dns", ",".join(cfg["dns"]), "ipv4.ignore-auto-dns", "yes"]
    if cfg["ipv6"] == "static":
        cmd += ["ipv6.method", "manual", "ipv6.addresses", f"{view['ip6']}/{cfg['prefix6']}",
                "ipv6.gateway", cfg["gateway6"], "ipv6.dns", ",".join(cfg["dns6"]), "ipv6.ignore-auto-dns", "yes"]
    else:
        cmd += ["ipv6.method", "disabled", "ipv6.addresses", "", "ipv6.gateway", "", "ipv6.dns", ""]
    return [cmd]


def nm_restore_commands(con, saved):
    cmd = ["nmcli", "connection", "modify", con]
    for field in NM_FIELDS:
        if field in saved:
            cmd += [field, saved[field]]
    return [cmd]


