"""Réseaux saisis dans l'interface : écriture CIDR stricte, avec la bonne écriture proposée."""
import ipaddress


def net_error(item: str) -> str | None:
    """None si `item` est un réseau valide ; sinon un message qui propose l'écriture correcte."""
    try:
        ipaddress.ip_network(item)
        return None
    except ValueError:
        pass
    try:
        host = ipaddress.ip_interface(item)
    except ValueError:
        return f"« {item} » n'est pas un réseau (format attendu : 10.0.20.0/24)."
    full = 32 if host.version == 4 else 128
    return (f"{item} est une adresse, pas un réseau : écrire {host.network} pour le réseau entier "
            f"ou {host.ip}/{full} pour ce seul poste.")


def parse_networks(values) -> list[str]:
    """Liste de réseaux (texte séparé par des espaces ou liste) ; ValueError au premier invalide."""
    items = values.split() if isinstance(values, str) else list(values)
    res = []
    for item in items:
        err = net_error(item)
        if err:
            raise ValueError(err)
        n = str(ipaddress.ip_network(item))
        if n not in res:
            res.append(n)
    return res
