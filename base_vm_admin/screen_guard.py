"""Garde-fou de CI : un produit ne redessine pas un écran commun.

Chaque produit lance violations() sur ses sources dans ses tests. Un champ ou un bouton propre à un écran du socle,
trouvé en dehors de base_vm_admin, signale une copie locale : compléter alors le socle, avec une option si besoin.
"""
from pathlib import Path

# Fragments HTML propres à chaque écran migré. À compléter à chaque nouvel écran commun.
MARKERS = {
    "Alertes": ('name="warn_days"', 'name="smtp_host"', 'name="teams_url"', 'name="snmp_targets"', 'name="prtg_push_token"'),
    "Certificat HTTPS": ("Installer le certificat</button>", "Activer ce certificat HTTPS"),
    "Version et mises à jour": ("Rechercher les versions<", "Rechercher les correctifs<", "Installer la sécurité", "> Puis mettre à jour "),
    "Installation Cortex": ("1. Archive d’installation", "1. Archive d'installation"),
    "Support et diagnostic": ("Démarrer la capture<",),
    "Comptes locaux": ("si nouveau mot de passe", "Scanner ce code avec", 'name="new2"'),
    "Réseau": ('name="gateway6"', "Vérifier les changements<", "Confirmer la nouvelle configuration<"),
    "Accès HTTPS": ('name="client_networks"', 'name="admin_networks"', "Appliquer la politique", 'name="ssh_networks"', "Pare-feu de la VM"),
    "Sauvegardes": ("Sauvegarder maintenant<", 'name="key" type="password"', "Changer de clé<"),
    "Certificats depuis ACM": ('name="acm_ca"', 'name="service_ca"'),
    "Sécurité": ('name="totp_admin"', 'name="ssh_restreint"', "Rechiffrer maintenant<"),
    "Journal SSO": ("<th>Étape</th>",),
    "Historique": ("Historique de configuration</h2>", "Journal d'audit <small"),
    "Composants inutiles": ("Retirer ces composants<",),
    "Outil DNS": ('name="transport"',),
}


def violations(root, exclude=("base_vm_admin", "tests")):
    """[(écran, fichier, fragment)] pour les .py et .html du dossier root, hors dossiers exclus."""
    root, found = Path(root), []
    for path in sorted((*root.rglob("*.py"), *root.rglob("*.html"))):
        if any(part in exclude or part.startswith(".") for part in path.relative_to(root).parts[:-1]):
            continue
        text = path.read_text(encoding="utf-8")
        if path.suffix == ".py" and "\\x" in text:      # sources ASCII d'ACM
            text = text.replace("\\xe9", "é").replace("\\xe0", "à").replace("\\u2019", "’")
        found += [(screen, str(path.relative_to(root)), mark) for screen, marks in MARKERS.items() for mark in marks if mark in text]
    return found
