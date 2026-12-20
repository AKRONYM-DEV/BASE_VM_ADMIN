"""Charte et navigation AKRONYM communes, issues de l'interface ARP 0.30.2.

Pas de framework ni de dépendance applicative : le produit conserve ses routes,
ses sessions, ses permissions et son HTML métier. Les fonctions de rendu échappent
toutes les chaînes ; `body`, `subnav` et `crumbs` sont des fragments HTML de confiance
construits par le produit. Aucune ressource externe.
"""
from html import escape
from pathlib import Path
from dataclasses import dataclass

ASSETS = Path(__file__).parent / "ui_assets"
ASSET_TYPES = {"style.css": "text/css", "common.css": "text/css", "akronym.svg": "image/svg+xml"}

def asset(name):
    if name not in ASSET_TYPES:
        raise ValueError("Ressource graphique inconnue.")
    return (ASSETS / name).read_bytes(), ASSET_TYPES[name]

def h(value):
    return escape(str(value if value is not None else "—"), quote=True)

@dataclass(frozen=True)
class AdminItem:
    key: str
    label: str
    description: str

# Ordre et libellés de la grille Administration d'ARP ; uniquement les modules
# transverses. Les entrées spécifiques au produit ne font pas partie de cette liste.
ADMIN_ITEMS = (
    AdminItem("https", "Certificat HTTPS de l'interface", "Certificat présenté par l'interface web."),
    AdminItem("network", "Réseau", "Adresses, masque, passerelle, DNS et NTP."),
    AdminItem("access", "Accès HTTPS", "Réseaux autorisés vers l'interface."),
    AdminItem("sso_logs", "Journal SSO", "Connexions, rôles et erreurs OIDC."),
    AdminItem("sso", "Connexion SSO", "Keycloak, Entra ID, Duo SSO ; MFA chez le fournisseur."),
    AdminItem("acm", "Certificats depuis ACM", "Récupération et renouvellement automatique des certificats."),
    AdminItem("alerts", "Alertes", "E-mail, Teams, traps SNMP et capteur PRTG."),
    AdminItem("backups", "Sauvegardes et restauration", "Archives chiffrées, téléchargement, restauration."),
    AdminItem("history", "Historique de configuration & audit", "Historique et journal des actions."),
    AdminItem("security", "Sécurité", "Protection des secrets, authentification et signature des versions."),
    AdminItem("ssh", "SSH", "Inventaire et gestion des accès SSH."),
    AdminItem("cortex", "Installation Cortex", "Installation de l'agent Cortex XDR."),
    AdminItem("dns", "Outil DNS", "Résolution DNS depuis la VM."),
    AdminItem("verify", "Contrôle de l'installation", "Contrôle des services et de la configuration système."),
    AdminItem("support", "Support et diagnostic", "Archive de diagnostic, debug et capture PCAP."),
    AdminItem("updates", "Version et mises à jour", "Versions du produit et paquets Rocky Linux."),
    AdminItem("users", "Comptes locaux", "Comptes d'administration et authentification."),
)

def admin_tiles(routes, *, states=None, descriptions=None, extra=(), show_unavailable=True):
    """Routes et états sont propres au produit ; aucun lien vers une fonction absente.

    routes : mapping de la clé vers une route locale active.
    states : mapping de la clé vers (ok|info|todo|err, libellé).
    descriptions : texte explicitant par ex. une capacité partielle.
    extra : AdminItem supplémentaires propres au produit.
    """
    states, descriptions = states or {}, descriptions or {}
    result = []
    for item in (*ADMIN_ITEMS, *extra):
        url = routes.get(item.key)
        if not url and not show_unavailable:
            continue
        status = states.get(item.key)
        if not url:
            status = ("info", "Non intégré")
        detail = descriptions.get(item.key, item.description)
        content = f'<strong>{h(item.label)}</strong><span class="muted small">{h(detail)}</span>'
        if status:
            kind, label = status
            kind = kind if kind in ("ok", "info", "todo", "err") else "info"
            content += f'<span class="state {kind}">{h(label)}</span>'
        if url:
            if not isinstance(url,str) or not url.startswith("/") or url.startswith("//") or "\\" in url:
                raise ValueError("Lien d'administration non local.")
            result.append(f'<a class="tile card" href="{h(url)}">{content}</a>')
        else:
            result.append(f'<div class="tile card unavailable" aria-disabled="true">{content}</div>')
    return '<div class="tiles">' + "".join(result) + '</div>'

def navigation(sections, active=None, *, label="Navigation"):
    items = []
    for key, url, title in sections:
        current = ' aria-current="page"' if key == active else ''
        items.append(f'<a href="{h(url)}"{current}>{h(title)}</a>')
    return f'<nav class="app-tabs" aria-label="{h(label)}">{"".join(items)}</nav>'

def document(title, body, *, product, name, subtitle, version, node="", csrf=None, user="admin",
             role="Administrateur", account_url=None, sections=(), active=None, subnav="", crumbs="",
             back_url=None, back_label="Administration", head_note="", notice="", notice_kind="ok",
             extra_styles=(), scripts=()):
    """Bandeau, navigation horizontale, pied de page et écran de connexion d'ARP.

    `csrf` doit être absent pour une page non connectée et fourni pour une session.
    Les URLs sont définies par le produit, pas par l'utilisateur.
    """
    authenticated = csrf is not None
    acc = ""
    if authenticated:
        who = f'<strong>{h(user)}</strong><small>{h(role)}</small>'
        who = f'<a href="{h(account_url)}" class="who">{who}</a>' if account_url else f'<span class="who">{who}</span>'
        acc = (f'<div class="account">{who}<form method="post" action="/logout">'
               f'<input type="hidden" name="csrf" value="{h(csrf)}"><button>Se déconnecter</button></form></div>')
    badge = f'<div class="node-pill" title="Nœud qui sert cette interface"><span class="dot"></span><span>{h(node)}</span></div>' if authenticated and node else ""
    logo = '<img src="/static/akronym.svg" alt="AKRONYM">'
    logo = f'<a class="brand" href="/" aria-label="{h(name)}, tableau de bord">{logo}</a>' if authenticated else f'<span class="brand">{logo}</span>'
    topbar = (f'<header class="topbar"><div class="topbar-inner">{logo}'
              f'<div class="brand-app"><strong>{h(product)}</strong><small>{h(subtitle)}</small></div>{badge}{acc}</div></header>')
    styles = '<link rel="stylesheet" href="/static/style.css"><link rel="stylesheet" href="/static/common.css">' + "".join(f'<link rel="stylesheet" href="{h(url)}">' for url in extra_styles)
    js = "".join(f'<script src="{h(url)}" defer></script>' for url in scripts)
    if authenticated:
        tabs = navigation(sections, active, label=f"Navigation {product}")
        back = f'<a href="{h(back_url)}">← {h(back_label)}</a>' if back_url else ''
        if head_note and not back:
            back = f'<span class="muted">{h(head_note)}</span>'
        head = f'<header class="page-head"><h1>{h(title)}</h1>{back}</header>'
        kind = notice_kind if notice_kind in ("ok", "warn", "err") else "ok"
        flash = f'<div class="flash {kind}">{h(notice)}</div>' if notice else ""
        main = f'<main>{tabs}{crumbs}{flash}{head}{subnav}{body}</main>'
    else:
        main = f'<div class="login-wrap">{body}</div>'
    footer = f'<footer class="version"><small>{h(name)} ({h(product)}) {h(version)}'
    if authenticated and node:
        footer += f' · {h(node)}'
    footer += '</small></footer>'
    cls = '' if authenticated else ' class="login-body"'
    return ('<!doctype html><html lang="fr"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width, initial-scale=1"><title>{h(title)} · {h(product)}</title>'
            f'{styles}{js}</head><body{cls}>{topbar}{main}{footer}</body></html>')
