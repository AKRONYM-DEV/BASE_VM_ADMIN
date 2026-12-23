"""Charte et navigation AKRONYM communes, issues de l'interface ARP 0.30.2.

Pas de framework ni de dépendance applicative : le produit conserve ses routes,
ses sessions, ses permissions et son HTML métier. Les fonctions de rendu échappent
toutes les chaînes ; `body`, `subnav` et `crumbs` sont des fragments HTML de confiance
construits par le produit. Aucune ressource externe.
"""
from html import escape
from pathlib import Path
from . import admin_catalog
from .admin_catalog import AdminItem

ASSETS = Path(__file__).parent / "ui_assets"
ASSET_TYPES = {"style.css": "text/css", "common.css": "text/css", "akronym.svg": "image/svg+xml", "admin-upload.js": "application/javascript",
               "admin-refresh.js": "application/javascript"}

def asset(name):
    if name not in ASSET_TYPES:
        raise ValueError("Ressource graphique inconnue.")
    return (ASSETS / name).read_bytes(), ASSET_TYPES[name]

def h(value):
    return escape(str(value if value is not None else "—"), quote=True)

ADMIN_ITEMS = admin_catalog.COMMON_ITEMS

def admin_tiles(routes, *, states=None, descriptions=None, extra=(), show_unavailable=True, hidden=(), annotations=None, items=None):
    """Routes et états sont propres au produit ; aucun lien vers une fonction absente.

    routes : mapping de la clé vers une route locale active.
    states : mapping de la clé vers (ok|info|todo|err, libellé).
    descriptions : texte explicitant par ex. une capacité partielle.
    extra : AdminItem supplémentaires propres au produit.
    """
    states, descriptions = states or {}, descriptions or {}
    annotations = annotations or {}
    result = []
    for item in (*(ADMIN_ITEMS if items is None else items), *extra):
        if item.key in hidden:
            continue
        url = routes.get(item.key)
        if not url and not show_unavailable:
            continue
        status = states.get(item.key)
        if not url:
            status = ("info", "Non intégré")
        detail = descriptions.get(item.key, item.description)
        content = f'<strong>{h(item.label)}</strong><span class="muted small">{h(detail)}</span>'
        if item.key in annotations:
            # Trusted fragment from the product (e.g. ACM cluster scope badge).
            content += annotations[item.key]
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
    return '<div class="tiles admin-grid">' + "".join(result) + '</div>'


def product_admin_tiles(product, *, role="admin", cluster=False, states=None, route_states=None,
                        descriptions=None, annotations=None, include_missing=False, passive=False):
    """Affichage du catalogue canonique, groupé par domaine, sans liste de tuiles dans les produits.

    Les états dynamiques et les fragments HA sont fournis par les adaptateurs.
    Les menus inutiles ou non raccordés sont masqués par défaut.
    """
    profile=admin_catalog.entries(product,role=role,cluster=cluster,include_missing=include_missing)
    routes={entry.item.key:entry.route for entry in profile if entry.route}
    if not passive:
        routes.pop("audit",None)      # réuni avec l'historique, sauf sur un nœud secondaire où seul le journal est lisible
    state={entry.item.key:("info",entry.partial) for entry in profile if entry.partial and not (states or route_states)}
    if passive:
        state.update(admin_catalog.passive_states(product,cluster=cluster))
    if route_states:
        state.update({key:route_states[path] for key,path in routes.items() if route_states.get(path)})
    state.update(states or {})
    groups=admin_catalog.grouped(product,role=role,cluster=cluster,include_missing=include_missing)
    legend=('<p class="muted small state-legend"><span class="state ok">en ordre</span> <span class="state todo">à regarder</span> '
            '<span class="state err">problème</span> <span class="state info">information ou non utilisé</span></p>') if states or route_states else ""
    return legend+"".join(f'<section class="admin-group"><h2>{h(title)}</h2>'
                   + admin_tiles(routes,states=state,descriptions=descriptions,annotations=annotations,
                                 items=tuple(entry.item for entry in found),show_unavailable=include_missing)
                   + '</section>' for title,found in groups)

def navigation(sections, active=None, *, label="Navigation"):
    items = []
    for key, url, title in sections:
        current = ' aria-current="page"' if key == active else ''
        items.append(f'<a href="{h(url)}"{current}>{h(title)}</a>')
    return f'<nav class="app-tabs" aria-label="{h(label)}">{"".join(items)}</nav>'

def chrome_header(product, name, subtitle, *, linked=True, badge="", account=""):
    """Bandeau unique ; les fragments badge/account viennent du produit, déjà échappés."""
    logo = '<img src="/static/akronym.svg" alt="AKRONYM">'
    logo = f'<a class="brand" href="/" aria-label="{h(name)}, tableau de bord">{logo}</a>' if linked else f'<span class="brand">{logo}</span>'
    return (f'<header class="topbar"><div class="topbar-inner">{logo}'
            f'<div class="brand-app"><strong>{h(product)}</strong><small>{h(subtitle)}</small></div>{badge}{account}</div></header>')


def chrome_footer(name, product, version, node=""):
    return ('<footer class="version"><small>' + h(name) + ' (' + h(product) + ') ' + h(version)
            + (' · ' + h(node) if node else '') + '</small></footer>')


def page_heading(title, note=""):
    return f'<header class="page-head"><h1>{h(title)}</h1>' + (f'<span class="muted">{h(note)}</span>' if note else '') + '</header>'


def shell_css():
    """Adaptation ACM : uniquement les règles du chrome ARP, pas ses tableaux métier.
    Les sélecteurs proviennent du CSS source, sans seconde palette."""
    css = asset("style.css")[0].decode("utf-8")
    foundation = css.split("/* Bandeau */", 1)[0]
    chrome = css.split("/* Bandeau */", 1)[1].split(".card {", 1)[0]
    login = css.split("/* Connexion */", 1)[1].split("/* Accès par URL", 1)[0]
    messages = css.split("/* Messages */", 1)[1].split("/* Code, diff, journaux */", 1)[0]
    return foundation + chrome + login + messages + asset("common.css")[0].decode("utf-8")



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
        mine = f'<a href="{h(account_url)}" class="mine">Mon compte</a>' if account_url else ""
        acc = (f'<div class="account">{who}{mine}<form method="post" action="/logout">'
               f'<input type="hidden" name="csrf" value="{h(csrf)}"><button>Se déconnecter</button></form></div>')
    badge = f'<div class="node-pill" title="Nœud qui sert cette interface"><span class="dot"></span><span>{h(node)}</span></div>' if authenticated and node else ""
    topbar = chrome_header(product, name, subtitle, linked=authenticated, badge=badge, account=acc)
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
    footer = chrome_footer(name, product, version, node if authenticated else "")
    cls = '' if authenticated else ' class="login-body"'
    return ('<!doctype html><html lang="fr"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width, initial-scale=1"><title>{h(title)} · {h(product)}</title>'
            f'{styles}{js}</head><body{cls}>{topbar}{main}{footer}</body></html>')
