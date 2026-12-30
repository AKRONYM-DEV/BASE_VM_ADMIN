"""Écrans communs « Comptes locaux » et « Mon compte », d'après ARP (référence des trois produits).

Le produit fournit l'état des comptes et indique, pour chaque opération, la route et les champs propres à sa politique
d'identité. Il garde le stockage, les règles de mot de passe, les droits et les journaux.
"""
from .admin_operations import muted, notice, when
from .admin_pages import IDENTITY_REQUIRED, card, hidden, screen, screen_form, select, table, tag
from .common_ui import h

ROLES = {"admin": "toutes les actions", "technicien": "travail quotidien, sans l’administration", "lecteur": "consultation seule"}
ACTIONS = (("promote", "Passer admin"), ("demote", "Passer lecteur"), ("enable", "Réactiver"), ("disable", "Désactiver"),
           ("require_totp", "Exiger la 2FA"), ("release_totp", "Ne plus exiger la 2FA"), ("reset_totp", "Réinitialiser la 2FA"), ("reset_password", "Nouveau mot de passe…"), ("delete", "Supprimer"))


def code_field(label="Code à 6 chiffres", name="code"):
    return ('<label>' + h(label) + '<input name="' + name + '" inputmode="numeric" autocomplete="one-time-code" maxlength="7" required></label>')


def password_field(label, name, minimum=0, current=False, note=""):
    return ('<label>' + h(label) + (" <small>" + h(note) + "</small>" if note else "") + '<input type="password" name="' + name + '" maxlength="256" required'
            + (' minlength="' + str(minimum) + '"' if minimum else "") + ' autocomplete="' + ("current-password" if current else "new-password") + '"></label>')


def allowed_actions(account, roles):
    """Actions utiles pour l'état du compte ; « denied » retire celles que le produit interdit."""
    keep = {"enable" if account.get("disabled") else "disable", "reset_password", "delete"}
    if account.get("mfa"):
        keep.add("reset_totp")
    if "mfa_required" in account:                           # produit sachant l'exiger compte par compte
        keep.add("release_totp" if account["mfa_required"] else "require_totp")
    change = []
    if len(roles) > 2:                                      # plus de deux rôles : choix explicite, « role:<rôle> »
        change = [("role:" + r, "Passer " + r) for r in roles if r != account.get("role") and "role" not in account.get("denied", ())]
    elif len(roles) > 1:
        keep.add("demote" if account.get("role") == "admin" else "promote")
    return change + [(value, label) for value, label in ACTIONS if value in keep and value not in account.get("denied", ())]


def users_body(accounts, s, *, current, roles=("admin", "lecteur"), create_url="/admin/users/create", action_url=None, minimum=12, rules="",
               note="", manage=True, account_url="", mfa_choice=False, name_field=False, confirmation=""):
    """accounts : {"name", "role", "mfa", "last_login", "disabled", "must_change", "denied", "note", "mfa_required"}.

    account_url : page « Mon compte », proposée dans la colonne 2FA de la personne connectée ;
    mfa_choice : propose d'exiger la 2FA dès la création du compte ; name_field : demande aussi le nom affiché ;
    confirmation : preuve d'identité demandée par le produit ; roles : au-delà de deux, l'action envoyée est « role:<rôle> » ;
    manage : False si le produit n'a qu'un compte local (tableau seul)."""
    action_url = action_url or (lambda name: "/admin/users/" + name + "/action")
    seen = any(a.get("last_login") for a in accounts)
    rows = []
    for account in accounts:
        name = account["name"]
        state = (("désactivé", "crit") if account.get("disabled") else ("mot de passe à changer", "warn") if account.get("must_change") else ("actif", "ok"))
        row = ["<strong>" + h(name) + "</strong>" + (' <span class="muted">(vous)</span>' if name == current else "")
               + ("<br><small>" + h(account["note"]) + "</small>" if account.get("note") else ""),
               h(account.get("role", "admin")), (tag("TOTP", "ok") if account.get("mfa") else tag("exigée, à activer", "warn") if account.get("mfa_required") else "—")
               + (' <a class="nowrap" href="' + h(account_url) + '">' + ("Gérer" if account.get("mfa") else "Configurer") + "</a>"
                  if account_url and name == current else "")]
        if seen:
            row.append(h(when(account.get("last_login"))))
        row.append(tag(*state))
        if manage:
            options = allowed_actions(account, roles)
            row.append('<form method="post" action="' + h(action_url(name)) + '" class="inline-form">' + hidden("csrf", s["csrf"])
                       + '<select name="action" aria-label="Action sur ' + h(name) + '" required><option value="">Action…</option>'
                       + "".join('<option value="' + v + '">' + h(label) + "</option>" for v, label in options) + "</select>"
                       '<input type="password" name="password" placeholder="si nouveau mot de passe" aria-label="Nouveau mot de passe" '
                       'autocomplete="new-password" maxlength="256"><button class="btn small" data-ask="Confirmer l’action sur ' + h(name) + ' ?"' + (" disabled" if IDENTITY_REQUIRED in confirmation else "") + '>OK</button></form>' if options else "—")
        rows.append(row)
    headers = ["Identifiant", "Rôle", "2FA"] + (["Dernière connexion"] if seen else []) + ["État"] + (["Actions"] if manage else [])
    body = card("Comptes", table(headers, rows) + (muted(note) if note else ""))
    if manage:
        role = select("Rôle", "role", [(r, r) for r in roles]) if len(roles) > 1 else hidden("role", roles[0])
        fields = ('<div class="form-grid"><label>Identifiant<input name="username" required maxlength="64" autocomplete="off" autocapitalize="none" '
                  'spellcheck="false"></label>' + ('<label>Nom affiché<input name="display_name" required maxlength="120" autocomplete="off"></label>' if name_field else "") + password_field("Mot de passe provisoire", "password", minimum) + role + "</div>"
                  + ('<label class="cb"><input type="checkbox" name="require_totp" value="on"> Exiger la 2FA dès la première connexion</label>'
                     if mfa_choice else ""))
        body += card("Créer un compte", screen_form(s, create_url, "", fields, "Créer", primary=True, confirmation=confirmation)
                     + muted("Le mot de passe provisoire est à changer à la première connexion. " + rules)
                     + (muted(" ".join(r + " : " + ROLES.get(r, "") + "." for r in roles)) if len(roles) > 1 else ""))
    return screen(body)


def account_body(user, s, *, submit, minimum=12, rules="", names=("password", "confirmation"), setup=None, forced=False, required=False,
                 lost="", identity=""):
    """Mon compte : mot de passe à gauche, double authentification à droite.

    user : {"name", "role", "mfa", "sso"} ; submit : opération (password, totp-setup, totp-enable, totp-disable) -> (URL, champs cachés, champs de
    confirmation) ou None ; setup : association en cours {"secret", "uri", "qr" (HTML du produit ou de qr_svg)} ;
    identity : confirmation du produit, à la place du champ « Mot de passe actuel » (code 2FA, session SSO) ;
    required : 2FA obligatoire pour ce compte ; lost : que faire si le téléphone est perdu."""
    if user.get("sso"):
        return screen(notice("Compte du fournisseur d’identité (SSO), rôle " + user.get("role", "admin")
                             + " : le mot de passe et la double authentification sont gérés par le fournisseur.", "info"))
    out = ""
    if forced:
        out += notice("Vous devez définir un nouveau mot de passe avant de continuer.")
    elif required and not user.get("mfa"):
        out += notice("Double authentification obligatoire pour ce compte : l’activer ci-dessous avant de continuer.")

    def form(op, fields, label, **more):
        spec = submit(op)
        return screen_form(s, spec[0], spec[1], fields + spec[2], label, **more) if spec else ""
    first = card("Mot de passe", form("password", (identity or password_field("Mot de passe actuel", "current", current=True))
                 + password_field("Nouveau", names[0], minimum, note=rules) + password_field("Confirmation", names[1], minimum), "Changer", primary=True))
    if user.get("mfa"):
        body = "<p>" + tag("Activée", "ok") + "</p>"
        if required:
            body += muted("Obligatoire pour ce compte.")
        else:
            body += form("totp-disable", "", "Désactiver")
        body += muted("Téléphone perdu ou changé : " + lost) if lost else ""
    elif setup:
        body = ("<p>Scanner ce code avec Google Authenticator, Microsoft Authenticator, FreeOTP…</p>"
                + ('<p class="qr-box">' + setup["qr"] + "</p>" if setup.get("qr") else "")
                + muted("Ou saisir la clé :") + '<p class="secret"><code>' + h(setup["secret"]) + "</code></p>"
                + "<details><summary>Saisie manuelle</summary>" + muted("Basé sur l’heure, 6 chiffres, 30 secondes.")
                + '<pre class="code">' + h(setup["uri"]) + "</pre></details>"
                + form("totp-enable", code_field("Code affiché"), "Activer", primary=True))
    else:
        body = "<p>" + tag("Non activée", "warn") + "</p>" + muted("Fortement recommandée pour les comptes admin.") + form("totp-setup", "", "Configurer")
    return screen(out + '<div class="cols">' + first + card("Double authentification (TOTP)", body) + "</div>")


def totp_uri(secret, account, issuer):
    from urllib.parse import quote
    return "otpauth://totp/" + quote(issuer) + ":" + quote(account) + "?secret=" + secret + "&issuer=" + quote(issuer) + "&digits=6&period=30"


def qr_svg(uri):
    """Code QR en SVG intégré à la page (paquet segno). Vide si le paquet manque : la clé reste affichée."""
    try:
        import segno
    except ImportError:
        return ""
    return segno.make(uri, error="m").svg_inline(scale=5, border=4, dark="#000", light="#fff", omitsize=True, title="Code QR de la double authentification")
