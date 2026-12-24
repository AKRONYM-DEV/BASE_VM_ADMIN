"""Écrans d’exploitation communs : Alertes, Certificat HTTPS, Version et mises à jour.

Même contrat que admin_pages : le produit fournit des états normalisés, sans secret, et indique pour chaque
opération la route et les champs cachés. Une opération non proposée (None) ne s'affiche pas. Les libellés,
l'ordre des blocs et les confirmations sont définis ici, jamais dans le produit.
"""
import datetime

from .admin_pages import a, card, check, definition, hidden, lines, node_cards, refresh_note, screen, screen_form, select, table, tag
from .common_ui import h
from .release_policy import version_key

NOTICE = {"ok": "ok", "info": "info", "warn": "warn", "crit": "err", "err": "err"}


def notice(text, kind="warn"):
    return '<div class="flash ' + NOTICE.get(kind, "warn") + '">' + h(text) + "</div>"


def muted(text):
    return '<p class="muted">' + h(text) + "</p>"


def when(value):
    """Horodatage Unix, date ISO ou datetime ; un texte déjà mis en forme est conservé."""
    if value in (None, "", 0):
        return "—"
    try:
        if isinstance(value, (int, float)):
            value = datetime.datetime.fromtimestamp(value, datetime.timezone.utc)
        elif isinstance(value, str):
            value = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
        return value.strftime("%d/%m/%Y %H:%M") + (" UTC" if value.utcoffset() == datetime.timedelta(0) else "")
    except (ValueError, OverflowError, OSError, AttributeError):
        return str(value)


def badges(items):
    return " ".join(tag(label, kind) for label, kind in items or () if label)


def field(label, name, value="", kind="text", note="", **attrs):
    extra = "".join(" " + key + '="' + h(val) + '"' for key, val in attrs.items() if val is not None)
    return ("<label>" + h(label) + (" <small>" + h(note) + "</small>" if note else "") + '<input type="' + kind + '" name="' + name + '"'
            + ("" if kind == "password" else ' value="' + h(value) + '"') + extra + "></label>")


def number(label, name, value, low, high):
    return field(label, name, value, "number", min=low, max=high, required="required")


def secret(label, name, stored, maximum=256):
    return field(label, name, kind="password", note="enregistré, laisser vide pour le conserver" if stored.get(name) else "",
                 maxlength=maximum, autocomplete="new-password")


def grid(*fields):
    return '<div class="form-grid">' + "".join(fields) + "</div>"


def tick(label, name, on=False):
    return check(label, name, on).replace('class="confirmation"', 'class="cb"')


# ------------------------------------------------------------------ alertes
CHANNELS = (("email", "l’e-mail"), ("teams", "Teams"), ("snmp", "SNMP"), ("prtg", "PRTG"))
ALERT_FEATURES = ("maintenance", "backend", "resources", "disk", "push")


def alerts_body(config, s, *, product, active=(), recent=(), last="", features=(), stored=None, push="", results=None,
                url="/admin/alerts", submit=None, readonly=False, confirmation="", note="", threshold_note="", api=None, job=""):
    """Écran Alertes unique.

    active, recent : {"severity", "message", "since", "key"} ; stored : secrets déjà enregistrés {champ: vrai} ;
    features : options du produit (ALERT_FEATURES) ; submit : opération (save, run, test, token) -> (URL, champs cachés) ou None ;
    api : lecture par la sonde PRTG {"configured", "url" affichée une seule fois, "note"}.
    """
    submit = submit or (lambda op: (url, hidden("action", op)))
    stored = stored or {}
    run, test, save, token = (None if readonly else submit(op) for op in ("run", "test", "save", "token"))
    names = {"critical": ("Critique", "crit"), "warning": ("Attention", "warn"), "resolved": ("Résolue", "ok")}

    def rows(items):
        return [[tag(*names.get(r.get("severity"), ("Attention", "warn"))),
                 "<strong>" + h(r["message"]) + "</strong>" + ("<br><small><code>" + h(r["key"]) + "</code></small>" if r.get("key") else ""),
                 h(when(r.get("since")))] for r in items]
    body = (table(["Niveau", "Alerte", "Depuis"], rows(active)) if active else "<p>" + tag("Aucune alerte active", "ok") + "</p>")
    body += muted("Dernière vérification : " + (last or "jamais"))
    if recent:
        body += "<details><summary>Résolues récemment</summary>" + table(["Niveau", "Alerte", "Résolue le"], rows(recent)) + "</details>"
    if run:
        body += screen_form(s, run[0], run[1], "", "Vérifier maintenant")
    out = note + card("Alertes actives", body)
    if readonly:
        return screen(out + job)

    if save:
        email, snmp, prtg = config["email"], config["snmp"], config["prtg"]
        form = "<h3>Seuils</h3>" + (muted(threshold_note) if threshold_note else "")
        form += grid(number("Certificat : avertissement (jours)", "warn_days", config["warn_days"], 1, 365),
                     number("Certificat : critique (jours)", "critical_days", config["critical_days"], 1, 365),
                     number("Rappel d’une alerte active (heures)", "reminder_hours", config["reminder_hours"], 1, 720),
                     number("Maintenance oubliée (heures)", "maintenance_hours", config["maintenance_hours"], 1, 168)
                     if "maintenance" in features else "")
        if "backend" in features:
            form += tick("Alerter si un backend ne répond plus en TCP", "backend_checks", config["backend_checks"])
        if "resources" in features or "disk" in features:
            res = config["resources"]
            wanted = (("cpu", "CPU"), ("memory", "RAM"), ("disk", "Disques")) if "resources" in features else (("disk", "Disques"),)
            form += "<h3>Ressources de la VM</h3>"
            if "resources" in features:
                form += tick("Alerter sur le CPU, la RAM et les disques de chaque VM", "resources_enabled", res["enabled"])
            form += grid(*(number(label + " : " + level_name + " (%)", key + "_" + level, res[key + "_" + level], 1, 100)
                           for key, label in wanted for level, level_name in (("warn", "avertissement"), ("critical", "critique"))),
                         select("Dépassement continu CPU / RAM", "resource_minutes",
                                [(m, str(m) + " minutes") for m in (5, 10, 15, 30, 60)], res["minutes"]) if "resources" in features else "")
            if "resources" in features:
                form += muted("Mesures chaque minute. Un pic isolé ne déclenche pas d’alerte ; résolution sous le seuil d’avertissement "
                              "moins 3 points. Une mesure manquante est signalée sans annoncer la résolution des alertes en cours.")
        form += "<h3>E-mail (SMTP)</h3>" + tick("Envoyer les alertes par e-mail", "email_enabled", email["enabled"]) + grid(
            field("Serveur SMTP", "smtp_host", email["host"], maxlength=253), number("Port", "smtp_port", email["port"], 1, 65535),
            select("Sécurité", "smtp_security", [("starttls", "STARTTLS (587)"), ("ssl", "TLS implicite (465)"),
                                                  ("none", "Aucune (relais interne, sans compte)")], email["security"]),
            field("Compte (facultatif)", "smtp_username", email["username"], maxlength=254), secret("Mot de passe", "smtp_password", stored),
            field("Expéditeur", "smtp_sender", email["sender"], maxlength=320),
            field("Destinataires", "smtp_recipients", " ".join(email["recipients"]), note="20 au plus, séparés par un espace", maxlength=4096))
        form += "<h3>Microsoft Teams</h3>" + tick("Publier les alertes dans un canal Teams", "teams_enabled", config["teams"]["enabled"]) + grid(
            secret("URL du flux Workflows", "teams_url", stored, 2048))
        form += "<h3>Traps SNMP</h3>" + tick("Envoyer des traps SNMP", "snmp_enabled", snmp["enabled"]) + grid(
            field("Récepteurs", "snmp_targets", " ".join(snmp["targets"]), note="hôte:port", maxlength=1000),
            select("Version", "snmp_version", [("2c", "v2c"), ("3", "v3 (SHA, AES-128)")], snmp["version"]),
            secret("Communauté (v2c)", "snmp_community", stored), field("Utilisateur (v3)", "snmp_user", snmp["user"], maxlength=32),
            secret("Authentification SHA (v3)", "snmp_auth", stored), secret("Chiffrement AES (v3)", "snmp_priv", stored),
            field("OID de base", "snmp_base_oid", snmp["base_oid"], maxlength=120))
        form += ("<details><summary>Contenu des traps</summary>" + muted(
            "Engine ID SNMPv3 : " + (snmp["engine_id"] or "créé à l’enregistrement") + ". Traps .0.1 (alerte) et .0.2 (résolue) sous l’OID de base ; "
            "variables .1.1 niveau (1 résolu, 2 avertissement, 3 critique), .1.2 clé, .1.3 message, .1.4 nom de l’émetteur.") + "</details>")
        if "push" in features:
            form += "<h3 id=\"prtg\">PRTG : envoi à la sonde (HTTP Push Data Advanced)</h3>" + tick(
                "Envoyer les mesures à la sonde, même sans alerte", "prtg_enabled", prtg["enabled"]) + grid(
                select("Protocole", "prtg_scheme", [("https", "HTTPS"), ("http", "HTTP (jeton en clair)")], prtg["scheme"]),
                field("Sonde (IP ou nom DNS)", "prtg_host", prtg["host"], maxlength=253), number("Port", "prtg_port", prtg["port"], 1, 65535),
                select("Intervalle", "prtg_interval", [(n, str(n) + " min") for n in (5, 10, 15, 30, 60)], prtg["interval"]),
                secret("Jeton du capteur", "prtg_push_token", stored)) + (muted("Dernier envoi, test inclus : " + push) if push else "")
        out += card("Réglages", muted("Changer le serveur SMTP ou la sonde PRTG demande de saisir à nouveau le secret correspondant.")
                    + screen_form(s, save[0], save[1], form, "Enregistrer", primary=True, confirmation=confirmation))
    if test:
        shown = [(name, label) for name, label in CHANNELS if name != "prtg" or "push" in features]
        out += card("Tests d’envoi", muted("Avec les réglages enregistrés.") + '<div class="actions-bar">' + "".join(
            screen_form(s, test[0], test[1] + hidden("channel", name), "", "Tester " + label) for name, label in shown) + "</div>"
            + (table(["Canal", "Dernier résultat"], [[h(label), h(results[name])] for name, label in shown if results.get(name)])
               if results else ""))
    if api:
        body = ""
        if api.get("url"):
            body += notice("Jeton affiché une seule fois : copier l’adresse maintenant.") + '<pre class="code">' + h(api["url"]) + "</pre>"
        body += "<p>" + tag("Jeton configuré" if api.get("configured") else "Aucun jeton", "ok" if api.get("configured") else "neutral") + "</p>"
        body += muted("La sonde interroge " + product + " en lecture seule (capteur HTTP Data Advanced). Son adresse doit être autorisée à "
                      "joindre l’administration. " + api.get("note", ""))
        if token:
            body += screen_form(s, token[0], token[1], "", "Régénérer le jeton de lecture" if api.get("configured") else "Générer le jeton de lecture",
                                ask="L’ancien jeton ne fonctionnera plus" if api.get("configured") else "")
        out += '<div id="pull"></div>' + card("PRTG : lecture par la sonde", body)
    return screen(out + job)


# ------------------------------------------------------------------ certificat HTTPS
def https_body(current, s, *, product, url="/admin/https", submit=None, choices=None, choice_field="certificate", selected="",
               choice_note="", empty="", pem=False, follow=None, acm_url="", download="", confirmation="", note="", trust=""):
    """Écran Certificat HTTPS unique.

    current : {"served", "subject", "issuer", "expires", "days", "fingerprint", "path", "details"}, ou None ;
    choices : certificats déjà connus du produit ((valeur, libellé), ...), None si le produit n'en gère pas ; pem : import direct ;
    follow : {"active", "text", "status"} ; submit : opération (select, upload, follow-on, follow-off) -> (URL, champs cachés) ou None.
    """
    submit = submit or (lambda op: (url, hidden("action", op)))
    current = current or {}
    labels = (("served", "Nom servi"), ("subject", "Certificat"), ("issuer", "Émetteur"), ("expires", "Expire le"),
              ("fingerprint", "Empreinte SHA-256"), ("path", "Fichier"))
    rows = [(label, when(current[key]) if key == "expires" else current[key]) for key, label in labels if current.get(key)]
    body = definition(rows) if rows else notice("Aucun certificat actif connu.")
    days = current.get("days")
    if days is not None:
        body += "<p>" + tag("Expiré" if days < 0 else str(days) + " jour(s) restant(s)", "crit" if days <= 7 else "warn" if days <= 30 else "ok") + "</p>"
    if current.get("details"):
        body += "<details><summary>Détail du certificat</summary><pre class=\"code\">" + h(current["details"]) + "</pre></details>"
    if download:
        body += "<p>" + a(download, "Télécharger la chaîne publique", "button") + "</p>"
    out = note + card("Certificat présenté par " + product, body)
    if choices is not None:
        target = submit("select")
        body = muted(choice_note) if choice_note else ""
        if not choices:
            body += "<p>" + (empty or "Aucun certificat disponible.") + "</p>"
        elif target:
            body += screen_form(s, target[0], target[1], select("Certificat", choice_field, choices, selected).replace("<label>", '<label class="wide">', 1), "Appliquer", primary=True,
                                ask="Changer le certificat de l’interface", confirmation=confirmation)
        out += card("Choisir un certificat", body)
    if pem and submit("upload"):
        target = submit("upload")
        areas = "".join('<label class="wide">' + label + '<textarea name="' + name + '" rows="7" maxlength="' + size
                        + '" required autocomplete="off" spellcheck="false"></textarea></label>'
                        for label, name, size in (("Certificat suivi de ses intermédiaires (PEM)", "cert", "65536"),
                                                  ("Clé privée PEM non chiffrée", "key", "32768")))
        out += card("Importer un certificat", muted(
            "Le nom DNS et la chaîne doivent être valides. L’ancien certificat est rétabli si le contrôle échoue.")
            + screen_form(s, target[0], target[1], areas, "Installer le certificat", primary=True,
                          ask="Changer le certificat de l’interface (courte coupure)", confirmation=confirmation))
    if follow or acm_url:
        body = ""
        if follow:
            on = bool(follow.get("active"))
            body += "<p>" + tag("Actif" if on else "Inactif", "ok" if on else "neutral") + " " + h(follow.get("text", "")) + "</p>"
            if follow.get("status"):
                body += muted(follow["status"])
            target = submit("follow-off" if on else "follow-on")
            if target:
                body += screen_form(s, target[0], target[1], "", "Désactiver le renouvellement automatique" if on else
                                    "Activer le renouvellement automatique")
        if acm_url:
            body += "<p>Récupération et renouvellement automatiques depuis ACM : " + a(acm_url, "Certificats depuis ACM") + "</p>"
        out += card("Renouvellement automatique", body)
    if trust:
        out += card("Confiance HTTPS", "<p>" + h(trust) + "</p>")
    return screen(out)


# ------------------------------------------------------------------ version et mises à jour
def link_body(current, s, *, url="/admin/akrosoc", last=(), example="acm-01"):
    """Liaison d'une VM avec AkroSOC. current : {url, link, has_token, has_ca} ; last : (nœud, date, réussi, message)."""
    linked = bool(current.get("url"))
    state = "<p>" + (tag("Liaison configurée", "ok") if linked else tag("Non configurée")) + "</p>"
    state += muted("Cette VM envoie à AkroSOC la liste de ses paquets, de ses bibliothèques, son noyau et sa version. AkroSOC cherche seul les CVE. "
                   "Ni adresse, ni compte, ni configuration, ni certificat ne sont envoyés.")
    if last:
        state += table(["Nœud", "Dernier envoi", "Résultat"], [[h(node), h(when(at)), tag("Reçu", "ok") if good else tag("Échec", "crit") + " " + h(message)] for node, at, good, message in last])
    if linked:
        state += screen_form(s, url, hidden("operation", "send"), "", "Envoyer maintenant")
    ca = ('<label class="wide">Certificat ou CA d’AkroSOC (PEM) <small>' + ("enregistré, laisser vide pour le conserver" if current.get("has_ca") else "seulement si son certificat n’est pas public")
          + '</small><textarea name="ca" rows="4" maxlength="32768" spellcheck="false" autocomplete="off"></textarea></label>')
    fields = (field("Adresse d’AkroSOC", "url", current.get("url", ""), placeholder="https://akrosoc.domaine.fr:8443", maxlength=255, required="required")
              + field("Identifiant", "link", current.get("link", ""), placeholder=example, maxlength=80, required="required")
              + secret("Jeton", "token", {"token": current.get("has_token")}, 512) + ca + (tick("Oublier le certificat enregistré", "clear_ca") if current.get("has_ca") else ""))
    body = card("État", state) + card("Connexion", muted("Dans AkroSOC : Nos VM › Relier une VM. Copier ici l’identifiant et le jeton affichés.")
                                      + screen_form(s, url, hidden("operation", "save"), fields, "Enregistrer et envoyer", primary=True))
    if linked:
        body += card("Couper la liaison", muted("Le jeton est effacé de cette VM. Le révoquer aussi dans AkroSOC.") + screen_form(s, url, hidden("operation", "delete"), "", "Couper la liaison", danger=True))
    return screen(body)


def _duration(seconds):
    try:
        days, rest = divmod(int(seconds), 86400)
    except (TypeError, ValueError):
        return ""
    return str(days) + " j " + str(rest // 3600) + " h"


def _state(node):
    """Résultat de la dernière opération, dans les mêmes termes pour tous les produits."""
    if node.get("running"):
        return "Mise à jour en cours", "warn"
    result = (node.get("history") or [{}])[0].get("result")
    if not result:
        return "Au repos", "neutral"
    return ("Dernière opération réussie", "ok") if result[1] == "ok" else ("Dernière opération en échec", "crit")


def _alignment(node, nodes):
    """Position du nœud par rapport à l'autre, si les deux versions sont connues et vérifiées."""
    other = next((x for x in nodes if x is not node), None)
    if not other or node.get("unavailable") or other.get("unavailable"):
        return []
    mine, theirs = version_key(node.get("version")), version_key(other.get("version"))
    if not mine or not theirs:
        return []
    return [("Même version", "ok") if mine == theirs else ("en retard", "warn") if mine < theirs else ("Version plus récente", "warn")]


def _version_node(node, nodes, action, s, confirmation):
    body = ""
    labels = [("Ce nœud" if node is nodes[0] else "Pair", "neutral")] if len(nodes) > 1 else []
    labels += ([] if node.get("unavailable") or node.get("error") else [_state(node)]) + _alignment(node, nodes) + list(node.get("labels") or ())
    if node.get("error"):
        body += notice(node["error"], "crit")
    if labels:
        body += "<p>" + badges(labels) + "</p>"
    body += "".join(notice(text, kind) for text, kind in node.get("notices", ()))
    for op, label in (("align", "Mettre à jour {node} vers {tag}"), ("rollback", "Revenir à la version {tag}")):
        spec = action(op, node["name"], node.get(op + "_tag", "")) if node.get(op + "_tag") else None
        if not spec:
            continue
        form = screen_form(s, spec["url"], spec.get("hidden", ""), spec.get("fields", ""),
                           label.format(node=node["name"], tag=node[op + "_tag"]), primary=op == "align", danger=op == "rollback",
                           ask="" if confirmation and op == "align" else "Confirmer cette opération sur " + node["name"], confirmation=confirmation)
        body += form if op == "align" else ("<details><summary>Retour à la version précédente</summary>"
                                            + muted("Réinstalle la version précédente en conservant les données.") + form + "</details>")
    if node.get("rollback_note"):
        body += muted("Retour arrière : " + node["rollback_note"])
    key = node.get("key") or {}
    if key.get("public"):
        body += ("<details" + (" open" if node.get("key_open") else "") + "><summary>Clé de déploiement GitHub</summary>"
                 + muted("À déclarer une fois dans GitHub : Settings › Deploy keys › Add deploy key, « Allow write access » décoché. "
                         "Chaque VM a sa propre clé ; la clé privée ne quitte pas la VM.")
                 + '<pre class="code">' + h(key["public"]) + "</pre>"
                 + definition([(label, key[k]) for k, label in (("title", "Titre conseillé"), ("fingerprint", "Empreinte"), ("path", "Clé privée"),
                                                                ("github_fp", "Empreinte de github.com")) if key.get(k)]) + "</details>")
    elif key.get("error"):
        body += notice("Clé de déploiement : " + key["error"])
    if node.get("log") is not None:
        body += ("<details" + (" open" if node.get("running") or node.get("log_open") else "")
                 + '><summary>Journal de la dernière mise à jour</summary><pre class="code" data-log="maj">'
                 + h(lines(node["log"]) or "Aucun journal disponible.") + "</pre></details>")
    if node.get("history"):
        rows = [[h(when(e.get("at"))), h(e.get("label", "Mise à jour")), h(e.get("version", "")), h(e.get("user", "")),
                 (tag(*e["result"]) if e.get("result") else "") + ("<br><small>" + h(e["message"]) + "</small>" if e.get("message") else "")]
                for e in node["history"]]
        body += "<details><summary>Historique (" + str(len(rows)) + ")</summary>" + table(["Date", "Opération", "Version", "Par", "Résultat"], rows) + "</details>"
    if node.get("link"):
        body += "<p>" + a(node["link"], "Ouvrir " + node["name"] + " directement") + "</p>"
    return ('<section class="card"><h2>' + h(node["name"]) + " — "
            + h("v" + node["version"].lstrip("v") if node.get("version") else "version inconnue") + " " + badges(node.get("badges")) + "</h2>" + body + "</section>")


def _release_labels(tag, nodes):
    installed = [("Installée sur " + node["name"] if len(nodes) > 1 else "Installée", "ok") for node in nodes
                 if node.get("version") and node["version"].lstrip("v") == tag.lstrip("v")]
    mine, this = version_key(nodes[0].get("version")) if nodes else None, version_key(tag)
    if mine and this and this > mine:
        return installed + [("Nouvelle version", "warn")]
    return installed or [("Antérieure", "neutral")]


def _release(item, index, nodes, action, s, confirmation):
    body = notice(item["error"], "crit") if item.get("error") else ""
    if item.get("date"):
        body += muted("Publiée le " + when(item["date"]))
    body += '<pre class="code">' + h(item.get("notes") or "Pas de notes de version.") + "</pre>"
    body += "".join(notice(text, kind) for text, kind in item.get("notices", ()))
    spec = action("install", nodes[0]["name"], item["tag"]) if nodes and not item.get("error") else None
    if spec:
        fields = spec.get("fields", "")
        if spec.get("follow"):
            peer, on = spec["follow"]
            fields += ('<label class="cb"><input type="checkbox" name="follow" value="1"' + (" checked" if on else "") + "> Puis mettre à jour "
                       + h(peer) + " automatiquement (une seule confirmation)</label>")
        body += screen_form(s, spec["url"], spec.get("hidden", ""), fields, "Installer " + item["tag"], primary=True, confirmation=confirmation,
                            ask="" if confirmation else "Confirmer l’installation et la courte coupure de l’interface")
        if spec.get("note"):
            body += muted(spec["note"])
    return ('<details class="release"' + (" open" if index == 0 else "") + "><summary>" + h(item["tag"]) + " " + badges(_release_labels(item["tag"], nodes))
            + (" " + tag("version refusée", "crit") if item.get("error") else "") + "</summary>" + body + "</details>")


def _system_node(node, action, s, confirmation):
    last = node.get("last") or {}
    body = ""
    if node.get("error"):
        body += notice(node["error"], "crit")
    else:
        body += definition([(label, value) for label, value in (("Système", node.get("os")), ("Noyau", node.get("kernel")),
                                                                ("Démarré depuis", _duration(node.get("uptime")) if node.get("uptime") else "")) if value])
        body += "".join(notice(text, kind) for text, kind in node.get("notices", ()))
        if node.get("reboot"):
            body += notice("Redémarrage nécessaire" + (" : " + str(node["reboot_reason"]) if node.get("reboot_reason") else "") + ".")
        count, security = last.get("count"), last.get("security")
        if last.get("error"):
            body += notice("Dernière recherche en échec : " + str(last["error"]), "crit")
        elif count is None:
            body += muted("Aucune recherche encore.")
        else:
            found = [(str(count) + " mise(s) à jour" if count else "Système à jour", ("crit" if security else "warn") if count else "ok")]
            if security:
                found.append((str(security) + " de sécurité", "crit"))
            if last.get("security_error"):
                found.append(("avis de sécurité indisponibles", "warn"))
            if last.get("kernel"):
                found.append(("noyau : redémarrage à prévoir", "neutral"))
            body += "<p>" + badges(found) + "</p>"
        if last.get("checked"):
            body += muted("Recherche du " + when(last["checked"]))
        if last.get("packages"):
            rows = [[h(p.get("name", "")) + h("." + p["arch"] if p.get("arch") else ""), "<code>" + h(p.get("evr", "")) + "</code>", h(p.get("repo", "")),
                     (tag(p.get("advisory") or "Sécurité", "crit" if p.get("security") else "neutral") if p.get("advisory") or p.get("security") else "")
                     + " " + h(p.get("severity") or "")] for p in last["packages"][:300]]
            body += ("<details><summary>Paquets</summary>" + table(["Paquet", "Nouvelle version", "Dépôt", "Avis"], rows)
                     + (muted(str(len(last["packages"]) - 300) + " autre(s) paquet(s).") if len(last["packages"]) > 300 else "") + "</details>")
        ask = "" if confirmation else "Confirmer l’installation sur " + node["name"]
        forms = ""
        for op, label, shown, primary in (("os-check", "Rechercher les correctifs", True, False),
                                          ("os-security", "Installer la sécurité (" + str(security) + ")", bool(security), False),
                                          ("os-all", "Tout installer (" + str(count) + ")", bool(count) and not last.get("error"), True)):
            spec = action(op, node["name"], "") if shown and not node.get("running") else None
            if spec:
                quiet = op == "os-check"
                forms += screen_form(s, spec["url"], spec.get("hidden", ""), spec.get("fields", ""), label, primary=primary,
                                     ask="" if quiet else ask, confirmation="" if quiet else confirmation)
        body += forms
        spec = None if node.get("running") else action("os-reboot", node["name"], "")
        if spec:
            body += ("<details" + (" open" if node.get("reboot") else "") + "><summary>Redémarrer " + h(node["name"]) + "</summary>"
                     + (muted(spec["note"]) if spec.get("note") else "")
                     + screen_form(s, spec["url"], spec.get("hidden", ""), spec.get("fields", ""), "Redémarrer " + node["name"], danger=True,
                                   ask="Je confirme le redémarrage de " + node["name"], confirmation=confirmation) + "</details>")
        if node.get("blocked"):
            body += muted(node["blocked"])
        if node.get("log"):
            body += ("<details" + (" open" if node.get("running") else "") + "><summary>Journal des mises à jour du système</summary>"
                     '<pre class="code" data-log="systeme">' + h(lines(node["log"])) + "</pre></details>")
    if node.get("link"):
        body += "<p>" + a(node["link"], "Maintenance de " + node["name"]) + "</p>"
    state = [("mise à jour en cours", "warn")] if node.get("running") else []
    return '<section class="card"><h2>' + h(node["name"]) + " " + badges(list(node.get("badges") or ()) + state) + "</h2>" + body + "</section>"


def updates_body(nodes, systems, s, *, product, action, releases=(), source="", checked=None, release_note="", channel=None, progress=None,
                 notices=(), url="/admin/updates", running=False, confirmation="", system_note="", job=""):
    """Écran Version et mises à jour unique, pour un nœud seul comme pour un cluster.

    Parcours de référence : ACM. Rechercher, lire les notes, confirmer son identité une fois, suivre l'avancement sans rien faire,
    puis lire le résultat dans l'historique. Pendant une opération (running), le produit renvoie None pour toutes les actions.

    nodes : versions du produit, nœud local en premier ({"name", "version", "history", "log", "running", "unavailable", ...}) ;
    systems : état de Rocky Linux, par nœud (os_updates.status) ;
    releases : versions publiées {"tag", "notes", "error", "date", "notices"}, None si aucune recherche ;
    action(opération, nœud, tag) -> {"url", "hidden", "fields", "note", "follow": (pair, coché)} ou None. Opérations : check,
    install (nœud local), align, rollback, channel, os-check, os-security, os-all, os-reboot ;
    progress : mise à jour orchestrée {"title", "state": (libellé, type), "steps": [{"state", "msg", "at"}], "link"} ;
    channel : {"beta": bool, "note"}, si le produit publie deux canaux.
    """
    out = ('<p class="muted">' + a("#logiciel", "Logiciel " + product) + " · " + a("#versions", "Versions publiées") + " · "
           + a("#systeme", "Système Rocky Linux") + "</p>" + "".join(notice(text, kind) for text, kind in notices))
    if running:
        out += notice("Opération en cours : les actions sont masquées. Actualisation automatique.")
    out += job + refresh_note(url, running)
    if progress:
        steps = "".join("<li>" + tag(*{"ok": ("OK", "ok"), "ko": ("KO", "crit")}.get(step["state"], ("!", "warn"))) + " " + h(step["msg"])
                        + ' <span class="muted">' + h(when(step.get("at"))) + "</span></li>" for step in progress.get("steps", ()))
        out += ('<section class="card"><h2>' + h(progress["title"]) + " " + tag(*progress["state"]) + '</h2><ul class="checks-list">' + steps + "</ul>"
                + ("<p>" + a(progress["link"], "Revoir la recette") + "</p>" if progress.get("link") else "") + "</section>")
    out += '<div id="logiciel"></div>' + node_cards([_version_node(node, nodes, action, s, confirmation) for node in nodes])

    body = muted("Source : " + source) if source else ""
    spec = action("check", "", "")
    if spec:
        body += screen_form(s, spec["url"], spec.get("hidden", ""), spec.get("fields", ""), "Rechercher les versions", primary=not releases)
    if checked:
        body += muted("Recherche du " + when(checked))
    if releases is None:
        body += muted("Lancer une recherche pour afficher les versions publiées.")
    elif not releases:
        body += "<p>" + tag("Aucune version plus récente", "ok") + "</p>"
    else:
        body += muted(release_note) if release_note else ""
        body += "".join(_release(item, index, nodes, action, s, confirmation) for index, item in enumerate(releases))
    out += '<div id="versions"></div>' + card("Versions publiées", body)
    if channel:
        body = "<p>" + tag("Bêta" if channel.get("beta") else "Stable", "warn" if channel.get("beta") else "ok") + " " + h(channel.get("note", "")) + "</p>"
        spec = action("channel", "", "")
        if spec:
            body += screen_form(s, spec["url"], spec.get("hidden", ""), '<label class="cb"><input type="checkbox" name="beta" value="1"'
                                + (" checked" if channel.get("beta") else "") + "> Recevoir les versions bêta</label>", "Enregistrer le canal",
                                confirmation=confirmation)
        out += card("Canal de mise à jour", body)
    out += ('<div id="systeme"></div><h2>Système Rocky Linux</h2>' + (muted(system_note) if system_note else "")
            + node_cards([_system_node(node, action, s, confirmation) for node in systems]))
    return screen(out)
