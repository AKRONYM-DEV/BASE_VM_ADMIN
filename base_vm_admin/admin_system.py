"""Écrans communs Réseau, Accès HTTPS, Sauvegardes, Certificats depuis ACM, Sécurité et Historique, d'après ARP
(référence des trois produits).

Même contrat que admin_operations : le produit fournit des états normalisés, sans secret, et indique les opérations
qu'il sait faire. Une opération non proposée ne s'affiche pas. Aucun moteur (réseau, archives, pare-feu) n'est ici.
"""
import re
from .admin_operations import field, grid, muted, notice, tick, when
from .admin_pages import a, card, check_list, definition, hidden, refresh_note, screen, screen_form, select, table, tag
from .common_ui import h


def pre(text):
    return '<pre class="code">' + h(text) + "</pre>"


def code(value):
    return "<code>" + h(value) + "</code>" if value not in (None, "") else "—"


def details(summary, content, opened=False, cls=""):
    return ("<details" + (' class="' + cls + '"' if cls else "") + (" open" if opened else "") + "><summary>" + h(summary)
            + "</summary>" + content + "</details>")


def area(label, name, value="", rows=5, note="", maximum=65536):
    return ('<label class="wide">' + h(label) + (" <small>" + h(note) + "</small>" if note else "") + '<textarea name="' + h(name) + '" rows="'
            + str(rows) + '" maxlength="' + str(maximum) + '" spellcheck="false">' + h(value) + "</textarea></label>")


def buttons(s, url, extra, choices, fields="", confirmation=""):
    """Plusieurs boutons « action » dans un même formulaire. choices : (valeur, libellé, classe, question ou '')."""
    return ('<form method="post" action="' + h(url) + '" class="admin-form">' + hidden("csrf", s["csrf"]) + extra + fields + confirmation
            + '<div class="actions-bar">' + "".join(
                '<button class="btn' + (" " + cls if cls else "") + '" name="action" value="' + h(value) + '"'
                + (' data-ask="' + h(ask) + '"' if ask else "") + ">" + h(label) + "</button>" for value, label, cls, ask in choices)
            + "</div></form>")


def countdown(seconds):
    seconds = max(0, int(seconds or 0))
    text = f"{seconds // 60} min {seconds % 60:02d} s" if seconds >= 60 else f"{seconds} s"
    return '<strong data-countdown="' + str(seconds) + '">' + text + "</strong>"


# ------------------------------------------------------------------ réseau
NETWORK_FIELDS = ("node1_ip", "node2_ip", "prefix", "gateway", "vip", "dns1", "dns2", "ntp1", "ntp2", "ipv6", "node1_ip6", "node2_ip6",
                  "prefix6", "gateway6", "vip6", "dns6_1", "dns6_2")
NETWORK_LABELS = (("node1_ip", "Adresse IPv4"), ("prefix", "Masque (préfixe)"), ("gateway", "Passerelle"), ("dns", "DNS"), ("ntp", "NTP"),
                  ("ipv6", "IPv6"), ("node1_ip6", "Adresse IPv6"), ("prefix6", "Préfixe IPv6"), ("gateway6", "Passerelle IPv6"),
                  ("dns6", "DNS IPv6"))
MODES6 = {"disabled": "Désactivé", "static": "Statique", "auto": "Automatique (SLAAC / DHCPv6)"}


def network_form(state):
    """Formulaire d'une VM seule, à partir de l'état d'appliance_network.Standalone."""
    fields = state["fields"]

    def items(key):
        return [x for x in (fields.get(key) or "").replace(",", " ").split() if x] + ["", ""]
    ip, _, prefix = items("ipv4.addresses")[0].partition("/")
    ip6, _, prefix6 = items("ipv6.addresses")[0].partition("/")
    ntp = list(state.get("ntp") or []) + ["", ""]
    static = fields.get("ipv6.method") == "manual"
    return {"node1_ip": ip, "prefix": prefix or "24", "gateway": fields.get("ipv4.gateway") or "", "dns1": items("ipv4.dns")[0],
            "dns2": items("ipv4.dns")[1], "ntp1": ntp[0], "ntp2": ntp[1], "ipv6": "static" if static else "disabled",
            "node1_ip6": ip6 if static else "", "prefix6": prefix6 or "64", "gateway6": fields.get("ipv6.gateway") or "" if static else "",
            "dns6_1": items("ipv6.dns")[0] if static else "", "dns6_2": items("ipv6.dns")[1] if static else ""}


def network_changes(form, wanted):
    """[(paramètre, actuel, nouveau)] entre le formulaire actuel et une configuration validée par network.validate."""
    def flat(source, valid):
        out = {k: str(source.get(k) or "") for k, _ in NETWORK_LABELS}
        if not valid:
            for key, names in (("dns", ("dns1", "dns2")), ("ntp", ("ntp1", "ntp2")), ("dns6", ("dns6_1", "dns6_2"))):
                out[key] = " ".join(source.get(n) or "" for n in names).strip()
        else:
            out.update({k: " ".join(source.get(k) or ()) for k in ("dns", "ntp", "dns6")})
        if out["ipv6"] != "static":
            out.update(node1_ip6="", prefix6="", gateway6="", dns6="")
        out["ipv6"] = MODES6.get(out["ipv6"], out["ipv6"])
        return out
    before, after = flat(form, False), flat(wanted, True)
    return [(label, before[k], after[k]) for k, label in NETWORK_LABELS if before[k] != after[k]]


def changes_table(diff, before="Actuel", after="Nouveau"):
    return table(["Paramètre", before, after], [[h(label), code(old), code(new)] for label, old, new in diff])


def network_body(s, form, *, names, seconds=300, url="/admin/reseau", submit=None, pending=None, rolled_back=(), notices=(), preview=None,
                 modes=("disabled", "static"), locked=(), hints=None, live=(), effects=(), ipv6_note="", confirmation="", extra="", top="",
                 stamp="", unavailable=""):
    """Écran Réseau unique : saisir, vérifier les changements, appliquer, puis confirmer depuis la nouvelle adresse.

    names : un nom par nœud (deux nœuds : VIP et seconde adresse) ; pending : {"id", "remaining", "nodes" [(nom, état)]} ;
    preview : changements à appliquer, None avant vérification ; locked : champs en lecture seule ; hints : {champ: aide} ;
    live : [(nom, {"addresses", "routes", "resolv", "ntp"} ou {"error"})] ; submit : opération (confirm, cancel) -> (URL, champs cachés) ;
    extra, top : blocs propres au produit (haute disponibilité), déjà mis en forme ; unavailable : motif d'un formulaire inactif."""
    submit = submit or (lambda op: (url, hidden("action", op)))
    two, hints = len(names) > 1, hints or {}
    out = top
    if pending:
        body = ("<p><strong>Modification réseau " + h(pending["id"]) + " en attente de confirmation.</strong> Sans confirmation, "
                + ("chaque nœud revient seul à son" if two else "la VM revient seule à l’") + (" " if two else "") + "ancienne configuration"
                + (" dans " + countdown(pending["remaining"]) if pending.get("remaining") is not None else "") + ".</p>")
        if pending.get("nodes"):
            body += '<ul class="notes">' + "".join("<li>" + h(name) + " : " + h(state) + "</li>" for name, state in pending["nodes"]) + "</ul>"
        change = hidden("id", pending["id"])
        ok, back = submit("confirm"), submit("cancel")
        body += '<div class="actions-bar">' + screen_form(s, ok[0], ok[1] + change, "", "Confirmer la nouvelle configuration", primary=True)
        body += screen_form(s, back[0], back[1] + change, "", "Revenir à l’ancienne configuration maintenant") + "</div>"
        out += card("Modification à confirmer", body)
    for name, reason in rolled_back:
        out += notice(name + " : modification annulée (" + str(reason) + ") ; l’ancienne configuration est en place.", "crit")
    for text, kind in notices:
        out += notice(text, kind)

    def entry(label, name, note="", required=False, maximum=15, **attrs):
        lock = {"readonly": "readonly"} if name in locked else {}
        return field(label, name, form.get(name) or "", note=hints.get(name, note), maxlength=maximum,
                     **({"required": "required"} if required else {}), **lock, **attrs)

    first = "Nœud 1 (" + names[0] + ")" if two else "Adresse"
    ipv4 = [entry(first, "node1_ip", required=True, inputmode="decimal")]
    if two:
        ipv4.append(entry("Nœud 2 (" + names[1] + ")", "node2_ip", required=True, inputmode="decimal"))
    ipv4 += [entry("Masque", "prefix", "préfixe, 24 = 255.255.255.0", True, 2, inputmode="numeric"),
             entry("Passerelle", "gateway", required=True, inputmode="decimal")]
    if two:
        ipv4.append(entry("VIP", "vip", "portée par Keepalived", True, inputmode="decimal"))
    names4 = [entry("DNS 1", "dns1", required=True, inputmode="decimal"), entry("DNS 2", "dns2", "facultatif", inputmode="decimal"),
              entry("NTP 1", "ntp1", "nom ou IP ; vide = pool Rocky", maximum=253), entry("NTP 2", "ntp2", "facultatif", maximum=253)]
    ipv6 = [select("Mode", "ipv6", [(m, MODES6[m]) for m in modes], form.get("ipv6") or "disabled"),
            entry("Nœud 1" if two else "Adresse", "node1_ip6", maximum=45, placeholder="2001:db8:10::11")]
    if two:
        ipv6.append(entry("Nœud 2", "node2_ip6", maximum=45, placeholder="2001:db8:10::12"))
    ipv6 += [entry("Préfixe", "prefix6", "64 en général", maximum=3, inputmode="numeric"),
             entry("Passerelle", "gateway6", "ou fe80::…", maximum=45)]
    if two:
        ipv6.append(entry("VIP IPv6", "vip6", "facultative", maximum=45))
    ipv6 += [entry("DNS IPv6 1", "dns6_1", "facultatif", maximum=45), entry("DNS IPv6 2", "dns6_2", "facultatif", maximum=45)]

    minutes = str(int(seconds) // 60)
    body = muted(("Adresses des nœuds, VIP, DNS et NTP. " if two else "Adresse, passerelle, DNS et NTP. ") + "La modification est appliquée sur "
                 + ("les deux nœuds" if two else "la VM") + " quelques secondes après l’envoi. Il faut ensuite la confirmer depuis la nouvelle "
                 "adresse dans les " + minutes + " minutes, sinon l’ancienne configuration revient automatiquement. Garder un accès à la console "
                 "VMware par précaution.")
    blocked = " disabled" if pending or unavailable else ""
    fields = "<h3>IPv4</h3>" + grid(*ipv4) + grid(*names4) + "<h3>IPv6</h3>" + grid(*ipv6) + (muted(ipv6_note) if ipv6_note else "")
    apply = ""
    if preview:
        fields += "<h3>Changements</h3>" + changes_table(preview)
        fields += '<ul class="notes">' + "".join("<li>" + h(x) + "</li>" for x in (*effects, "L’interface redémarre : il faudra se reconnecter pour "
                                                 "confirmer.")) + "</ul>"
        fields += tick("J’ai un accès console de secours et je confirmerai dans les " + minutes + " minutes", "understood") + confirmation
        apply = '<button class="btn primary" name="action" value="apply"' + blocked + ">Appliquer</button>"
    if unavailable:
        body += notice(unavailable)
    body += ('<form method="post" action="' + h(url) + '" class="admin-form" autocomplete="off">' + hidden("csrf", s["csrf"])
             + (hidden("stamp", stamp) if stamp else "") + fields + '<div class="actions-bar">' + apply + '<button class="btn'
             + ("" if preview else " primary") + '" name="action" value="preview" formnovalidate' + blocked + ">Vérifier les changements</button></div></form>")
    out += card("Configuration réseau", body) + extra
    shown = ""
    for name, state in live:
        shown += "<h3>" + h(name) + "</h3>"
        shown += notice(state["error"], "crit") if state.get("error") else "".join(
            "<p><strong>" + label + "</strong></p>" + pre(state.get(key) or "—") for key, label in
            (("addresses", "Adresses"), ("routes", "Routes par défaut"), ("resolv", "Résolveurs"), ("ntp", "Sources NTP")))
    return screen(out + (card("État actuel", shown) if shown else ""))


def network_applied_body(change, diff, urls, seconds):
    steps = ("<ol><li>Attendre une quinzaine de secondes.</li><li>Ouvrir l’interface par sa nouvelle adresse et se reconnecter :<ul>"
             + "".join('<li><a href="' + h(u) + '"><code>' + h(u) + "</code></a></li>" for u in urls)
             + "</ul></li><li>Sur la page Réseau, choisir « Confirmer la nouvelle configuration ».</li></ol>")
    return screen(card("Modification " + str(change) + " à confirmer", "<p><strong>À confirmer dans " + countdown(seconds) + ".</strong> La nouvelle "
                       "configuration est activée dans quelques secondes, puis l’interface redémarre. Sans confirmation, l’ancienne configuration "
                       "revient automatiquement.</p>" + steps) + card("Changements", changes_table(diff, "Avant", "Après")))


# ------------------------------------------------------------------ accès HTTPS
EVERYONE = ("0.0.0.0/0", "::/0")


def access_policy(text):
    """Zone de texte de l'écran commun -> (mode, réseaux) des politiques à deux modes. Une liste vide n'ouvre jamais l'accès."""
    values = str(text or "").replace(",", " ").split()
    return ("open", "") if any(v in EVERYONE for v in values) else ("restricted", "\n".join(values))


def access_text(policy):
    return "\n".join(policy.get("networks") or []) if policy.get("mode") == "restricted" else EVERYONE[0]


def access_body(s, lists, *, client, port, url="/admin/access", stamp="", error="", note="", extra="", force=False, cluster=False,
                confirmation="", engines="Le pare-feu filtre les connexions."):
    """Écran Accès HTTPS unique. lists : {"admin", "client", "internal"} -> réseaux (texte) ; seules les listes gérées par le produit."""
    texts = {"admin": ("Réseaux d’administration", "interface :%s – votre adresse : %s%s" % (
                port, client or "inconnue", "" if "client" in lists else " ; 0.0.0.0/0 = tout le monde")),
             "client": ("Réseaux clients", "ports " + str(lists.get("ports") or "80, 443") + " ; 0.0.0.0/0 = tout le monde ; le port d’administration "
                        "n’en fait pas partie"),
             "internal": ("Réseaux internes des chemins réservés", "vide = réseaux d’administration")}
    fields = hidden("stamp", stamp) if stamp else ""
    for key in ("admin", "client", "internal"):
        if key in lists:
            fields += area(texts[key][0], key + "_networks", lists[key], note=texts[key][1])
    fields += muted("Un réseau IPv4 ou IPv6 par ligne, par exemple 192.168.10.0/24.") + extra
    if force:
        fields += tick("Je confirme même si mon adresse n’est pas dans les réseaux d’administration", "force")
    form = screen_form(s, url, "", fields, "Appliquer sur les deux nœuds" if cluster else "Appliquer", primary=True, confirmation=confirmation)
    form = form.replace('<button class="btn primary"', '<button data-ask="Appliquer cette politique d’accès ?" class="btn primary"', 1)
    return screen((notice(error, "crit") if error else "") + card("Politique d’accès HTTPS", form + muted(
        engines + " Garder un accès console de secours." + (" " + note if note else ""))))


def ssh_access_body(s, policy, *, client, url="/admin/access-ssh", confirmation=""):
    """Réseaux autorisés en SSH, sous la politique HTTPS. policy : {"mode", "networks", "stamp", "port"}."""
    fields = hidden("stamp", policy["stamp"]) + area(
        "Réseaux autorisés en SSH", "ssh_networks", access_text(policy),
        note="port %s – votre adresse : %s ; 0.0.0.0/0 = tout le monde" % (policy["port"], client or "inconnue"))
    return screen(card("Accès SSH", screen_form(
        s, url, "", fields, "Appliquer à SSH", ask="Je confirme : les autres réseaux perdront l’accès SSH.", confirmation=confirmation)
        + muted("Les connexions SSH venant d’un autre réseau sont coupées. Garder un accès à la console de l’hyperviseur.")))


SERVICES = {"ssh": "SSH (22)", "cockpit": "Cockpit (9090)", "http": "HTTP (80)", "https": "HTTPS (443)", "dhcpv6-client": "Client DHCPv6 (546/udp)"}


def firewall_rules(rules):
    """Règles détaillées firewalld en clair, regroupées : [(cible, action, [sources])] ; une règle non reconnue reste telle quelle."""
    groups = {}
    for rule in rules:
        port = re.search(r'(?<!source-)port port="([0-9-]+)" protocol="(\w+)"', rule)
        other = re.search(r'(?:service name|protocol value)="([\w-]+)"', rule)
        source = re.search(r'source (NOT )?address="([^"]+)"', rule)
        action = re.search(r"\b(accept|reject|drop)\b[^\"]*$", rule)
        if not action or not (port or other) or re.search(r"destination|source mac|ipset|source-port|limit", rule):
            groups.setdefault((rule, ""), [])
            continue
        target = port[1] + "/" + port[2] if port else SERVICES.get(other[1], other[1])
        family = {"ipv4": "toutes les adresses IPv4", "ipv6": "toutes les adresses IPv6"}.get(
            (re.search(r'family="(ipv[46])"', rule) or ["", ""])[1], "toutes les adresses")
        text = ("sauf " if source[1] else "") + source[2] if source else family
        found = groups.setdefault((target, "autorisé" if action[1] == "accept" else "bloqué"), [])
        if text not in found:
            found.append(text)
    return [(target, action, sources) for (target, action), sources in groups.items()]


def firewall_body(nodes, *, console="", filtered=True, advice=None):
    """Pare-feu de la VM, en lecture seule. nodes : [(nom, base_vm_admin.firewall.snapshot())].

    console : nom du service dont le port est suivi ("state") ; filtered : les réseaux autorisés du produit le filtrent ;
    advice : {"rules", "closed", "kept"} -> conseil propre au produit."""
    out = ""
    for name, wall in nodes:
        title = "Pare-feu de la VM" + (" – " + name if len(nodes) > 1 else "")
        if not wall or wall.get("error"):
            out += card(title, tag("État illisible", "crit") + muted((wall or {}).get("error") or "Aucune réponse."))
            continue
        if not wall.get("running"):
            out += card(title, tag("firewalld arrêté", "warn") + muted("Aucune connexion n’est filtrée par firewalld."))
            continue
        rows, note = [], ""
        if wall.get("state"):
            label, kind = {"open": ("Ouvert, filtré par les réseaux autorisés", "ok") if filtered else ("Ouvert à tous les réseaux", "warn"),
                           "rules": ("Limité par des règles ajoutées à la main", "warn"), "closed": ("Fermé", "crit")}[wall["state"]]
            rows.append((console + " (port " + str(wall["port"]) + ")", tag(label, kind)))
            key = "kept" if wall["state"] == "open" and not wall.get("kept") else wall["state"]
            note = (advice or {}).get(key, "")
        rows += [("Zone", code(wall["zone"]) + (" " + tag("laisse tout passer", "warn") if wall.get("everything") else "")),
                 ("Ouvert dans firewalld", "<br>".join([h(SERVICES.get(x, x)) for x in wall["services"]] + [h(x) for x in wall["ports"]]) or "rien")]
        body = '<dl class="kv">' + "".join("<dt>" + h(k) + "</dt><dd>" + v + "</dd>" for k, v in rows) + "</dl>" + (muted(note) if note else "")
        rules = firewall_rules(wall["rules"])
        if rules:
            body += table(("Accès", "Décision", "Adresses"), [
                (h(target), tag(action, "ok" if action == "autorisé" else "neutral") if action else "", "<br>".join(h(x) for x in sources))
                for target, action, sources in rules])
        if wall.get("hidden"):
            body += muted(str(wall["hidden"]) + " autres règles non affichées.")
        out += card(title, body)
    return screen(out)


# ------------------------------------------------------------------ composants inutiles
def cleanup_body(nodes, s, *, submit, confirmation="", cluster_note="", url="/admin/composants"):
    """Composants inutiles, simulation et retrait. nodes : [(nom, cleanup.status())] ; submit(nom) -> (URL, champs cachés) ou None."""
    out = muted("Paquets Rocky Linux qui ne servent pas à cette appliance et élargissent sa surface d’attaque. Chaque retrait est simulé par la VM : "
                "rien ne part sans figurer ci-dessous." + (" " + cluster_note if cluster_note else ""))
    for name, state in nodes:
        body, last = "", state.get("last") or {}
        if last.get("at"):
            count = len(last.get("removed") or [])
            done = str(count) + (" paquet retiré" if count < 2 else " paquets retirés") + " le " + when(last["at"])
            if last.get("error"):
                body += notice("Dernier nettoyage en échec (" + done + ") : " + last["error"], "crit")
            else:
                body += notice(done + " (" + size(last.get("size") or 0) + " libérés). "
                               + ("Pare-feu fermé pour : " + ", ".join(last["closed"]) + ". " if last.get("closed") else "") + "Services du produit contrôlés.", "ok")
            if count:
                body += details("Paquets retirés", pre("dnf install " + " ".join(last["removed"])) + muted("Cette commande les remettrait."))
        if state.get("running"):
            out += card(name, notice("Nettoyage en cours. La page s’actualise toute seule.", "warn") + refresh_note(url, True))
            continue
        plan = state.get("plan")
        if not plan:
            out += card(name, body + notice(state.get("error") or "Simulation indisponible.", "crit"))
            continue
        closing = plan.get("openings") or []
        if not plan["components"] and not closing:
            out += card(name, body + tag("Aucun composant inutile", "ok"))
            continue
        body += table(("Composant", "Pourquoi", "Paquets", "Décision"), [
            (h(row["label"]), h(row["reason"]), details(str(len(row["packages"])), h(", ".join(row["packages"]))),
             tag("Conservé", "warn") + " " + h(row["blocked"]) if row["blocked"] else tag("À retirer", "info")) for row in plan["components"]] + [
            ("Pare-feu", "Ouverture sans service derrière", h(o["label"]), tag("À fermer", "info")) for o in closing])
        if plan["remove"] or closing:
            many = len(plan["remove"])
            if many:
                body += "<p><strong>" + str(many) + (" paquets</strong> partiraient" if many > 1 else " paquet</strong> partirait") + ", soit " + h(size(plan["size"])) + ".</p>"
            if plan["extra"]:
                body += details("Dont " + str(len(plan["extra"])) + " dépendances devenues inutiles", h(", ".join(plan["extra"])))
            target = submit(name)
            if target:
                body += screen_form(s, target[0], target[1] + hidden("digest", plan["digest"]), "",
                                    "Retirer ces composants" if many else "Fermer ces ouvertures", danger=True, ask="J’ai un instantané de la VM et je confirme le retrait.", confirmation=confirmation)
        out += card(name, body)
    return screen(out)


# ------------------------------------------------------------------ sauvegardes
KINDS = {"auto": "Planifiée", "manuel": "Manuelle", "importe": "Importée", "avant-restauration": "Avant restauration",
         "avant-mise-a-jour": "Avant mise à jour", "avant-resynchronisation": "Avant resynchronisation"}


def key_notice(new_key):
    """Clé privée affichée une seule fois : {"node", "key_id", "private"}."""
    return ('<div class="flash warn"><strong>Clé de sauvegarde de ' + h(new_key.get("node") or "cette VM") + " (" + h(new_key["key_id"])
            + ") — affichée une seule fois.</strong><br>À conserver hors de la VM (coffre de mots de passe). Sans elle, les archives sont illisibles."
            '<br><code class="secret">' + h(new_key["private"]) + "</code></div>")


def backups_body(nodes, s, *, contents, directory, key_hint, action, download=None, new_key=None, importer="", import_note="", restore_note="",
                 confirmation="", notices=(), keep=None, job="", extra="", hour="01 h 15"):
    """Écran Sauvegardes unique.

    nodes : [(nom, état)] ; état : {"error"} ou {"key_id", "key_created", "ok_at", "last_error", "free_pct", "dedicated", "running",
    "archives": [{"name", "kind", "at", "size", "key_id", "version", "note"}]}.
    action(op, nœud, archive) -> (URL, champs cachés) ou None ; op : create, newkey, restore, delete, keep.
    importer : formulaire d'import du produit ; confirmation : preuve d'identité pour la clé et la restauration ; keep : rétention réglable."""
    out = "".join(notice(text, kind) for text, kind in notices) + (key_notice(new_key) if new_key else "")
    out += muted("Sauvegarde chaque nuit à " + hour + " : " + contents + ". Archives chiffrées (X25519 + AES-256-GCM) dans " + directory
                 + ", à copier hors de la VM.")
    if importer or import_note:
        out += '<section class="card">' + details("Importer une sauvegarde", importer + (muted(import_note) if import_note else "")) + "</section>"
    for name, state in nodes:
        if state.get("error"):
            out += card(name, notice(state["error"], "crit"))
            continue
        key = state.get("key_id")
        rows = [("Clé", code(key) + (" (créée le " + h(when(state["key_created"])[:10]) + ")" if state.get("key_created") else "") if key
                 else tag("aucune : sauvegardes inactives", "crit")),
                ("Dernière réussite", h(when(state["ok_at"]) if state.get("ok_at") else "jamais")
                 + (" · " + tag("échec", "crit") + " " + h(state["last_error"]) if state.get("last_error") else ""))]
        if state.get("free_pct") is not None:
            rows.append(("Espace libre", h(str(state["free_pct"])) + " %" + ("" if state.get("dedicated", True) else
                         ' <span class="muted">(pas de partition dédiée)</span>')))
        body = '<dl class="kv">' + "".join("<dt>" + k + "</dt><dd>" + v + "</dd>" for k, v in rows) + "</dl>"
        create, newkey, hold = (action(op, name, None) for op in ("create", "newkey", "keep"))
        if key and create:
            body += screen_form(s, create[0], create[1], "", "Sauvegarder maintenant", primary=True)
        if keep is not None and hold:
            body += details("Durée de conservation", screen_form(s, hold[0], hold[1], field(
                "Sauvegardes planifiées conservées", "keep", keep, "number", min=1, max=365, required="required"), "Enregistrer"))
        if newkey:
            body += details("Changer de clé…" if key else "Générer la clé…", screen_form(
                s, newkey[0], newkey[1], muted("Seule la partie publique reste sur la VM. La clé privée est affichée une seule fois et demandée à "
                "chaque restauration."), "Changer de clé" if key else "Générer la clé", primary=not key, confirmation=confirmation,
                ask="Les archives existantes resteront lisibles uniquement avec l’ancienne clé" if key else
                "Je vais conserver la clé affichée hors de la VM"), opened=not key)
        lines = []
        for item in state.get("archives") or []:
            restore, delete = action("restore", name, item["name"]), action("delete", name, item["name"])
            links = ('<p><a href="' + h(download(name, item["name"])) + '">Télécharger</a></p>') if download else ""
            if restore:
                links += details("Restaurer…", screen_form(s, restore[0], restore[1] + hidden("name", item["name"]), muted(restore_note) + (
                    '<label>Clé de sauvegarde <small>' + h(item.get("key_id") or "") + '</small><input name="key" type="password" maxlength="64" '
                    'placeholder="' + h(key_hint) + '" required autocomplete="off" spellcheck="false"></label>'), "Restaurer", danger=True,
                    confirmation=confirmation, ask="Remplacer l’état de " + name + " par cette archive"))
            if delete:
                links += details("Supprimer…", screen_form(s, delete[0], delete[1] + hidden("name", item["name"]), "", "Supprimer", danger=True,
                                                          ask="Supprimer définitivement cette archive"))
            lines.append([code(item["name"]) + '<br><span class="muted">' + h(when(item.get("at"))) + (" · v" + h(str(item["version"]).lstrip("v"))
                          if item.get("version") else "") + "</span>" + (muted(item["note"]) if item.get("note") else ""),
                          h(KINDS.get(item.get("kind"), item.get("kind") or "—")), h(size(item.get("size"))), code(item.get("key_id")), links])
        body += table(["Archive", "Type", "Taille", "Clé", ""], lines)
        out += card(name, body)
    return screen(out + extra + job)


def size(value):
    value = value or 0
    return (f"{value / 1024:.1f} Kio" if value < 1048576 else f"{value / 1048576:.1f} Mio").replace(".", ",")


def import_form(s, url, *, nodes=(), extension, key_hint, extra="", restore=True):
    """Import d'une petite archive avec sa clé (multipart). Les archives volumineuses passent par admin_pages.upload_form."""
    fields = select("Nœud", "node", [(n, n) for n in nodes]) if len(nodes) > 1 else hidden("node", nodes[0]) if nodes else ""
    fields += '<label>Archive<input type="file" name="archive" accept="' + h(extension) + '" required></label>'
    fields += ('<label>Clé de sauvegarde de l’archive<input name="key" type="password" placeholder="' + h(key_hint) + '" required '
               'autocomplete="off"></label>')
    if restore:
        fields += tick("Restaurer aussitôt : la configuration du nœud choisi est remplacée", "restore")
    return screen_form(s, url, extra, fields, "Importer", primary=True, multipart=True)


# ------------------------------------------------------------------ certificats depuis ACM
def sync_state(sub):
    last = sub.get("last") or {}
    if not sub.get("enabled"):
        return tag("désactivé")
    if not last:
        return tag("jamais synchronisé")
    return tag(last.get("status") or "synchronisé", "ok") if last.get("ok") else tag("erreur", "crit")


def acm_body(subs, s, *, product, vm, targets=None, cur=None, clashes=None, readonly=False, url="/admin/acm", many=False, force=False,
             legacy=False, host_field="", placeholder="https://acm.exemple.fr/api/arp/<client>/<fiche>", guide=(), confirmation="", notices=(),
             job=""):
    """Écran Certificats depuis ACM unique.

    subs : abonnements {"id", "label", "enabled", "url", "host", "kind" ("sources" ou autre), "last", "catalog", "sources", "source_last",
    "targets" [libellés], "fingerprint"} ; targets : cibles au choix (snippets), None si l'interface est la seule cible ;
    many : plusieurs abonnements (libellé, ajout, suppression) ; legacy : cibles de l'ancien format ; force : réinstallation proposée ;
    host_field : aide du champ « Source » quand l'abonnement ne suit qu'un certificat ; guide : étapes propres au produit."""
    cur = cur or {}
    intro = ("<p>" + h(product) + " s’abonne à une fiche d’ACM. ACM est interrogé toutes les 5 minutes ; quand une nouvelle version est publiée, "
             "elle est vérifiée, installée sur " + h(vm) + ", puis l’empreinte servie est contrôlée. En cas d’échec, l’ancien certificat est "
             "remis en place.</p>")
    steps = ("ACM › Appareils › Ajouter un appareil, type AKRONYM Reverse Proxy (ARP).",
             "Section « Sources délivrées » : cocher les sources permanentes, Enregistrer, puis Générer un nouveau jeton.",
             "Copier ici l’URL (https://<acm>/api/arp/<client>/<fiche>) et le jeton, affiché une seule fois.", *guide)
    intro += details("Préparer la fiche dans ACM", "<ol>" + "".join("<li>" + h(x) + "</li>" for x in steps) + "</ol>", opened=not subs)
    out = "".join(notice(text, kind) for text, kind in notices) + card("Abonnement à ACM", intro)
    if clashes:
        out += notice("Cibles réclamées par plusieurs sources, qui ne sont plus mises à jour automatiquement : " + " ; ".join(
            t + " (" + " et ".join(owners) + ")" for t, owners in clashes.items()) + ". Décocher la cible dans l’abonnement qui ne doit pas la suivre.",
            "crit")

    def chips(names):
        return " ".join(tag(n) for n in names) or '<span class="muted">non suivie</span>'

    for sub in subs:
        last, one = sub.get("last") or {}, hidden("id", sub.get("id") or "")
        seen = h(when(last.get("at")) if last.get("at") else "jamais") + (" — " + h(last["message"]) if last.get("message") else "")
        rows = [("État", sync_state(sub)), ("Fiche ACM", code(sub.get("url")))]
        if sub.get("kind") != "sources":
            rows += [("Source", h(sub.get("host") or "choisie automatiquement")), ("Cible", chips(sub.get("targets") or ()))]
        rows.append(("Dernier passage", seen))
        if last.get("updated_at"):
            rows.append(("Dernière mise à jour", h(when(last["updated_at"]))))
        if last.get("fingerprint"):
            rows.append(("Empreinte", code(last["fingerprint"])))
        body = '<dl class="kv">' + "".join("<dt>" + k + "</dt><dd>" + v + "</dd>" for k, v in rows) + "</dl>"
        if sub.get("kind") == "sources":
            lines, mapping = [], ""
            for entry in sub.get("catalog") or []:
                mine = (sub.get("sources") or {}).get(str(entry["id"])) or {}
                done = (sub.get("source_last") or {}).get(str(entry["id"])) or {}
                followed = [*(mine.get("snippets") or []), *(["interface d’administration"] if mine.get("admin") else [])]
                sans = entry.get("sans") or []
                lines.append(["<strong>" + h(entry["label"]) + "</strong>", h(", ".join(sans[:3]) + ("…" if len(sans) > 3 else "")),
                              code(entry["fingerprint"][:12]) + " · " + h((entry.get("not_after") or "")[:10]) if entry.get("fingerprint")
                              else tag(entry.get("reason") or "indisponible", "warn"), chips(followed),
                              tag(done["status"], "ok" if done.get("ok") else "crit") + ' <span class="muted">' + h(when(done.get("at")))
                              + (" — " + h(done["message"]) if done.get("message") else "") + "</span>" if done.get("status") else ""])
                prefix = "src_" + str(entry["id"]) + "_"
                mapping += "<h3>" + h(entry["label"]) + "</h3>" + muted(", ".join(sans)) + '<div class="checks-row">' + "".join(
                    checkbox(sn, prefix + "snippets", sn, sn in (mine.get("snippets") or [])) for sn in targets or ()) + checkbox(
                    "Interface d’administration", prefix + "admin", "on", mine.get("admin")) + "</div>"
            body += '<div id="sources"></div>' if cur.get("id") == sub.get("id") else ""
            body += table(["Source permanente", "Noms", "Version ACM", "Cibles", "État"], lines)
            if not lines:
                body += muted("Aucune source délivrée par la fiche : cocher les sources dans ACM, puis « Recharger les sources ».")
            if mapping and not readonly:
                body += details("Cibles de chaque source", screen_form(s, url, one + hidden("action", "map"), mapping + muted(
                    "Une cible ne suit qu’une seule source."), "Enregistrer les cibles", primary=True), opened=cur.get("id") == sub.get("id"))
        elif many:
            body += muted("Ancien format (fiche NGINX, un seul certificat). Pour passer aux sources permanentes : créer une fiche de type ARP dans "
                          "ACM, ajouter l’abonnement correspondant, puis supprimer celui-ci.")
        if not readonly:
            choices = [("sync", "Synchroniser maintenant", "primary", "")]
            if sub.get("kind") == "sources":
                choices.append(("refresh", "Recharger les sources", "", ""))
            if force:
                choices.append(("force", "Forcer", "", "Télécharger et réinstaller la version publiée même si elle semble déjà en place ?"))
            if many:
                choices.append(("delete", "Supprimer", "", "Supprimer cet abonnement ? Les certificats installés restent en place."))
            body += buttons(s, url, one, choices)
            if many:
                body += "<p>" + a(url + "?edit=" + str(sub.get("id")) + "#form", "Modifier") + "</p>"
        out += card(sub.get("label") or "ACM", body)
    out += job
    if not readonly:
        fields = field("Libellé", "label", cur.get("label") or "ACM", maxlength=60) if many else ""
        fields += field("URL de la fiche ACM", "url", cur.get("url") or "", note="type ARP recommandé : /api/arp/… ; ancien format : /api/web-tls/…",
                        placeholder=placeholder, required="required", maxlength=1024)
        if host_field and cur.get("kind") != "sources":
            fields += field("Source ou nom du site", "host", cur.get("host") or "", note=host_field, maxlength=253)
        fields += field("Jeton", "token", kind="password", note="enregistré, laisser vide pour le conserver" if cur.get("token") else "43 caractères",
                        autocomplete="off", maxlength=43)
        if legacy and cur.get("kind") != "sources":
            fields += details("Ancien format (fiche NGINX) : cibles", '<div class="checks-row">' + "".join(checkbox(
                sn, "snippets", sn, sn in (cur.get("snippets") or [])) for sn in targets or ()) + checkbox(
                "Interface d’administration", "admin", "on", cur.get("admin")) + "</div>", opened=bool(cur.get("id")))
            fields += muted("Fiche de type ARP : après Enregistrer, les sources délivrées par ACM s’affichent et se règlent une à une.")
        fields += tick("Synchronisation automatique (toutes les 5 minutes)", "enabled", cur.get("enabled", True))
        fields += details("CA du HTTPS d’ACM (si son certificat n’est pas reconnu par Rocky)", area("Certificat PEM", "acm_ca", cur.get("acm_ca") or ""),
                          opened=bool(cur.get("acm_ca")))
        if many:
            fields += details("CA des certificats publiés (PKI interne, ACME interne d’ACM)", area(
                "Certificat PEM", "service_ca", cur.get("service_ca") or ""), opened=bool(cur.get("service_ca")))
        title = ("Modifier « " + str(cur.get("label") or "ACM") + " »" if many else "Modifier l’abonnement") if cur.get("url") else "Nouvel abonnement"
        form = screen_form(s, url, hidden("action", "save") + (hidden("id", cur.get("id") or "") if many else ""), fields, "Enregistrer", primary=True,
                           confirmation=confirmation)
        out += '<div id="form"></div>' + card(title, form + ("<p>" + a(url, "Annuler") + "</p>" if many and cur.get("id") else ""))
    return screen(out)


def checkbox(label, name, value, on=False):
    return ('<label class="cb"><input type="checkbox" name="' + h(name) + '" value="' + h(value) + '"' + (" checked" if on else "") + "> " + h(label)
            + "</label>")


# ------------------------------------------------------------------ sécurité
SECRET_STATES = {"tpm2": ("chiffré (vTPM)", "ok"), "host": ("chiffré (clé de la machine)", "warn"), "clair": ("en clair", "warn"),
                 "illisible": ("illisible", "crit"), "absent": ("absent", "neutral")}
SECRET_LEVELS = {"ok": ("protégé", "ok"), "todo": ("à améliorer", "warn"), "err": ("problème", "crit")}


def security_body(s, *, url="/admin/security", secrets=None, mfa=None, ssh=(), restrict=None, checks=(), readonly=False, submit=None, extra=""):
    """Écran Sécurité unique : secrets au repos (si le produit les chiffre), double authentification, SSH, contrôles.

    secrets : {"files" [noms], "nodes" [(nom, {"tpm2", "device", "states" {fichier: état}, "level"} ou {"error"})], "intro", "notes" [texte]} ;
    mfa : {"required" (None si non réglable), "without" [comptes], "account_url"} ; ssh : [(nom, {"key_only", "users"} ou {"error"})] ;
    restrict : SSH réservé aux réseaux d'administration (None si non géré) ; checks : [(nom, {"checks"} ou {"error"})] ;
    submit : opération (reencrypt, totp, ssh_restrict) -> vrai si proposée."""
    can = (lambda op: False) if readonly else submit or (lambda op: False)
    out = ""
    if secrets:
        rows = []
        for name, state in secrets["nodes"]:
            if state.get("error"):
                rows.append([h(name), h(state["error"]), *([""] * len(secrets["files"])), tag(*SECRET_LEVELS["err"])])
                continue
            chip = ("opérationnel", "ok") if state.get("tpm2") else ("présent mais inutilisable", "crit") if state.get("device") else ("absent", "warn")
            rows.append([h(name), tag(*chip), *(tag(*SECRET_STATES.get(state["states"].get(f), (str(state["states"].get(f)), "neutral")))
                                                for f in secrets["files"]), tag(*SECRET_LEVELS[state["level"]])])
        body = muted(secrets["intro"]) + table(["Nœud", "vTPM", *secrets["files"], "État"], rows)
        body += "".join("<p>" + h(x) + "</p>" for x in secrets.get("notes") or ())
        if can("reencrypt"):
            body += buttons(s, url, "", [("reencrypt", "Rechiffrer maintenant", "", "")]) + muted(
                "Avec le meilleur moyen disponible sur chaque nœud (après l’ajout d’un vTPM).")
        out += card("Secrets au repos et vTPM", body)
    cards = []
    if mfa:
        without, required = mfa.get("without") or [], mfa.get("required")
        body = ""
        if required is not None:
            box = tick("Obligatoire pour les comptes locaux administrateurs", "totp_admin", required)
            body += (screen_form(s, url, hidden("action", "totp"), box, "Enregistrer") if can("totp") else "<p>" + tag(
                "Obligatoire" if required else "Facultative", "ok" if required else "neutral") + "</p>")
            body += muted("Activation demandée à la connexion. Les comptes SSO s’appuient sur leur fournisseur.")
        body += ("<p>Sans double authentification : <strong>" + h(", ".join(without)) + "</strong>"
                 + (" (activation imposée à leur prochaine connexion)" if required else "") + ".</p>") if without else (
                 '<p class="ok-text">Tous les administrateurs locaux l’ont activée.</p>')
        cards.append(card("Double authentification", body + "<p>" + a(mfa["account_url"], "Mon compte") + "</p>"))
    if ssh:
        body = ""
        if restrict is not None:
            box = tick("SSH réservé aux réseaux d’administration et au nœud pair, par le pare-feu", "ssh_restreint", restrict)
            body += screen_form(s, url, hidden("action", "ssh_restrict"), box, "Appliquer") if can("ssh_restrict") else ""
        body += table(["Nœud", "Connexion", "Comptes avec une clé"], [
            [h(name), h(st["error"]), ""] if st.get("error") else
            [h(name), tag("clé uniquement", "ok") if st.get("key_only") else tag("mot de passe accepté", "warn"), h(", ".join(st.get("users") or []) or "—")]
            for name, st in ssh])
        body += "<p>" + a("/admin/ssh", "Clés, clé uniquement et bonnes pratiques : Administration › SSH") + "</p>"
        cards.append(card("Accès SSH", body + muted("La console de la VM reste toujours utilisable.")))
    if cards:
        out += '<div class="cols">' + "".join(cards) + "</div>"
    for name, state in checks:
        out += card("Contrôles de " + name, notice(state["error"], "crit") if state.get("error") else check_list(state.get("checks") or []))
    return screen(out + extra)


# ------------------------------------------------------------------ historique
def history_body(s, rows, versions, *, node="", url="/admin/history", q="", action="", filters="", nav="", version_note="", version_nav="",
                 confirmation="", compare="", notices=()):
    """Écran Historique unique : journal d'audit filtrable et versions de la configuration.

    rows : {"at", "user", "ip", "action", "target", "ok", "url"} ; versions : {"name", "at", "user", "detail", "url", "current",
    "restore" (URL, champs cachés, question)} ; filters, nav, compare : compléments du produit, déjà mis en forme."""
    out = "".join(notice(text, kind) for text, kind in notices)
    out += ('<form method="get" action="' + h(url) + '" class="admin-filter"><label>Recherche<input name="q" value="' + h(q) + '" maxlength="100" '
            'placeholder="cible, utilisateur…"></label><label>Action<input name="action" value="' + h(action) + '" maxlength="100"></label>' + filters
            + '<button class="btn">Filtrer</button></form>')
    lines = [['<span class="nowrap">' + h(when(r["at"])) + "</span>", h(r.get("user") or "—"), '<span class="nowrap">' + h(r.get("ip") or "—") + "</span>", a(r["url"], r["action"]) if r.get("url") else h(r["action"]),
              h(r.get("target") or ""), tag("OK", "ok") if r.get("ok", True) else tag("échec", "crit")] for r in rows]
    audit = card("Journal d’audit" + (" (" + node + ")" if node else ""), table(["Date", "Utilisateur", "IP", "Action", "Cible", ""], lines) + nav)
    items = []
    for v in versions:
        restore = v.get("restore")
        cell = tag("actuelle", "ok") if v.get("current") else details("Restaurer…", screen_form(
            s, restore[0], restore[1], "", "Restaurer", danger=True, ask=restore[2], confirmation=confirmation)) if restore else ""
        meta = " · ".join(x for x in (when(v["at"]) if v.get("at") else "", v.get("user") or "", v.get("detail") or "") if x)
        items.append([a(v["url"], v["name"]) + '<br><span class="muted">' + h(meta) + "</span>", cell])
    config = card("Historique de configuration", (muted(version_note) if version_note else "") + table(["Version", ""], items) + version_nav + compare)
    return screen(out + '<div class="cols wide-left">' + audit + config + "</div>")


def entry_body(row, *, back="/admin/history"):
    """Détail d'une action du journal. details peut contenir "diff" et "deploy" (étapes par nœud)."""
    data = row.get("details") if isinstance(row.get("details"), dict) else {}
    out = card("Action", definition([("Date", when(row["at"])), ("Utilisateur", str(row.get("user") or "—") + (" (" + row["ip"] + ")" if row.get("ip") else "")),
                                     ("Cible", row.get("target") or "—"), ("Résultat", "succès" if row.get("ok", True) else "échec")]))
    if data.get("diff"):
        out += card("Différences", '<pre class="code diff">' + h(data["diff"]) + "</pre>")
    if isinstance(data.get("deploy"), dict):
        deploy = data["deploy"]
        steps = ""
        for st in deploy.get("steps") or []:
            steps += ("<li><strong>" + h(st.get("node")) + "</strong> — " + h(st.get("action")) + " " + (tag("OK", "ok") if st.get("ok") else tag("échec", "crit"))
                      + (pre(st["output"]) if st.get("output") else "") + "</li>")
        out += card("Déploiement (lot " + str(deploy.get("batch") or "—") + ")", "<ol>" + steps + "</ol>"
                    + (notice(deploy["error"], "crit") if deploy.get("error") else ""))
    rest = [(k, v) for k, v in data.items() if k not in ("diff", "deploy")]
    if not isinstance(row.get("details"), dict) and row.get("details"):
        rest = [("Détail", row["details"])]
    if rest:
        out += card("Détails", '<dl class="kv">' + "".join("<dt>" + h(k) + "</dt><dd>" + h(v) + "</dd>" for k, v in rest) + "</dl>")
    return screen(out + "<p>" + a(back, "← Historique") + "</p>")


def version_body(s, intro, diffs, *, back="/admin/history", restore=None, confirmation="", notices=()):
    """Une version : diffs = [(titre, texte ou [(élément, avant, après)])]. restore : (URL, champs cachés, question, précision)."""
    out = "".join(notice(text, kind) for text, kind in notices) + muted(intro)
    for title, content in diffs:
        out += card(title, ('<pre class="code diff">' + h(content) + "</pre>") if isinstance(content, str) else
                    table(["Élément", "Avant", "Après"], [[code(x), h(old), h(new)] for x, old, new in content]) if content else muted("Aucune différence."))
    if restore:
        out += card("Restaurer", (muted(restore[3]) if len(restore) > 3 else "") + screen_form(
            s, restore[0], restore[1], "", "Restaurer cet état", danger=True, ask=restore[2], confirmation=confirmation))
    return screen(out + "<p>" + a(back, "← Historique") + "</p>")
