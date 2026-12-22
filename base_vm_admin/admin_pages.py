"""Écrans d’administration réutilisables, sans dépendance au serveur web ni aux données métier.

Les adaptateurs fournissent des états normalisés (sans secrets), le jeton CSRF,
les routes statiques et les éventuels messages spécifiques au produit. Les
opérations restent sous le contrôle de leurs handlers authentifiés.
"""
import datetime
from .common_ui import h
from . import dns_tool, notifications as channels

def stamp(n):
    return datetime.datetime.fromtimestamp(n,datetime.timezone.utc).strftime("%d/%m/%Y %H:%M UTC") if n else "—"
def tag(label,kind="neutral"):
    kind={"good":"ok","critical":"crit"}.get(kind,kind)
    return '<span class="tag '+h(kind)+'">'+h(label)+'</span>'
def input_(label,name,value="",kind="text",required=True,maxlen=512):
    return '<label>'+h(label)+'<input type="'+h(kind)+'" name="'+h(name)+'" value="'+h(value)+'" maxlength="'+str(maxlen)+'" '+('required' if required else '')+'></label>'
def select(label,name,options,selected=""):
    return '<label>'+h(label)+'<select name="'+h(name)+'">'+''.join('<option value="'+h(k)+'" '+('selected' if str(k)==str(selected) else '')+'>'+h(v)+'</option>' for k,v in options)+'</select></label>'
def card(title,content):
    return '<section class="card"><h2>'+h(title)+'</h2>'+content+'</section>'
def table(headers,rows):
    return '<div class="table-wrap"><table class="tbl"><thead><tr>'+''.join('<th>'+h(x)+'</th>' for x in headers)+'</tr></thead><tbody>'+(''.join('<tr>'+''.join('<td>'+x+'</td>' for x in row)+'</tr>' for row in rows) or '<tr><td colspan="'+str(len(headers))+'" class="empty">Aucune donnée.</td></tr>')+'</tbody></table></div>'
def a(url,label,cls=""):
    cls="btn" if cls=="button" else cls
    return '<a class="'+h(cls)+'" href="'+h(url)+'">'+h(label)+'</a>'
def action_form(session,url,content,button,cls=""):
    layout="inline" if cls=="inline" else "row"
    btn="btn small" if cls=="inline" else "btn primary"
    return '<form method="post" action="'+h(url)+'" class="'+layout+' admin-shared-form"><input type="hidden" name="csrf" value="'+h(session["csrf"])+'">'+content+'<button class="'+btn+'">'+h(button)+'</button></form>'
def hidden(name,val):
    return '<input type="hidden" name="'+h(name)+'" value="'+h(val)+'">'
def paragraphs(value): return '<p>'+h(value)+'</p>'

def confirm(label):
    return '<label class="confirmation"><input type="checkbox" name="confirm" value="yes" required> '+h(label)+'</label>'

def definition(items):
    return '<dl class="kv">'+''.join('<dt>'+h(k)+'</dt><dd>'+h(v)+'</dd>' for k,v in items)+'</dl>'

def post_button(s, url, action, label, confirmation=None, extra=""):
    return action_form(s, url, hidden("action",action)+extra+(confirm(confirmation) if confirmation else ""), label)

def text_area(label, name, maximum):
    return '<label class="pem">'+h(label)+'<textarea name="'+h(name)+'" rows="8" maxlength="'+str(maximum)+'" required autocomplete="off" spellcheck="false"></textarea></label>'

def job_status(status):
    job = status.get("job") or {}
    if not job: return paragraphs("Aucune opération de maintenance enregistrée.")
    labels={"queued":"Programmée","running":"En cours","success":"Terminée","error":"Échec"}
    label=labels.get(job.get("status"),"Inconnu")
    return tag(label, "critical" if job.get("status")=="error" else "good" if job.get("status")=="success" else "warn")+paragraphs(job.get("message",""))+a("/logs","Consulter les journaux")

def check(label,name,on=False):
    return '<label class="confirmation"><input type="checkbox" name="'+h(name)+'" value="on" '+('checked' if on else '')+'> '+h(label)+'</label>'


def reauth_field():
    return input_("Mot de passe administrateur actuel","current",kind="password",maxlen=256)

def message(status):
    if not status: return paragraphs("Aucune opération enregistrée.")
    return tag("Réussi" if status.get("ok") else "À vérifier","good" if status.get("ok") else "warn")+paragraphs(status.get("message",""))+paragraphs(stamp(status.get("at")))

def upload_form(s,kind,url,accept,size,return_url):
    return ('<form class="row admin-upload" data-url="'+h(url)+'" data-csrf="'+h(s["csrf"])+'" data-max="'+str(size)+'" data-return="'+h(return_url)+'">'
            '<label>Fichier<input type="file" accept="'+h(accept)+'" required></label><button class="btn primary">Envoyer</button>'
            '<p class="upload-status" role="status"></p></form>')

def acm_body(st,s,*,job='',url='/admin/acm'):
    cfg=st.get("config",{})
    body=card("Abonnement HTTPS à ACM",paragraphs("Créer une fiche de déploiement Web TLS dans ACM pour le certificat de cette VM. Vérification du nom DNS et de l’empreinte avant installation ; renouvellement automatique toutes les 5 minutes.")+
        action_form(s,url,hidden("action","save")+check("Activer la récupération automatique","enabled",cfg.get("enabled"))+
            input_("URL de récupération ACM","url",cfg.get("url",""),maxlen=1024)+input_("Nom DNS de la fiche (wildcard accepté)","host",cfg.get("host",""),maxlen=253)+
            input_("Jeton ACM (laisser vide pour le conserver sur la même URL)","token",kind="password",required=not st.get("token_set"),maxlen=43)+
            '<label class="pem">CA HTTPS d’ACM (PEM public, facultatif)<textarea name="acm_ca" rows="5" maxlength="65536">'+h(cfg.get("acm_ca",""))+'</textarea></label>'+
            reauth_field(),"Enregistrer"))
    body+=card("Synchronisation",message(st.get("last"))+action_form(s,url,hidden("action","sync")+confirm("Vérifier et appliquer le certificat ACM"),"Synchroniser maintenant")+job)
    return body

def backups_body(st,s,*,maximum,scope,job='',url='/admin/backups'):
    body=card("Clé de sauvegarde",paragraphs("Chiffrement X25519 / AES-256-GCM. La clé privée AKBK1 n’est affichée qu’une fois et doit être conservée hors de cette VM. Sans elle, aucune restauration n’est possible.")+
        paragraphs("Clé publique : "+str(st.get("key_id") or "Non configurée"))+
        action_form(s,url,hidden("action","key")+reauth_field()+confirm("Je comprends que la rotation ne permet pas de lire les anciennes archives avec la nouvelle clé"),"Générer une clé" if not st.get("key_id") else "Renouveler la clé"))
    body+=card("Sauvegardes",paragraphs(scope)+
        action_form(s,url,hidden("action","create")+confirm("Créer une sauvegarde maintenant"),"Sauvegarder")+
        table(["Archive","Date","Taille","Clé","Version","Actions"],[[h(r["name"]),h(stamp(r["at"])),h(f'{r["size"]/1024**2:.2f} Mio'),h(r["key_id"]),h(r["version"]),
        a(url+"/download/"+r["name"],"Télécharger","button")+a(url+"/restore/"+r["name"],"Restaurer","button")+action_form(s,url,hidden("action","delete")+hidden("name",r["name"])+confirm("Supprimer cette archive"),"Supprimer",cls="inline")] for r in st.get("archives",[])])+job)
    body+=card("Importer une archive",paragraphs("L’archive importée sera listée après réception. Elle n’est déchiffrée et vérifiée qu’au moment de la restauration. Taille maximale : "+f"{maximum/1024**3:.1f} Gio.")+upload_form(s,"backup",url+"/upload",".akbk",maximum,url))
    return body

def restore_body(name,s,*,scope,url='/admin/backups'):
    body=card("Restaurer "+name,paragraphs(scope)+
        action_form(s,url+"/restore/"+name,input_("Clé privée AKBK1","key",kind="password",maxlen=64)+reauth_field()+confirm("Restaurer intégralement les données de l’archive"),"Restaurer"))
    return body

def screen(body):
    return '<div class="admin-screen">' + body + "</div>"


def lines(value):
    """Journal du socle : liste de lignes ou texte."""
    return "\n".join(str(x) for x in value) if isinstance(value, (list, tuple)) else str(value or "")


def mib(value):
    return f"{(value or 0) / 1048576:.2f}".replace(".", ",") + " Mio"


def screen_form(s, url, extra, fields, label, *, primary=False, danger=False, ask="", confirmation="", multipart=False,
                disabled=False):
    """Formulaire des écrans communs. extra, fields et confirmation sont déjà échappés ; csrf toujours en premier."""
    cls = "btn primary" if primary else "btn danger-btn" if danger else "btn"
    sure = ('<label class="cb"><input type="checkbox" name="confirm" value="yes" required> ' + h(ask) + "</label>"
            if ask else "")
    return ('<form method="post" action="' + h(url) + '" class="admin-form"'
            + (' enctype="multipart/form-data"' if multipart else "") + ">" + hidden("csrf", s["csrf"]) + extra + fields
            + sure + confirmation + '<button class="' + cls + '"' + (" disabled" if disabled else "") + ">" + h(label)
            + "</button></form>")


def refresh_note(url, running):
    """Actualisation : automatique si le produit sert le script d'ARP, sinon par le lien."""
    return ('<div data-autorefresh="5" hidden></div>' if running else "") + (
        '<p class="muted">' + ("Opération en cours. " if running else "") + a(url, "Actualiser") + "</p>")


def node_cards(cards):
    return '<div class="cols">' + "".join(cards) + "</div>" if len(cards) > 1 else "".join(cards)


def cortex_body(nodes, s, *, archive=None, url="/admin/cortex", upload_url="", upload="", submit=None, confirmation="",
                readonly=False, note="", missing="", job=""):
    """Écran Cortex unique. nodes : ((nom, état de cortex.status ou {"error"}), ...).

    archive : paquet contrôlé, commun aux nœuds (à défaut, « package » du premier nœud) ;
    upload  : fragment d'envoi du produit ; à défaut, formulaire multipart « archive » vers upload_url ;
    submit  : nom du nœud -> (URL, champs cachés échappés) ; missing : texte si aucune archive n'est prête.
    Un nœud peut porter « note » : fragment déjà échappé (état du pair, dernière demande).
    """
    submit = submit or (lambda node: (url, hidden("action", "install") + (hidden("node", node) if len(nodes) > 1 else "")))
    archive = archive or (nodes[0][1].get("package") if nodes else None)
    running = any(st.get("running") for _, st in nodes)
    body = note + '<section class="card"><h2>1. Archive d’installation</h2><p class="muted">Archive <code>.tar.gz</code> ' \
        "générée depuis la console Cortex (paquet Linux RPM) : un paquet <code>.rpm</code> et le fichier " \
        "<code>cortex.conf</code>, rien d’autre, 2 Gio au plus. Elle est contrôlée avant toute installation : fichiers " \
        "ordinaires uniquement, un seul paquet, empreintes internes du paquet.</p>"
    if not readonly:
        if upload:
            body += upload
        elif upload_url:
            body += screen_form(s, upload_url, "", '<label>Archive<input type="file" name="archive" '
                                'accept=".tar.gz,.tgz,application/gzip" required></label>', "Envoyer et contrôler",
                                primary=True, multipart=True, disabled=running)
    if archive:
        if archive.get("warning"):
            body += '<div class="flash warn">' + h(archive["warning"]) + "</div>"
        rows = [("Paquet", (archive.get("rpm") or "") + " — " + " ".join(
            str(archive.get(k) or "") for k in ("name", "version")) + " (" + str(archive.get("arch") or "") + ")")]
        if archive.get("summary"):
            rows.append(("Description", archive["summary"]))
        origin = " · ".join(x for x in (archive.get("filename"), mib(archive["size"]) if archive.get("size") else "",
                                        "envoyée par " + archive["by"] if archive.get("by") else "") if x)
        if origin:
            rows.append(("Archive", origin))
        when = archive.get("uploaded") or archive.get("checked")
        if when:
            rows.append(("Contrôlée le", stamp(when)))
        rows.append(("SHA-256", archive.get("sha256") or ""))
        if archive.get("conf_sha256"):
            rows.append(("cortex.conf (SHA-256)", archive["conf_sha256"]))
        body += definition(rows)
    else:
        body += paragraphs(missing or "Aucune archive envoyée.")
    body += "</section>"

    def one(name, st):
        part = '<section class="card"><h2>2. ' + h(name) + (" " + tag("installation en cours", "warn") if st.get("running") else "") + "</h2>"
        part += st.get("note", "")
        if st.get("error"):
            return part + '<div class="flash err">' + h(st["error"]) + "</div></section>"
        found = st.get("installed") or []
        part += "<p>" + (" ".join(tag(str(i["name"]) + " " + str(i["version"]), "ok")
                                  + (' <span class="muted">installé le ' + h(stamp(i["installed"])) + "</span>" if i.get("installed") else "")
                                  for i in found) or tag("agent non installé"))
        part += ' <span class="muted">· /etc/panw/cortex.conf ' + ("présent" if st.get("conf_present") else "absent") + "</span></p>"
        if st.get("services"):
            part += table(["Service", "État"], [["<code>" + h(u["unit"]) + "</code>", tag(
                u["active"] + (" (" + u["sub"] + ")" if u.get("sub") else ""),
                "ok" if u["active"] == "active" else "crit" if u["active"] == "failed" else "")] for u in st["services"]])
        if archive and not readonly:
            same = any(i["name"] == archive.get("name") and i["version"] == archive.get("version") for i in found)
            target, extra = submit(name)
            if same:
                part += '<p class="ok-text">Version ' + h(archive.get("version")) + " déjà installée.</p>"
            elif not st.get("running"):
                part += screen_form(s, target, extra, "", ("Mettre à jour" if found else "Installer") + " sur " + name, primary=True,
                                    ask="Installer " + str(archive.get("rpm") or "") + " sur " + name, confirmation=confirmation)
        if st.get("log"):
            part += "<details" + (" open" if st.get("running") else "") + "><summary>Journal d’installation</summary><pre class=\"code\">" \
                + h(lines(st["log"])) + "</pre></details>"
        if st.get("cytool"):
            part += "<details><summary>État de l’agent (cytool runtime query)</summary><pre class=\"code\">" + h(st["cytool"]) + "</pre></details>"
        return part + "</section>"

    body += node_cards([one(name, st) for name, st in nodes])
    if len(nodes) > 1:
        body += ('<p class="muted">Conseil : installer d’abord sur le nœud de secours, vérifier dans la console Cortex que l’agent '
                 "se connecte, puis sur le nœud actif. L’archive est transmise à l’autre nœud, qui vérifie son empreinte.</p>")
    return screen(body + job + refresh_note(url, running))


def notifications_body(st,s,*,product,note='',job='',url='/admin/alerts'):
    config=channels.merged(st.get("config",{})); e=config["email"]; sn=config["snmp"]; p=config["prtg"]; res=config["resources"]
    fields=hidden("action","save")
    fields+=input_("Expiration certificat : avertissement (jours)","warn_days",config["warn_days"],kind="number")+input_("Critique (jours)","critical_days",config["critical_days"],kind="number")+input_("Rappel (heures)","reminder_hours",config["reminder_hours"],kind="number")+input_("Disque avertissement (%)","disk_warn",res["disk_warn"],kind="number")+input_("Disque critique (%)","disk_critical",res["disk_critical"],kind="number")
    fields+=check("E-mail SMTP","email_enabled",e["enabled"])+input_("Serveur SMTP","smtp_host",e["host"],required=False)+input_("Port SMTP","smtp_port",e["port"],kind="number")+select("Sécurité SMTP","smtp_security",[("starttls","STARTTLS"),("ssl","TLS"),("none","Sans TLS (sans authentification)")],e["security"])+input_("Utilisateur SMTP","smtp_username",e["username"],required=False)+input_("Mot de passe SMTP","smtp_password",kind="password",required=False)+input_("Expéditeur","smtp_sender",e["sender"],required=False)+input_("Destinataires","smtp_recipients","; ".join(e["recipients"]),required=False,maxlen=4096)
    fields+=check("Microsoft Teams","teams_enabled",config["teams"]["enabled"])+input_("URL Workflow Teams (secrète)","teams_url",kind="password",required=False,maxlen=2048)
    fields+=check("Traps SNMP","snmp_enabled",sn["enabled"])+input_("Récepteurs (hôte:port)","snmp_targets"," ".join(sn["targets"]),required=False)+select("Version SNMP","snmp_version",[("2c","v2c"),("3","v3 authPriv SHA/AES")],sn["version"])+input_("Communauté SNMPv2c","snmp_community",kind="password",required=False)+input_("Utilisateur SNMPv3","snmp_user",sn["user"],required=False)+input_("Mot de passe auth","snmp_auth",kind="password",required=False)+input_("Mot de passe priv","snmp_priv",kind="password",required=False)+input_("OID de base","snmp_base_oid",sn["base_oid"])
    fields+=check("PRTG Push","prtg_enabled",p["enabled"])+input_("Sonde PRTG","prtg_host",p["host"],required=False)+select("Protocole PRTG","prtg_scheme",[("https","HTTPS"),("http","HTTP")],p["scheme"])+input_("Port PRTG","prtg_port",p["port"],kind="number")+select("Intervalle (min)","prtg_interval",[(x,x) for x in (5,10,15,30,60)],p["interval"])+input_("Jeton capteur PRTG","prtg_push_token",kind="password",required=False)
    # Shared parser expects its common defaults for resource rules not used by this product.
    for k,v in {"maintenance_hours":4,"cpu_warn":80,"cpu_critical":90,"memory_warn":85,"memory_critical":90,"resource_minutes":10}.items(): fields+=hidden(k,v)
    body=card("Supervision de la VM "+product,paragraphs("Notifications des problèmes système, expiration du certificat et sauvegardes. "+note+" Les champs secrets vides conservent les valeurs enregistrées, sauf changement de destination SMTP ou PRTG.")+
        action_form(s,url,fields+reauth_field(),"Enregistrer"))
    last=st.get("last") or {}
    body+=card("Alertes actives",table(["Gravité","Message"],[[h(r["level"]),h(r["message"])] for r in last.get("alerts",[])])+paragraphs("Dernier contrôle : "+stamp(last.get("at"))))
    body+=card("Test des canaux",table(["Canal","Dernier résultat","Action"],[[h(ch),h((last.get("results") or {}).get(ch,"—")),action_form(s,url,hidden("action","test")+hidden("channel",ch),"Tester",cls="inline")] for ch in ("email","teams","snmp","prtg")])+job)
    return body

def certificate_body(info,s,*,product,confirm_label='Appliquer le certificat HTTPS',connection_note='',url='/admin/https'):
    body=card("Certificat présenté par "+product,'<pre>'+h(info["details"])+'</pre>'+a(url+"/certificate.pem","Télécharger la chaîne publique","button"))
    body+=card("Remplacer le certificat HTTPS", paragraphs("Importer le certificat serveur suivi de ses intermédiaires, et la clé privée PEM correspondante. Le nom DNS et la chaîne doivent être valides. Une courte interruption HTTPS est nécessaire ; la paire précédente est conservée et rétablie si le contrôle échoue.")+
               action_form(s,url, text_area("Certificat / fullchain PEM","cert",65536)+text_area("Clé privée PEM non chiffrée","key",32768)+confirm(confirm_label),"Installer le certificat"))
    if connection_note: body+=card("Confiance HTTPS",paragraphs(connection_note))
    return body

def system_content(st,s,*,url='/admin/updates'):
    os=st.get("os") or {}
    body=card("Système Rocky Linux",definition([("Distribution",st["os_name"]),("Noyau",st["kernel"]),
                   ("Correctifs disponibles",os.get("count","Non recherché")),("Correctifs de sécurité",os.get("security","Non recherché")),
                   ("Redémarrage conseillé", "Oui" if os.get("reboot") else "Non détecté")]))
    if os.get("error"): body+=card("Recherche",paragraphs(os["error"]))
    if os.get("packages"):
        body+=card("Paquets disponibles",table(["Paquet","Version","Dépôt","Sévérité"],[[h(p[k]) for k in ("name","evr","repo","severity")] for p in os["packages"]]))
    if not st["active"]:
        body+=card("Maintenance Rocky Linux",post_button(s,url,"os-check","Rechercher les correctifs")+
                   post_button(s,url,"os-security","Installer la sécurité","Confirmer les mises à jour de sécurité")+
                   post_button(s,url,"os-all","Tout mettre à jour","Confirmer toutes les mises à jour"))
    return body

def updates_body(st,s,*,product,url='/admin/updates'):
    up=st.get("updates") or {}
    body=card("Version "+product,definition([("Installée",st["version"]),("Dernier résultat vérifié",up.get("tag","Non recherché"))])+
              paragraphs("Source : dépôt GitHub AKRONYM. Les paramètres et la base sont conservés.")+
              (post_button(s,url,"check","Rechercher une mise à jour") if not st["active"] else paragraphs("Une maintenance est en cours.")))
    if up.get("available") and not st["active"]:
        body+=card("Version disponible",paragraphs(up["tag"])+post_button(s,url,"upgrade","Installer","Confirmer l’installation et la courte interruption",hidden("tag",up["tag"])))
    body+=system_content(st,s,url=url)
    body+=card("Suivi",job_status(st)+a(url,"Actualiser"))
    return body

SSH_ACTIONS = ("generate", "add", "remove", "harden-on", "harden-off")
_SSH_LEVELS = {"crit": ("crit", "critique"), "warn": ("warn", "attention"), "info": ("", "info")}


def ssh_accounts(nodes, *, service_accounts=("root",), sudo_only=False):
    """Comptes nominatifs pouvant recevoir une clé, avec leur droit sudo : {nom: bool}."""
    found = {}
    for _, inv in nodes:
        for account in inv.get("accounts") or ():
            if (account.get("login") and account.get("uid", 0) >= 1000 and account["name"] not in service_accounts
                    and (account.get("sudo") or not sudo_only)):
                found[account["name"]] = found.get(account["name"], False) or bool(account.get("sudo"))
    return dict(sorted(found.items()))


def ssh_body(nodes, s, *, product, config_file, url="/admin/ssh", submit=None, download_get=False, confirmation="",
             pending=None, service_accounts=("root",), sudo_only=False, tested_required=False, peer="", peer_url="",
             note="", readonly=False, readonly_note=""):
    """Écran SSH unique d'ACM, d'ARP et d'AkroSOC : mêmes blocs, même ordre, mêmes textes.

    nodes         : ((nom du nœud, inventaire de ssh_admin.inventory ou {"error": ...}), ...) ;
    submit        : action de SSH_ACTIONS -> (URL, champs cachés échappés) ; défaut : POST url, champ « action » ;
    pending       : clé à télécharger {"user", "fingerprint", "formats"} (jamais la clé privée) ;
    confirmation  : fragment de confirmation d'identité du produit, déjà échappé ;
    peer          : nœud pair auquel la demande peut être transmise (case à cocher « peer ») ;
    note          : fragment propre au produit, déjà échappé.
    Les contrôles (session, CSRF, identité, comptes de service, garde-fou) restent dans le produit et ssh_admin.
    """
    several = len(nodes) > 1
    where = "sur les deux nœuds" if several else "sur cette VM"
    submit = submit or (lambda action: (url, hidden("action", action)))
    allowed = ssh_accounts(nodes, service_accounts=service_accounts, sudo_only=sudo_only)
    peer_box = ('<label class="cb"><input type="checkbox" name="peer" checked> Appliquer aussi sur ' + h(peer)
                + '</label>' if peer else "")

    def post(action, fields, label, *, primary=False, danger=False, ask=""):
        target, extra = submit(action)
        cls = "btn primary" if primary else "btn danger-btn" if danger else "btn"
        sure = ('<label class="cb"><input type="checkbox" name="confirm" value="yes" required> ' + h(ask) + '</label>'
                if ask else "")
        return ('<form method="post" action="' + h(target) + '" class="admin-form">' + hidden("csrf", s["csrf"]) + extra
                + fields + peer_box + sure + confirmation + '<button class="' + cls + '">' + h(label) + '</button></form>')

    def key_row(account, key):
        kind = str(key.get("type") or "?").replace("ssh-", "") + (" " + str(key["bits"]) if key.get("bits") else "")
        fingerprint = key.get("fingerprint") or ""
        text = ('<code title="' + h(fingerprint) + '">' + h(kind) + '</code> '
                + h(key.get("comment") or fingerprint[:20]))
        if key.get("managed"):
            text += " " + tag(product, "ok")
        if key.get("forced"):
            text += " " + tag("service")
        elif fingerprint and account["name"] in allowed and not readonly:
            text += ('<details class="ssh-remove"><summary>Retirer</summary>'
                     + post("remove", hidden("user", account["name"]) + hidden("fingerprint", fingerprint),
                            "Retirer cette clé", danger=True, ask="Retirer cette clé de " + account["name"] + " " + where)
                     + '</details>')
        return "<div>" + text + "</div>"

    def account_row(account):
        name = "<strong>" + h(account["name"]) + "</strong>"
        if account.get("sudo"):
            name += " " + (tag("root", "warn") if account["name"] == "root" else tag("sudo"))
        if not account.get("login"):
            name += '<br><span class="muted">sans shell</span>'
        logins = account.get("logins") or {}
        last = "—"
        if logins.get("last_ok"):
            last = (h(str(logins["last_ok"])[:16].replace("T", " ")) + ' <span class="muted">('
                    + h(logins.get("method", "")) + ", " + h(logins.get("source", "")) + ")</span>")
        if logins.get("failed"):
            last += '<br><span class="warn-text">' + h(logins["failed"]) + " échec(s)</span>"
        keys = "".join(key_row(account, key) for key in account.get("keys") or ()) or "—"
        return [name, h(account.get("password", "")), keys, last]

    def node_card(name, inv):
        head = h(name)
        if inv.get("error") and not inv.get("accounts"):
            return '<section class="card"><h2>' + head + '</h2><div class="flash err">' + h(inv["error"]) + '</div></section>'
        score = int(inv.get("score") or 0)
        head += " " + tag("score " + str(score) + "/100", "ok" if score >= 90 else "warn" if score >= 60 else "crit")
        head += " " + (tag("clé uniquement", "ok") if inv.get("hardening") else tag("mot de passe accepté", "warn"))
        findings = "".join(
            "<li>" + tag(_SSH_LEVELS[f["level"]][1], _SSH_LEVELS[f["level"]][0]) + " " + h(f["title"])
            + (' <span class="muted">— ' + h(f["fix"]) + "</span>" if f.get("fix") else "") + "</li>"
            for f in inv.get("findings") or () if f.get("level") in _SSH_LEVELS)
        sshd = "".join("<tr><td><code>" + h(k) + "</code></td><td>" + h(v) + "</td></tr>"
                       for k, v in (inv.get("sshd") or {}).items())
        return ('<section class="card"><h2>' + head + "</h2>"
                + ('<div class="flash err">' + h(inv["error"]) + "</div>" if inv.get("error") else "")
                + "<h3>Constats</h3>"
                + ('<ul class="notes">' + findings + "</ul>" if findings else '<p class="ok-text">Aucun constat.</p>')
                + "<h3>Comptes autorisés à se connecter</h3>"
                + table(["Compte", "Mot de passe", "Clés", "Dernière connexion (30 j)"],
                        [account_row(account) for account in inv.get("accounts") or ()])
                + ("<details><summary>Réglages effectifs de sshd (<code>sshd -T</code>)</summary>"
                   '<div class="table-wrap"><table class="tbl"><tbody>' + sshd + "</tbody></table></div></details>"
                   if sshd else "") + "</section>")

    body = note
    if pending and not readonly:
        links = ""
        for fmt, label in (("openssh", "Clé OpenSSH (Linux, macOS, Windows)"), ("ppk", "Clé PuTTY .ppk (PuTTY, MobaXterm)")):
            if fmt not in pending["formats"]:
                continue
            if download_get:
                links += a(url + "/download?format=" + fmt, label, "button")
            else:
                links += ('<form method="post" action="' + h(url) + '/download" class="inline">' + hidden("csrf", s["csrf"])
                          + hidden("format", fmt) + '<button class="btn">' + h(label) + "</button></form>")
        body += ('<section class="card"><h2>Clé générée pour ' + h(pending["user"]) + '</h2><div class="flash warn">'
                 "La clé privée n’est conservée nulle part : un seul téléchargement par format, pendant 10 minutes, depuis "
                 "cette session. La ranger dans un coffre et la protéger par une phrase de passe "
                 "(<code>ssh-keygen -p -f fichier</code> ou PuTTYgen).</div><p>Empreinte : <code>" + h(pending["fingerprint"])
                 + '</code></p><p class="actions-bar">' + links + '</p><p class="muted">Tester la connexion ' + where
                 + " avant d’activer « Clé uniquement » : <code>ssh -i fichier " + h(pending["user"]) + "@nœud</code>.</p></section>")
    cards = "".join(node_card(name, inv) for name, inv in nodes)
    body += '<div class="cols">' + cards + "</div>" if several else cards
    if peer and peer_url:
        body += '<p class="muted">Inventaire de l’autre nœud : ' + a(peer_url, "SSH de " + peer) + ".</p>"
    if readonly:
        body += '<section class="card"><p>' + h(readonly_note or "Écran en lecture seule sur ce nœud.") + "</p></section>"
        return '<div class="admin-screen">' + body + "</div>"

    if allowed:
        first = next((name for name, sudo in allowed.items() if sudo), "")
        account = select("Compte", "user", [(name, name) for name in allowed], first)
        keys = (post("generate", account, "Générer une clé", primary=True)
                + "<details><summary>Ou autoriser une clé publique existante</summary>"
                + post("add", account + '<label class="wide">Clé publique<textarea name="public_key" rows="3" maxlength="4096" required '
                       'placeholder="ssh-ed25519 AAAA… commentaire"></textarea></label>', "Autoriser la clé")
                + '<p class="muted">ed25519, ECDSA ou RSA de 3072 bits et plus.</p></details>')
    else:
        keys = ('<div class="flash warn">Aucun compte d’administration nominatif : en créer un '
                "(<code>useradd -m -G wheel prenom.nom</code>, puis <code>passwd prenom.nom</code>).</div>")
    tested = ('<label class="cb"><input type="checkbox" name="tested"' + (" required" if tested_required else "")
              + "> J’ai testé la connexion par clé " + where + "</label>")
    hardened = [bool(inv.get("hardening")) for _, inv in nodes if not (inv.get("error") and not inv.get("accounts"))]
    # Avec un pair, son état n'est pas connu ici : les deux actions restent proposées.
    controls = "" if hardened and all(hardened) and not peer else post("harden-on", tested, "Activer « Clé uniquement »", primary=True,
                                                                       ask="Interdire root et les mots de passe en SSH")
    if any(hardened) or peer:
        controls += post("harden-off", "", "Réautoriser les mots de passe", ask="Réautoriser les mots de passe en SSH")
    body += ('<div class="cols"><section class="card"><h2>1. Clé de connexion d’un administrateur</h2><p class="muted">'
             "Paire ed25519 : la clé publique est autorisée pour le compte, la clé privée est remise une seule fois "
             "(OpenSSH et PuTTY .ppk) puis oubliée. Jamais de clé pour root ni pour un compte de service.</p>" + keys
             + '</section><section class="card"><h2>2. Connexion par clé uniquement</h2><p class="muted">Fichier <code>'
             + h(config_file) + "</code> : root, mots de passe et clavier interactif interdits, 3 essais, 30 secondes, X11, "
             "tunnels et redirections désactivés. <code>sshd -t</code> avant rechargement ; les sessions ouvertes restent.</p>"
             '<p class="muted">Garde-fou : un compte sudo doit avoir une clé et s’être connecté avec elle dans les 30 derniers '
             "jours, ou la case de test doit être cochée. La console de la VM reste toujours utilisable.</p>" + controls + "</section></div>")
    return '<div class="admin-screen">' + body + "</div>"

CHECK_STATES = {"ok": ("ok", "OK"), "ko": ("crit", "KO"), "warn": ("warn", "à vérifier"), "skip": ("", "ignoré"),
                "unknown": ("", "non vérifiable"), "info": ("", "information")}


def check_state(row):
    if "state" in row:
        return row["state"] if row["state"] in CHECK_STATES else "unknown"
    return "ok" if row.get("ok") else "ko"


def check_list(rows):
    """Contrôles : {"label", "state" ou "ok", "detail", "fix"}. Le détail d'un point conforme est replié."""
    body = ""
    for row in rows:
        state = check_state(row)
        detail = lines(row.get("detail"))
        if detail and state in ("ok", "info", "skip"):
            detail = "<details><summary>Détail</summary><pre class=\"code\">" + h(detail) + "</pre></details>" if detail not in ("active", "running", "Enforcing") else ""
        elif detail:
            detail = "<pre class=\"code\">" + h(detail) + "</pre>"
        body += ("<li>" + tag(CHECK_STATES[state][1], CHECK_STATES[state][0]) + " <strong>" + h(row["label"]) + "</strong>" + detail
                 + ("<p>À faire : " + h(row["fix"]) + "</p>" if row.get("fix") else "") + "</li>")
    return '<ul class="checks-list">' + body + "</ul>"


def inspect_body(title, rows):
    return screen(card(title, paragraphs("Contrôles locaux en lecture seule. Aucun réglage système n’est modifié.") + check_list(rows)))


def security_body(nodes, *, extra="", note=""):
    """Écran Sécurité : contrôles en lecture seule de chaque nœud, puis blocs du produit (« extra », déjà échappé)."""
    cards = [card(name, '<div class="flash err">' + h(data["error"]) + "</div>" if data.get("error") else check_list(data.get("checks") or ()))
             for name, data in nodes]
    return screen('<p class="muted">Contrôles en lecture seule. Aucun réglage n’est modifié.</p>' + note + node_cards(cards) + extra)


def verify_body(nodes, *, url="/admin/verify", support_url="/admin/support", recipe=None, recipe_url="", note=""):
    """Contrôle de l'installation unique. nodes : ((nom, {"checks": [...], "error", "vip"}), ...).

    recipe : résultat de la recette fonctionnelle du produit ({"groups", "ok", "warn", "ko", "total"}), s'il en a une.
    """
    body = ('<p class="muted">Contrôles en lecture seule : SELinux, pare-feu, services, espace disque, horloge. Diagnostic complet '
            "(journaux, réseau, certificats) : " + a(support_url, "Support et diagnostic") + ". " + a(url, "Relancer") + "</p>" + note)
    if recipe_url:
        result = ""
        if recipe:
            result = (tag(str(recipe["ko"]) + " échec(s)", "crit") if recipe["ko"] else
                      tag(str(recipe["warn"]) + " avertissement(s)", "warn") if recipe["warn"] else
                      tag(str(recipe["ok"]) + "/" + str(recipe["total"]) + " OK", "ok"))
        body += ('<section class="card"><h2>Recette fonctionnelle ' + result + '</h2><p class="muted">À lancer après chaque mise à jour : '
                 "contrôle les services publiés depuis chaque nœud, sans rien modifier.</p><p>" + a(recipe_url, "Lancer la recette", "button") + "</p>"
                 + "".join("<h3>" + h(g["title"]) + "</h3>" + check_list(g["items"]) for g in (recipe or {}).get("groups", ())) + "</section>")

    def one(name, data):
        states = [check_state(c) for c in data.get("checks") or ()]
        if data.get("error"):
            badge = tag("injoignable", "crit")
        elif "ko" in states:
            badge = tag(str(states.count("ko")) + " point(s) en échec", "crit")
        elif "warn" in states or "unknown" in states:
            badge = tag(str(states.count("warn") + states.count("unknown")) + " point(s) à vérifier", "warn")
        else:
            badge = tag("tout est en ordre", "ok")
        if data.get("vip") is not None:
            badge += " " + (tag("porte la VIP", "ok") if data["vip"] else tag("secours"))
        return ('<section class="card"><h2>' + h(name) + " " + badge + "</h2>"
                + ('<div class="flash err">' + h(data["error"]) + "</div>" if data.get("error") else check_list(data.get("checks") or ()))
                + "</section>")

    return screen(body + node_cards([one(name, data) for name, data in nodes]))

SUPPORT_ACTIONS = ("bundle", "debug", "capture-start", "capture-stop", "delete")
CAPTURE_RESULTS = {"size-limit": "Taille maximale atteinte.", "stopped": "Capture arrêtée (manuellement ou durée maximale).",
                   "finished": "Capture terminée.", "interrupted": "Flux interrompu."}


def support_body(nodes, s, *, url="/admin/support", submit=None, download=None, confirmation="", note="", extra="",
                 content="Journaux bornés, état des services, réseau, certificats, permissions et sauvegardes"):
    """Écran Support unique. nodes : ((nom, état du moteur support ou {"error"}), ...).

    submit   : (action, nœud) -> (URL, champs cachés échappés) ; download : (type, nœud) -> URL GET, ou None pour un POST
    confirmé vers l'action « download » ; note, extra : fragments du produit déjà échappés (lien du pair, diagnostic).
    """
    several = len(nodes) > 1
    submit = submit or (lambda action, node: (url, hidden("operation", action) + (hidden("node", node) if several else "")))
    running = any((st.get(kind) or {}).get("running") for _, st in nodes for kind in ("bundle", "capture"))
    body = ('<div class="flash warn">Les archives et captures peuvent contenir des données sensibles : les contrôler avant tout partage. '
            "Fichiers conservés 1 heure sur le nœud, effacés au redémarrage ; une nouvelle génération remplace la précédente. "
            "Aucun envoi automatique.</div>" + note + extra)

    def one(name, st):
        def post(action, fields, label, **options):
            target, more = submit(action, name)
            return screen_form(s, target, more, fields, label, confirmation=confirmation, **options)

        def result(kind, label):
            row = st.get(kind) or {}
            if row.get("running"):
                return ""
            part = ('<p class="crit-text">Dernier lancement en échec : ' + h(row.get("detail")) + "</p>" if row.get("result") == "error" else "")
            if row.get("available"):
                part += ("<p>" + h(CAPTURE_RESULTS.get(row.get("detail"), "") if kind == "capture" else "") + " Fichier disponible : "
                         + h(mib(row.get("size"))) + (", expire le " + h(stamp(row["expires"])) if row.get("expires") else "") + ".</p>")
                link = download(kind, name) if download else None
                part += ('<p class="actions-bar">' + a(link, "Télécharger", "button") + "</p>" if link else
                         post("download", hidden("kind", kind), "Télécharger"))
                part += ("<details><summary>Supprimer</summary>" + post("delete", hidden("kind", kind), "Supprimer", danger=True,
                                                                        ask="Supprimer " + label + " de " + name) + "</details>")
            return part

        head = '<section class="card"><h2>' + h(name) + (" " + tag("debug actif", "warn") if st.get("debug") else "") + "</h2>"
        if st.get("error"):
            return head + '<div class="flash err">' + h(st["error"]) + "</div></section>"
        part = head + '<h3>Archive de diagnostic</h3><p class="muted">' + h(content) + ". Masquage prudent, non exhaustif. Ni clé, ni secret, ni base.</p>"
        if (st.get("bundle") or {}).get("running"):
            part += '<p class="warn-text">Génération en cours…</p>'
        else:
            part += post("bundle", select("Période du journal", "hours", [(1, "1 heure"), (24, "24 heures"), (168, "7 jours")], 24),
                         "Générer l’archive et le rapport", primary=True)
        part += result("bundle", "l’archive")
        until = st.get("debug_until")
        part += ('<h3>Mode debug temporaire</h3><p class="muted">Trace les requêtes de l’interface et les opérations système (route, code, durée), '
                 "sans corps, paramètres ni identifiants. Arrêt automatique après 30 minutes.</p>"
                 + ('<p class="warn-text">Actif' + (" jusqu’au " + h(stamp(until)) if until else "") + ".</p>" if st.get("debug") else "<p>Inactif.</p>")
                 + post("debug", '<label class="cb"><input type="checkbox" name="enabled"' + (" checked" if st.get("debug") else "")
                        + "> Activer le mode debug (30 minutes)</label>", "Appliquer"))
        part += ('<h3>Capture réseau PCAP</h3><p class="muted">Une capture par nœud, 15 minutes et 100 Mio au plus. Même tronqués, les paquets '
                 "peuvent contenir du trafic sensible.</p>")
        if (st.get("capture") or {}).get("running"):
            part += '<p class="warn-text">Capture en cours…</p>' + post("capture-stop", "", "Arrêter la capture", danger=True)
        elif not st.get("tcpdump"):
            part += '<p class="warn-text">tcpdump absent sur ce nœud (<code>dnf install tcpdump</code>).</p>'
        else:
            part += post("capture-start", select("Interface", "interface", [(i, i) for i in st.get("interfaces") or ()])
                         + '<label>Filtre BPF (facultatif)<input name="filter" maxlength="240" placeholder="host 192.0.2.10 and port 443"></label>'
                         + select("Durée maximale", "duration", [(60, "1 minute"), (300, "5 minutes"), (900, "15 minutes")], 300)
                         + '<label class="cb"><input type="checkbox" name="full"> Paquets complets (au lieu de 96 octets par paquet)</label>',
                         "Démarrer la capture", primary=True, ask="Démarrer une capture réseau sur " + name)
        return part + result("capture", "la capture") + "</section>"

    return screen(body + node_cards([one(name, st) for name, st in nodes]) + refresh_note(url, running))

def password_body(s,*,url='/admin/users'):
    body=card("Compte local admin",paragraphs("Compte administrateur unique. Le changement de mot de passe ferme toutes les sessions.")+
        action_form(s,url,input_("Mot de passe actuel","current",kind="password",maxlen=256)+
            input_("Nouveau mot de passe (14 caractères minimum)","password",kind="password",maxlen=256)+
            input_("Confirmer le nouveau mot de passe","confirmation",kind="password",maxlen=256),"Modifier le mot de passe"))
    return body


def dns_body(s, form=None, result=None, *, nodes=(), types=None, url="/admin/dns", servers=()):
    """DNS commun : sélection du nœud seulement si l'adaptateur la supporte.

    L'adaptateur conserve la résolution effective, la sélection d'un pair
    autorisé et les traitements CSRF/session. Les valeurs sont échappées.
    """
    form=form or {}
    types=sorted(dns_tool.LOOKUP_TYPES) if types is None else types
    fields=input_("Nom ou IP (PTR)","name",form.get("name",""),maxlen=253)
    fields+=select("Type","type",[(t,t) for t in types],form.get("type","A"))
    if nodes:
        fields+=select("Depuis","node",[(n,n) for n in nodes],form.get("node",nodes[0]))
    fields+=('<label>Serveur DNS (vide = résolveur du nœud)<input name="server" value="'+h(form.get("server",""))+'" maxlength="253" list="dns-servers"></label>'
             '<datalist id="dns-servers">'+''.join('<option value="'+h(x)+'"></option>' for x in (*servers,"doh-google","doh-cloudflare"))+'</datalist>')
    fields+='<label>Port<input name="port" type="number" min="1" max="65535" value="'+h(form.get("port") or 53)+'"></label>'
    fields+=select("Transport","transport",[("udp","UDP (TCP si tronqué)"),("tcp","TCP")],form.get("transport","udp"))
    fields+='<label class="cb"><input type="checkbox" name="recursive" value="1" '+('checked' if form.get("recursive","1")=="1" else '')+'> Demander la récursion</label>'
    body=card("Interroger un serveur DNS",paragraphs("Résolution depuis le nœud choisi. Serveur vide : résolveur du nœud ; doh-google ou doh-cloudflare : DNS sur HTTPS. Pour PTR, une adresse IP est acceptée.")+
              screen_form(s,url,"",fields,"Résoudre",primary=True))
    if result:
        if result.get("error"):
            return screen(card("Erreur",'<div class="flash err">'+h(result["error"])+'</div>')+body)
        summary=[("Nom",result.get("name")),("Type",result.get("type")),("Serveur",result.get("server")),
                 ("Transport",result.get("transport")),("Code",result.get("rcode")),("Durée (ms)",result.get("elapsed"))]
        if result.get("node"): summary.insert(0,("Nœud",result["node"]))
        if result.get("aa"): summary.append(("Réponse faisant autorité","Oui"))
        if result.get("ra"): summary.append(("Récursion disponible","Oui"))
        rows=definition(summary)
        for label,key in (("Réponse","answer"),("Autorité","authority"),("Additionnel","additional")):
            if key=="answer" or result.get(key):
                rows+="<h3>"+h(label)+"</h3>"+table(["Nom","Type","TTL","Valeur"],
                    [[h(r.get(k)) for k in ("name","type","ttl","value")] for r in result.get(key,[]) or []])
        body+=card("Résultat",rows)
    return screen(body)


def sso_body(s, config, *, redirect_uri, has_secret, readers=False, cluster=False,
             note="", confirmation="", url="/admin/sso", default_label="SSO"):
    """Champs OIDC de oidc.parse_form, communs aux produits avec/sans lecteurs.

    confirmation est un fragment de réauthentification construit exclusivement
    par l'adaptateur (mot de passe/MFA/SSO). Le secret existant n'est jamais rendu.
    """
    cfg=config or {}
    fields=check("Activer la connexion SSO","enabled",cfg.get("enabled"))
    fields+=input_("URL de l’émetteur (issuer)","issuer",cfg.get("issuer") or "",maxlen=512)
    fields+=input_("Libellé du bouton","label",cfg.get("label") or default_label,maxlen=40)
    fields+=input_("Identifiant client","client_id",cfg.get("client_id") or "",maxlen=255)
    secret_note="Secret client — enregistré, laisser vide pour le conserver" if has_secret else "Secret client (obligatoire)"
    fields+='<label>'+h(secret_note)+'<input name="client_secret" type="password" maxlength="512" autocomplete="off"></label>'
    fields+=input_("Portées","scopes"," ".join(cfg.get("scopes") or ["openid","email","profile"]),maxlen=200)
    fields+=input_("Claim utilisateur","username_claim",cfg.get("username_claim") or "preferred_username",maxlen=64)
    fields+=input_("Claim groupes","groups_claim",cfg.get("groups_claim") or "groups",maxlen=64)
    roles=[("allowed_users","Administrateurs — utilisateurs" if readers else "Utilisateurs autorisés"),
           ("allowed_groups","Administrateurs — groupes" if readers else "Groupes autorisés")]
    if readers: roles += [("reader_users","Lecteurs — utilisateurs"),("reader_groups","Lecteurs — groupes")]
    for field,label in roles:
        fields+='<label>'+h(label)+'<textarea name="'+h(field)+'" rows="3" maxlength="4000">'+h("\n".join(cfg.get(field) or []))+'</textarea></label>'
    fields+='<details><summary>Autorité de certification privée du fournisseur (PEM)</summary><textarea name="ca_pem" rows="6" maxlength="65536" spellcheck="false">'+h(cfg.get("ca_pem") or "")+'</textarea></details>'
    text="Client OIDC confidentiel, flux « code » + PKCE. MFA géré par le fournisseur. Les comptes locaux restent utilisables en secours."
    intro=paragraphs(text)+paragraphs("URI de redirection à déclarer : "+redirect_uri+
        (" (et la même avec le nom de chaque nœud si on s’y connecte directement)." if cluster else "."))
    if note: intro+=paragraphs(note)
    return card("Fournisseur d’identité",intro+action_form(s,url,fields+confirmation,"Enregistrer et tester la découverte"))


def sso_log_body(rows,*,node="",url="/admin/sso/logs",format_date=stamp,site_access=False,note=""):
    """Journal commun ; l'adaptateur fournit les événements déjà filtrés et les diagnostics."""
    cells=[]
    for row in rows:
        details=row.get("details") if isinstance(row.get("details"),dict) else {}
        reason=h(details.get("reason") or details.get("role") or "—")
        if row.get("hint"):
            reason+='<p class="muted small">'+h(row["hint"])+'</p>'
        cells.append([h(format_date(row.get("ts"))),h(row.get("ip")),
            h("Site "+str(row.get("target") or "")) if site_access and row.get("action")=="vhost-sso.login" else "Administration",
            h(row.get("user")),h(details.get("stage","Connexion")),
            '<span class="state '+("ok" if row.get("ok") else "err")+'">'+("OK" if row.get("ok") else "Échec")+'</span>',reason])
    intro=paragraphs("Derniers événements SSO"+(" du nœud "+node if node else "")+".")+a(url,"Actualiser")
    if note: intro+=paragraphs(note)
    return card("Journal SSO",intro+table(["Date et heure","Adresse IP","Accès","Compte","Étape","Résultat","Rôle ou motif"],cells))


def access_body(s,policy,*,client,confirmation="",note="",url="/admin/access-https"):
    """Interface de la politique HTTPS simple (port d'administration/API)."""
    restricted=policy.get("mode")=="restricted"
    fields=hidden("stamp",policy["stamp"])
    for value,label in (("open","Tous les réseaux routés"),("restricted","Sous-réseaux autorisés")):
        fields+='<label class="selection"><input type="radio" name="mode" value="'+h(value)+'" '+('checked' if restricted==(value=="restricted") else '')+'>'+h(label)+'</label>'
    fields+='<label>Sous-réseaux IPv4 ou IPv6 (un par ligne)<textarea name="networks" rows="5" maxlength="1024" placeholder="192.168.10.0/24">'+h("\n".join(policy.get("networks") or []))+'</textarea></label>'
    return card("Réseaux autorisés sur le port HTTPS",paragraphs("Adresse de votre poste : "+str(client or "non disponible"))+
        paragraphs("La liste s’applique uniquement en mode Sous-réseaux autorisés. Ajouter les réseaux des clients qui utilisent ce port.")+
        (paragraphs(note) if note else "")+action_form(s,url,fields+confirmation,"Appliquer la politique HTTPS"))


def proxy_access_body(s,status,*,client,port,cluster=False,url="/admin/access",acm_url="/admin/acm"):
    """Extension reverse-proxy : réseau admin, applications et chemins internes.
    Les trois listes sont distinctes et leur déploiement reste transactionnel
    sous le contrôle du produit. Aucun paramètre réseau n'est appliqué ici.
    """
    error=status.get("error")
    policy=status.get("access") or {}
    fields=""
    reserved={int(port),int(policy.get("edl_port") or 0)}
    ports=", ".join(str(p) for p in status.get("ports",[]) if p not in reserved) or "80, 443"
    for field,label,rows in (
        ("admin_networks",f"Réseaux d’administration (interface :{port} – votre adresse : {client})",5),
        ("client_networks",f"Réseaux clients (ports {ports}) – 0.0.0.0/0 = tout le monde ; le port d’administration n’en fait pas partie",5),
        ("internal_networks","Réseaux internes des chemins réservés – vide = réseaux d’administration",4)):
        fields+='<label>'+h(label)+'<textarea name="'+field+'" rows="'+str(rows)+'">'+h("\n".join(policy.get(field) or []))+'</textarea></label>'
    if policy.get("acm_sources"):
        fields+=paragraphs("Adresses ACM autorisées automatiquement pour la vérification TLS (pare-feu seulement) : "+", ".join(policy["acm_sources"]))+a(acm_url,"Certificats depuis ACM")
    # Same force=on contract as the historical handler.
    fields+=check("Je confirme même si mon adresse n’est pas dans les réseaux d’administration","force")
    fields+=paragraphs("Nginx filtre les requêtes et firewalld filtre les connexions. Les réseaux internes doivent aussi figurer dans les réseaux clients. Garder un accès console de secours.")
    form=action_form(s,url,fields,"Appliquer sur les deux nœuds" if cluster else "Appliquer")
    form=form.replace('class="row admin-shared-form"','class="row admin-shared-form" data-confirm="Appliquer cette politique (Nginx + firewalld) ?"',1)
    return ('<div class="flash err">'+h(error)+'</div>' if error else '')+card("Politique d’accès HTTPS",form)


def network_body(s,state,*,confirmation="",url="/admin/reseau"):
    fields=state["fields"]
    pending=state.get("pending")
    body=card("Interface réseau",definition([("Interface",state["device"]),("IPv4",fields.get("ipv4.addresses")),("Passerelle",fields.get("ipv4.gateway")),("IPv6",fields.get("ipv6.addresses"))]))
    if pending:
        return body+card("Confirmation de la modification",
            paragraphs("Reconnecte-toi sur la nouvelle adresse et confirme avant "+stamp(pending["expires"])+". Sans confirmation, les réglages précédents sont rétablis.")+
            action_form(s,url,hidden("action","confirm")+hidden("id",pending["id"]),"Confirmer")+
            action_form(s,url,hidden("action","rollback")+hidden("id",pending["id"]),"Annuler et rétablir"))
    def split(field):
        addr=(fields.get(field) or "").split(",")[0].strip()
        ip,sep,pfx=addr.partition("/")
        return ip,pfx
    def dns(field,n):
        values=(fields.get(field) or "").replace(","," ").split()
        return values[n] if len(values)>n else ""
    ip,pfx=split("ipv4.addresses");ip6,pfx6=split("ipv6.addresses")
    inputs=hidden("action","apply")+hidden("stamp",state["stamp"])
    for label,key,value,required in (
        ("Adresse IPv4","node1_ip",ip,True),("Préfixe IPv4","prefix",pfx or "24",True),
        ("Passerelle IPv4","gateway",fields.get("ipv4.gateway",""),True),
        ("DNS 1","dns1",dns("ipv4.dns",0),True),("DNS 2","dns2",dns("ipv4.dns",1),False),
        ("NTP 1","ntp1",(state.get("ntp") or [""])[0],False),("NTP 2","ntp2",(state.get("ntp") or ["",""])[1] if len(state.get("ntp") or [])>1 else "",False)):
        inputs+=input_(label,key,value,required=required)
    inputs+=select("IPv6","ipv6",(("disabled","Désactivé"),("static","Statique")),"static" if fields.get("ipv6.method")=="manual" else "disabled")
    for label,key,value in (("Adresse IPv6","node1_ip6",ip6),("Préfixe IPv6","prefix6",pfx6 or "64"),("Passerelle IPv6","gateway6",fields.get("ipv6.gateway","")),("DNS IPv6 1","dns6_1",dns("ipv6.dns",0)),("DNS IPv6 2","dns6_2",dns("ipv6.dns",1))):
        inputs+=input_(label,key,value,required=False)
    return body+card("Modifier la configuration réseau",paragraphs("Configuration statique. La console HTTPS reste au port habituel. Le retour arrière est automatique après cinq minutes sans confirmation.")+
        action_form(s,url,inputs+confirmation+confirm("Appliquer les nouveaux paramètres"),"Appliquer"))


def local_accounts_body(s,accounts,*,current,confirmation="",url="/admin/users"):
    rows=[]
    for account in accounts:
        name=account["name"]
        ops=""
        if name!="admin" and name!=current:
            ops=action_form(s,url,hidden("action","delete")+hidden("username",name)+confirmation+confirm("Supprimer ce compte"),"Supprimer","inline")
        rows.append([h(name),h("Compte de secours" if name=="admin" else "Administrateur"),h("Actif" if account.get("mfa") else "Non configuré"),ops])
    create=hidden("action","create")+input_("Identifiant","username",maxlen=64)+input_("Mot de passe","password",kind="password",maxlen=256)+input_("Confirmation","confirmation",kind="password",maxlen=256)+confirmation
    return card("Comptes locaux",table(["Identifiant","Rôle","MFA","Action"],rows))+card("Ajouter un administrateur",action_form(s,url,create,"Créer"))


def mfa_body(s,enabled,*,secret="",confirmation="",url="/admin/mfa"):
    if enabled:
        return card("Double authentification locale",paragraphs("MFA actif. Chaque code ne peut être utilisé qu’une seule fois.")+action_form(s,url,hidden("action","disable")+confirmation+confirm("Désactiver le MFA"),"Désactiver"))
    if secret:
        return card("Associer une application TOTP",paragraphs("Dans l’application d’authentification, créer un compte TOTP (6 chiffres, 30 secondes) avec cette clé :")+
          '<p class="token">'+h(secret)+'</p>'+action_form(s,url,hidden("action","enable")+confirmation+input_("Premier code","new_code",maxlen=6),"Activer"))
    return card("Double authentification locale",paragraphs("Ajouter un second facteur TOTP au compte local.")+action_form(s,url,hidden("action","prepare")+confirmation,"Configurer"))
