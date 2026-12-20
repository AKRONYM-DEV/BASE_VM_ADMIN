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

def cortex_body(st,s,*,maximum,note='',job='',url='/admin/cortex'):
    body=card("Agent Cortex XDR de la VM",paragraphs(note or "Installation de l’agent Cortex XDR sur cette VM.")+
        table(["Paquet","Version","Installation"],[[h(r["name"]),h(r["version"]),h(stamp(r["installed"]))] for r in st.get("installed",[])])+
        table(["Service","État"],[[h(r["unit"]),h(r["active"])] for r in st.get("services",[])])+
        paragraphs("Configuration Cortex présente : "+("oui" if st.get("conf_present") else "non")))
    if not st.get("running"):
        body+=card("Importer le kit officiel Linux",paragraphs("Archive .tar.gz contenant le RPM et cortex.conf générée dans Cortex. Contrôles de l’archive, empreinte et compatibilité avant installation.")+upload_form(s,"cortex",url+"/upload",".tar.gz,.tgz",maximum,url))
        if st.get("package"):
            p=st["package"]
            body+=card("Paquet préparé",definition([("Paquet",p["name"]),("Version",p["version"]),("Architecture",p["arch"]),("SHA-256",p["sha256"])])+
                action_form(s,url,hidden("action","install")+reauth_field()+confirm("Installer le kit Cortex XDR que je viens de vérifier"),"Installer"))
    else: body+=card("Installation",paragraphs("Installation en cours."))
    body+=card("Journal",'<pre class="code">'+h("\n".join(st.get("log") or []))+'</pre>'+job)
    return body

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

def ssh_forms(st,s,*,url='/admin/ssh'):
    accounts=[a for a in st.get("accounts",[]) if a.get("login") and a.get("sudo") and a.get("uid",0)>=1000]
    options=[(a["name"],a["name"]) for a in accounts]
    body=card("Clés autorisées",table(["Compte","Type","Empreinte","Commentaire","Action"],
        [[h(account["name"]),h(k.get("type")),h(k.get("fingerprint")),h(k.get("comment")),
          action_form(s,url,hidden("operation","remove")+hidden("user",account["name"])+hidden("fingerprint",k.get("fingerprint",""))+
              reauth_field()+confirm("Retirer cette clé"),"Retirer",cls="inline")]
         for account in accounts for k in account.get("keys",[]) if k.get("fingerprint")]))
    if options:
        body+=card("Ajouter une clé SSH",action_form(s,url,hidden("operation","add")+select("Compte d’administration","user",options)+
            input_("Clé publique SSH","public_key",maxlen=8192)+reauth_field()+confirm("Autoriser cette clé"),"Ajouter"))
        body+=card("Générer une clé nominative",paragraphs("Clé ED25519 autorisée sur la VM ; la clé privée est téléchargée une seule fois dans le format choisi.")+
            action_form(s,url,hidden("operation","generate")+select("Compte d’administration","user",options)+
            select("Format","format",[("openssh","OpenSSH"),("ppk","PuTTY PPK")])+reauth_field()+confirm("Générer et autoriser la clé"),"Générer et télécharger"))
    body+=card("Durcissement SSH",paragraphs("Interdit root, les mots de passe et les tunnels : tester une connexion par clé nominative avant activation. Le moteur commun vérifie aussi le journal de connexion et sshd -t.")+
        action_form(s,url,hidden("operation","harden-off" if st.get("hardening") else "harden-on")+
            ("" if st.get("hardening") else check("J’ai testé la connexion avec ma clé","tested"))+reauth_field()+confirm("Appliquer la politique SSH"),"Désactiver" if st.get("hardening") else "Activer clé uniquement"))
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

def updates_body(st,s,*,product,url='/admin/updates',policy_url='/admin/security'):
    up=st.get("updates") or {}
    body=card("Version "+product,definition([("Installée",st["version"]),("Dernier résultat vérifié",up.get("tag","Non recherché"))])+
              paragraphs("Mode pilote : tags non signés autorisés depuis le dépôt privé AKRONYM." if (st.get("signature_policy") or {}).get("mode")=="pilot" else "Production : signature SSH obligatoire.")+
              a(policy_url,"Politique de signature des versions")+paragraphs("Les paramètres et la base sont conservés.")+
              (post_button(s,url,"check","Rechercher une mise à jour") if not st["active"] else paragraphs("Une maintenance est en cours.")))
    if up.get("available") and not st["active"]:
        body+=card("Version disponible",paragraphs(up["tag"] + (" · Non signée, mode pilote" if up.get("signature")=="pilote" else " · Signature vérifiée"))+post_button(s,url,"upgrade","Installer","Confirmer l’installation et la courte interruption",hidden("tag",up["tag"])))
    body+=system_content(st,s,url=url)
    body+=card("Suivi",job_status(st)+a(url,"Actualiser"))
    return body

def ssh_body(st,s,*,url='/admin/ssh'):
    body=card("Inventaire SSH", paragraphs("Score : "+str(st.get("score","—"))+" / 100")+
              table(["Compte","UID","Shell","Mot de passe","Sudo"],[[h(row.get(k)) for k in ("name","uid","shell","password","sudo")] for row in st.get("accounts",[])]))
    if st.get("error"): body+=paragraphs(st["error"])
    body+=card("Constats",table(["Niveau","Constat","Recommandation"],[[h(row.get(k)) for k in ("level","title","fix")] for row in st.get("findings",[])]))
    return body+ssh_forms(st,s,url=url)

def inspect_body(title,rows):
    labels={"ok":("Conforme","good"),"warn":("À vérifier","warn"),"unknown":("Non vérifiable","neutral"),"info":("Information","neutral")}
    body=card(title, paragraphs("Contrôles locaux en lecture seule. Aucun réglage système n’est modifié.")+
        table(["Contrôle","État","Résultat"],[[h(r["label"]),tag(*labels.get(r["state"],labels["unknown"])),
            '<pre>'+h(r["detail"])+'</pre>'] for r in rows]))
    return body

def support_body(st,s,*,url='/admin/support'):
    body=card("Archive de diagnostic",paragraphs("Archive locale, sans export de la base ni des clés. Vérifier son contenu avant de la transmettre. Conservation temporaire : une heure.")+
        action_form(s,url,hidden("operation","bundle")+select("Période","hours",[(1,"1 heure"),(24,"24 heures"),(168,"7 jours")],24),"Générer l’archive"))
    body+=card("Mode debug temporaire",paragraphs("Journalisation des routes et durées HTTP, sans corps, paramètres d’URL ni en-têtes. Arrêt automatique après 30 minutes.")+
        action_form(s,url,hidden("operation","debug")+hidden("enabled","no" if st.get("debug") else "yes"),"Désactiver" if st.get("debug") else "Activer"))
    capture=st.get("capture") or {}
    if st.get("tcpdump") and not capture.get("running"):
        body+=card("Capture PCAP",paragraphs("Les paquets peuvent contenir des données sensibles. Limiter la capture au flux nécessaire ; en-têtes tronqués par défaut.")+
            action_form(s,url,hidden("operation","capture-start")+select("Interface","interface",[(v,v) for v in st.get("interfaces",[])])+
              select("Durée","duration",[(60,"1 min"),(300,"5 min"),(900,"15 min")],60)+input_("Filtre BPF (facultatif)","filter",required=False,maxlen=240)+confirm("Autoriser la capture locale"),"Démarrer"))
    elif capture.get("running"):
        body+=card("Capture PCAP",action_form(s,url,hidden("operation","capture-stop"),"Arrêter"))
    else:
        body+=card("Capture PCAP",paragraphs("tcpdump n’est pas installé sur cette VM."))
    for kind,label in (("bundle","Archive"),("capture","Capture")):
        row=st.get(kind) or {}
        body+=card(label,paragraphs("En cours" if row.get("running") else row.get("detail") or row.get("result") or "Aucune opération")+
            (a(url+"/"+kind,label+" : télécharger","button")+action_form(s,url,hidden("operation","delete")+hidden("kind",kind)+confirm("Supprimer le fichier"),"Supprimer") if row.get("available") and not row.get("running") else ""))
    return body

def password_body(s,*,url='/admin/users'):
    body=card("Compte local admin",paragraphs("Compte administrateur unique. Le changement de mot de passe ferme toutes les sessions.")+
        action_form(s,url,input_("Mot de passe actuel","current",kind="password",maxlen=256)+
            input_("Nouveau mot de passe (14 caractères minimum)","password",kind="password",maxlen=256)+
            input_("Confirmer le nouveau mot de passe","confirmation",kind="password",maxlen=256),"Modifier le mot de passe"))
    return body


def dns_body(s, form=None, result=None, *, nodes=(), types=None, url="/admin/dns"):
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
    fields+=input_("Serveur DNS (vide = résolveur du nœud)","server",form.get("server",""),required=False,maxlen=253)
    fields+='<label>Port<input name="port" type="number" min="1" max="65535" value="'+h(form.get("port") or 53)+'"></label>'
    fields+=select("Transport","transport",[("udp","UDP (TCP si tronqué)"),("tcp","TCP")],form.get("transport","udp"))
    fields+='<label class="cb"><input type="checkbox" name="recursive" value="1" '+('checked' if form.get("recursive","1")=="1" else '')+'> Demander la récursion</label>'
    body=card("Interroger un serveur DNS",paragraphs("Résolution depuis le nœud choisi. Serveur vide : résolveur du nœud ; doh-google ou doh-cloudflare : DNS sur HTTPS. Pour PTR, une adresse IP est acceptée.")+
              action_form(s,url,fields,"Résoudre"))
    if result:
        if result.get("error"):
            return body+card("Erreur",'<div class="flash err">'+h(result["error"])+'</div>')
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
    return body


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
