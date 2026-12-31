"""Envoi et lecture de courriels par Microsoft 365 (Graph, identifiants d'application).

Le produit fournit une configuration {tenant, app_id, secret, sender} et le contenu. Aucun secret ni réponse
de Microsoft n'apparaît dans les messages d'erreur."""
import base64
import json
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from email.message import EmailMessage
from email.policy import SMTP

LOGIN = "https://login.microsoftonline.com/"
GRAPH = "https://graph.microsoft.com/v1.0/users/"
ADDRESS = re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}")
MAX_RECIPIENTS = 20
MAX_SIZE = 3 * 1024 * 1024
TOKEN_ERRORS = {7000215: "secret refusé : copier la « Valeur » du secret, pas son identifiant", 7000222: "secret expiré : en créer un nouveau dans Entra",
                700016: "application inconnue dans ce tenant", 90002: "tenant inconnu", 900023: "tenant inconnu", 7000112: "application désactivée dans Entra",
                53003: "bloqué par une règle d'accès conditionnel"}


class MailError(ValueError):
    """Message rédigé ici, affichable. everything : le problème touche tous les envois, inutile de continuer."""
    def __init__(self, message, everything=True):
        super().__init__(message)
        self.everything = everything


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def addresses(value):
    """Liste d'adresses depuis un champ libre (espaces, virgules, points-virgules, retours à la ligne), sans doublon."""
    found = {}
    for item in re.split(r"[\s,;]+", value or ""):
        if not item:
            continue
        if not ADDRESS.fullmatch(item):
            raise MailError("Adresse e-mail invalide : " + item[:80])
        found.setdefault(item.lower(), item)
    if len(found) > MAX_RECIPIENTS:
        raise MailError("%d destinataires au plus ; utiliser une liste de diffusion au-delà." % MAX_RECIPIENTS)
    return list(found.values())


def config(record):
    """Configuration vérifiée. Le tenant est un identifiant ou un domaine, l'application un GUID."""
    value = {k: str(record.get(k) or "").strip() for k in ("tenant", "app_id", "secret", "sender")}
    if not re.fullmatch(r"[0-9a-fA-F-]{36}|(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,63}", value["tenant"]):
        raise MailError("Tenant attendu : identifiant de l'annuaire (GUID) ou domaine, par exemple akronym.onmicrosoft.com.")
    try:
        value["app_id"] = str(uuid.UUID(value["app_id"]))
    except ValueError:
        raise MailError("Identifiant d'application attendu : un GUID.") from None
    if not 8 <= len(value["secret"]) <= 512 or not value["secret"].isascii() or not value["secret"].isprintable():
        raise MailError("Secret d'application invalide.")
    if not ADDRESS.fullmatch(value["sender"]):
        raise MailError("Boîte d'envoi invalide.")
    return value


def call(url, data, headers, timeout, method="POST", limit=1024 * 1024):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ssl.create_default_context()), NoRedirect())
    try:
        with opener.open(urllib.request.Request(url, data, headers, method=method), timeout=timeout) as reply:
            body = reply.read(limit + 1)
            if len(body) > limit:
                raise MailError("Réponse de Microsoft 365 trop volumineuse.", everything=False)
            return reply.status, body
    except urllib.error.HTTPError as error:
        with error:
            return error.code, error.read(1024 * 1024)
    except OSError:
        raise MailError("Microsoft 365 injoignable : DNS, pare-feu sortant ou certificat TLS (%s)." % urllib.parse.urlsplit(url).hostname) from None


def parsed(raw):
    try:
        value = json.loads(raw)
        return value if isinstance(value, dict) else {}
    except ValueError:
        return {}


def token(conf, timeout=20):
    body = urllib.parse.urlencode({"client_id": conf["app_id"], "client_secret": conf["secret"], "grant_type": "client_credentials",
                                   "scope": "https://graph.microsoft.com/.default"}).encode()
    code, raw = call(LOGIN + urllib.parse.quote(conf["tenant"], safe="") + "/oauth2/v2.0/token", body, {"Content-Type": "application/x-www-form-urlencoded"}, timeout)
    reply = parsed(raw)
    if code == 200 and isinstance(reply.get("access_token"), str):
        return reply["access_token"]
    codes = [c for c in reply.get("error_codes") or [] if isinstance(c, int)] if isinstance(reply.get("error_codes"), list) else []
    reason = next((TOKEN_ERRORS[c] for c in codes if c in TOKEN_ERRORS), "connexion refusée")
    raise MailError("Microsoft Entra : %s (%s)." % (reason, "AADSTS%d" % codes[0] if codes else "HTTP %d" % code))


def message(sender, recipients, subject, html, text, images=(), important=False, reply_to="", headers=None, files=()):
    """Message MIME : texte brut, HTML, images intégrées (nom de cid, octets PNG) et pièces jointes (nom, octets)."""
    mail = EmailMessage(policy=SMTP)
    mail["From"] = sender
    mail["To"] = ", ".join(recipients)
    mail["Subject"] = " ".join("".join(c if c.isprintable() else " " for c in subject).split())[:200]
    if important:
        mail["Importance"] = "high"
    if reply_to:
        mail["Reply-To"] = reply_to
    for name, value in (headers or {}).items():
        mail[name] = " ".join(value.split())
    mail.set_content(text)
    mail.add_alternative(html, subtype="html")
    for name, data in images:
        mail.get_payload()[1].add_related(data, "image", "png", cid="<%s>" % name, disposition="inline", filename=name + ".png")
    for name, data in files:
        mail.add_attachment(data, maintype="application", subtype="octet-stream", filename=name)
    return mail.as_bytes()


class Session:
    """Un jeton pour plusieurs envois."""
    def __init__(self, record, timeout=20):
        self.conf, self.timeout, self.bearer, self.until = config(record), timeout, "", 0

    def authorized(self):
        if time.monotonic() >= self.until:
            self.bearer, self.until = token(self.conf, self.timeout), time.monotonic() + 1800
        return {"Authorization": "Bearer " + self.bearer}

    def read(self, path, headers=None, limit=1024 * 1024):
        """Lecture dans la boîte : path commence après /users/BOITE/."""
        code, body = call(GRAPH + urllib.parse.quote(self.conf["sender"], safe="@") + "/" + path, None, {**self.authorized(), **(headers or {})}, self.timeout, "GET", limit)
        if code == 200:
            return body
        reasons = {401: "jeton refusé", 403: "l'application n'a pas le droit de lire cette boîte. Après un changement de droits, attendre jusqu'à 2 heures",
                   404: "boîte ou message introuvable", 429: "trop de lectures, nouvel essai automatique"}
        raise MailError("Microsoft 365 : %s (HTTP %d)." % (reasons.get(code, "lecture refusée"), code), everything=code != 404)

    def inbox(self, since, top=10, pages=20):
        """Messages de la boîte de réception depuis « since » (datetime UTC), du plus ancien au plus récent, corps en texte."""
        path = "mailFolders/inbox/messages?" + urllib.parse.urlencode({
            "$filter": "receivedDateTime ge " + since.strftime("%Y-%m-%dT%H:%M:%SZ"), "$orderby": "receivedDateTime", "$top": top,
            "$select": "id,internetMessageId,subject,from,receivedDateTime,uniqueBody,hasAttachments,internetMessageHeaders"})
        for _ in range(pages):
            reply = parsed(self.read(path, {"Prefer": 'outlook.body-content-type="text"'}, 48 * 1024 * 1024))
            yield from (m for m in reply.get("value") or [] if isinstance(m, dict) and isinstance(m.get("id"), str))
            following = reply.get("@odata.nextLink")
            if not following:
                return
            # Le jeton ne part que vers cette boîte : la suite doit rester sous la même adresse.
            tail = urllib.parse.urlsplit(following)
            if tail.scheme != "https" or tail.netloc != "graph.microsoft.com" or not tail.path.lower().endswith("/messages"):
                raise MailError("Microsoft 365 : suite de liste inattendue.")
            path = "mailFolders/inbox/messages?" + tail.query

    def attachments(self, message_id):
        """[{id, name, contentType, size, isInline, kind}] ; kind : file, item (message joint) ou reference (lien, sans contenu)."""
        reply = parsed(self.read("messages/" + urllib.parse.quote(message_id, safe="") + "/attachments?$select=id,name,contentType,size,isInline"))
        kinds = {"#microsoft.graph.fileAttachment": "file", "#microsoft.graph.itemAttachment": "item"}
        return [{**{k: a.get(k) for k in ("id", "name", "contentType", "size", "isInline")}, "kind": kinds.get(a.get("@odata.type"), "reference")}
                for a in reply.get("value") or [] if isinstance(a, dict) and isinstance(a.get("id"), str)]

    def attachment(self, message_id, attachment_id, limit):
        return self.read("messages/%s/attachments/%s/$value" % (urllib.parse.quote(message_id, safe=""), urllib.parse.quote(attachment_id, safe="")), limit=limit)

    def send(self, recipients, subject, html, text, images=(), important=False, **more):
        if not recipients:
            raise MailError("Aucun destinataire.", everything=False)
        raw = message(self.conf["sender"], recipients, subject, html, text, images, important, **more)
        if len(raw) > MAX_SIZE:
            raise MailError("Message trop volumineux.", everything=False)
        code, reply = call(GRAPH + urllib.parse.quote(self.conf["sender"], safe="@") + "/sendMail", base64.b64encode(raw),
                           {**self.authorized(), "Content-Type": "text/plain"}, self.timeout)
        if code == 202:
            return
        error = parsed(reply).get("error")
        name = str(error.get("code") or "") if isinstance(error, dict) else ""
        name = name if re.fullmatch(r"[A-Za-z0-9_.]{1,80}", name) else ""
        reasons = {400: "message ou destinataire refusé", 401: "jeton refusé",
                   403: "l'application n'a pas le droit d'envoyer depuis cette boîte. Après un changement de droits, attendre jusqu'à 2 heures",
                   404: "boîte d'envoi introuvable", 413: "message trop volumineux", 429: "trop d'envois, nouvel essai automatique"}
        raise MailError("Microsoft 365 : %s (HTTP %d%s)." % (reasons.get(code, "envoi refusé"), code, ", " + name if name else ""), everything=code not in (400, 413))
