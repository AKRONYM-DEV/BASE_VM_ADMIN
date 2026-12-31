"""Transports d’alerte communs repris d’ARP : SMTP, Teams, SNMPv2c/v3 et PRTG push.
Le produit fournit le contexte et les contrôles métier.
"""
import hashlib
import hmac
import json
import re
import secrets
import smtplib
import socket
import ssl
import struct
import time
from datetime import datetime, timezone
from email.message import EmailMessage
from http.client import HTTPException
from types import SimpleNamespace
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPSHandler, HTTPRedirectHandler, ProxyHandler, Request, build_opener

DEFAULTS = {"warn_days": 30, "critical_days": 7, "reminder_hours": 24, "backend_checks": True,
            "maintenance_hours": 4,
            "resources": {"enabled": True, "cpu_warn": 80, "cpu_critical": 90,
                          "memory_warn": 85, "memory_critical": 90, "disk_warn": 85,
                          "disk_critical": 90, "minutes": 10},
            "email": {"enabled": False, "host": "", "port": 587, "security": "starttls", "username": "",
                      "sender": "", "recipients": []},
            "teams": {"enabled": False},
            "snmp": {"enabled": False, "targets": [], "version": "2c", "user": "", "engine_id": "",
                     "base_oid": "1.3.6.1.4.1.8072.9999.9999.7263"},
            "prtg": {"token_digest": "", "enabled": False, "host": "", "scheme": "https",
                     "port": 5050, "interval": 5},
            "secrets": {}}
SEVERITY = {"warning": 2, "critical": 3}
LABEL = {"warning": "Avertissement", "critical": "Critique", "resolved": "Résolu"}
class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class AlertError(Exception):
    pass


def merged(config):
    res = json.loads(json.dumps(DEFAULTS))
    for k, v in (config or {}).items():
        if isinstance(v, dict) and isinstance(res.get(k), dict):
            res[k].update(v)
        else:
            res[k] = v
    return res


def utcnow():
    return datetime.now(timezone.utc)


def iso(d):
    return d.isoformat(timespec="seconds")


# ------------------------------------------------------------------ formulaire
def host_port(value, default):
    value = value.strip()
    m = re.fullmatch(r"([A-Za-z0-9.-]{1,253}|\[[0-9A-Fa-f:]+\])(?::(\d{1,5}))?", value)
    if not m or (m.group(2) and not 1 <= int(m.group(2)) <= 65535):
        raise AlertError("Adresse invalide : %s" % value[:60])
    return "%s:%s" % (m.group(1), m.group(2) or default)


def parse_form(values, current, hostname):
    def number(name, low, high):
        text = (values.get(name) or "").strip()
        if not text.isdecimal() or not low <= int(text) <= high:
            raise AlertError("%s : valeur entre %s et %s." % (name, low, high))
        return int(text)

    config = merged(current)
    config["warn_days"] = number("warn_days", 1, 365)
    config["critical_days"] = number("critical_days", 1, 365)
    if config["critical_days"] > config["warn_days"]:
        raise AlertError("Le seuil critique doit être inférieur ou égal au seuil d'avertissement.")
    config["reminder_hours"] = number("reminder_hours", 1, 720)
    if "maintenance_hours" in values:
        config["maintenance_hours"] = number("maintenance_hours", 1, 168)
    config["backend_checks"] = values.get("backend_checks") == "on"
    res = config["resources"]
    # Un produit n'affiche que les seuils qui le concernent : un champ absent conserve sa valeur.
    if "resource_minutes" in values:
        res["enabled"] = values.get("resources_enabled") == "on"
        res["minutes"] = number("resource_minutes", 5, 60)
        if res["minutes"] not in (5, 10, 15, 30, 60):
            raise AlertError("Durée des ressources : 5, 10, 15, 30 ou 60 minutes.")
    for metric in ("cpu", "memory", "disk"):
        fields = [metric + "_warn", metric + "_critical"]
        if not any(name in values for name in fields):
            continue
        for name in fields:
            res[name] = number(name, 1, 100)
        if res[fields[0]] >= res[fields[1]]:
            raise AlertError("%s : le seuil critique doit dépasser l'avertissement." % metric)
    email = config["email"]
    smtp_identity = tuple(email.get(k) for k in ("host","port","security","username"))
    email["enabled"] = values.get("email_enabled") == "on"
    email["host"] = (values.get("smtp_host") or "").strip()
    email["port"] = number("smtp_port", 1, 65535)
    email["security"] = values.get("smtp_security") if values.get("smtp_security") in ("starttls", "ssl", "none") \
        else "starttls"
    email["username"] = (values.get("smtp_username") or "").strip()[:254]
    email["sender"] = (values.get("smtp_sender") or "").strip()
    email["recipients"] = [x for x in re.split(r"[\s,;]+", values.get("smtp_recipients") or "") if x]
    addr = re.compile(r'[^@\s<>"]{1,64}@[A-Za-z0-9.-]{1,253}')
    if email["enabled"]:
        if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", email["host"]):
            raise AlertError("Serveur SMTP invalide.")
        if not addr.fullmatch(email["sender"]) or not email["recipients"] or len(email["recipients"]) > 20 or \
                not all(addr.fullmatch(x) for x in email["recipients"]):
            raise AlertError("Expéditeur ou destinataires e-mail invalides (20 au plus).")
    config["teams"]["enabled"] = values.get("teams_enabled") == "on"
    snmp = config["snmp"]
    snmp["enabled"] = values.get("snmp_enabled") == "on"
    snmp["version"] = "3" if values.get("snmp_version") == "3" else "2c"
    snmp["targets"] = [host_port(x, 162) for x in re.split(r"[\s,;]+", values.get("snmp_targets") or "") if x][:10]
    snmp["user"] = (values.get("snmp_user") or "").strip()[:32]
    oid = (values.get("snmp_base_oid") or snmp["base_oid"]).strip()
    if not re.fullmatch(r"1\.3\.6\.1\.4\.1(\.\d{1,9}){1,20}", oid):
        raise AlertError("OID de base : sous 1.3.6.1.4.1 (numéro d'entreprise IANA).")
    snmp["base_oid"] = oid
    if not snmp["engine_id"]:
        snmp["engine_id"] = "80001f8804" + ("ak-" + hostname).encode("ascii", "replace")[:27].hex()
    if snmp["enabled"] and not snmp["targets"]:
        raise AlertError("Indiquer au moins un récepteur de traps SNMP (hôte:port).")
    if snmp["enabled"] and snmp["version"] == "3" and not re.fullmatch(r"[A-Za-z0-9._-]{1,32}", snmp["user"]):
        raise AlertError("Utilisateur SNMPv3 invalide.")
    sec = config.setdefault("secrets", {})
    if smtp_identity != tuple(email.get(k) for k in ("host","port","security","username")):
        sec.pop("smtp_password",None)
    for field, minimum in (("smtp_password", 1), ("snmp_community", 1), ("snmp_auth", 8), ("snmp_priv", 8)):
        value = values.get(field) or ""
        if value and not (minimum <= len(value) <= 256 and value.isprintable()):
            raise AlertError("%s : %s à 256 caractères." % (field, minimum))
        if value:
            sec[field] = value
    url = (values.get("teams_url") or "").strip()
    if url:
        parts = urlsplit(url)
        if parts.scheme != "https" or not parts.hostname or parts.username is not None or parts.fragment or len(url) > 2048:
            raise AlertError("URL du flux Teams : adresse https:// attendue.")
        sec["teams_url"] = url
    if email["enabled"] and email["security"] == "none" and email["username"]:
        raise AlertError("Authentification SMTP sans TLS interdite.")
    if email["enabled"] and email["username"] and not sec.get("smtp_password"):
        raise AlertError("Mot de passe SMTP requis.")
    if config["teams"]["enabled"] and not sec.get("teams_url"):
        raise AlertError("URL Teams requise.")
    if snmp["enabled"] and snmp["version"] == "3" and not (sec.get("snmp_auth") and sec.get("snmp_priv")):
        raise AlertError("Mots de passe SNMPv3 requis.")
    if snmp["enabled"] and snmp["version"] != "3" and not sec.get("snmp_community"):
        raise AlertError("Communauté SNMP requise.")
    configure_push(values, config, number)
    return config


def title(ctx, notifications):
    crit = sum(1 for k, _, s, _ in notifications if s == "critical")
    res = sum(1 for k, *_ in notifications if k == "resolved")
    oth = len(notifications) - crit - res
    parts = ["%d critique(s)" % crit if crit else "", "%d avertissement(s)" % oth if oth else "",
             "%d résolue(s)" % res if res else ""]
    return "[%s %s] Alertes : " % (ctx.product, ctx.settings.client_id) + ", ".join(p for p in parts if p)


def text_lines(notifications):
    kinds = {"new": "Nouvelle", "raised": "Aggravée", "reminder": "Rappel", "resolved": "Résolue"}
    return ["[%s] %s - %s" % (LABEL[s], kinds[k], m) for k, _, s, m in notifications]


def context(product, name, url):
    """Contexte minimal d'envoi : nom du produit, nom affiché (client ou FQDN) et adresse de l'écran Alertes."""
    return SimpleNamespace(product=product, url=url, helo=name, settings=SimpleNamespace(client_id=name, admin_dns=name))


def admin_url(ctx):
    if getattr(ctx, "url", ""):
        return ctx.url
    return "https://%s:%s/admin/alerts" % (ctx.settings.admin_dns or ctx.settings.vip, ctx.settings.admin_port)


def send_email(ctx, config, notifications):
    email = config["email"]
    msg = EmailMessage()
    msg["Subject"] = title(ctx, notifications)
    msg["From"] = email["sender"]
    msg["To"] = ", ".join(email["recipients"])
    msg["Date"] = utcnow().strftime("%a, %d %b %Y %H:%M:%S +0000")
    msg["Message-ID"] = "<%s@%s>" % (secrets.token_hex(16), socket.gethostname())
    msg.set_content("\n".join(text_lines(notifications)) + "\n\n%s - %s\n" % (ctx.product, admin_url(ctx)))
    context = ssl.create_default_context()
    client = smtplib.SMTP_SSL(email["host"], email["port"], timeout=20, context=context) \
        if email["security"] == "ssl" else smtplib.SMTP(email["host"], email["port"], timeout=20)
    helo = getattr(ctx, "helo", "")     # nom annoncé au serveur SMTP ; à défaut, celui de la VM
    with client:
        client.ehlo(helo)
        if email["security"] == "starttls":
            client.starttls(context=context)
            client.ehlo(helo)
        if email["username"]:
            client.login(email["username"], config["secrets"].get("smtp_password", ""))
        client.send_message(msg)


def send_teams(ctx, config, notifications):
    url = config["secrets"].get("teams_url")
    if not url:
        raise AlertError("URL du flux Teams absente.")
    colors = {"critical": "Attention", "warning": "Warning", "resolved": "Good"}
    body = [{"type": "TextBlock", "size": "Medium", "weight": "Bolder", "wrap": True, "text": title(ctx, notifications)}]
    body += [{"type": "TextBlock", "wrap": True, "color": colors[s], "text": line}
             for (_, _, s, _), line in zip(notifications, text_lines(notifications))]
    card = {"type": "message", "attachments": [{
        "contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": None,
        "content": {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard",
                    "version": "1.4", "body": body,
                    "actions": [{"type": "Action.OpenUrl", "title": "Ouvrir l'interface", "url": admin_url(ctx)}]}}]}
    opener = build_opener(ProxyHandler(), HTTPSHandler(context=ssl.create_default_context()), NoRedirect())
    req = Request(url, data=json.dumps(card).encode(), headers={"Content-Type": "application/json"})
    try:
        with opener.open(req, timeout=20) as r:
            if r.status not in (200, 202):
                raise AlertError("Teams a répondu HTTP %s." % r.status)
    except HTTPError as e:
        raise AlertError("Teams a répondu HTTP %s." % e.code) from None
    except (URLError, OSError) as e:
        raise AlertError("Teams injoignable (%s)." % type(getattr(e, "reason", e)).__name__) from None


def ber_length(size):
    if size < 0x80:
        return bytes([size])
    raw = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def tlv(tag, value):
    return bytes([tag]) + ber_length(len(value)) + value


def ber_int(value, tag=0x02):
    return tlv(tag, value.to_bytes(max(1, (value.bit_length() + 8) // 8), "big", signed=True))


def ber_unsigned(value, tag):
    raw = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return tlv(tag, raw)


def ber_oid(text):
    parts = [int(p) for p in text.split(".")]
    outb = bytearray([40 * parts[0] + parts[1]])
    for part in parts[2:]:
        chunk = [part & 0x7F]
        part >>= 7
        while part:
            chunk.insert(0, 0x80 | (part & 0x7F))
            part >>= 7
        outb += bytes(chunk)
    return tlv(0x06, bytes(outb))


def sequence(*items):
    return tlv(0x30, b"".join(items))


def trap_pdu(base, notification, uptime, origin):
    kind, key, severity, message = notification
    trap = "%s.0.%d" % (base, 2 if kind == "resolved" else 1)
    level = {"warning": 2, "critical": 3, "resolved": 1}[severity]
    varbinds = sequence(
        sequence(ber_oid("1.3.6.1.2.1.1.3.0"), ber_unsigned(uptime, 0x43)),
        sequence(ber_oid("1.3.6.1.6.3.1.1.4.1.0"), ber_oid(trap)),
        sequence(ber_oid(base + ".1.1.0"), ber_int(level)),
        sequence(ber_oid(base + ".1.2.0"), tlv(0x04, key.encode()[:255])),
        sequence(ber_oid(base + ".1.3.0"), tlv(0x04, message.encode()[:900])),
        sequence(ber_oid(base + ".1.4.0"), tlv(0x04, origin.encode("ascii", "replace"))),
    )
    return tlv(0xA7, ber_int(secrets.randbelow(2 ** 31)) + ber_int(0) + ber_int(0) + varbinds)


def password_to_key(password, engine_id):
    data = password.encode()
    key = hashlib.sha1((data * (1048576 // len(data) + 1))[:1048576]).digest()
    return hashlib.sha1(key + engine_id + key).digest()


def snmp_v3_message(pdu, user, auth_password, priv_password, engine_id, boots, engine_time):
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
    try:
        from cryptography.hazmat.decrepit.ciphers.modes import CFB
    except ImportError:
        from cryptography.hazmat.primitives.ciphers.modes import CFB
    auth_key = password_to_key(auth_password, engine_id)
    priv_key = password_to_key(priv_password, engine_id)[:16]
    salt = secrets.token_bytes(8)
    iv = struct.pack(">II", boots, engine_time) + salt
    scoped = sequence(tlv(0x04, engine_id), tlv(0x04, b""), pdu)
    enc = Cipher(algorithms.AES(priv_key), CFB(iv)).encryptor()
    encrypted = enc.update(scoped) + enc.finalize()
    message_id = secrets.randbelow(2 ** 31)

    def message(auth_parameters):
        usm = sequence(tlv(0x04, engine_id), ber_int(boots), ber_int(engine_time), tlv(0x04, user.encode()),
                       tlv(0x04, auth_parameters), tlv(0x04, salt))
        header = sequence(ber_int(message_id), ber_int(65507), tlv(0x04, b"\x03"), ber_int(3))
        return sequence(ber_int(3), header, tlv(0x04, usm), tlv(0x04, encrypted))
    blank = message(b"\x00" * 12)
    return message(hmac.new(auth_key, blank, hashlib.sha1).digest()[:12])


def send_snmp(ctx, config, notifications):
    snmp = config["snmp"]
    sec = config["secrets"]
    uptime = int(time.monotonic() * 100) % (2 ** 32)
    engine_id = bytes.fromhex(snmp["engine_id"])
    if snmp["version"] == "3" and not (sec.get("snmp_auth") and sec.get("snmp_priv")):
        raise AlertError("Mots de passe SNMPv3 absents.")
    if snmp["version"] != "3" and not sec.get("snmp_community"):
        raise AlertError("Communauté SNMP absente.")
    errors = []
    origin = ctx.settings.admin_dns or socket.gethostname()
    for target in snmp["targets"]:
        host, _, port = target.rpartition(":")
        host = host.strip("[]")
        for n in notifications:
            pdu = trap_pdu(snmp["base_oid"], n, uptime, origin)
            if snmp["version"] == "3":
                packet = snmp_v3_message(pdu, snmp["user"], sec["snmp_auth"], sec["snmp_priv"], engine_id, 1,
                                         int(time.time()) % (2 ** 31))
            else:
                packet = sequence(ber_int(1), tlv(0x04, sec["snmp_community"].encode()), pdu)
            try:
                fam = socket.AF_INET6 if ":" in host else socket.AF_INET
                with socket.socket(fam, socket.SOCK_DGRAM) as s:
                    s.sendto(packet, (host, int(port)))
            except OSError as e:
                errors.append("%s (%s)" % (target, type(e).__name__))
                break
    if errors:
        raise AlertError("Traps SNMP non envoyés : " + ", ".join(errors))


CHANNELS = {"email": send_email, "teams": send_teams, "snmp": send_snmp}


def describe(error):
    """Cause lisible, sans reprendre un texte qui pourrait contenir une adresse secrète."""
    if isinstance(error, AlertError):
        return str(error)[:200]
    if isinstance(error, smtplib.SMTPAuthenticationError):
        return "Authentification SMTP refusée (code %s)" % error.smtp_code
    if isinstance(error, smtplib.SMTPResponseException):
        return "Serveur SMTP : refus, code %s" % error.smtp_code
    if isinstance(error, ssl.SSLCertVerificationError):
        return "Certificat TLS du serveur non valide ou non approuvé"
    if isinstance(error, OSError) and error.strerror:
        return "%s : %s" % (type(error).__name__, error.strerror)
    return "%s : échec de transmission" % type(error).__name__


def dispatch(ctx, config, notifications, only=None):
    results = {}
    for name, sender in CHANNELS.items():
        if only and name != only:
            continue
        if not only and not config[name].get("enabled"):
            continue
        try:
            sender(ctx, config, notifications)
            results[name] = "ok"
        except (AlertError, smtplib.SMTPException, OSError, ValueError, UnicodeError) as e:
            results[name] = describe(e)
    return results


def cycle(ctx, config, found, previous=None, *, only=None, now=None):
    """Un passage de surveillance. found : {clé: (gravité, message)} ; previous : état rendu par le passage précédent.

    Rend (résultats par canal, nouvel état). Chaque canal garde ses propres envois : un envoi raté est refait au passage suivant.
    only : essai d'un seul canal, sans toucher à l'état."""
    previous, now, results = previous or {}, int(time.time() if now is None else now), {}
    sent, pushed, since = dict(previous.get("sent") or {}), previous.get("prtg", 0), previous.get("since") or {}
    if only and only not in (*CHANNELS, "prtg"):
        raise AlertError("Canal inconnu.")
    if only and not config[only].get("enabled"):
        raise AlertError("Activer et enregistrer le canal avant de le tester.")
    if only in CHANNELS:
        return dispatch(ctx, config, [("new", "test", "warning", "Test de notification " + ctx.product + ".")], only=only), previous
    for channel in () if only else CHANNELS:
        if not config[channel].get("enabled"):
            continue
        known, events = sent.get(channel) or {}, []
        for key, (level, message) in found.items():
            old = known.get(key)
            if not old or old["severity"] != level or now - old["at"] >= config["reminder_hours"] * 3600:
                events.append(("new" if not old else "raised" if old["severity"] != level else "reminder", key, level, message))
        events += [("resolved", key, "resolved", old["message"]) for key, old in known.items() if key not in found]
        if events:
            results.update(dispatch(ctx, config, events, only=channel))
            if results[channel] == "ok":
                told = {e[1] for e in events}
                sent[channel] = {key: {"severity": level, "message": message, "at": now if key in told else known[key]["at"]} for key, (level, message) in found.items()}
    if only or (config["prtg"].get("enabled") and now - pushed >= config["prtg"]["interval"] * 60 - 30):
        levels = [level for level, _ in found.values()]
        text = " ; ".join(message for _, message in found.values())[:1900] or "Aucune alerte"
        try:
            results["prtg"] = send_push(config, {"prtg": {"text": text, "result": [{"channel": "Alertes critiques", "value": levels.count("critical")},
                                                                                       {"channel": "Avertissements", "value": levels.count("warning")}]}})
        except (OSError, ValueError, KeyError, HTTPException) as error:
            results["prtg"] = describe(error)
        if results["prtg"] == "ok" and not only:
            pushed = now
    if only:
        return results, previous
    return results, {"sent": sent, "prtg": pushed, "since": {key: since.get(key, now) for key in found}}


def configure_push(values, config, number):
    p = config["prtg"]
    if "prtg_host" not in values:
        return
    host = values["prtg_host"].strip()
    scheme = values.get("prtg_scheme", "https")
    port = number("prtg_port", 1, 65535)
    enabled = values.get("prtg_enabled") == "on"
    interval = number("prtg_interval", 5, 60)
    if scheme not in ("https", "http") or interval not in (5, 10, 15, 30, 60):
        raise AlertError("Protocole ou intervalle PRTG invalide.")
    if host or enabled:
        if not re.fullmatch(r"[a-zA-Z0-9.-]{1,253}|\[[0-9a-fA-F:]+\]", host):
            raise AlertError("Saisir uniquement le nom DNS ou l’adresse IP de la sonde PRTG.")
        try:
            urlsplit(f"{scheme}://{host}:{port}")
        except ValueError:
            raise AlertError("Adresse PRTG invalide.") from None
    token = values.get("prtg_push_token", "").strip()
    sec = config["secrets"]
    if token:
        if not re.fullmatch(r"[A-Za-z0-9_~-][A-Za-z0-9_.~-]{0,255}", token):
            raise AlertError("Jeton PRTG invalide. Utiliser le GUID du capteur après sa création.")
        sec["prtg_push_token"] = token
    elif (host, scheme, port) != (p["host"], p["scheme"], p["port"]):
        sec.pop("prtg_push_token", None)
    if enabled and not sec.get("prtg_push_token"):
        raise AlertError("Saisir le jeton du capteur PRTG à la création ou au changement de destination.")
    p.update(host=host, scheme=scheme, port=port, enabled=enabled, interval=interval)


def send_push(config, payload):
    from http.client import HTTPConnection, HTTPSConnection
    p = config["prtg"]
    cls = HTTPSConnection if p["scheme"] == "https" else HTTPConnection
    conn = cls(p["host"].strip("[]"), p["port"], timeout=10)
    try:
        conn.request("POST", "/" + config["secrets"]["prtg_push_token"],
                     json.dumps(payload).encode(), {"Content-Type": "application/json"})
        response = conn.getresponse()
        if not 200 <= response.status < 300:
            return f"HTTP {response.status}"
        reply = json.loads(response.read(4096))
        if not isinstance(reply, dict) or str(reply.get("status", "")).lower() != "ok":
            return "Réponse PRTG inattendue"
        if str(reply.get("Matching Sensors")) != "1":
            return "Vérifier le jeton et le port : un seul capteur doit correspondre"
        return "ok"
    finally:
        conn.close()


# ------------------------------------------------------------------ lecture par une sonde PRTG
def new_prtg_token():
    token = secrets.token_urlsafe(32)
    return token, hashlib.sha256(token.encode()).hexdigest()


def prtg_allowed(config, token):
    digest = config["prtg"].get("token_digest")
    return bool(digest and isinstance(token, str) and len(token) <= 64 and
                hmac.compare_digest(digest, hashlib.sha256(token.encode("ascii", "replace")).hexdigest()))
