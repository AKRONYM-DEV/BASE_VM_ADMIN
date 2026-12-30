"""Connexion OpenID Connect (Keycloak, Microsoft Entra ID, Cisco Duo SSO...) : cœur du protocole, commun à ACM et ARP.

Le fournisseur réalise l'authentification et sa politique MFA. Flux « code d'autorisation » avec PKCE et client
confidentiel. Ce module ne stocke rien et ne gère ni session ni cookie : le produit conserve la configuration, le
secret client et les connexions en attente (state, binding, nonce, verifier) là où il le souhaite.

    parse_form(valeurs, actuelle, readers=True)   formulaire d'administration -> (config, nouveau secret ou None)
    authorization_request(config, redirect_uri)   URL du fournisseur + valeurs à conserver jusqu'au retour
    valid_state(state, binding)                   format des valeurs revenues du navigateur
    discover(config)                              .well-known/openid-configuration (points de terminaison)
    exchange_code(config, secret, code, verifier, nonce, redirect_uri)   jeton d'identité vérifié -> revendications
    authorized(config, revendications)            (utilisateur, « admin » | « technicien » | « lecteur » | None)
    refusal_reason(config, revendications)        motif lisible d'un refus de droits
    diagnose(message)                             explication et correction d'une erreur (journal SSO)

Dépendance : cryptography (vérification des signatures RS/PS/ES), présente dans l'environnement Python des
applications. Exception à la règle « bibliothèque standard » du socle : ce module tourne dans l'application, pas
dans un outil root.
"""
import base64
import hashlib
import json
import re
import secrets
import ssl
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener

ALGORITHMS = ('RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512')
LOGIN_AGE = 600
CLOCK_SKEW = 120
MAX_REPLY = 512 * 1024
NAME = re.compile(r'[A-Za-z0-9._@+-]{1,128}')


class OidcError(Exception):
    pass


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def unb64url(text):
    if not isinstance(text, str) or not re.fullmatch(r'[A-Za-z0-9_-]*', text):
        raise OidcError('Encodage base64url invalide.')
    return base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))


def https_url(value, label):
    if not isinstance(value, str) or len(value) > 512 or not value.isascii():
        raise OidcError(f'{label} invalide.')
    parts = urlsplit(value)
    if parts.scheme != 'https' or not parts.hostname or parts.username or parts.password or parts.fragment:
        raise OidcError(f'{label} : adresse https:// attendue.')
    return value


def names(text, label):
    values = [item.strip() for item in re.split(r'[\s,;]+', text or '') if item.strip()]
    if len(values) > 50 or not all(NAME.fullmatch(item) for item in values):
        raise OidcError(f'{label} : 50 valeurs au plus, lettres, chiffres et . _ @ + - uniquement.')
    return values


def parse_form(values, current, readers=True, technicians=False):
    """Formulaire d'administration validé -> (config sans métadonnées, nouveau secret ou None).
    readers=False : produit sans rôle lecteur (listes d'utilisateurs et de groupes autorisés = administrateurs).
    technicians=True : rôle intermédiaire « technicien » (AkroKet)."""
    issuer = https_url((values.get('issuer') or '').strip().rstrip('/'), "URL de l'émetteur")
    client_id = (values.get('client_id') or '').strip()
    if not re.fullmatch(r'[!-~]{1,255}', client_id):
        raise OidcError('Identifiant client invalide.')
    secret = values.get('client_secret') or ''
    if secret and not re.fullmatch(r'[!-~]{1,512}', secret):
        raise OidcError('Secret client invalide.')
    if not secret and not (current and current.get('client_id')):
        raise OidcError('Le secret client est obligatoire.')
    label = (values.get('label') or 'SSO').strip()
    if not re.fullmatch(r'[A-Za-z0-9 ._()-]{1,40}', label):
        raise OidcError('Libellé du bouton : 40 caractères ASCII au plus.')
    scopes = names(values.get('scopes') or 'openid email profile', 'Portées')
    if 'openid' not in scopes:
        scopes.insert(0, 'openid')
    username_claim = (values.get('username_claim') or 'preferred_username').strip()
    groups_claim = (values.get('groups_claim') or 'groups').strip()
    for claim in (username_claim, groups_claim):
        if not re.fullmatch(r'[A-Za-z0-9_:.-]{1,64}', claim):
            raise OidcError('Nom de revendication (claim) invalide.')
    if readers:
        users = names(values.get('allowed_users'), 'Administrateurs (utilisateurs)')
        groups = names(values.get('allowed_groups'), 'Administrateurs (groupes)')
        reader_users = names(values.get('reader_users'), 'Lecteurs (utilisateurs)')
        reader_groups = names(values.get('reader_groups'), 'Lecteurs (groupes)')
    else:
        users = names(values.get('allowed_users'), 'Utilisateurs autorisés')
        groups = names(values.get('allowed_groups'), 'Groupes autorisés')
        reader_users = reader_groups = []
    technician_users = names(values.get('technician_users'), 'Techniciens (utilisateurs)') if technicians else []
    technician_groups = names(values.get('technician_groups'), 'Techniciens (groupes)') if technicians else []
    enabled = values.get('enabled') == 'on'
    if enabled and not (users or groups or reader_users or reader_groups or technician_users or technician_groups):
        raise OidcError("Indiquer au moins un utilisateur ou un groupe autorisé avant d'activer le SSO.")
    ca_pem = (values.get('ca_pem') or '').strip()
    if ca_pem:
        if len(ca_pem) > 64 * 1024 or 'PRIVATE KEY' in ca_pem or not ca_pem.isascii():
            raise OidcError('Autorité de certification : certificats PEM publics uniquement.')
        try:
            ssl.create_default_context(cadata=ca_pem)
        except (ssl.SSLError, ValueError):
            raise OidcError('Autorité de certification PEM illisible.') from None
    config = {'enabled': enabled, 'label': label, 'issuer': issuer, 'client_id': client_id, 'scopes': scopes,
              'username_claim': username_claim, 'groups_claim': groups_claim, 'allowed_users': users,
              'allowed_groups': groups, 'ca_pem': ca_pem or None}
    if readers:
        config.update(reader_users=reader_users, reader_groups=reader_groups)
    if technicians:
        config.update(technician_users=technician_users, technician_groups=technician_groups)
    return config, secret or None


def authorization_request(config, redirect_uri, purpose='login'):
    """URL du fournisseur et valeurs à conserver côté produit jusqu'au retour (10 minutes au plus) :
    {url, state, binding, nonce, verifier}. Conserver digest(state) et digest(binding), jamais les valeurs brutes ;
    binding va dans un cookie du navigateur (lien entre le départ et le retour). purpose 'reauth' : nouvelle
    authentification exigée (prompt=login, max_age=0), MFA comprise, avant une action sensible."""
    state, binding, nonce, verifier = (secrets.token_urlsafe(32) for _ in range(4))
    challenge = b64url(hashlib.sha256(verifier.encode('ascii')).digest())
    parameters = {'response_type': 'code', 'client_id': config['client_id'], 'redirect_uri': redirect_uri,
                  'scope': ' '.join(config['scopes']), 'state': state, 'nonce': nonce,
                  'code_challenge': challenge, 'code_challenge_method': 'S256'}
    if purpose == 'reauth':
        parameters.update(prompt='login', max_age='0')
    endpoint = config['metadata']['authorization_endpoint']
    return {'url': endpoint + ('&' if '?' in endpoint else '?') + urlencode(parameters), 'state': state,
            'binding': binding, 'nonce': nonce, 'verifier': verifier}


def valid_state(state, binding):
    return all(isinstance(item, str) and re.fullmatch(r'[A-Za-z0-9_-]{20,128}', item) for item in (state, binding))

def digest(value):
    return hashlib.sha256(value.encode('ascii')).digest()


def claim_groups(config, claims):
    groups = claims.get(config['groups_claim'], [])
    if isinstance(groups, str):
        groups = [groups]
    # Keycloak peut envoyer le chemin complet (/equipe/admins) : le dernier élément compte aussi.
    return {g.rsplit('/', 1)[-1] for g in groups if isinstance(g, str)} | {g for g in groups if isinstance(g, str)}


def authorized(config, claims):
    """(utilisateur, rôle) : « admin », « technicien » (produits qui l'ont), « lecteur » ou None si aucun utilisateur ni groupe autorisé ne correspond."""
    user = claims.get(config['username_claim'])
    user = user if isinstance(user, str) else 'utilisateur SSO'
    groups = claim_groups(config, claims)
    if user in config.get('allowed_users', []) or groups & set(config.get('allowed_groups', [])):
        return user, 'admin'
    if user in config.get('technician_users', []) or groups & set(config.get('technician_groups', [])):
        return user, 'technicien'
    if user in config.get('reader_users', []) or groups & set(config.get('reader_groups', [])):
        return user, 'lecteur'
    return user, None


def refusal_reason(config, claims):
    """Motif d'un refus de droits, sans recopier les groupes du compte (journal lisible par les administrateurs)."""
    claim, groups_claim = config['username_claim'], config['groups_claim']
    if not claims.get(claim) and groups_claim not in claims:
        return f"Attributs {claim} et {groups_claim} absents du jeton d’identité."
    if not claims.get(claim):
        return f"Attribut {claim} absent du jeton d’identité et aucun groupe autorisé."
    if groups_claim not in claims and (config.get('allowed_groups') or config.get('technician_groups') or config.get('reader_groups')):
        return (f"Compte {claims[claim]} authentifié, mais le jeton ne contient pas l’attribut {groups_claim} : "
                "aucun groupe n’a pu être vérifié.")
    return f"Compte {claims[claim]} authentifié mais aucun utilisateur ou groupe autorisé ne correspond."

# ----- Reseau --------------------------------------------------------------------------------

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def fetch(url, config, data=None, headers=None):
    context = ssl.create_default_context()
    if config.get('ca_pem'):
        context.load_verify_locations(cadata=config['ca_pem'])
    opener = build_opener(ProxyHandler({}), HTTPSHandler(context=context), NoRedirect())
    request = Request(https_url(url, 'Point de terminaison OIDC'),
                      data=urlencode(data).encode('ascii') if data is not None else None,
                      headers={'Accept': 'application/json', **(headers or {})})
    try:
        try:
            response = opener.open(request, timeout=10)
        except HTTPError as error:
            response = error
        with response:
            raw = response.read(MAX_REPLY + 1)
            if len(raw) > MAX_REPLY:
                raise OidcError('Réponse du fournisseur trop volumineuse.')
            if response.status != 200:
                detail = ''
                try:
                    detail = json.loads(raw).get('error', '')
                except (ValueError, AttributeError):
                    pass
                if detail not in ('invalid_client', 'invalid_grant', 'invalid_request', 'invalid_scope',
                                  'unauthorized_client', 'unsupported_grant_type', 'server_error'):
                    detail = ''
                raise OidcError(f'Le fournisseur a répondu HTTP {response.status} {str(detail)[:60]}'.rstrip())
            return json.loads(raw)
    except (URLError, OSError) as error:
        reason = getattr(error, 'reason', error)
        raise OidcError(f'Fournisseur injoignable ({type(reason).__name__}). Vérifier le DNS, le pare-feu '
                        'et l\'autorité de certification.') from None
    except ValueError:
        raise OidcError('Réponse JSON invalide du fournisseur.') from None


def discover(config):
    metadata = fetch(config['issuer'] + '/.well-known/openid-configuration', config)
    if metadata.get('issuer') != config['issuer']:
        raise OidcError(f'L\'émetteur annoncé ({str(metadata.get("issuer"))[:100]}) diffère de l\'URL saisie.')
    result = {}
    for field in ('authorization_endpoint', 'token_endpoint', 'jwks_uri'):
        result[field] = https_url(metadata.get(field), field)
    if 'code' not in metadata.get('response_types_supported', ['code']):
        raise OidcError('Le fournisseur ne propose pas le flux par code d\'autorisation.')
    methods = metadata.get('token_endpoint_auth_methods_supported', ['client_secret_basic'])
    result['auth_method'] = 'client_secret_basic' if 'client_secret_basic' in methods else 'client_secret_post'
    if 'client_secret_basic' not in methods and 'client_secret_post' not in methods:
        raise OidcError('Le fournisseur n\'accepte pas d\'authentification client par secret.')
    return result


def public_key(jwk):
    from cryptography.hazmat.primitives.asymmetric import ec, rsa

    if jwk.get('kty') == 'RSA':
        return rsa.RSAPublicNumbers(int.from_bytes(unb64url(jwk['e']), 'big'),
                                    int.from_bytes(unb64url(jwk['n']), 'big')).public_key()
    if jwk.get('kty') == 'EC':
        curve = {'P-256': ec.SECP256R1(), 'P-384': ec.SECP384R1(), 'P-521': ec.SECP521R1()}[jwk['crv']]
        return ec.EllipticCurvePublicNumbers(int.from_bytes(unb64url(jwk['x']), 'big'),
                                             int.from_bytes(unb64url(jwk['y']), 'big'), curve).public_key()
    raise OidcError('Type de clé JWKS non pris en charge.')


def verify_signature(algorithm, key, signed, signature):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils

    digest_algorithm = {'256': hashes.SHA256(), '384': hashes.SHA384(), '512': hashes.SHA512()}[algorithm[2:]]
    try:
        if algorithm.startswith('RS') and isinstance(key, rsa.RSAPublicKey):
            key.verify(signature, signed, padding.PKCS1v15(), digest_algorithm)
        elif algorithm.startswith('PS') and isinstance(key, rsa.RSAPublicKey):
            key.verify(signature, signed, padding.PSS(padding.MGF1(digest_algorithm), digest_algorithm.digest_size),
                       digest_algorithm)
        elif algorithm.startswith('ES') and isinstance(key, ec.EllipticCurvePublicKey):
            size = (key.curve.key_size + 7) // 8
            if len(signature) != 2 * size:
                raise OidcError('Signature ECDSA invalide.')
            der = utils.encode_dss_signature(int.from_bytes(signature[:size], 'big'),
                                             int.from_bytes(signature[size:], 'big'))
            key.verify(der, signed, ec.ECDSA(digest_algorithm))
        else:
            raise OidcError('Algorithme et clé incompatibles.')
    except InvalidSignature:
        raise OidcError('Signature du jeton d\'identité invalide.') from None


def validate_id_token(token, config, jwks, nonce, now=None):
    now = time.time() if now is None else now
    if not isinstance(token, str) or token.count('.') != 2 or len(token) > 64 * 1024:
        raise OidcError('Jeton d\'identité absent ou mal formé.')
    head, body, signature = token.split('.')
    try:
        header = json.loads(unb64url(head))
        claims = json.loads(unb64url(body))
    except ValueError:
        raise OidcError('Jeton d\'identité illisible.') from None
    algorithm = header.get('alg')
    if algorithm not in ALGORITHMS:
        raise OidcError(f'Algorithme de signature refusé : {str(algorithm)[:16]}.')
    keys = [key for key in jwks.get('keys', []) if isinstance(key, dict) and key.get('use', 'sig') == 'sig']
    if header.get('kid') is not None:
        keys = [key for key in keys if key.get('kid') == header['kid']]
    if len(keys) != 1:
        raise OidcError('Clé de signature introuvable dans le JWKS du fournisseur.')
    try:
        key = public_key(keys[0])
    except (KeyError, ValueError, TypeError):
        raise OidcError('Clé JWKS invalide.') from None
    verify_signature(algorithm, key, f'{head}.{body}'.encode('ascii'), unb64url(signature))
    if claims.get('iss') != config['issuer']:
        raise OidcError('Émetteur du jeton inattendu.')
    audience = claims.get('aud')
    audiences = audience if isinstance(audience, list) else [audience]
    if config['client_id'] not in audiences or (len(audiences) > 1 and claims.get('azp') != config['client_id']):
        raise OidcError('Audience du jeton inattendue.')
    expires, issued = claims.get('exp'), claims.get('iat')
    if not isinstance(expires, (int, float)) or expires < now - CLOCK_SKEW:
        raise OidcError('Jeton d\'identité expiré (vérifier l\'horloge NTP).')
    if not isinstance(issued, (int, float)) or issued > now + CLOCK_SKEW:
        raise OidcError('Jeton d\'identité émis dans le futur (vérifier l\'horloge NTP).')
    if not isinstance(claims.get('nonce'), str) or not secrets.compare_digest(claims['nonce'], nonce):
        raise OidcError('Nonce du jeton invalide.')
    return claims


def exchange_code(config, client_secret, code, verifier, nonce, redirect_uri):
    if not isinstance(code, str) or not re.fullmatch(r'[!-~]{1,4096}', code):
        raise OidcError('Code d\'autorisation invalide.')
    metadata = discover(config)
    data = {'grant_type': 'authorization_code', 'code': code, 'redirect_uri': redirect_uri,
            'code_verifier': verifier}
    headers = {}
    if metadata['auth_method'] == 'client_secret_basic':
        from urllib.parse import quote
        pair = f'{quote(config["client_id"], safe="")}:{quote(client_secret, safe="")}'
        headers['Authorization'] = 'Basic ' + base64.b64encode(pair.encode('ascii')).decode('ascii')
    else:
        data.update(client_id=config['client_id'], client_secret=client_secret)
    tokens = fetch(metadata['token_endpoint'], config, data=data, headers=headers)
    jwks = fetch(metadata['jwks_uri'], config)
    return validate_id_token(tokens.get('id_token'), config, jwks, nonce)


# ----- Journal SSO : étapes et diagnostic --------------------------------------------------------------

STAGES = ('Départ vers le fournisseur', 'Retour du fournisseur', 'Échange du code', 'Validation du jeton',
          'Attribution des droits', 'Session ouverte')

# Erreurs renvoyées par le fournisseur au retour (?error=...) ou par son point de terminaison de jeton.
PROVIDER_ERRORS = {
    'access_denied': "Connexion refusée par le fournisseur : l'utilisateur a annulé, ou n'est pas affecté à "
                     "l'application (Entra ID : « Affectation requise » ; Keycloak : politique d'accès du client).",
    'login_required': "Le fournisseur exige une nouvelle authentification : recommencer la connexion.",
    'interaction_required': "Le fournisseur attend une action de l'utilisateur (MFA, conditions d'utilisation, "
                            "changement de mot de passe) : se connecter une fois directement chez le fournisseur.",
    'consent_required': "Consentement manquant : un administrateur du fournisseur doit approuver l'application "
                        "(Entra ID : « Accorder le consentement administrateur »).",
    'invalid_client': "Identifiant ou secret client refusé : vérifier le secret (expiré ? Entra ID : valeur du "
                      "secret, pas son identifiant) et la méthode d'authentification du client.",
    'unauthorized_client': "Client non autorisé pour ce flux : activer le flux « code d'autorisation » "
                           "(Keycloak : Standard flow ; client confidentiel).",
    'invalid_grant': "Code refusé : adresse de retour différente de celle déclarée chez le fournisseur, code déjà "
                     "utilisé (double clic, retour arrière) ou horloges décalées.",
    'invalid_request': "Requête refusée par le fournisseur : vérifier l'adresse de retour déclarée (exactement "
                       "celle affichée par l'interface) et les portées.",
    'invalid_scope': "Portée inconnue du fournisseur : garder « openid email profile » et ajouter seulement les "
                     "portées déclarées chez lui.",
    'unsupported_grant_type': "Le fournisseur refuse l'échange de code : activer le flux « code d'autorisation ».",
    'server_error': "Erreur interne du fournisseur : réessayer, puis consulter ses journaux.",
    'temporarily_unavailable': "Fournisseur momentanément indisponible : réessayer dans quelques minutes.",
}

HINTS = (
    ('injoignable', "Depuis la VM : résolution DNS du fournisseur, pare-feu sortant HTTPS (443), proxy, et "
                    "autorité de certification si le fournisseur utilise une AC interne (champ « Autorité de "
                    "certification »)."),
    ('horloge', "Horloges décalées entre la VM et le fournisseur : vérifier NTP des deux côtés (écart toléré : "
                "2 minutes)."),
    ('Audience', "Le jeton n'est pas émis pour ce client : l'identifiant client saisi doit être celui de "
                 "l'application déclarée chez le fournisseur."),
    ('metteur', "URL de l'émetteur différente de celle annoncée par le fournisseur : Keycloak "
                "https://hôte/realms/<royaume> ; Entra ID https://login.microsoftonline.com/<locataire>/v2.0."),
    ('Clé de signature introuvable', "Clés du fournisseur renouvelées ou multiples sans identifiant : réessayer ; "
                                     "si cela persiste, vérifier l'algorithme de signature du client (RS256)."),
    ('Algorithme de signature refusé', "Configurer le client chez le fournisseur pour signer en RS256 ou ES256 "
                                       "(HS256 et « none » sont refusés)."),
    ('Signature du jeton', "Jeton altéré ou clé inattendue : vérifier que l'URL de l'émetteur est bien celle du "
                           "fournisseur, puis réessayer."),
    ('absent', "L'attribut du nom d'utilisateur n'est pas dans le jeton : Entra ID envoie preferred_username "
               "(ou upn, email) ; Keycloak preferred_username. Corriger le nom de l'attribut ou la portée profile."),
    ('aucun groupe', "Ajouter l'attribut de groupes au jeton d'identité (Keycloak : mappeur « Group Membership », "
                     "« Full group path » au choix ; Entra ID : revendication « groups », identifiants d'objet ou "
                     "noms), ou autoriser le compte par son nom."),
    ('ne contient pas', "Ajouter l'attribut de groupes au jeton d'identité (Keycloak : mappeur « Group Membership » ; "
                        "Entra ID : revendication « groups »), ou corriger le nom de l'attribut dans la configuration."),
    ('ne correspond', "Compte reconnu mais absent des listes : ajouter son nom ou l'un de ses groupes (nom exact, "
                      "sensible à la casse ; Entra ID envoie les identifiants d'objet des groupes, sauf réglage "
                      "contraire)."),
    ('invalide ou expirée', "Retour sans connexion en attente : plus de 10 minutes chez le fournisseur, cookies "
                            "bloqués, autre onglet ou autre nom d'hôte que celui de l'adresse de retour."),
    ('trop volumineuse', "Réponse du fournisseur anormalement grande : vérifier l'URL de l'émetteur."),
    ('JSON invalide', "Le fournisseur ne répond pas en JSON : URL de l'émetteur incorrecte, ou proxy qui intercepte."),
    ('HTTP 404', "Point de terminaison introuvable : vérifier l'URL de l'émetteur (royaume, locataire)."),
    ('HTTP 401', "Authentification du client refusée : identifiant ou secret client."),
)


def diagnose(message):
    """Explication et correction d'une erreur SSO (texte du produit, du socle ou code d'erreur OAuth), sinon ''."""
    text = str(message or '')
    for code, hint in PROVIDER_ERRORS.items():
        if re.search(r'(?<![A-Za-z_])' + code + r'(?![A-Za-z_])', text):
            return hint
    for needle, hint in HINTS:
        if needle in text:
            return hint
    return ''
