"""OpenID Connect : jeton d'identité, formulaire, requête d'autorisation, rôles, diagnostic du journal SSO."""
import base64
import json
from pathlib import Path
import sys
import time
import unittest
from unittest import mock
from urllib.parse import parse_qs, urlsplit

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from base_vm_admin import oidc  # noqa: E402

try:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils
except ImportError:          # pragma: no cover
    rsa = None


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def jwt(key, algorithm, claims, kid=None):
    head = b64(json.dumps({'alg': algorithm, 'kid': kid or algorithm}).encode())
    body = b64(json.dumps(claims).encode())
    signed = f'{head}.{body}'.encode()
    if algorithm == 'RS256':
        signature = key.sign(signed, padding.PKCS1v15(), hashes.SHA256())
    elif algorithm == 'PS256':
        signature = key.sign(signed, padding.PSS(padding.MGF1(hashes.SHA256()), 32), hashes.SHA256())
    else:
        r, s = utils.decode_dss_signature(key.sign(signed, ec.ECDSA(hashes.SHA256())))
        signature = r.to_bytes(32, 'big') + s.to_bytes(32, 'big')
    return f'{head}.{body}.{b64(signature)}'


CONFIG = {'issuer': 'https://idp.example/realms/akronym', 'client_id': 'arp', 'username_claim': 'preferred_username',
          'groups_claim': 'groups', 'allowed_users': ['alice'], 'allowed_groups': ['arp-admins'],
          'reader_users': ['robert'], 'reader_groups': ['arp-lecteurs'], 'scopes': ['openid', 'email'],
          'metadata': {'authorization_endpoint': 'https://idp.example/auth?kc=1'}}


@unittest.skipIf(rsa is None, 'cryptography absent')
class IdToken(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rsa = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.ec = ec.generate_private_key(ec.SECP256R1())
        r, e = cls.rsa.public_key().public_numbers(), cls.ec.public_key().public_numbers()
        cls.jwks = {'keys': [
            {'kty': 'RSA', 'kid': 'RS256', 'n': b64(r.n.to_bytes(256, 'big')), 'e': b64(b'\x01\x00\x01')},
            {'kty': 'RSA', 'kid': 'PS256', 'n': b64(r.n.to_bytes(256, 'big')), 'e': b64(b'\x01\x00\x01')},
            {'kty': 'EC', 'kid': 'ES256', 'crv': 'P-256', 'x': b64(e.x.to_bytes(32, 'big')), 'y': b64(e.y.to_bytes(32, 'big'))},
            {'kty': 'RSA', 'kid': 'enc', 'use': 'enc', 'n': 'AQAB', 'e': 'AQAB'}]}

    def claims(self, **changes):
        now = time.time()
        return {'iss': CONFIG['issuer'], 'aud': 'arp', 'exp': now + 300, 'iat': now, 'nonce': 'n' * 40,
                'preferred_username': 'bob', 'groups': ['/equipe/arp-admins'], **changes}

    def test_accepted_algorithms_and_roles(self):
        for algorithm, key in (('RS256', self.rsa), ('PS256', self.rsa), ('ES256', self.ec)):
            with self.subTest(algorithm):
                claims = oidc.validate_id_token(jwt(key, algorithm, self.claims()), CONFIG, self.jwks, 'n' * 40)
                self.assertEqual(oidc.authorized(CONFIG, claims), ('bob', 'admin'))   # chemin Keycloak complet
        self.assertEqual(oidc.authorized(CONFIG, {'preferred_username': 'robert'}), ('robert', 'lecteur'))
        self.assertEqual(oidc.authorized(CONFIG, {'preferred_username': 'x', 'groups': 'arp-lecteurs'}), ('x', 'lecteur'))
        self.assertEqual(oidc.authorized(CONFIG, {'preferred_username': 'eve', 'groups': ['autres']}), ('eve', None))
        self.assertEqual(oidc.authorized(CONFIG, {'groups': ['arp-admins']}), ('utilisateur SSO', 'admin'))

    def test_refused_tokens(self):
        token = jwt(self.rsa, 'RS256', self.claims())
        head, body, signature = token.split('.')
        forged = '.'.join((head, b64(json.dumps(self.claims(preferred_username='alice')).encode()), signature))
        refused = {
            'Signature': (forged, 'n' * 40),
            'refusé': (b64(json.dumps({'alg': 'none'}).encode()) + '.' + body + '.', 'n' * 40),
            'HS256': (b64(json.dumps({'alg': 'HS256'}).encode()) + '.' + body + '.x', 'n' * 40),
            'Nonce': (token, 'x' * 40),
            'expiré': (jwt(self.rsa, 'RS256', self.claims(exp=time.time() - 600)), 'n' * 40),
            'futur': (jwt(self.rsa, 'RS256', self.claims(iat=time.time() + 600)), 'n' * 40),
            'Audience': (jwt(self.rsa, 'RS256', self.claims(aud=['arp', 'autre'])), 'n' * 40),
            'Émetteur': (jwt(self.rsa, 'RS256', self.claims(iss='https://autre')), 'n' * 40),
            'introuvable': (jwt(self.rsa, 'RS256', self.claims(), kid='inconnue'), 'n' * 40),
            'mal formé': ('abc', 'n' * 40),
        }
        for label, (candidate, nonce) in refused.items():
            with self.subTest(label), self.assertRaises(oidc.OidcError) as error:
                oidc.validate_id_token(candidate, CONFIG, self.jwks, nonce)
            if label != 'HS256':
                self.assertIn(label, str(error.exception))
        multi = jwt(self.rsa, 'RS256', self.claims(aud=['arp', 'autre'], azp='arp'))
        self.assertEqual(oidc.validate_id_token(multi, CONFIG, self.jwks, 'n' * 40)['azp'], 'arp')


class Form(unittest.TestCase):
    base = {'issuer': 'https://idp/realms/x/', 'client_id': 'a', 'client_secret': 's'}

    def test_validation(self):
        for values in ({'issuer': 'http://idp', 'client_id': 'a', 'client_secret': 's'},
                       dict(self.base, enabled='on'), dict(self.base, ca_pem='-----BEGIN PRIVATE KEY-----'),
                       dict(self.base, client_secret=''), dict(self.base, allowed_users='a;b c$'),
                       dict(self.base, username_claim='a b'), dict(self.base, label='é' * 3)):
            with self.subTest(values=values), self.assertRaises(oidc.OidcError):
                oidc.parse_form(values, None)
        config, secret = oidc.parse_form(dict(self.base, enabled='on', reader_groups='lecteurs', scopes='email'), None)
        self.assertEqual((config['issuer'], config['reader_groups'], config['scopes'][0], secret),
                         ('https://idp/realms/x', ['lecteurs'], 'openid', 's'))
        config, secret = oidc.parse_form(dict(self.base, client_secret='', allowed_groups='acm-admins\nops',
                                              enabled='on'), {'client_id': 'a'}, readers=False)
        self.assertEqual((config['allowed_groups'], secret), (['acm-admins', 'ops'], None))
        self.assertNotIn('reader_users', config)
        with self.assertRaises(oidc.OidcError) as error:
            oidc.parse_form(dict(self.base, allowed_users='a b$'), None, readers=False)
        self.assertIn('Utilisateurs autorisés', str(error.exception))

    def test_technicians(self):
        config, _ = oidc.parse_form(dict(self.base, enabled='on', technician_groups='tech', reader_groups='vue'), None, technicians=True)
        def role(*groups):
            return oidc.authorized(config, {'preferred_username': 'x', 'groups': list(groups)})[1]
        self.assertEqual((role('tech'), role('vue', '/equipe/tech'), role('vue'), role('autre')), ('technicien', 'technicien', 'lecteur', None))
        ignored, _ = oidc.parse_form(dict(self.base, reader_groups='vue', technician_groups='tech'), None)
        self.assertNotIn('technician_groups', ignored)                      # ACM, ARP et AkroSOC inchangés
        self.assertIn('ne contient pas', oidc.refusal_reason({**config, 'reader_groups': []}, {'preferred_username': 'x'}))

    def test_authorization_request(self):
        login = oidc.authorization_request(CONFIG, 'https://arp.example.test/cb')
        query = parse_qs(urlsplit(login['url']).query)
        self.assertTrue(login['url'].startswith('https://idp.example/auth?kc=1&'))
        self.assertEqual((query['state'], query['nonce'], query['code_challenge_method']),
                         ([login['state']], [login['nonce']], ['S256']))
        self.assertEqual(query['code_challenge'][0],
                         oidc.b64url(__import__('hashlib').sha256(login['verifier'].encode()).digest()))
        self.assertNotIn('prompt', query)
        self.assertNotIn(login['binding'], login['url'])
        reauth = parse_qs(urlsplit(oidc.authorization_request(CONFIG, 'https://x/cb', 'reauth')['url']).query)
        self.assertEqual((reauth['prompt'], reauth['max_age']), (['login'], ['0']))
        self.assertTrue(oidc.valid_state(login['state'], login['binding']))
        self.assertFalse(oidc.valid_state(login['state'], None))
        self.assertFalse(oidc.valid_state('court', login['binding']))


class Network(unittest.TestCase):
    def test_discover(self):
        metadata = {'issuer': CONFIG['issuer'], 'authorization_endpoint': 'https://idp.example/a',
                    'token_endpoint': 'https://idp.example/t', 'jwks_uri': 'https://idp.example/k',
                    'token_endpoint_auth_methods_supported': ['client_secret_post']}
        with mock.patch.object(oidc, 'fetch', return_value=metadata):
            self.assertEqual(oidc.discover(CONFIG)['auth_method'], 'client_secret_post')
        for change in ({'issuer': 'https://autre'}, {'jwks_uri': 'http://idp/k'}, {'response_types_supported': ['token']},
                       {'token_endpoint_auth_methods_supported': ['private_key_jwt']}):
            with self.subTest(change=change), mock.patch.object(oidc, 'fetch', return_value=dict(metadata, **change)), \
                    self.assertRaises(oidc.OidcError):
                oidc.discover(CONFIG)


class Journal(unittest.TestCase):
    def test_refusal_reason(self):
        self.assertIn('absents', oidc.refusal_reason(CONFIG, {}))
        self.assertIn('ne contient pas', oidc.refusal_reason(CONFIG, {'preferred_username': 'eve'}))
        self.assertIn('ne correspond', oidc.refusal_reason(CONFIG, {'preferred_username': 'eve', 'groups': []}))
        self.assertNotIn('autres', oidc.refusal_reason(CONFIG, {'preferred_username': 'eve', 'groups': ['autres']}))

    def test_diagnose(self):
        cases = {
            'Le fournisseur a répondu HTTP 400 invalid_grant': 'adresse de retour',
            'Connexion refusée par le fournisseur : access_denied': 'Affectation requise',
            'Le fournisseur a répondu HTTP 401 invalid_client': 'secret',
            "Jeton d'identité expiré (vérifier l'horloge NTP).": 'NTP',
            'Audience du jeton inattendue.': 'identifiant client',
            "L'émetteur annoncé (https://x) diffère de l'URL saisie.": '/v2.0',
            'Fournisseur injoignable (gaierror). Vérifier le DNS': 'pare-feu',
            'Réponse SSO invalide ou expirée. Recommencer la connexion.': '10 minutes',
            "Attribut preferred_username absent du jeton d’identité et aucun groupe autorisé.": 'upn',
            oidc.refusal_reason(CONFIG, {'preferred_username': 'eve'}): 'Group Membership',
            oidc.refusal_reason(CONFIG, {'preferred_username': 'eve', 'groups': []}): 'sensible à la casse',
        }
        for message, expected in cases.items():
            with self.subTest(message=message):
                self.assertIn(expected, oidc.diagnose(message))
        self.assertEqual(oidc.diagnose('Session ouverte'), '')
        self.assertEqual(oidc.diagnose(None), '')
        self.assertEqual(len(oidc.STAGES), 6)


if __name__ == '__main__':
    unittest.main()
