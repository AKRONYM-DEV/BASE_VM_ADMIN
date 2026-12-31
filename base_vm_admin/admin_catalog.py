"""Catalogue d'administration canonique AKRONYM.

Le profil est choisi par le code du produit (jamais par une requête HTTP).
La présence dans le menu ne dispense pas de contrôler session, rôle, CSRF,
réauthentification, configuration HA et autorisation root dans chaque handler.
Les routes historiques restent stables pour éviter toute régression.
"""
import unicodedata
from dataclasses import dataclass
from types import MappingProxyType
from typing import Optional


@dataclass(frozen=True)
class AdminItem:
    key: str
    label: str
    description: str


@dataclass(frozen=True)
class Feature:
    item: AdminItem
    engine: str
    products: Optional[frozenset] = None
    cluster_only: bool = False
    excluded: frozenset = frozenset()

    def applies(self, product, cluster):
        return (self.products is None or product in self.products) and product not in self.excluded and (cluster or not self.cluster_only)


def _feature(key, label, description, engine, products=None, cluster_only=False, excluded=()):
    return Feature(AdminItem(key,label,description),engine,
                   frozenset(products) if products is not None else None,cluster_only,frozenset(excluded))


# Domaines du menu Administration : une fonction appartient à un seul domaine.
# Domaines et fonctions sont affichés par ordre alphabétique, partout pareil.
GROUPS = MappingProxyType({
    "certificats": ("Certificats", ("https", "acm", "pki_admins")),
    "comptes": ("Comptes et connexion", ("users", "sso", "sso_logs")),
    "ha": ("Haute disponibilité", ("ha", "sync")),
    "maintenance": ("Maintenance", ("backups", "cleanup", "verify", "support", "updates")),
    "messagerie": ("Messagerie", ("mail",)),
    "reseau": ("Réseau", ("access", "dns", "network")),
    "securite": ("Sécurité", ("security", "ssh", "cortex", "edl", "vault")),
    "supervision": ("Supervision et journaux", ("alerts", "akrosoc", "history", "audit")),
})


def sort_key(label):
    """Ordre alphabétique français : sans tenir compte des accents ni de la casse."""
    text = unicodedata.normalize("NFKD", label)
    return "".join(c for c in text if not unicodedata.combining(c)).casefold()


# Chaque menu (y compris les extensions historiques) est déclaré UNE fois.
# Les moteurs communs sont importés explicitement par les adaptateurs, jamais
# dynamiquement à partir d'une URL, d'un fichier utilisateur ou d'un formulaire.
FEATURES = (
    _feature("https", "Certificat HTTPS de l'interface", "Certificat présenté par l'interface web.", "tls_admin"),
    _feature("network", "Réseau", "Adresses, masque, passerelle, DNS et NTP.", "network / diagnostics + network adapter"),
    _feature("access", "Accès HTTPS", "Réseaux autorisés vers l'interface.", "access_policy + access adapter"),
    _feature("sso_logs", "Journal SSO", "Connexions, rôles et erreurs OIDC.", "oidc + audit adapter"),
    _feature("sso", "Connexion SSO", "Keycloak, Entra ID, Duo SSO ; MFA chez le fournisseur.", "oidc"),
    _feature("acm", "Certificats depuis ACM", "Récupération et renouvellement automatique des certificats.", "acm_client", excluded=("ACM",)),
    _feature("alerts", "Alertes", "E-mail, Teams, traps SNMP et capteur PRTG.", "notifications"),
    _feature("backups", "Sauvegardes et restauration", "Archives chiffrées, téléchargement, restauration.", "backup_crypto + storage adapter"),
    _feature("history", "Historique de configuration & audit", "Historique et journal des actions.", "history adapter"),
    _feature("security", "Sécurité", "Protection des secrets et authentification.", "diagnostics + security adapter"),
    _feature("ssh", "SSH", "Inventaire et gestion des accès SSH.", "ssh_admin / sshkeys"),
    _feature("cortex", "Installation Cortex", "Installation de l'agent Cortex XDR.", "cortex"),
    _feature("dns", "Outil DNS", "Résolution DNS depuis la VM.", "dns_tool"),
    _feature("verify", "Contrôle de l'installation", "Contrôle des services et de la configuration système.", "diagnostics"),
    _feature("support", "Support et diagnostic", "Archive de diagnostic, debug et capture PCAP.", "support"),
    _feature("updates", "Version et mises à jour", "Versions du produit et paquets Rocky Linux.", "release_policy / os_updates"),
    _feature("users", "Comptes locaux", "Comptes d'administration et authentification.", "identity adapter"),
    _feature("akrosoc", "AkroSOC", "Liaison HTTPS avec AkroSOC : inventaire pour la recherche de CVE et, sur ARP, observations par vhost.", "vm_inventory / ARP observation adapter", ("ARP","ACM","AKROKET")),
    _feature("edl", "Liste de blocage (EDL)", "Adresses publiques qui accumulent les refus, bloquées par le Palo Alto.", "ARP EDL adapter", ("ARP",)),
    _feature("pki_admins", "Administrateurs PKI", "Comptes OpenBao de la PKI interne, distincts des comptes ACM.", "ACM PKI adapter", ("ACM",)),
    _feature("vault", "Coffre OpenBao", "État, déverrouillage et vTPM.", "vault adapter", ("ACM","AKROKET")),
    _feature("mail", "Messagerie Microsoft 365", "Boîte lue et courriels envoyés par le produit.", "m365_mail", ("AKROKET",)),
    _feature("cleanup", "Composants inutiles", "Paquets Rocky Linux à retirer de la VM : Cockpit, bureau, impression…", "cleanup"),
    _feature("audit", "Journal d’audit", "Connexions et actions des administrateurs.", "ACM audit adapter", ("ACM",)),
    _feature("sync", "Synchronisation du cluster", "Comparaison de la réplication et des fichiers appliqués.", "ACM replication adapter", ("ACM",), True),
    _feature("ha", "Haute disponibilité", "État, bascule contrôlée et adresses du cluster.", "ACM HA adapter", ("ACM",), True),
)
BY_KEY = MappingProxyType({feature.item.key:feature for feature in FEATURES})
# Ancienne API générique, pour les consommateurs 0.7.4/0.7.5 : même périmètre et ordre.
COMMON_ITEMS = tuple(f.item for f in FEATURES[:17])

# Ce ne sont que les anciennes URLs d'entrée vers les contrôleurs existants,
# pas une autorisation root ni une permission de modifier leurs opérations.
_ROUTES = {
    "ARP": {
        "https":"/admin/https","network":"/admin/reseau","access":"/admin/access",
        "sso_logs":"/admin/sso/logs","sso":"/admin/sso","acm":"/admin/acm",
        "alerts":"/admin/alerts","backups":"/admin/backups","history":"/history",
        "security":"/admin/securite","ssh":"/admin/ssh","cortex":"/admin/cortex","dns":"/admin/dns",
        "verify":"/admin/verify","support":"/admin/support","updates":"/admin/updates","cleanup":"/admin/composants","users":"/users",
        "akrosoc":"/admin/akrosoc","edl":"/admin/edl",
    },
    "ACM": {
        "https":"/admin/https","network":"/admin/reseau","access":"/admin/access-https",
        "sso_logs":"/admin/sso/journal","sso":"/admin/sso","alerts":"/admin/alerts",
        "backups":"/admin/backups","history":"/admin/versions","security":"/admin/security",
        "ssh":"/admin/ssh","cortex":"/admin/cortex","dns":"/admin/dns","verify":"/admin/verify",
        "support":"/admin/support","updates":"/admin/updates","cleanup":"/admin/composants","users":"/admin/password",
        "pki_admins":"/pki/administrateurs",
        "akrosoc":"/admin/akrosoc","vault":"/admin/coffre","audit":"/admin/audit","sync":"/admin/synchronisation","ha":"/admin/reseau#cluster",
    },
    "AKROSOC": {
        "https":"/admin/https","network":"/admin/reseau","access":"/admin/access-https",
        "sso_logs":"/admin/sso/logs","sso":"/admin/sso","acm":"/admin/acm",
        "alerts":"/admin/alerts","backups":"/admin/backups","history":"/admin/history",
        "security":"/admin/security","ssh":"/admin/ssh","cortex":"/admin/cortex","dns":"/admin/dns",
        "verify":"/admin/verify","support":"/admin/support","updates":"/admin/updates","cleanup":"/admin/composants","users":"/admin/users",
    },
    "AKROKET": {
        "https":"/admin/https","access":"/admin/access","sso":"/admin/sso","sso_logs":"/admin/sso/logs","users":"/admin/users",
        "backups":"/admin/backups","history":"/admin/history","verify":"/admin/verify","vault":"/admin/coffre","updates":"/admin/updates",
        "network":"/admin/reseau","acm":"/admin/acm","alerts":"/admin/alerts","security":"/admin/security","ssh":"/admin/ssh","cortex":"/admin/cortex",
        "dns":"/admin/dns","support":"/admin/support","cleanup":"/admin/composants","akrosoc":"/admin/akrosoc","mail":"/admin/messagerie",
    },
}
ROUTES = MappingProxyType({product:MappingProxyType(routes) for product,routes in _ROUTES.items()})
ARP_READER = frozenset(("acm","alerts","history","security","cortex","dns","edl"))
ACM_PASSIVE_LOCAL = frozenset(("network","alerts","security","ssh","cortex","verify","support","updates","vault","audit","sync","ha"))
# Documentation de ce qui manque réellement (pas de fausses routes).
PARTIAL = MappingProxyType({
    "ARP":MappingProxyType({}),
    "ACM":MappingProxyType({}),
    "AKROSOC":MappingProxyType({
        "history":"Versions et audit ; retour arrière par sauvegarde",
    }),
    "AKROKET":MappingProxyType({}),
})
PRODUCTS = tuple(ROUTES)


@dataclass(frozen=True)
class Entry:
    item: AdminItem
    route: Optional[str]
    engine: str
    partial: Optional[str] = None


def normalize(product):
    if not isinstance(product,str) or product.upper() not in ROUTES:
        raise ValueError("Profil d'administration inconnu.")
    return product.upper()


def entries(product, *, role="admin", cluster=False, include_missing=False):
    """Profil filtré : pas de fonctions d'un autre produit ni de droits implicites.

    include_missing n'est destiné qu'au diagnostic/à la feuille de route.
    Les lecteurs ne voient jamais des capacités administrateur non intégrées.
    """
    product=normalize(product)
    if role not in ("admin","reader"):
        return ()
    if role=="reader" and product!="ARP":
        return ()
    result=[]
    for f in FEATURES:
        key=f.item.key
        if not f.applies(product,cluster) or (role=="reader" and key not in ARP_READER):
            continue
        route=ROUTES[product].get(key)
        if not route and (not include_missing or role!="admin"):
            continue
        result.append(Entry(f.item,route,f.engine,PARTIAL[product].get(key)))
    return tuple(result)


def grouped(product, **options):
    """((titre du domaine, (Entry, ...)), ...) : domaines vides omis, ordre alphabétique."""
    profile = {entry.item.key: entry for entry in entries(product, **options)}
    result = []
    for title, keys in GROUPS.values():
        found = sorted((profile[key] for key in keys if key in profile), key=lambda e: sort_key(e.item.label))
        if found:
            result.append((title, tuple(found)))
    return tuple(sorted(result, key=lambda group: sort_key(group[0])))


def route_map(product, **options):
    return {entry.item.key:entry.route for entry in entries(product,**options) if entry.route}


def passive_states(product, *, cluster=False):
    """États informatifs du nœud ACM secondaire ; garde HA inchangée."""
    if normalize(product)!="ACM" or not cluster:
        raise ValueError("Profil secondaire réservé au cluster ACM.")
    return {key: ("info","Disponible ici") if key in ACM_PASSIVE_LOCAL else ("info","Via primaire")
            for key in route_map(product,cluster=True)}


def validate_catalog():
    if len(BY_KEY)!=len(FEATURES):
        raise ValueError("Clé d'administration en double.")
    placed=[key for _,keys in GROUPS.values() for key in keys]
    if sorted(placed)!=sorted(BY_KEY):
        raise ValueError("Chaque fonction doit appartenir à un seul domaine du menu.")
    for product,routes in ROUTES.items():
        seen=set()
        for key,path in routes.items():
            if key not in BY_KEY or not BY_KEY[key].applies(product,True):
                raise ValueError("Fonction non autorisée pour ce profil.")
            if (not path.startswith("/") or path.startswith("//") or "\\" in path
                    or any(ord(char)<32 for char in path) or path in seen):
                raise ValueError("Route d'administration invalide ou dupliquée.")
            seen.add(path)
        if not set(PARTIAL[product]).issubset(routes):
            raise ValueError("Fonction partielle sans route.")
    if not ARP_READER.issubset(ROUTES["ARP"]) or not ACM_PASSIVE_LOCAL.issubset(ROUTES["ACM"]):
        raise ValueError("Profil de droits/portée incohérent.")


validate_catalog()
