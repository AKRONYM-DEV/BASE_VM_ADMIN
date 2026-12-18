"""
Outil de résolution DNS (Administration › Outil DNS), commun à ACM et ARP.

Exécuté sur la VM choisie, pour voir ce qu'elle résout vraiment : nom d'un backend, DNS scindé, filtrage du
pare-feu. Serveur au choix (résolveurs de la VM par défaut), UDP ou TCP, récursion ou question directe à
l'autorité, DNS sur HTTPS (doh-google, doh-cloudflare). Bibliothèque standard uniquement.

    lookup(nom, type, serveur, port, transport, récursion)          dict JSON-sérialisable
    python3 -I dns_tool.py NOM TYPE SERVEUR|- PORT udp|tcp 1|0       même résultat en JSON (outil root du produit)
"""
import json
from pathlib import Path
import re
import secrets
import socket
import ssl
import struct
import sys
from urllib.error import URLError
from urllib.parse import quote
from urllib.request import HTTPSHandler, ProxyHandler, Request, build_opener

DOH = (('Google', 'https://dns.google/resolve'), ('Cloudflare', 'https://cloudflare-dns.com/dns-query'))


class DnsError(Exception):
    pass


# ----- Format DNS (RFC 1035) -------------------------------------------------------------------

def encode_name(name):
    out = b''
    for label in name.rstrip('.').split('.'):
        raw = label.encode('ascii')
        if not 0 < len(raw) < 64:
            raise DnsError(f'Nom DNS invalide : {name}')
        out += bytes([len(raw)]) + raw
    return out + b'\0'


def query_packet(name, rtype, ident, recursive=False):
    flags = 0x0100 if recursive else 0  # RD : demande de r\xe9cursion (r\xe9solveur), sinon question \xe0 l'autorit\xe9
    return struct.pack('>HHHHHH', ident, flags, 1, 0, 0, 0) + encode_name(name) + struct.pack('>HH', rtype, 1)


def read_name(data, offset, depth=0):
    labels = []
    while True:
        if offset >= len(data) or depth > 20:
            raise DnsError('R\xe9ponse DNS tronqu\xe9e.')
        length = data[offset]
        if length & 0xC0 == 0xC0:
            pointer = struct.unpack('>H', data[offset:offset + 2])[0] & 0x3FFF
            labels.append(read_name(data, pointer, depth + 1)[0])
            return '.'.join(label for label in labels if label), offset + 2
        offset += 1
        if length == 0:
            return '.'.join(labels), offset
        labels.append(data[offset:offset + length].decode('ascii', 'replace').lower())
        offset += length


def recv_exact(connection, size):
    data = b''
    while len(data) < size:
        chunk = connection.recv(size - len(data))
        if not chunk:
            raise DnsError('Connexion DNS ferm\xe9e.')
        data += chunk
    return data


# ----- DNS sur HTTPS ---------------------------------------------------------------------------

def doh(name, rtype, provider=0, timeout=8):
    label, url = DOH[provider]
    opener = build_opener(ProxyHandler(), HTTPSHandler(context=ssl.create_default_context()))
    request = Request(f'{url}?name={quote(name)}&type={rtype}', headers={'Accept': 'application/dns-json'})
    try:
        with opener.open(request, timeout=timeout) as response:
            reply = json.loads(response.read(256 * 1024))
    except (URLError, OSError, ValueError) as error:
        raise DnsError(f'{label} injoignable ({type(error).__name__}).') from None
    answers = [(item.get('name', '').rstrip('.').lower(), item.get('type'), str(item.get('data', '')))
               for item in reply.get('Answer') or []]
    authority = [(item.get('name', '').rstrip('.').lower(), item.get('type'), str(item.get('data', '')))
                 for item in reply.get('Authority') or []]
    return reply.get('Status', 2), answers, authority


def system_resolvers(path='/etc/resolv.conf'):
    """R\xe9solveurs IPv4 de la VM (ceux du client), dans l'ordre de resolv.conf."""
    found = []
    try:
        for line in Path(path).read_text(encoding='utf-8', errors='replace').splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0] == 'nameserver' and re.fullmatch(r'\d{1,3}(?:\.\d{1,3}){3}', parts[1]):
                found.append(parts[1])
    except OSError:
        pass
    return [server for server in dict.fromkeys(found) if not server.startswith('127.')][:3] or found[:3]


LOOKUP_TYPES = {'A': 1, 'AAAA': 28, 'CNAME': 5, 'MX': 15, 'NS': 2, 'TXT': 16, 'SOA': 6, 'PTR': 12, 'SRV': 33,
                'CAA': 257}
TYPE_NAMES = {value: key for key, value in LOOKUP_TYPES.items()} | {41: 'OPT', 46: 'RRSIG', 43: 'DS', 48: 'DNSKEY'}
RCODES = {0: 'NOERROR', 1: 'FORMERR', 2: 'SERVFAIL', 3: 'NXDOMAIN (nom inexistant)', 4: 'NOTIMP', 5: 'REFUSED (refus\xe9)'}
LOOKUP_NAME = re.compile(r'(?=.{1,253}$)([a-z0-9_*]([a-z0-9_-]{0,61}[a-z0-9])?\.)*[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?')
SERVER = re.compile(r'[A-Za-z0-9.:-]{1,253}')


def decode_rdata(data, offset, rtype, length):
    """Valeur lisible d'un enregistrement (data : message complet, pour les noms compress\xe9s)."""
    rdata = data[offset:offset + length]
    if rtype == 1 and length == 4:
        return socket.inet_ntop(socket.AF_INET, rdata)
    if rtype == 28 and length == 16:
        return socket.inet_ntop(socket.AF_INET6, rdata)
    if rtype in (2, 5, 12):
        return read_name(data, offset)[0] + '.'
    if rtype == 15:
        return f'{struct.unpack(">H", rdata[:2])[0]} {read_name(data, offset + 2)[0]}.'
    if rtype == 33:
        priority, weight, port = struct.unpack('>HHH', rdata[:6])
        return f'{priority} {weight} {port} {read_name(data, offset + 6)[0]}.'
    if rtype == 6:
        mname, position = read_name(data, offset)
        rname, position = read_name(data, position)
        serial, refresh, retry, expire, minimum = struct.unpack('>IIIII', data[position:position + 20])
        return f'{mname}. {rname}. {serial} {refresh} {retry} {expire} {minimum}'
    if rtype == 16:
        parts, position = [], 0
        while position < len(rdata):
            size = rdata[position]
            parts.append('"' + rdata[position + 1:position + 1 + size].decode('ascii', 'replace') + '"')
            position += 1 + size
        return ' '.join(parts)
    if rtype == 257 and length >= 2:
        tag = rdata[2:2 + rdata[1]].decode('ascii', 'replace')
        return f'{rdata[0]} {tag} "{rdata[2 + rdata[1]:].decode("ascii", "replace")}"'
    return '\\# ' + str(length) + (' ' + rdata.hex() if rdata else '')


def parse_full(data, ident):
    if len(data) < 12:
        raise DnsError('R\xe9ponse DNS trop courte.')
    got, flags, questions, *counts = struct.unpack('>HHHHHH', data[:12])
    if got != ident:
        raise DnsError('R\xe9ponse DNS inattendue.')
    offset = 12
    for _ in range(questions):
        offset = read_name(data, offset)[1] + 4
    sections = {}
    for section, count in zip(('answer', 'authority', 'additional'), counts):
        records = []
        for _ in range(count):
            name, offset = read_name(data, offset)
            if offset + 10 > len(data):
                raise DnsError('R\xe9ponse DNS tronqu\xe9e.')
            rtype, _, ttl, length = struct.unpack('>HHIH', data[offset:offset + 10])
            offset += 10
            if offset + length > len(data):
                raise DnsError('R\xe9ponse DNS tronqu\xe9e.')
            if rtype != 41:  # OPT (EDNS) : pas un enregistrement
                records.append({'name': (name or '') + '.', 'type': TYPE_NAMES.get(rtype, f'TYPE{rtype}'), 'ttl': ttl,
                                'value': decode_rdata(data, offset, rtype, length)})
            offset += length
        sections[section] = records
    return {'rcode': RCODES.get(flags & 0x0F, f'code {flags & 0x0F}'), 'aa': bool(flags & 0x0400),
            'tc': bool(flags & 0x0200), 'ra': bool(flags & 0x0080), **sections}


def lookup(name, rtype='A', server='', port=53, transport='udp', recursive=True, timeout=5):
    """R\xe9sout un nom aupr\xe8s du serveur indiqu\xe9 (vide : premier r\xe9solveur de la VM ; doh-google /
    doh-cloudflare : DNS sur HTTPS). Renvoie un dictionnaire pr\xeat \xe0 afficher."""
    import ipaddress
    import time
    name = (name or '').strip().rstrip('.').lower()
    rtype = (rtype or 'A').upper()
    if rtype not in LOOKUP_TYPES:
        raise DnsError('Type d\u2019enregistrement non pris en charge.')
    if rtype == 'PTR':
        try:
            name = ipaddress.ip_address(name).reverse_pointer
        except ValueError:
            pass
    if not LOOKUP_NAME.fullmatch(name):
        raise DnsError('Nom DNS invalide.')
    server = (server or '').strip()
    port = int(port or 53)
    if not 1 <= port <= 65535 or transport not in ('udp', 'tcp'):
        raise DnsError('Port ou transport invalide.')
    started = time.monotonic()
    if server in ('doh-google', 'doh-cloudflare'):
        status, answers, authority = doh(name, LOOKUP_TYPES[rtype], 0 if server == 'doh-google' else 1)
        rows = lambda items: [{'name': owner + '.', 'type': TYPE_NAMES.get(kind, f'TYPE{kind}'), 'ttl': None,
                               'value': value} for owner, kind, value in items]
        return {'name': name, 'type': rtype, 'server': DOH[0 if server == 'doh-google' else 1][1], 'transport': 'https',
                'rcode': RCODES.get(status, f'code {status}'), 'aa': False, 'tc': False, 'ra': True,
                'answer': rows(answers), 'authority': rows(authority), 'additional': [],
                'elapsed': round((time.monotonic() - started) * 1000)}
    if not server:
        resolvers = system_resolvers()
        if not resolvers:
            raise DnsError('Aucun r\xe9solveur DNS configur\xe9 sur la VM (/etc/resolv.conf).')
        server = resolvers[0]
    if not SERVER.fullmatch(server):
        raise DnsError('Serveur DNS : nom ou adresse IP.')
    try:
        family, _, _, _, address = socket.getaddrinfo(server, port, type=socket.SOCK_DGRAM)[0]
    except OSError:
        raise DnsError(f'Serveur DNS {server} introuvable.') from None
    ident = secrets.randbelow(65536)
    packet = query_packet(name, LOOKUP_TYPES[rtype], ident, recursive)
    used = transport
    try:
        if transport == 'udp':
            with socket.socket(family, socket.SOCK_DGRAM) as udp:
                udp.settimeout(timeout)
                udp.sendto(packet, address)
                reply = parse_full(udp.recv(4096), ident)
            if reply['tc']:
                used = 'tcp (r\xe9ponse UDP tronqu\xe9e)'
        if used != 'udp':
            with socket.create_connection(address[:2], timeout=timeout) as tcp:
                tcp.sendall(struct.pack('>H', len(packet)) + packet)
                size = struct.unpack('>H', recv_exact(tcp, 2))[0]
                reply = parse_full(recv_exact(tcp, size), ident)
    except socket.timeout:
        raise DnsError(f'Pas de r\xe9ponse de {server}:{port} en {used.split()[0].upper()} apr\xe8s {timeout} s '
                       '(filtrage r\xe9seau ?).') from None
    except OSError as error:
        raise DnsError(f'{server}:{port} injoignable en {used.split()[0].upper()} ({type(error).__name__}).') from None
    return {'name': name, 'type': rtype, 'server': f'{address[0]}:{port}', 'transport': used,
            'elapsed': round((time.monotonic() - started) * 1000), **reply}




def main(argv):
    if len(argv) != 6:
        print(json.dumps({"error": "usage : NOM TYPE SERVEUR|- PORT udp|tcp 1|0"}))
        return 64
    name, rtype, server, port, transport, rec = argv
    try:
        res = lookup(name, rtype, "" if server == "-" else server, int(port), transport, rec == "1")
    except (DnsError, ValueError) as e:
        print(json.dumps({"error": str(e)}, ensure_ascii=False))
        return 0
    print(json.dumps(res, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
