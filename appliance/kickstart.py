#!/usr/bin/python3 -I
"""Kickstart de l'appliance commune : remplace les valeurs @...@ de appliance/akronym.ks.

    python3 -I appliance/kickstart.py akronym.ks ks.cfg ROCKY_URL BASE_TAG ARP_TAG ARP_ORIGIN arp.bundle \\
        ACM_TAG ACM_ORIGIN acm.bundle choix-produit.py akronym-premier-demarrage.service BASE_VERSION SIGNATAIRES
Fichiers embarqués en base64 (dépôts en git bundle : aucun identifiant GitHub dans la VM).
"""
import base64
import re
import sys
import subprocess
from pathlib import Path


def encoded(path):
    with open(path, 'rb') as handle:
        return base64.encodebytes(handle.read()).decode().strip()


def render(template, values):
    text = template
    for key, value in values.items():
        text = text.replace('@' + key + '@', value)
    left = sorted(set(re.findall(r'@[A-Z0-9_]+@', text)))
    if left:
        raise ValueError('Valeurs non remplacées dans le kickstart : ' + ', '.join(left))
    return text


def signers(path):
    """N'embarquer que des clés publiques SSH, jamais de clé privée ni d'identifiant GitHub."""
    if path == '-':
        return '# Aucun signataire configure : deploiement hors ligne.\n'
    result = []
    for line in Path(path).read_text(encoding='ascii').splitlines():
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        fields = line.split()
        if len(fields) < 2 or not re.fullmatch(r'ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)', fields[0]):
            raise ValueError('Cle publique SSH invalide dans --signataires.')
        public = ' '.join(fields[:2])
        proc = subprocess.run(('ssh-keygen', '-l', '-f', '-'), input=public + '\n',
                              capture_output=True, text=True, timeout=10)
        if proc.returncode:
            raise ValueError('Cle publique SSH invalide dans --signataires.')
        result.append(f'akronym namespaces="git" {public}')
    if not result:
        raise ValueError('Aucune cle publique de signature dans --signataires.')
    return '\n'.join(result) + '\n'


def main(argv):
    if len(argv) != 15:
        sys.exit(__doc__)
    (source, target, rocky, base_tag, arp_tag, arp_origin, arp_bundle, acm_tag, acm_origin, acm_bundle,
     choice, service, base_version, signer_path) = argv[1:]
    for value in (rocky, base_tag, arp_tag, arp_origin, acm_tag, acm_origin):
        if not re.fullmatch(r"[A-Za-z0-9./:@_+-]+", value):
            sys.exit(f'Valeur refusée : {value!r}')
    if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', base_version):
        sys.exit('BASE_VERSION invalide.')
    try:
        trusted = base64.encodebytes(signers(signer_path).encode('ascii')).decode().strip()
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        sys.exit(str(exc))
    with open(source, encoding='ascii') as handle:
        template = handle.read()
    text = render(template, {'ROCKY_URL': rocky, 'BASE_TAG': base_tag, 'ARP_TAG': arp_tag, 'ARP_ORIGIN': arp_origin,
                             'ARP_BUNDLE_B64': encoded(arp_bundle), 'ACM_TAG': acm_tag, 'ACM_ORIGIN': acm_origin,
                             'ACM_BUNDLE_B64': encoded(acm_bundle), 'CHOIX_B64': encoded(choice),
                             'SERVICE_B64': encoded(service), 'BASE_VERSION': base_version, 'SIGNERS_B64': trusted})
    with open(target, 'w', encoding='ascii') as handle:
        handle.write(text)


if __name__ == '__main__':
    main(sys.argv)
