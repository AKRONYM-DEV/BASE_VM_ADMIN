"""Controle d'une version avant installation, commun aux produits. Les versions ne sont pas signees.

Une mise a jour est toujours lancee a la main. Avant installation : depot AKRONYM officiel, cle d'hote GitHub
epinglee, tag bien forme et fichier VERSION identique au tag. Le commit renvoye est celui a installer.
"""
import os
import re
import shlex
import stat
from pathlib import Path

PRODUCTS = {'ARP': 'REVERSE-PROXY', 'ACM': 'ACM', 'AKROSOC': 'AKROSOC', 'AKROKET': 'AKROKET'}
HOST_KEY = 'github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl'
TAG = re.compile(r'v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-beta\.([1-9][0-9]*))?')
SHA = re.compile(r'[0-9a-f]{40}|[0-9a-f]{64}')


class ReleaseError(RuntimeError):
    pass


def safe(path, *, private=False):
    path = Path(path)
    try:
        s = path.lstat()
    except OSError as error:
        raise ReleaseError('Fichier de confiance absent ou inaccessible.') from error
    if not stat.S_ISREG(s.st_mode) or s.st_uid != os.geteuid() or s.st_mode & (0o077 if private else 0o022):
        raise ReleaseError('Fichier de confiance non s\xfbr.')
    return path


def official_url(product):
    return 'git@github.com:AKRONYM-DEV/' + PRODUCTS[product] + '.git'


def check_source(product, url):
    """Depot AKRONYM officiel, en SSH ou en HTTPS (jeton facultatif). Leve ReleaseError sinon."""
    pattern = (r'(?:git@github\.com:|ssh://git@github\.com/|https://(?:[^@/\s]+@)?github\.com/)AKRONYM-DEV/'
               + re.escape(PRODUCTS[product]) + r'(?:\.git)?/?')
    if not isinstance(url, str) or not re.fullmatch(pattern, url.strip(), re.I):
        raise ReleaseError('Source refus\xe9e : d\xe9p\xf4t GitHub AKRONYM officiel requis (' + official_url(product) + ').')


def pinned_ssh(key, known_hosts):
    """Commande SSH de git : github.com uniquement, cle d'hote epinglee, cle de deploiement si elle existe."""
    known_hosts = Path(known_hosts)
    if known_hosts.exists() or known_hosts.is_symlink():
        safe(known_hosts)
        if HOST_KEY not in known_hosts.read_text(encoding='ascii').splitlines():
            raise ReleaseError('Empreinte GitHub AKRONYM absente.')
    else:
        known_hosts.write_text(HOST_KEY + '\n', encoding='ascii')
        known_hosts.chmod(0o644)
    command = ('ssh -F /dev/null -o BatchMode=yes -o ConnectTimeout=15 '
               '-o StrictHostKeyChecking=yes -o GlobalKnownHostsFile=/dev/null '
               '-o HostKeyAlgorithms=ssh-ed25519 -o UserKnownHostsFile=' + shlex.quote(str(known_hosts)))
    if Path(key).exists():
        command += ' -o IdentitiesOnly=yes -i ' + shlex.quote(str(safe(key, private=True)))
    return command


def verify_tag(git, tag):
    """{'commit': ...} a installer : jamais le tag, qui pourrait etre deplace entre le controle et l'installation.
    git(*args) renvoie la sortie et leve une exception en cas d'echec."""
    if not isinstance(tag, str) or not TAG.fullmatch(tag):
        raise ReleaseError('Version invalide.')
    commit = git('rev-parse', '--verify', 'refs/tags/' + tag + '^{commit}').strip()
    if not SHA.fullmatch(commit):
        raise ReleaseError('Commit de version invalide.')
    if git('show', commit + ':VERSION').strip() != tag[1:]:
        raise ReleaseError('VERSION ne correspond pas au tag.')
    return {'commit': commit}


def version_key(value):
    """Clé de tri d'une version (vX.Y.Z ou X.Y.Z, -beta.N avant la version stable) ; None si elle est invalide."""
    match = TAG.fullmatch('v' + str(value or '').removeprefix('v'))
    if not match:
        return None
    major, minor, patch, beta = match.groups()
    return int(major), int(minor), int(patch), int(beta is None), int(beta or 0)


def changelog(text):
    """{version: notes} d'un CHANGELOG.md dont les titres sont « ## X.Y.Z »."""
    result, current, rows = {}, None, []
    for line in text.splitlines():
        if line.startswith('## '):
            if current:
                result[current] = '\n'.join(rows).strip()
            words = line[3:].split()
            current, rows = (words[0] if words and version_key(words[0]) else None), []
        elif current:
            rows.append(line)
    if current:
        result[current] = '\n'.join(rows).strip()
    return result
