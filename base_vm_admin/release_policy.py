"""Local product-release policy. The public bootstrap always remains signed."""
import os
import re
import shlex
import stat
import tempfile
from pathlib import Path
from html import escape

POLICY = Path('/etc/akronym-appliance/product-release-policy')
SIGNERS = Path('/etc/akronym-appliance/signataires-versions')
PRODUCTS = {'ARP': 'REVERSE-PROXY', 'ACM': 'ACM', 'AKROSOC': 'AKROSOC'}
HOST_KEY = 'github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl'
TAG = re.compile(r'v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-beta\.([1-9][0-9]*))?')
SHA = re.compile(r'[0-9a-f]{40}|[0-9a-f]{64}')
SIGNATURE = re.compile(r'(?m)^-----BEGIN [^\r\n]*SIGNATURE-----\s*$')


class ReleaseError(RuntimeError):
    pass


def safe(path, *, private=False, directory=False):
    path = Path(path)
    try:
        s = path.lstat()
        if (not (stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode))
                or s.st_uid != os.geteuid() or s.st_mode & (0o077 if private else 0o022)):
            raise ReleaseError('Fichier de confiance non s\xfbr.')
    except OSError as error:
        raise ReleaseError('Fichier de confiance absent ou inaccessible.') from error
    return path


def mode(path=None):
    """Missing, unreadable or malformed configuration never permits unsigned code."""
    path = Path(path or POLICY)
    try:
        safe(path.parent, directory=True)
        return 'pilot' if safe(path).read_bytes() == b'pilot\n' else 'production'
    except (OSError, ReleaseError):
        return 'production'


def set_mode(selected, *, confirmed=False, path=None):
    if selected not in ('production', 'pilot') or (selected == 'pilot' and confirmed is not True):
        raise ReleaseError('Mode invalide ou confirmation pilote manquante.')
    path = Path(path or POLICY)
    path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    safe(path.parent, directory=True)
    if path.exists() or path.is_symlink():
        safe(path)
    fd, temp = tempfile.mkstemp(prefix='.release-policy-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as handle:
            os.fchmod(handle.fileno(), 0o644)
            handle.write((selected + '\n').encode('ascii'))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
    finally:
        Path(temp).unlink(missing_ok=True)
    return selected


def trusted_signers(*paths):
    for path in paths or (SIGNERS,):
        try:
            p = safe(path)
            if any(line.strip() and not line.lstrip().startswith('#')
                   for line in p.read_text(encoding='ascii').splitlines()):
                return p
        except (ReleaseError, OSError, UnicodeError):
            continue
    return None


def official_url(product):
    return 'git@github.com:AKRONYM-DEV/' + PRODUCTS[product] + '.git'


def pilot_allowed(product, url, tag, selected):
    # ACM has a distinct stable branch. It remains signed even on a pilot VM.
    return (selected == 'pilot' and product in PRODUCTS and url == official_url(product)
            and (product != 'ACM' or '-beta.' in tag))


def pinned_ssh(key, known_hosts):
    key, known_hosts = safe(key, private=True), safe(known_hosts)
    if HOST_KEY not in known_hosts.read_text(encoding='ascii').splitlines():
        raise ReleaseError('Empreinte GitHub AKRONYM absente.')
    return ('ssh -F /dev/null -o BatchMode=yes -o IdentitiesOnly=yes -o ConnectTimeout=15 '
            '-o StrictHostKeyChecking=yes -o GlobalKnownHostsFile=/dev/null '
            '-o HostKeyAlgorithms=ssh-ed25519 -o UserKnownHostsFile=' + shlex.quote(str(known_hosts))
            + ' -i ' + shlex.quote(str(key)))


def verify_tag(git, tag, *, signers=None, unsigned=False):
    """Return immutable commit and signature status, before checkout/execution.
    An invalid signature is NEVER treated as an unsigned tag.
    The supplied git callable raises on non-zero exit.
    """
    if not isinstance(tag, str) or not TAG.fullmatch(tag):
        raise ReleaseError('Version invalide.')
    ref = 'refs/tags/' + tag
    obj = git('rev-parse', '--verify', ref).strip()
    if not SHA.fullmatch(obj):
        raise ReleaseError('Objet Git invalide.')
    kind = git('cat-file', '-t', obj).strip()
    commit = git('rev-parse', '--verify', obj + '^{commit}').strip()
    if not SHA.fullmatch(commit) or kind not in ('commit', 'tag'):
        raise ReleaseError('Commit de version invalide.')
    signed = False
    if kind == 'tag':
        annotation = git('cat-file', 'tag', obj)
        header = annotation.split('\n\n', 1)[0].splitlines()
        if f'tag {tag}' not in header or 'type commit' not in header or f'object {commit}' not in header:
            raise ReleaseError('Nom ou cible du tag incoh\xe9rent.')
        signed = bool(SIGNATURE.search(annotation))
        if signed:
            if '-----BEGIN SSH SIGNATURE-----' not in annotation.splitlines() or not signers:
                raise ReleaseError('Signature pr\xe9sente mais non v\xe9rifiable.')
            try:
                git('-c', 'gpg.format=ssh', '-c', 'gpg.ssh.program=/usr/bin/ssh-keygen',
                    '-c', 'gpg.ssh.allowedSignersFile=' + str(signers), 'verify-tag', obj)
            except Exception as error:
                # The adapter converts command failures; never fall back to unsigned.
                raise ReleaseError('Signature de version invalide ou signataire non autoris\xe9.') from error
    if not signed and not unsigned:
        raise ReleaseError('Version non sign\xe9e : refus\xe9e en mode production.')
    if git('show', commit + ':VERSION').strip() != tag[1:]:
        raise ReleaseError('VERSION ne correspond pas au tag.')
    return {'commit': commit, 'signature': 'signee' if signed else 'pilote'}


def status(*signer_paths, path=None):
    return {'mode': mode(path), 'signers': bool(trusted_signers(*signer_paths))}


def form_html(info, action, csrf, confirmation='', *, note='', readonly=False):
    """Shared security card. All mutation checks still belong to the product."""
    selected = info.get('mode', 'production')
    label = 'Pilote / b\xeata' if selected == 'pilot' else 'Production'
    text = ('<section class="card"><h2>Signature des versions</h2>'
            '<p>Mode local : <strong>' + label + '</strong> ; '
            + ('signataires configur\xe9s' if info.get('signers') else 'aucun signataire configur\xe9') + '.</p>'
            '<p>Production : signature SSH obligatoire. Pilote : versions non sign\xe9es autoris\xe9es uniquement '
            'depuis le d\xe9p\xf4t priv\xe9 AKRONYM authentifi\xe9 ; signature invalide toujours refus\xe9e. '
            'La signature du socle public reste obligatoire.</p>')
    if note:
        text += '<p><small>' + escape(note) + '</small></p>'
    if not readonly:
        text += ('<form method="post" action="' + escape(action, quote=True) + '">'
                 '<input type="hidden" name="csrf" value="' + escape(csrf, quote=True) + '">'
                 '<label>Mode <select name="mode"><option value="production"' + (' selected' if selected == 'production' else '') +
                 '>Production</option><option value="pilot"' + (' selected' if selected == 'pilot' else '') +
                 '>Pilote / b\xeata</option></select></label>'
                 '<label><input type="checkbox" name="allow_unsigned" value="yes" required> '
                 'Je confirme le changement de politique ; en pilote, le d\xe9p\xf4t peut fournir du code non sign\xe9.</label>'
                 + confirmation + '<button>Enregistrer le mode</button></form>')
    return text + '</section>'
