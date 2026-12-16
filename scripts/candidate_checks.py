"""Assertions shared by packaged CLI, numeric and metadata validation."""
import base64
import copy
import io
import json
import stat
import tarfile

RPM_QUERY_FORMAT = '[%{FILENAMES}\t%{FILEMODES}\t%{FILEUSERNAME}\t%{FILEGROUPNAME}\t%{FILEFLAGS}\n]'
WARNING = 'Legacy v1 signature is valid; rollback results are not authenticated.'
# These failures return before verify.go constructs its result body.
EARLY_ERRORS = {'unsigned-errored', 'unsigned-recovered', 'empty-key-id',
                'malformed-key-id', 'missing-key', 'malformed-pem'}


def check_cli_result(result, valid, accepted, version, fmt, quiet, name='', reason=''):
    assert result['exit'] == (0 if accepted else 1), result
    assert (WARNING in result['stderr']) == (valid and version == 'v1'), result
    if not valid:
        assert reason.lower() in (result['stderr'] + result['stdout']).lower(), result
    if quiet:
        assert result['stdout'] == '', result
    elif fmt == 'json' and name in EARLY_ERRORS:
        assert not valid and not accepted and result['stdout'] == '', result
    elif fmt == 'json':
        # Missing output cannot count as a passing verifier result.
        body = json.loads(result['stdout'])
        assert body['valid'] is valid and body['accepted'] is accepted, result
        assert body['rollback_results_authenticated'] is (valid and version == 'v2'), result
        assert (WARNING in body.get('warnings', [])) == (valid and version == 'v1'), result
        if name == 'key-id-warning':
            assert 'signing_key_id_mismatch' in body.get('warnings', []), result
    elif valid:
        assert 'status:          VALID' in result['stdout'], result
        assert ('accepted:        ' + str(accepted).lower()) in result['stdout'], result
    if not valid:
        assert '"rollback_results_authenticated":true' not in result['stdout'], result


def check_numeric_signature(entry, verifier):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    envelope = entry['envelope']
    public = Ed25519PublicKey.from_public_bytes(base64.b64decode(entry['public_key']))
    signature = base64.b64decode(entry['signature'])
    tag = b'kensa-evidence-envelope-' + envelope['schema_version'].encode() + b'\0'
    public.verify(signature, tag + verifier.canonical(envelope))
    changed = copy.deepcopy(envelope)
    token = changed['pre_state_bundle'][0]['Data']['number']
    changed['pre_state_bundle'][0]['Data']['number'] = verifier.JSONNumber(
        '1.00000000000000001' if token == '1.0' else '123456789.123456789012345678901')
    try:
        public.verify(signature, tag + verifier.canonical(changed))
    except InvalidSignature:
        return
    raise AssertionError('Python accepted numeric tampering: ' + entry['name'])


def check_sudoers(mode, owner, group, is_config):
    if mode & 0o7777 != 0o440 or owner not in (0, 'root') or group not in (0, 'root') or not is_config:
        raise AssertionError('expected 0440 root:root config file')


FRAGMENT = '/etc/sudoers.d/kensa-systemd-helper'


def one_regular(archive, path):
    entries = [m for m in archive if '/' + m.name.removeprefix('./').lstrip('/') == path]
    if len(entries) != 1 or not entries[0].isreg():
        raise ValueError('expected one regular file: ' + path)
    return entries[0]


def check_deb_sudoers(files, control):
    with tarfile.open(fileobj=io.BytesIO(files)) as archive:
        item = one_regular(archive, FRAGMENT)
    with tarfile.open(fileobj=io.BytesIO(control)) as archive:
        conf = archive.extractfile(one_regular(archive, '/conffiles')).read().decode().splitlines()
    check_sudoers(item.mode, item.uid, item.gid, conf.count(FRAGMENT) == 1)
    return dict(path=FRAGMENT, mode=item.mode, uid=item.uid, gid=item.gid, conffile=True)


def check_rpm_sudoers(output):
    rows = [line.split('\t') for line in output.splitlines() if line.partition('\t')[0] == FRAGMENT]
    if len(rows) != 1 or len(rows[0]) != 5 or not stat.S_ISREG(int(rows[0][1])):
        raise ValueError('expected one regular RPM fragment')
    _, mode, user, group, flags = rows[0]
    if int(flags) < 0 or int(flags) & 64:  # RPMFILE_GHOST carries no payload.
        raise ValueError('invalid RPM file flags')
    check_sudoers(int(mode), user, group, int(flags) & 1)


def corpus_payload(root, archive, source):
    """Return the extracted corpus after comparing its marker to VERSION."""
    if archive.name.endswith('_with-rules.tar.gz'):
        corpus = root / 'rules'
    elif archive.name.startswith('kensa-rules_'):
        corpus = root / 'usr/share/kensa/rules'
    else:
        return None
    marker = (corpus / '.corpus-version').read_bytes()
    if marker != (source / 'rules/.corpus-version').read_bytes():
        raise ValueError('packaged corpus marker differs from source')
    if marker.strip() != (source / 'VERSION').read_bytes().strip():
        raise ValueError('packaged corpus marker differs from VERSION')
    return corpus
