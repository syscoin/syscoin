"""Stage only the three reviewed executables. Never execute an archive member here."""
import hashlib
import io
import json
from pathlib import Path
import tarfile
import zipfile

if not __debug__:
    raise SystemExit('Run this check without Python optimization')

HEAD = '9e65ae99a34b4b1db39027c453fd34180c1c1d41'
RUN = 50368129094
JOB = 155388534582
ARTIFACT = 17265892355
ARCHIVE = '39ade42a950c1e1bca08889d719aa3a40cb207268b07b99eb9493db482a6e4eb'
DIST = 'ba957929ecf9723d12454be24ff057f7b244cec2aa67b00f7dd210b04822b2b9'
# The archive label is git describe. Both packaged Core executables report 6.0.0.
LABEL = '5.1.3-773-g9e65ae99a34b'
PLATFORM = 'x86_64-linux-gnu'
BINARIES = {
    'syscoind': '21bc2d7fde2f5ab1e6bb6495ee539f1ba365add994e86c7fdb8195883020e3f7',
    'sysgeth': '55e315dd489da3ea8a492a36ca06d492c311c59a9f07fe0665ad2f699d00406b',
    'syscoin-cli': 'de085f2bebc95000d4e0d4a36c9f35545d23f1b6c0e89a19347dd8a65c8e44e0',
}


def stage():
    run = json.loads(Path('run.json').read_bytes())
    job = json.loads(Path('job.json').read_bytes())
    artifact = json.loads(Path('artifact.json').read_bytes())
    assert run['id'] == RUN and run['run_attempt'] == 1
    assert run['repository']['full_name'] == 'syscoin/syscoin' and run['repository']['private'] is False
    assert run['head_sha'] == HEAD and run['path'] == '.github/workflows/guix-build.yml'
    assert job['id'] == JOB and job['run_id'] == RUN and job['head_sha'] == HEAD
    assert job['name'] == 'build (' + PLATFORM + ')'
    for item in (run, job):
        assert item['status'] == 'completed' and item['conclusion'] == 'success'
    assert artifact['id'] == ARTIFACT and artifact['expired'] is False
    assert artifact['name'] == 'guix-artifacts-' + PLATFORM
    assert artifact['workflow_run']['id'] == RUN and artifact['workflow_run']['head_sha'] == HEAD
    assert artifact['digest'] == 'sha256:' + ARCHIVE
    print(f'Guix run={RUN} job={JOB} success head={HEAD} artifact={ARTIFACT}', flush=True)

    archive = Path('artifact.zip')
    assert artifact['size_in_bytes'] == archive.stat().st_size == 148315868
    with archive.open('rb') as f:
        assert hashlib.file_digest(f, 'sha256').hexdigest() == ARCHIVE
    package = f'syscoin-{LABEL}-{PLATFORM}.tar.gz'
    with zipfile.ZipFile(archive) as z:
        dist = z.read(f'guix-build-{LABEL}/output/{PLATFORM}/{package}')
    assert hashlib.sha256(dist).hexdigest() == DIST
    print(f'archive_sha256={ARCHIVE} distribution_sha256={DIST}', flush=True)

    target = Path('bundle/bin')
    target.mkdir(mode=0o700, parents=True)
    with tarfile.open(mode='r:gz', fileobj=io.BytesIO(dist)) as tar:
        for name, expected in BINARIES.items():
            entry = tar.getmember(f'syscoin-{LABEL}/bin/{name}')
            assert entry.isfile() and entry.mode & 0o111
            with tar.extractfile(entry) as source:
                payload = source.read()
            assert hashlib.sha256(payload).hexdigest() == expected
            assert payload.startswith(b'\x7fELF\x02\x01') and int.from_bytes(payload[18:20], 'little') == 62
            dest = target / name
            with dest.open('xb') as f:
                f.write(payload)
            dest.chmod(0o500)
            print(f'{name} sha256={expected} ELF64 x86-64', flush=True)


if __name__ == '__main__':
    stage()
