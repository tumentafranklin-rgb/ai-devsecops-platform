"""Import only normalized fields from the newest completed security workflow."""
import io
import json
import subprocess
import sys
import zipfile
import hashlib
import re
import os
import tempfile
from pathlib import Path


CONTAINER = os.environ.get(
    'SENTINEL_CONTAINER', 'sentinel-workflow'
)


def api(path):
    return subprocess.check_output(['gh', 'api', path], timeout=15)


def normalize(tool, doc):
    if tool == 'checkov':
        for item in doc['results']['failed_checks']:
            lines = item.get('file_line_range') or []
            rule = item['check_id']
            yield dict(tool='Checkov', code=rule, severity=item.get('severity') or 'Unrated',
                       title=item['check_name'], target=item['resource'],
                       location=item['file_path'] + (':' + str(lines[0]) if lines else ''),
                       fix='Set block_public_acls = true and rerun Checkov.' if rule == 'CKV_AWS_53' else 'Review the failed policy and rerun Checkov.')
    else:
        for result in doc['Results']:
            for item in result.get('Vulnerabilities') or []:
                fixed = item.get('FixedVersion')
                yield dict(tool='Trivy', code=item['VulnerabilityID'], severity=item['Severity'],
                           title=item.get('Title') or item['VulnerabilityID'],
                           target=item['PkgName'] + ' ' + item['InstalledVersion'], location=result['Target'],
                           fix='Fixed version: ' + fixed if fixed else 'No fixed version listed. Check the vendor advisory before rebuilding.')


EVIDENCE_FILES = (
    'trivy.json',
    'policy-decision.json',
    'runtime-security.txt',
    'provenance.json',
)


def invalid_evidence(reason):
    return {
        'verification_status': 'INVALID_EVIDENCE',
        'decision': 'BLOCK',
        'evidence_integrity_verified': False,
        'policy_recomputed': False,
        'provenance_authenticated': False,
        'production_authorization_enabled': False,
        'release_authorized': False,
        'error': reason,
    }


def verified_archive(root, artifact, run):
    metadata = artifact.get('workflow_run') or {}

    if str(metadata.get('id')) != str(run['id']):
        raise ValueError('Artifact workflow ID mismatch')

    if metadata.get('head_sha') != run['sha']:
        raise ValueError('Artifact head SHA mismatch')

    digest = artifact.get('digest', '')

    if not re.fullmatch(r'sha256:[0-9a-f]{64}', digest):
        raise ValueError('Missing or invalid archive digest')

    content = api(
        f"{root}/artifacts/{artifact['id']}/zip"
    )

    actual = 'sha256:' + hashlib.sha256(content).hexdigest()

    if actual != digest:
        raise ValueError('Artifact archive digest mismatch')

    return zipfile.ZipFile(io.BytesIO(content))


def resolve_source_commit(root, run, manifest):
    workflow = json.loads(
        api(f"{root}/runs/{run['id']}")
    )

    if str(workflow['id']) != str(run['id']):
        raise ValueError('Workflow ID mismatch')

    if workflow['head_sha'] != run['sha']:
        raise ValueError('Workflow head SHA mismatch')

    if int(workflow['run_attempt']) != int(run['attempt']):
        raise ValueError('Workflow attempt mismatch')

    if workflow['status'] != 'completed':
        raise ValueError('Workflow is not completed')

    source = manifest['source']
    commit = source['commit']

    if str(source['workflow_run_id']) != str(run['id']):
        raise ValueError('Provenance run ID mismatch')

    if not re.fullmatch(r'[0-9a-f]{40}', commit):
        raise ValueError('Invalid source commit')

    if workflow['event'] != 'pull_request':
        if commit != workflow['head_sha']:
            raise ValueError('Source commit mismatch')
        return commit

    merge = json.loads(
        api(f"{root}/../commits/{commit}".replace(
            '/actions/../', '/'
        ))
    )

    parents = [
        parent['sha'] for parent in merge['parents']
    ]

    if (
        merge['sha'] != commit
        or len(parents) != 2
        or parents[1] != workflow['head_sha']
    ):
        raise ValueError('PR merge relationship mismatch')

    return commit


def validate_bundle(archive, run):
    with tempfile.TemporaryDirectory(
        prefix='sentinel-import-'
    ) as directory:
        root = Path(directory)

        for name in EVIDENCE_FILES:
            if archive.namelist().count(name) != 1:
                raise ValueError(
                    'Missing or duplicate evidence: ' + name
                )

            info = archive.getinfo(name)

            if info.file_size > 30000000:
                raise ValueError('Evidence exceeds size limit')

            (root / name).write_bytes(archive.read(info))

        manifest = json.loads(
            (root / 'provenance.json').read_text()
        )

        source_commit = resolve_source_commit(
            f"repos/{run['repo']}/actions",
            run,
            manifest,
        )

        validator = Path(__file__).with_name(
            'validate-evidence.py'
        )

        result = subprocess.run(
            [
                sys.executable, '-B', str(validator),
                str(root), source_commit,
                str(run['id']),
                os.environ['AUTHORITY_TEST_DIR'],
            ],
            capture_output=True,
            text=True,
            timeout=180,
            check=True,
        )

        verified = json.loads(result.stdout)

        if (
            verified.get('verification_status')
            != 'VERIFIED_LAB_EVIDENCE'
            or verified.get('release_authorized') is not False
        ):
            raise ValueError('Invalid validator response')

        return verified


def main(repo):
    read = ['docker','exec',CONTAINER,'node','-e']
    runs = json.loads(subprocess.check_output(read + ["process.stdout.write(require('fs').readFileSync('/app/data/sentinel-store.json'))"]))['pipelineRuns']
    run = next((r for r in runs if r['repo']==repo and r['status']=='completed' and r['name']=='DevSecOps security gates'), None)
    if not run:
        return
    key = [repo, run['id'], run['attempt']]
    old = subprocess.check_output(read + ["const fs=require('fs'),f='/app/data/reports.json';if(fs.existsSync(f))console.log(JSON.stringify(require(f).key))"])
    # Revalidate evidence instead of trusting cached status.
    root = f'repos/{repo}/actions'
    artifacts = json.loads(api(f"{root}/runs/{run['id']}/artifacts"))['artifacts']
    rows = []
    missing = []
    security = invalid_evidence('Evidence not validated')
    for tool in ['checkov','trivy']:
        matches = [a for a in artifacts if a['name']==tool+'-report' and not a['expired'] and a['size_in_bytes'] <= 10000000]
        if not matches:
            missing.append(tool)
            continue
        artifact = max(matches,key=lambda a:a['created_at'])
        with verified_archive(root, artifact, run) as z:
            info = z.getinfo(tool+'.json')
            if info.file_size > 30000000:
                raise ValueError('Report exceeds size limit')
            rows.extend(normalize(tool,json.loads(z.read(info))))

            if tool == 'trivy':
                try:
                    security = validate_bundle(z, run)
                except Exception as error:
                    security = invalid_evidence(
                        'Bundle validation failed: '
                        + type(error).__name__
                    )
    if missing:
        security = invalid_evidence('Missing scanner reports')

    data = dict(
        key=None if missing else key,
        run=run,
        rows=rows,
        missing=missing,
        security=security,
        stale=(
            security.get('verification_status')
            != 'VERIFIED_LAB_EVIDENCE'
        ),
    )
    subprocess.run(['docker','exec','-i',CONTAINER,'node','-e',
        "const fs=require('fs'),p='/app/data/reports.json',b=fs.readFileSync(0);JSON.parse(b);fs.writeFileSync(p+'.tmp',b);fs.renameSync(p+'.tmp',p)"],input=json.dumps(data).encode(),check=True)
    print('Scanner findings:',len(rows),'Missing:',missing)

    if security.get('verification_status') != 'VERIFIED_LAB_EVIDENCE':
        raise RuntimeError('Evidence verification failed')


def invalidate_previous_evidence(reason):
    security = invalid_evidence(reason)

    script = '''
const fs = require('fs');
const p = '/app/data/reports.json';

let data = {
    run: null,
    rows: [],
    missing: ['unverified']
};

if (fs.existsSync(p)) {
    data = JSON.parse(fs.readFileSync(p, 'utf8'));
}

data.key = null;
data.security = JSON.parse(fs.readFileSync(0, 'utf8'));
data.stale = true;

fs.writeFileSync(p + '.tmp', JSON.stringify(data));
fs.renameSync(p + '.tmp', p);
'''

    subprocess.run(
        ['docker', 'exec', '-i', CONTAINER,
         'node', '-e', script],
        input=json.dumps(security).encode(),
        check=True,
        timeout=30,
    )


if __name__ == '__main__':
    try:
        invalidate_previous_evidence(
            'Evidence synchronization in progress'
        )
        main(sys.argv[1])
    except Exception as error:
        print(
            'Synchronization failed: ' + str(error),
            file=sys.stderr,
        )

        try:
            invalidate_previous_evidence(
                'Evidence synchronization failed'
            )
        except Exception as write_error:
            print(
                'CRITICAL: Cannot invalidate evidence: '
                + str(write_error),
                file=sys.stderr,
            )

        sys.exit(1)
