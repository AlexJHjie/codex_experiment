"""Allowlist-only local export. Never downloads or interprets official patches."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import shutil

ROOT = Path(__file__).resolve().parents[1]
TOP = ('version', 'id', 'title', 'display-title', 'status', 'subsystems')
CRASH = ('title', 'syz-reproducer', 'c-reproducer', 'kernel-config',
         'kernel-source-git', 'kernel-source-commit', 'syzkaller-git',
         'syzkaller-commit', 'compiler-description', 'architecture', 'crash-report-link')
ARTIFACTS = {'syz-reproducer': 'repro.syz', 'crash-report-link': 'crash.report'}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def dump(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2)+'\n')


def clean_metadata(raw):
    result = {k: raw[k] for k in TOP if k in raw}
    result['crashes'] = [{k: crash[k] for k in CRASH if k in crash}
                         for crash in raw['crashes']]
    result['fix-commits'] = []
    result['parent_of_fix_commit'] = None
    files = raw['patch_modified_files']
    if not isinstance(files, list) or not files:
        raise ValueError('missing file Oracle')
    for name in files:
        if not isinstance(name, str) or not name or '\\' in name:
            raise ValueError('invalid Oracle path')
        p = PurePosixPath(name)
        if p.is_absolute() or any(x in ('..', '.git') for x in p.parts):
            raise ValueError('unsafe Oracle path')
    return result, sorted(set(files))


def export(dataset, cache, dest):
    entries = []
    for path in sorted(dataset.glob('*.json')):
        # JSON is parsed, but answer fields are neither inspected nor exported.
        clean, files = clean_metadata(json.loads(path.read_text()))
        case = clean['id']
        if not re.fullmatch(r'[a-f0-9]{40}', case) or case != path.stem:
            raise ValueError('invalid case ID')
        crash = clean['crashes'][0]
        commit = crash['kernel-source-commit']
        if not re.fullmatch(r'[a-f0-9]{40}', commit):
            raise ValueError('invalid fault commit')
        meta = dest/'metadata'/path.name
        oracle = dest/'oracles'/path.name
        dump(meta, clean)
        dump(oracle, {'case_id': case, 'files': files})
        artifacts = dest/'artifacts'/case
        artifacts.mkdir(parents=True, exist_ok=True)
        # kernel.config is deliberately excluded from this generation-only track.
        old_config = artifacts/'kernel.config'
        if old_config.exists():
            old_config.unlink()
        references, hashes = {}, {}
        for key, filename in ARTIFACTS.items():
            ref = crash[key]
            url = ref if ref.startswith(('http://', 'https://')) else (
                'https://syzkaller.appspot.com/'+ref.lstrip('/'))
            references[filename] = ref
            cached = cache/hashlib.sha256(url.encode()).hexdigest()
            target = artifacts/filename
            if cached.is_file():
                shutil.copyfile(cached, target)
                hashes[filename] = sha(target)
            elif target.exists():
                # An explicitly supplied local body can fill an existing missing item.
                hashes[filename] = sha(target)
        dump(artifacts/'references.json', references)
        missing = [name for name in ARTIFACTS.values() if name not in hashes]
        entries.append({'case_id': case, 'crash_commit': commit, 'ready': not missing,
                        'missing_artifacts': missing, 'artifact_sha256': hashes,
                        'metadata_sha256': sha(meta), 'oracle_sha256': sha(oracle)})
    dump(dest/'manifest.json', entries)
    return {'cases': len(entries), 'ready': sum(x['ready'] for x in entries),
            'missing': dict(Counter(n for x in entries for n in x['missing_artifacts']))}


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--dataset', type=Path, default=ROOT.parent/'KBenchSYZ')
    p.add_argument('--cache', type=Path, default=ROOT.parent/'syz-lab-platform/work/cache/downloads')
    p.add_argument('--dest', type=Path, default=ROOT/'data')
    args = p.parse_args()
    print(json.dumps(export(args.dataset, args.cache, args.dest)))
