"""Export one fault source snapshot as an isolated single-commit repository."""
import os
from pathlib import Path
import re
import subprocess


def git_env():
    env = os.environ.copy()
    for key in list(env):
        if key.startswith('GIT_'):
            del env[key]
    env.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL='/dev/null',
               GIT_NO_REPLACE_OBJECTS='1', GIT_TERMINAL_PROMPT='0',
               GIT_LFS_SKIP_SMUDGE='1')
    return env


def git(repo, *args, **kwargs):
    return subprocess.run(['git', '-C', str(repo), '-c', 'core.hooksPath=/dev/null',
                           '-c', 'protocol.allow=never', '-c', 'protocol.file.allow=always',
                           *args], env=git_env(), check=True, **kwargs)


def export_snapshot(mirror, commit, dest):
    if not re.fullmatch(r'[a-f0-9]{40}', commit):
        raise ValueError('invalid crash commit')
    mirror = Path(mirror).resolve()
    dest = Path(dest).resolve()
    if dest.exists():
        raise ValueError('refusing to reuse source/history from an earlier attempt')
    kind = git(mirror, 'cat-file', '-t', commit, stdout=subprocess.PIPE, text=True).stdout.strip()
    if kind != 'commit':
        raise ValueError('fault commit unavailable locally')
    source_tree = git(mirror, 'rev-parse', commit+'^{tree}',
                      stdout=subprocess.PIPE, text=True).stdout.strip()
    git(mirror, 'init', '--quiet', str(dest), stdout=subprocess.DEVNULL)
    git(dest, 'config', 'core.logAllRefUpdates', 'false')
    git(dest, 'config', 'core.autocrlf', 'false')
    git(dest, 'config', 'core.fsmonitor', 'false')

    # Pack only the selected root tree and its tree/blob closure. Disabling delta
    # reuse prevents an on-disk delta from pulling an older, unreachable base into
    # the snapshot. A zero delta window favors preparation speed over pack size.
    producer_cmd = ['git', '-C', str(mirror), '-c', 'core.hooksPath=/dev/null',
                    'pack-objects', '--stdout', '--revs', '--window=0',
                    '--compression=1', '--no-reuse-delta', '--no-reuse-object']
    consumer_cmd = ['git', '-C', str(dest), '-c', 'core.hooksPath=/dev/null',
                    'index-pack', '--stdin']
    producer = subprocess.Popen(producer_cmd, env=git_env(), stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    consumer = None
    try:
        consumer = subprocess.Popen(consumer_cmd, env=git_env(), stdin=producer.stdout,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        producer.stdout.close()
        producer.stdin.write((source_tree+'\n').encode())
        producer.stdin.close()
        consumer_status = consumer.wait()
        producer_status = producer.wait()
        if producer_status or consumer_status:
            raise ValueError('cannot export fault source snapshot')
    finally:
        if producer.poll() is None:
            producer.kill(); producer.wait()
        if consumer is not None and consumer.poll() is None:
            consumer.kill(); consumer.wait()

    baseline = git(dest, '-c', 'user.name=Snapshot', '-c', 'user.email=snapshot@invalid',
                   'commit-tree', source_tree, stdout=subprocess.PIPE,
                   input='Fault source snapshot\n', text=True).stdout.strip()
    git(dest, 'update-ref', 'refs/heads/fault-snapshot', baseline)
    git(dest, 'symbolic-ref', 'HEAD', 'refs/heads/fault-snapshot')
    git(dest, 'reset', '--hard', '--quiet', baseline, stdout=subprocess.DEVNULL)
    if (dest/'.git/objects/info/alternates').exists():
        raise ValueError('shared Git object database forbidden')
    checked_tree = git(dest, 'rev-parse', 'HEAD^{tree}',
                       stdout=subprocess.PIPE, text=True).stdout.strip()
    if checked_tree != source_tree:
        raise ValueError('snapshot tree differs from fault source tree')
    git(dest, 'fsck', '--full', '--no-reflogs', stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE)
    # No template hooks, logs, refs, configuration, or commit history from the mirror.
    import shutil
    shutil.rmtree(dest/'.git/hooks', ignore_errors=True)
    shutil.rmtree(dest/'.git/logs', ignore_errors=True)
    return {'mode': 'single_snapshot', 'source_commit': commit,
            'source_tree': source_tree, 'baseline_commit': baseline}
