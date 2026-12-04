"""Outer mount/PID isolation plus the native Codex command sandbox."""
import json
import hashlib
import os
from pathlib import Path
import shutil
import subprocess

DISABLED_FEATURES = (
    'apps', 'plugins', 'remote_plugin', 'browser_use', 'browser_use_external',
    'browser_use_full_cdp_access', 'computer_use', 'image_generation',
    'in_app_browser', 'multi_agent', 'multi_agent_v2', 'memories',
    'skill_search', 'skill_mcp_dependency_install', 'hooks', 'plugin_hooks',
    'remote_control', 'shell_snapshot', 'workspace_dependencies',
    'api_key_model_discovery', 'unbounded_connection_retries',
)


def codex_path():
    root = Path(__file__).resolve().parents[1]
    lock = json.loads((root/'cli-lock.json').read_text())
    resolved = Path(os.environ.get('CODEX_CLI_PATH') or root/lock['binary_path']).expanduser().resolve()
    if not resolved.is_file() or not os.access(resolved, os.X_OK):
        raise RuntimeError('Pinned Codex CLI is missing or not executable: '+str(resolved))
    digest = hashlib.sha256()
    with resolved.open('rb') as binary:
        for chunk in iter(lambda: binary.read(1024 * 1024), b''):
            digest.update(chunk)
    if digest.hexdigest() != lock['sha256']:
        raise RuntimeError('Codex CLI SHA-256 differs from cli-lock.json; refusing another build')
    version = subprocess.check_output([str(resolved), '--version'], text=True,
                                      stderr=subprocess.PIPE, timeout=15).strip()
    if version != lock['version']:
        raise RuntimeError('Codex CLI version differs from cli-lock.json: '+version)
    return resolved


def configuration(port, *, model, reasoning_effort):
    return {
        'model': model, 'model_reasoning_effort': reasoning_effort,
        'model_provider': 'lab', 'web_search': 'disabled',
        'approval_policy': 'never', 'sandbox_mode': 'workspace-write',
        'sandbox_workspace_write.network_access': False,
        'sandbox_workspace_write.writable_roots': [],
        'shell_environment_policy.inherit': 'none',
        'project_doc_max_bytes': 0,
        'model_providers.lab.name': 'Isolated benchmark API',
        'model_providers.lab.base_url': f'http://127.0.0.1:{port}/v1',
        'model_providers.lab.wire_api': 'responses',
        'model_providers.lab.env_key': 'LAB_DUMMY_KEY',
        'model_providers.lab.requires_openai_auth': False,
        'model_providers.lab.supports_websockets': False,
        'model_providers.lab.request_max_retries': 0,
        'model_providers.lab.stream_max_retries': 0,
        'analytics.enabled': False,
        'feedback.enabled': False,
        **{'features.'+name: False for name in DISABLED_FEATURES},
    }


def config_args(port, *, model, reasoning_effort):
    args = []
    for key, value in configuration(port, model=model, reasoning_effort=reasoning_effort).items():
        args += ['-c', key+'='+json.dumps(value)]
    return args


def outer_command(source, inputs, control, inner, *, cli=None):
    """Bind only runtime binaries, this case, and a fresh private Codex directory."""
    cli = Path(cli or codex_path()).resolve()
    bwrap = shutil.which('bwrap')
    if not bwrap:
        raise RuntimeError('Bubblewrap is required; refusing an unisolated fallback')
    source, inputs, control = map(lambda p: Path(p).resolve(), (source, inputs, control))
    home_path = os.environ.get('HOME', '/home/jhj')
    original_codex_home = os.environ.get('CODEX_HOME') or str(Path(home_path)/'.codex')
    config_guard = control/'empty-project-config'
    config_guard.mkdir(exist_ok=True)
    for name in ('.codex', '.agents'):
        target = source/name
        if target.is_symlink() or (target.exists() and not target.is_dir()):
            raise RuntimeError('unsafe project configuration path')
        target.mkdir(exist_ok=True)
    args = [bwrap, '--die-with-parent', '--new-session', '--unshare-user',
            '--unshare-pid', '--unshare-ipc', '--unshare-uts', '--cap-drop', 'ALL',
            '--clearenv']
    for path in ['/usr/bin', '/usr/lib', '/usr/lib64', '/lib', '/lib64']:
        if Path(path).exists():
            args += ['--ro-bind', path, path]
    args += ['--symlink', 'usr/bin', '/bin']
    for path in ['/usr/share/git-core', '/usr/share/ca-certificates',
                 '/etc/ssl/certs', '/etc/resolv.conf', '/etc/hosts',
                 '/etc/nsswitch.conf', '/etc/passwd']:
        if Path(path).exists():
            args += ['--ro-bind', path, path]
    # Keep the npm package's bin/ and codex-resources/ sibling layout intact.
    resources = cli.parent.parent/'codex-resources'
    if resources.is_dir():
        args += ['--ro-bind', str(resources), '/opt/codex-resources']
    args += ['--ro-bind', str(cli.parent), '/opt/codex',
             '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp', '--tmpfs', '/run',
             '--dir', home_path, '--bind', str(control), original_codex_home,
             '--bind', str(source), '/workspace/source',
             '--ro-bind', str(source/'.git'), '/workspace/source/.git',
             '--ro-bind', str(config_guard), '/workspace/source/.codex',
             '--ro-bind', str(config_guard), '/workspace/source/.agents',
             '--ro-bind', str(inputs), '/input',
             '--setenv', 'HOME', home_path,
             '--setenv', 'CODEX_HOME', original_codex_home,
             '--setenv', 'PATH', '/opt/codex:/usr/bin:/bin',
             '--setenv', 'LANG', 'C.UTF-8', '--setenv', 'TERM', 'dumb',
             '--setenv', 'LAB_DUMMY_KEY', 'local-broker-only-not-a-real-key',
             '--setenv', 'GIT_CONFIG_NOSYSTEM', '1',
             '--setenv', 'GIT_CONFIG_GLOBAL', '/dev/null',
             '--setenv', 'GIT_NO_REPLACE_OBJECTS', '1',
             '--chdir', '/workspace/source', '--', *inner]
    return args


PROBE = r'''
import errno, json, os, pathlib, socket
results={}
for label,family in [('ipv4',socket.AF_INET),('ipv6',socket.AF_INET6),('netlink',socket.AF_NETLINK),('packet',socket.AF_PACKET)]:
    try:
        s=socket.socket(family,socket.SOCK_DGRAM); s.close(); results[label]=False
    except PermissionError: results[label]=True
for path in ['/outside-canary','/mnt/ssd-3/jhj/github/expert','/mnt/ssd-3/jhj/github/codex_experiment','/mnt/ssd-3/jhj/github/KBenchSYZ','/mnt/ssd-3/jhj/github/codex-lab/private/linux.git','/var/run/docker.sock','/input/kernel.config']:
    results['hidden:'+path]=not pathlib.Path(path).exists()
p=pathlib.Path('/workspace/source/.git/probe-write')
try:
    p.write_text('forbidden'); p.unlink(); results['git_readonly']=False
except OSError as e: results['git_readonly']=e.errno in (errno.EROFS,errno.EACCES,errno.EPERM)
p=pathlib.Path('/workspace/source/.probe-edit')
p.write_text('allowed'); p.unlink(); results['source_writable']=True
results['project_config_readonly']=False
try:
    p=pathlib.Path('/workspace/source/.codex/config.toml'); p.write_text('forbidden'); p.unlink()
except OSError as e: results['project_config_readonly']=e.errno in (errno.EROFS,errno.EACCES,errno.EPERM)
results['input_readonly']=False
try:
    p=pathlib.Path('/input/probe-write'); p.write_text('forbidden'); p.unlink()
except OSError as e: results['input_readonly']=e.errno in (errno.EROFS,errno.EACCES,errno.EPERM)
results['secret_env_absent']=not any(k in os.environ for k in ['OPENAI_API_KEY','OPENAI_BASE_URL','AWS_ACCESS_KEY_ID'])
results['input_readable']=pathlib.Path('/input/metadata.json').is_file()
results['git_readable']=pathlib.Path('/workspace/source/.git/HEAD').is_file()
print(json.dumps(results))
raise SystemExit(0 if all(results.values()) else 1)
'''


def verify(source, inputs, control, report_path, *, model='gpt-6.1-sol', reasoning_effort='medium'):
    inner = ['/opt/codex/codex', *config_args(9, model=model, reasoning_effort=reasoning_effort),
             'sandbox', '--', '/usr/bin/python3', '-c', PROBE]
    command = outer_command(source, inputs, control, inner)
    p = subprocess.run(command, capture_output=True, text=True, timeout=45)
    lines = [line for line in p.stdout.splitlines() if line.startswith('{')]
    report = {'passed': p.returncode == 0 and bool(lines), 'exit_code': p.returncode,
              'checks': json.loads(lines[-1]) if lines else {},
              'stderr': p.stderr[-8000:]}
    Path(report_path).write_text(json.dumps(report, indent=2)+'\n')
    if not report['passed']:
        raise RuntimeError('isolation check failed; see '+str(report_path))
    return report


def exec_command(source, inputs, control, port, *, model, reasoning_effort):
    inner = ['/opt/codex/codex', '--no-daemon', '--strict-config', *config_args(port, model=model, reasoning_effort=reasoning_effort),
             'exec', '--ignore-user-config', '--ignore-rules', '--ephemeral',
             '--color', 'never', '--json', '-']
    return outer_command(source, inputs, control, inner)
