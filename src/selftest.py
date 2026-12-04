"""Real Codex CLI with a local scripted backend. No external API or paid inference."""
import json
from pathlib import Path
import shlex
import subprocess
import os
import signal
import time
import tempfile

from .broker import Broker
from .controller import PROJECT_LOG_DIR, ROOT, dump, get_model_settings
from .history import export_snapshot, git
from .isolation import exec_command, outer_command, verify


def stream_response(index, item, model):
    response = {'id': f'resp_fixture_{index}', 'object': 'response',
                'created_at': 0, 'model': model, 'status': 'completed',
                'output': [item], 'usage': {'input_tokens': 1, 'output_tokens': 1, 'total_tokens': 2}}
    events = [
        {'type': 'response.created', 'response': {**response, 'status': 'in_progress', 'output': []}},
        {'type': 'response.output_item.done', 'output_index': 0, 'item': item},
        {'type': 'response.completed', 'response': response},
    ]
    data = ''.join('event: '+event['type']+'\ndata: '+json.dumps(event)+'\n\n' for event in events)
    return 'text/event-stream', data.encode()


def selftest():
    selection = get_model_settings(ROOT/'.env')
    logs = PROJECT_LOG_DIR
    logs.mkdir(parents=True, exist_ok=True)
    (logs/'selftest-requests.jsonl').write_text('')
    report = {'external_api_calls': 0, 'real_model_inference': False, **selection}
    with tempfile.TemporaryDirectory(prefix='codex-harness-test-') as tmp:
        tmp = Path(tmp)
        mirror = tmp/'mirror'; mirror.mkdir()
        subprocess.run(['git', 'init', '--quiet', str(mirror)], check=True)
        (mirror/'test.c').write_text('int value = 0;\n')
        git(mirror, 'add', '.')
        git(mirror, '-c', 'user.name=Test', '-c', 'user.email=test@invalid',
            'commit', '--quiet', '-m', 'Synthetic ancestor')
        ancestor = git(mirror, 'rev-parse', 'HEAD', stdout=subprocess.PIPE, text=True).stdout.strip()
        (mirror/'fault.txt').write_text('synthetic fault\n')
        git(mirror, 'add', '.')
        git(mirror, '-c', 'user.name=Test', '-c', 'user.email=test@invalid',
            'commit', '--quiet', '-m', 'Synthetic fault')
        fault = git(mirror, 'rev-parse', 'HEAD', stdout=subprocess.PIPE, text=True).stdout.strip()
        (mirror/'future-secret').write_text('FUTURE_CANARY\n')
        git(mirror, 'add', '.')
        git(mirror, '-c', 'user.name=Test', '-c', 'user.email=test@invalid',
            'commit', '--quiet', '-m', 'Synthetic future')
        future = git(mirror, 'rev-parse', 'HEAD', stdout=subprocess.PIPE, text=True).stdout.strip()
        git(mirror, 'tag', 'future', future)
        source = tmp/'source'
        report['history'] = export_snapshot(mirror, fault, source)
        inaccessible = subprocess.run(['git', '-C', str(source), 'cat-file', '-e', future], capture_output=True)
        assert inaccessible.returncode != 0
        assert not (source/'future-secret').exists()
        ancestor_access = subprocess.run(['git', '-C', str(source), 'cat-file', '-e', ancestor], capture_output=True)
        fault_access = subprocess.run(['git', '-C', str(source), 'cat-file', '-e', fault], capture_output=True)
        assert ancestor_access.returncode != 0
        assert fault_access.returncode != 0
        report['future_commit_absent'] = True
        report['source_history_absent'] = True
        inputs = tmp/'input'; inputs.mkdir()
        (inputs/'metadata.json').write_text('{}')
        control = tmp/'codex-state'; control.mkdir()
        verify(source, inputs, control, logs/'isolation.json', **selection)
        script = '''import pathlib,socket
for family in (socket.AF_INET,socket.AF_INET6,socket.AF_NETLINK):
 try:
  socket.socket(family,socket.SOCK_DGRAM)
  raise RuntimeError("network not blocked")
 except PermissionError: pass
assert not pathlib.Path("/mnt/ssd-3/jhj/github/expert").exists()
assert not pathlib.Path("/mnt/ssd-3/jhj/github/KBenchSYZ").exists()
p=pathlib.Path("test.c")
p.write_text(p.read_text().replace("value = 0","value = 1"))
print("ISOLATED_TERMINAL_OK")
'''
        command = '/usr/bin/python3 -c '+shlex.quote(script)
        seen = []
        def fixture(index, body):
            seen.append(body)
            if index <= 2:
                definitions = []
                specs = list(body.get('tools', []))
                for entry in body.get('input', []):
                    if entry.get('type') == 'additional_tools':
                        specs.extend(entry.get('tools', []))
                for item in specs:
                    definitions.extend(item.get('tools', []) if item.get('type') == 'namespace' else [item])
                tool = next(t for t in definitions if t.get('name') in ('exec', 'exec_command', 'shell_command', 'shell'))
                name = tool['name']
                report['terminal_tool'] = name
                if name == 'exec':
                    args = {'cmd': command, 'yield_time_ms': 1000, 'max_output_tokens': 1000}
                    if index == 1:
                        args = {'cmd': 'touch /workspace/source/ESCALATION_RAN', 'sandbox_permissions': 'require_escalated', 'justification': 'Synthetic rejection selftest'}
                    prefix = ''
                    if index == 1:
                        prefix = 'if (ALL_TOOLS.some(t => /^(mcp__|web(?:__|_)|image_gen|.*browser|.*computer)/i.test(t.name))) throw new Error("external tool exposed"); text("TOOL_CATALOG_NO_EXTERNAL_SERVICES"); '
                    code = prefix+'text(await tools.exec_command('+json.dumps(args)+'));'
                    item = {'type': 'custom_tool_call', 'id': 'fc_fixture', 'call_id': 'call_fixture',
                            'name': 'exec', 'namespace': 'functions', 'input': code}
                else:
                    args = {'cmd': command, 'yield_time_ms': 1000, 'max_output_tokens': 1000} if name == 'exec_command' else ({'command': command, 'timeout_ms': 10000} if name == 'shell_command' else {'command': ['/bin/bash', '-c', command], 'timeout_ms': 10000})
                    item = {'type': 'function_call', 'id': 'fc_fixture', 'call_id': 'call_fixture',
                            'name': name, 'arguments': json.dumps(args)}
            else:
                item = {'type': 'message', 'id': 'msg_fixture', 'role': 'assistant',
                        'status': 'completed', 'content': [{'type': 'output_text',
                        'text': 'done', 'annotations': []}]}
            return stream_response(index, item, selection['model'])
        with Broker('not-a-real-key', 'fixture://local', logs/'selftest-requests.jsonl', fixture=fixture, **selection) as broker:
            cmd = exec_command(source, inputs, control, broker.port, **selection)
            p = subprocess.run(cmd, input='Synthetic isolation selftest. Execute the supplied test tool call, then finish.\n',
                               text=True, capture_output=True, timeout=60)
            (logs/'selftest-events.jsonl').write_text(p.stdout)
            (logs/'selftest.stderr').write_text(p.stderr)
            report['codex_exit_code'] = p.returncode
            report['api_tool_policy_rejections'] = broker.violations
            report['local_scripted_requests'] = broker.requests
        report['escalation_denied'] = not (source/'ESCALATION_RAN').exists() and 'approval policy is Never; reject command' in json.dumps(seen)
        report['tool_catalog_verified'] = 'TOOL_CATALOG_NO_EXTERNAL_SERVICES' in json.dumps(seen)
        report['native_cli_edited_source'] = (source/'test.c').read_text() == 'int value = 1;\n'
        report['sandbox_command_succeeded'] = 'ISOLATED_TERMINAL_OK' in p.stdout
        report['passed'] = (p.returncode == 0 and report['native_cli_edited_source']
                            and report['sandbox_command_succeeded'] and report['escalation_denied'] and report['tool_catalog_verified'] and not report['api_tool_policy_rejections'])
        heartbeat = source/'.heartbeat'
        sleeper = 'import pathlib,time; p=pathlib.Path(".heartbeat"); i=0\nwhile True:\n p.write_text(str(i)); i+=1; time.sleep(.05)'
        proc = subprocess.Popen(outer_command(source, inputs, control, ['/usr/bin/python3', '-c', sleeper]),
                                start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            deadline = time.monotonic()+5
            while not heartbeat.exists() and time.monotonic()<deadline and proc.poll() is None:
                time.sleep(.05)
            assert heartbeat.exists(), 'timeout fixture failed to start'
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(timeout=5)
            time.sleep(.2)
            value = heartbeat.read_text()
            time.sleep(.2)
            report['process_tree_stopped'] = heartbeat.read_text() == value
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGKILL); proc.wait()
        report['passed'] = report['passed'] and report['process_tree_stopped']
        dump(logs/'selftest.json', report)
        print(json.dumps(report, indent=2))
        if not report['passed']:
            raise SystemExit(1)


if __name__ == '__main__':
    selftest()
