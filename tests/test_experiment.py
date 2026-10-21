import json
import io
import os
from functools import partial
from contextlib import ExitStack, redirect_stderr
from types import SimpleNamespace
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch, MagicMock

from codex_experiment import controller
from codex_experiment.broker import check_request, valid_api_root
from codex_experiment.controller import collect_patch
from codex_experiment.export_data import clean_metadata, export
from codex_experiment.history import export_snapshot, git
from codex_experiment.isolation import codex_path, configuration, outer_command


class ExperimentTests(unittest.TestCase):
    def test_explicit_codex_cli_path_works_without_path_lookup(self):
        with tempfile.TemporaryDirectory() as tmp:
            cli = Path(tmp)/'codex'
            cli.write_text('#!/bin/sh\n')
            cli.chmod(0o755)
            with patch.dict(os.environ, {'CODEX_CLI_PATH': str(cli)}), \
                    patch('codex_experiment.isolation.shutil.which', return_value=None):
                self.assertEqual(codex_path(), cli.resolve())

    def test_api_root_allows_private_http_but_rejects_public_http(self):
        for url in ('https://api.example.test/v1',
                    'http://10.249.44.127:8080/v1',
                    'http://172.16.0.1/v1',
                    'http://192.168.1.1/v1',
                    'http://127.0.0.1:8080/v1',
                    'http://[fc00::1]:8080/v1'):
            with self.subTest(url=url):
                self.assertTrue(valid_api_root(url))
        for url in ('http://api.example.test/v1',
                    'http://8.8.8.8/v1',
                    'http://key:secret@10.0.0.1/v1',
                    'http://10.0.0.1/v1?key=secret'):
            with self.subTest(url=url):
                self.assertFalse(valid_api_root(url))

    def test_answer_data_and_kernel_config_are_not_exported(self):
        raw = {'version': 1, 'id': 'a'*40, 'title': 'fault',
               'crashes': [{'kernel-source-commit': 'b'*40,
                            'syz-reproducer': '/text?tag=ReproSyz&x=1',
                            'crash-report-link': '/text?tag=CrashReport&x=1',
                            'kernel-config': '/text?tag=KernelConfig&x=1',
                            'answer': 'SECRET'}], 'patch_modified_files': ['test.c'],
               'patch': 'SECRET', 'fix-commits': [{'hash': 'SECRET'}],
               'parent_of_fix_commit': 'SECRET', 'discussions': ['SECRET']}
        clean, files = clean_metadata(raw)
        self.assertNotIn('SECRET', json.dumps(clean))
        self.assertEqual(files, ['test.c'])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); dataset = root/'dataset'; dataset.mkdir()
            (dataset/('a'*40+'.json')).write_text(json.dumps(raw))
            cache = root/'cache'; cache.mkdir()
            result = export(dataset, cache, root/'data')
            self.assertEqual(result['missing'], {'repro.syz': 1, 'crash.report': 1})
            self.assertFalse(list((root/'data').rglob('kernel.config')))
            self.assertEqual(len(list((root/'data').rglob('references.json'))), 1)

    def test_broker_rejects_hidden_additional_remote_tools(self):
        check = partial(check_request, model='gpt-6.1-sol', reasoning_effort='medium')
        body = {'model': 'gpt-6.1-sol', 'reasoning': {'effort': 'medium'}, 'store': False}
        self.assertEqual(check(body), [])
        for tool in [{'type': 'web_search'}, {'type': 'mcp'},
                     {'type': 'function', 'name': 'mcp__github__read'},
                     {'type': 'namespace', 'name': 'browser', 'tools': []}]:
            with self.subTest(tool=tool):
                with self.assertRaises(ValueError):
                    check({**body, 'input': [{'type': 'additional_tools', 'tools': [tool]}]})
        for extra in [{'store': True}, {'previous_response_id': 'other-case'},
                      {'model': 'other-model'}, {'reasoning': {'effort': 'low'}}]:
            with self.assertRaises(ValueError):
                check({**body, **extra})

    def test_isolation_command_mounts_only_current_case(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, inputs, state = (root/n for n in ('source', 'input', 'state'))
            for p in (source, inputs, state): p.mkdir()
            (source/'.git').mkdir()
            cmd = outer_command(source, inputs, state, ['/opt/codex/codex'])
            self.assertIn('--unshare-pid', cmd)
            self.assertIn('--clearenv', cmd)
            self.assertNotIn('OPENAI_API_KEY', cmd)
            # There is no full-root or host-home bind.
            for i, item in enumerate(cmd):
                if item in ('--bind', '--ro-bind'):
                    self.assertNotIn(cmd[i+1], ('/', str(Path.home())))
            cfg = configuration(1234, model='chosen-model', reasoning_effort='high')
            self.assertEqual(cfg['model'], 'chosen-model')
            self.assertEqual(cfg['model_reasoning_effort'], 'high')
            self.assertEqual(cfg['web_search'], 'disabled')
            self.assertEqual(cfg['approval_policy'], 'never')
            self.assertFalse(cfg['sandbox_workspace_write.network_access'])
            self.assertFalse(cfg['features.apps'])
            self.assertFalse(cfg['features.plugins'])

    def test_single_snapshot_excludes_source_history_and_exports_patch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); mirror = root/'mirror'; mirror.mkdir()
            subprocess.run(['git', 'init', '--quiet', str(mirror)], check=True)
            def commit(message):
                git(mirror, 'add', '.')
                git(mirror, '-c', 'user.name=Test', '-c', 'user.email=test@invalid',
                    'commit', '--quiet', '-m', message)
                return git(mirror, 'rev-parse', 'HEAD', stdout=subprocess.PIPE, text=True).stdout.strip()
            (mirror/'test.c').write_text('old\n'); ancestor = commit('ancestor')
            (mirror/'fault').write_text('fault\n'); fault = commit('fault')
            (mirror/'future').write_text('future\n'); future = commit('future')
            source = root/'source'
            info = export_snapshot(mirror, fault, source)
            self.assertEqual(info['source_commit'], fault)
            self.assertEqual(info['mode'], 'single_snapshot')
            self.assertEqual(git(source, 'rev-parse', 'HEAD', stdout=subprocess.PIPE, text=True).stdout.strip(), info['baseline_commit'])
            for hidden in (ancestor, fault, future):
                self.assertNotEqual(subprocess.run(['git', '-C', str(source), 'cat-file', '-e', hidden], capture_output=True).returncode, 0)
            self.assertTrue((source/'fault').is_file())
            self.assertFalse((source/'future').exists())
            (source/'test.c').write_text('new\n')
            (source/'new file.c').write_text('new file without newline')
            diff = collect_patch(source, info['baseline_commit'])
            self.assertIn(b'+new', diff)
            self.assertIn(b'new file.c', diff)
            git(source, 'apply', '--reverse', '--check', '-', input=diff, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

class ModelSettingsTests(unittest.TestCase):
    def test_env_selection_reaches_cli_and_broker_and_missing_values_fail(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {}, clear=True):
            env = Path(tmp)/'.env'
            env.write_text('CODEX_MODEL=chosen-model\nCODEX_REASONING_EFFORT=high\n')
            selection = controller.get_model_settings(env)
            config = configuration(1234, **selection)
            self.assertEqual(config['model'], 'chosen-model')
            self.assertEqual(config['model_reasoning_effort'], 'high')
            body = {'model': 'chosen-model', 'reasoning': {'effort': 'high'}, 'store': False}
            self.assertEqual(check_request(body, **selection), [])
            with self.assertRaises(ValueError):
                check_request({**body, 'model': 'gpt-6.1-sol'}, **selection)
            with self.assertRaises(ValueError):
                check_request({**body, 'reasoning': {'effort': 'medium'}}, **selection)
            with patch.dict(os.environ, {'CODEX_MODEL': 'override-model'}):
                self.assertEqual(controller.get_model_settings(env)['model'], 'override-model')
            env.write_text('CODEX_MODEL=chosen-model\n')
            with self.assertRaisesRegex(ValueError, 'CODEX_REASONING_EFFORT'):
                controller.get_model_settings(env)


class CleanupTests(unittest.TestCase):
    def test_attempt_outcomes_preserve_patch_and_logs_but_remove_source(self):
        for outcome in ('finished', 'error', 'timeout', 'interrupted', 'patch_error', 'cleanup_error'):
            with self.subTest(outcome=outcome), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp); case = 'a'*40; run = root/'runs'/case
                source = run/'source'; source.mkdir(parents=True)
                subprocess.run(['git', 'init', '--quiet', str(source)], check=True)
                (source/'test.c').write_text('old\n')
                git(source, 'add', '.')
                git(source, '-c', 'user.name=Test', '-c', 'user.email=test@invalid',
                    'commit', '--quiet', '-m', 'fault')
                fault = git(source, 'rev-parse', 'HEAD', stdout=subprocess.PIPE, text=True).stdout.strip()
                (run/'input').mkdir(); (run/'input/crash.report').write_text('keep input')
                (run/'prepared.json').write_text(json.dumps({'case_id': case, 'input_hashes': {},
                    'history': {'fault_commit': fault}, 'preparation_elapsed_seconds': 1}))
                (root/'private').mkdir(); mirror = root/'private/linux.git'; mirror.write_text('keep mirror')
                (root/'config.json').write_text(json.dumps({'repair_timeout_seconds': 1200,
                    'attempts_per_case': 1, 'compile': False, 'replay': False}))
                class Process:
                    pid = 999999
                    returncode = None
                    first = True
                    def __init__(self, *args, **kwargs):
                        (source/'test.c').write_text('new\n')
                    def wait(self, timeout=None):
                        if self.first:
                            self.first = False
                            if outcome == 'timeout':
                                raise subprocess.TimeoutExpired('fixture', timeout)
                            if outcome == 'interrupted':
                                raise KeyboardInterrupt()
                        self.returncode = 1 if outcome == 'error' else 0
                        return self.returncode
                    def poll(self):
                        return self.returncode
                broker = MagicMock(); broker.requests = 0; broker.violations = 0
                broker.__enter__.return_value = broker
                fake_subprocess = SimpleNamespace(Popen=Process, run=subprocess.run,
                    check_output=lambda *a, **k: 'fixture-codex\n',
                    TimeoutExpired=subprocess.TimeoutExpired, PIPE=subprocess.PIPE)
                output = io.BytesIO()
                with ExitStack() as stack:
                    stack.enter_context(patch.object(controller, 'ROOT', root))
                    stack.enter_context(patch.object(controller, 'case_entry', return_value={}))
                    stack.enter_context(patch.object(controller, 'get_credentials', return_value=('dummy', 'https://invalid.test')))
                    stack.enter_context(patch.object(controller, 'get_model_settings', return_value={'model': 'chosen-model', 'reasoning_effort': 'high'}))
                    broker_factory = stack.enter_context(patch.object(controller, 'Broker', return_value=broker))
                    stack.enter_context(patch.object(controller, 'verify', return_value={}))
                    native_exec = stack.enter_context(patch.object(controller, 'exec_command', return_value=['fixture']))
                    stack.enter_context(patch.object(controller, 'codex_path', return_value=Path('/fixture')))
                    stack.enter_context(patch.object(controller, 'subprocess', fake_subprocess))
                    stack.enter_context(patch.object(controller.os, 'killpg'))
                    stack.enter_context(patch.object(controller.sys, 'stdout', SimpleNamespace(buffer=output)))
                    stack.enter_context(redirect_stderr(io.StringIO()))
                    if outcome == 'patch_error':
                        stack.enter_context(patch.object(controller, 'collect_patch', side_effect=ValueError('bad patch')))
                    if outcome == 'cleanup_error':
                        stack.enter_context(patch.object(controller, 'cleanup_case_source', side_effect=OSError('locked')))
                    code = controller.start_attempt(case, root/'.env')
                    with self.assertRaisesRegex(ValueError, 'already attempted'):
                        controller.start_attempt(case, root/'.env')
                metrics = json.loads((run/'metrics.json').read_text())
                self.assertEqual(code, 0 if outcome == 'finished' else 1)
                self.assertEqual(metrics['model'], 'chosen-model')
                self.assertEqual(metrics['reasoning_effort'], 'high')
                self.assertEqual(native_exec.call_args.kwargs, {'model': 'chosen-model', 'reasoning_effort': 'high'})
                for call in broker_factory.call_args_list:
                    self.assertEqual(call.kwargs, {'model': 'chosen-model', 'reasoning_effort': 'high'})
                self.assertEqual(source.exists(), outcome == 'cleanup_error')
                self.assertEqual(metrics['source_cleanup'], 'failed' if outcome == 'cleanup_error' else 'deleted')
                self.assertTrue((run/'attempt.started').exists())
                self.assertTrue((run/'prepared.json').exists())
                self.assertEqual((run/'input/crash.report').read_text(), 'keep input')
                self.assertEqual(mirror.read_text(), 'keep mirror')
                self.assertTrue((root/'logs/results.jsonl').is_file())
                self.assertIn('cleanup_elapsed_seconds', metrics)
                self.assertGreaterEqual(metrics['total_elapsed_seconds'], metrics['cleanup_elapsed_seconds'])
                if outcome != 'patch_error':
                    self.assertIn(b'+new', output.getvalue())
                    self.assertEqual((root/'outputs'/f'{case}.patch').read_bytes(), output.getvalue())
                else:
                    self.assertEqual(metrics['status'], 'patch_export_failed')
                    self.assertEqual(output.getvalue(), b'')

    def test_cleanup_does_not_follow_source_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); run = root/'run'; run.mkdir()
            outside = root/'mirror'; outside.mkdir(); (outside/'keep').write_text('keep')
            (run/'source').symlink_to(outside, target_is_directory=True)
            self.assertEqual(controller.cleanup_case_source(run), 'deleted')
            self.assertEqual((outside/'keep').read_text(), 'keep')
            self.assertFalse((run/'source').is_symlink())

    def test_failed_preparation_removes_partial_source(self):
        import hashlib
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); case = 'b'*40
            meta = root/'data/metadata'/f'{case}.json'; meta.parent.mkdir(parents=True); meta.write_text('{}')
            oracle = root/'data/oracles'/f'{case}.json'; oracle.parent.mkdir(parents=True); oracle.write_text('{}')
            artifacts = root/'data/artifacts'/case; artifacts.mkdir(parents=True)
            for name in ('crash.report', 'repro.syz'): (artifacts/name).write_text('input')
            entry = {'ready': True, 'metadata_sha256': hashlib.sha256(meta.read_bytes()).hexdigest(),
                     'oracle_sha256': hashlib.sha256(oracle.read_bytes()).hexdigest(),
                     'artifact_sha256': {}, 'crash_commit': 'c'*40}
            def broken_export(mirror, commit, dest):
                dest.mkdir(); (dest/'partial.pack').write_text('partial history')
                raise OSError('preparation failed')
            with patch.object(controller, 'ROOT', root), patch.object(controller, 'case_entry', return_value=entry), patch.object(controller, 'export_snapshot', side_effect=broken_export), redirect_stderr(io.StringIO()):
                with self.assertRaisesRegex(OSError, 'preparation failed'):
                    controller.prepare_case(case)
            self.assertFalse((root/'runs'/case).exists())


if __name__ == '__main__':
    unittest.main()
