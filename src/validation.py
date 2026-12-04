"""Trusted build/replay adapter; only curated feedback crosses into Codex's input."""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from ..platform.src.syzrun.api import RunOptions, run_vulnerability
from ..platform.src.syzrun.reports import write_report
from ..platform.src.syzrun.repro.monitor import NORMAL_REPRO_EXIT_CODES
from ..platform.src.syzrun.repro.verdict import split_reports, summarize_report


def read_object(path: Path | None) -> dict:
    if path is None:
        return {}
    try:
        value = json.loads(path.read_text())
    except (OSError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def baseline_reports(baseline: dict | None, report: Any) -> list[dict]:
    # A baseline is evidence about non-target reports, never a new target matcher.
    if (not baseline or baseline.get('verdict_status') != 'reproduced'
            or baseline.get('patch_applied') is not None
            or any(baseline.get(key) != getattr(report, key, None) for key in
                   ('vuln_id', 'kernel_commit', 'syzkaller_commit', 'architecture'))):
        return []
    attempts = baseline.get('attempts')
    if not isinstance(attempts, list) or len(attempts) != 1:
        return []
    observations = attempts[0].get('observed_reports', [])
    return observations if isinstance(observations, list) else []


def normalize_result(result, *, round_number: int, patch_sha256: str | None,
                     baseline: dict | None = None) -> dict:
    normalized = {
        'round': round_number, 'patch_sha256': patch_sha256,
        'status': 'infra_failed', 'stage': 'infra', 'validation_passed': False,
        'crash_report': None, 'failure': None, 'observation_complete': False,
        'end_reason': None, 'runtime_verdict': None,
        'reason': None, 'exit_code': None,
        'baseline_reports': [], 'new_reports': [], 'next_action': 'stop',
    }
    if result.report is None:
        failure = read_object(result.failure_json)
        stage = failure.get('failure_stage') or 'infra'
        kind = failure.get('failure_kind') or 'internal_error'
        status = 'infra_failed'
        if stage == 'kernel_patch' and kind == 'apply_failed':
            status = 'apply_failed'
        elif stage == 'kernel_build' and kind == 'compile_error':
            status = 'build_failed'
        elif stage == 'kernel_build' and kind == 'timeout':
            status = 'build_timeout'
        normalized.update(status=status, stage=stage, failure={
            'kind': kind,
            'message': failure.get('error') or result.error or 'validation failed',
            'exit_code': failure.get('exit_code'),
            'timed_out': bool(failure.get('timed_out', False)),
            'diagnostics': failure.get('diagnostics') or '',
            'log_path': failure.get('log_path'),
        })
    else:
        report = result.report
        attempts = report.attempts
        attempt = attempts[0] if len(attempts) == 1 else {}
        end_reason = attempt.get('end_reason')
        complete = end_reason == 'deadline' or (
            end_reason == 'repro_exit' and report.syz_exit_code in NORMAL_REPRO_EXIT_CODES)
        verdict = report.verdict_status
        observations = attempt.get('observed_reports', [])
        baseline_observations = baseline_reports(baseline, report)
        known, new = [], []
        for observed in observations:
            (known if observed.get('functions') and observed in baseline_observations else new).append(observed)
        status = 'infra_failed'
        if verdict == 'reproduced':
            status = 'still_crashing'
        elif verdict in ('crash_other', 'crashed_other'):
            # A captured report may survive VM/SSH/reproducer failure.
            terminal = any(item.get('terminal') for item in observations)
            if complete and known and not new and not terminal:
                status = 'fixed'
            elif complete or terminal or end_reason == 'terminal_report':
                status = 'other_crash'
        elif verdict == 'not_reproduced' and complete:
            status = 'fixed'
        normalized.update(status=status, stage='reproduce', runtime_verdict=verdict,
                          end_reason=end_reason, observation_complete=complete,
                          baseline_reports=known, new_reports=new,
                          reason=report.verdict_reason,
                          exit_code=report.syz_exit_code)
        if status == 'infra_failed':
            normalized['failure'] = {
                'kind': end_reason or 'incomplete_observation',
                'message': attempt.get('error') or report.verdict_reason,
                'exit_code': report.syz_exit_code, 'timed_out': False,
                'diagnostics': '', 'log_path': None,
            }
        if status == 'fixed':
            normalized['reason'] = ('target not observed; only known non-terminal baseline reports'
                                    if known else 'observation completed without a kernel crash')
    normalized['validation_passed'] = normalized['status'] == 'fixed'
    if normalized['validation_passed']:
        normalized['next_action'] = 'finish'
    elif normalized['status'] in ('still_crashing', 'other_crash', 'apply_failed', 'build_failed'):
        normalized['next_action'] = 'revise_patch' if round_number < 3 else 'stop'
    return normalized


def log_excerpt(path: Path, *, max_bytes: int = 32_000) -> str:
    """Keep bounded diagnostics, including source errors that precede make's tail."""
    with path.open('rb') as stream:
        stream.seek(0, 2)
        size = stream.tell()
        stream.seek(max(0, size - 2_000_000))
        text = stream.read().decode('utf-8', errors='replace')
    lines = text.splitlines()
    chunks = []
    for i, line in enumerate(lines):
        if 'error:' in line.lower() or 'fatal:' in line.lower():
            chunks.extend(lines[max(0, i-2):i+5])
    return ('\n'.join(chunks)[:max_bytes//2] + '\n' + '\n'.join(lines[-120:])[-max_bytes//2:]).strip()


def validate_patch(*, metadata: Path, artifacts: Path, patch: Path | None,
                   work_dir: Path, runtime_dir: Path, log_dir: Path, round_number: int,
                   patch_sha256: str | None, timeout: int,
                   baseline: dict | None = None) -> dict:
    log_dir = log_dir.resolve()
    started = time.monotonic()
    result = run_vulnerability(RunOptions(
        metadata=metadata, patch=patch, work_dir=work_dir,
        timeout=timeout, agent_validation_mode=True, artifact_dir=artifacts,
        runtime_dir=runtime_dir, validation_dir=log_dir))
    normalized = normalize_result(result, round_number=round_number,
                                  patch_sha256=patch_sha256, baseline=baseline)
    normalized['duration_seconds'] = round(time.monotonic() - started, 3)
    if result.report is not None:
        attempt = result.report.attempts[0] if result.report.attempts else {}
        observed = attempt.get('observed_reports', [])
        selected = normalized['new_reports'] or observed
        texts = []
        for path in sorted(log_dir.rglob('*.log')):
            if path.name not in ('crash.log', 'qemu.log', 'repro.log'):
                continue
            for report in split_reports(path.read_text(errors='replace')):
                if summarize_report(report) in selected and report.text not in texts:
                    texts.append(report.text)
        if not texts:
            texts = [p.read_text(errors='replace') for p in sorted(log_dir.rglob('crash.log'))]
        if texts:
            crash = '\n\n'.join(texts)
            (log_dir/'crash.report').write_text(crash)
            normalized['crash_report'] = str(log_dir/'crash.report')
    failure = normalized['failure']
    if failure:
        path = Path(failure['log_path']) if failure.get('log_path') else None
        if path is None or not path.is_file() or not path.resolve().is_relative_to(log_dir):
            paths = sorted(log_dir.rglob('*.log'))
            excerpts = [f'{p.relative_to(log_dir)}\n{log_excerpt(p, max_bytes=8000)}'
                        for p in paths[-4:]]
            failure['diagnostics'] = '\n\n'.join(excerpts)
            failure['log_path'] = None
        else:
            failure['diagnostics'] = log_excerpt(path)
            failure['log_path'] = str(path)
    if result.report is not None:
        write_report(result.report, log_dir, validation=normalized)
    (log_dir/'validation.json').write_text(json.dumps(normalized, indent=2)+'\n')
    return normalized


def prepare_feedback(inputs: Path, result: dict) -> None:
    """Only case-local facts and bounded diagnostics enter the read-only input mount."""
    feedback = {key: result.get(key) for key in (
        'round', 'patch_sha256', 'status', 'stage', 'reason', 'runtime_verdict',
        'end_reason', 'observation_complete', 'baseline_reports', 'new_reports')}
    if result.get('failure'):
        feedback['failure'] = {key: value for key, value in result['failure'].items()
                               if key != 'log_path'}
    crash_path = result.get('crash_report')
    if crash_path:
        with Path(crash_path).open('rb') as stream:
            crash = stream.read(64_000).decode('utf-8', errors='replace')
        (inputs/'validation-crash.report').write_text(crash)
        feedback['crash_report'] = '/input/validation-crash.report'
    else:
        feedback['crash_report'] = None
    (inputs/'validation.json').write_text(json.dumps(feedback, indent=2)+'\n')
