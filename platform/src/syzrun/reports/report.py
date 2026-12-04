"""JSON and Markdown reproduction reports."""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from ..metadata import Vulnerability
from ..repro.monitor import ReproResult
from ..repro.verdict import Verdict


@dataclass(frozen=True)
class RunReport:
    vuln_id: str
    title: str
    kernel_commit: str
    syzkaller_commit: str
    architecture: str
    patch_applied: str | None
    work_dir: str
    syz_exit_code: int | None
    syz_command: str | None
    verdict_status: str
    verdict_reason: str
    verdict_matched: str | None
    verdict_source_log: str | None
    logs_dir: str
    attempts: list[dict[str, Any]]

    @classmethod
    def create(
        cls,
        *,
        vuln: Vulnerability,
        work_dir: Path,
        logs_dir: Path,
        patch_applied: Path | None,
        repro_result: ReproResult,
        verdict: Verdict,
    ) -> "RunReport":
        return cls(
            vuln_id=vuln.vuln_id,
            title=vuln.title,
            kernel_commit=vuln.crash.kernel_source_commit,
            syzkaller_commit=vuln.crash.syzkaller_commit,
            architecture=vuln.crash.architecture,
            patch_applied=str(patch_applied) if patch_applied else None,
            work_dir=str(work_dir),
            syz_exit_code=repro_result.syz.exit_code if repro_result.syz else None,
            syz_command=repro_result.syz.remote_command if repro_result.syz else None,
            verdict_status=verdict.status,
            verdict_reason=verdict.reason,
            verdict_matched=verdict.matched,
            verdict_source_log=verdict.source_log,
            logs_dir=str(logs_dir),
            attempts=[
                {
                    "number": attempt.number,
                    "status": attempt.status,
                    "matched": attempt.matched,
                    "reason": attempt.reason,
                    "duration_seconds": round(attempt.duration_seconds, 2),
                    "logs_dir": str(attempt.logs_dir),
                    "exit_code": attempt.syz.exit_code if attempt.syz else None,
                    "error": attempt.error,
                    "source_log": attempt.source_log,
                    "end_reason": attempt.end_reason,
                    "observed_reports": list(attempt.observed_reports),
                }
                for attempt in repro_result.attempts
            ],
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def write_report(
    report: RunReport,
    report_dir: Path,
    *,
    validation: Mapping[str, Any] | None = None,
) -> tuple[Path, Path]:
    report_dir.mkdir(parents=True, exist_ok=True)
    json_path = report_dir / "report.json"
    md_path = report_dir / "report.md"

    data = report.to_dict()
    markdown = _render_markdown(report)
    if validation is not None:
        data["validation"] = dict(validation)
        markdown += _render_validation_markdown(validation)
    json_path.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
    md_path.write_text(markdown, encoding="utf-8")
    return json_path, md_path


def _render_markdown(report: RunReport) -> str:
    lines = [
        f"# {report.vuln_id}",
        "",
        f"- title: {report.title}",
        f"- kernel commit: `{report.kernel_commit}`",
        f"- syzkaller commit: `{report.syzkaller_commit}`",
        f"- architecture: `{report.architecture}`",
        f"- patch applied: `{report.patch_applied or 'none'}`",
        f"- runtime verdict: `{report.verdict_status}`",
        f"- runtime reason: {report.verdict_reason}",
        f"- matched: `{report.verdict_matched or 'none'}`",
        f"- source log: `{report.verdict_source_log or 'none'}`",
        f"- syz exit code: `{report.syz_exit_code if report.syz_exit_code is not None else 'none'}`",
        f"- logs: `{report.logs_dir}`",
    ]
    if report.syz_command:
        lines.extend(["", "## syz command", "", f"```sh\n{report.syz_command}\n```"])
    lines.extend(["", "## execution", ""])
    for attempt in report.attempts:
        lines.append(
            f"- attempt {attempt['number']}: `{attempt['status']}` "
            f"({attempt['duration_seconds']}s), matched: `{attempt['matched'] or 'none'}`, "
            f"ended by: `{attempt['end_reason'] or 'unknown'}`, "
            f"source: `{attempt['source_log'] or 'none'}`, "
            f"logs: `{attempt['logs_dir']}`"
        )
        for observed in attempt["observed_reports"]:
            lines.append(f"  - {_format_observed_report(observed)}")
    return "\n".join(lines) + "\n"


def _render_validation_markdown(validation: Mapping[str, Any]) -> str:
    lines = [
        "",
        "## Candidate validation",
        "",
        f"- status: `{validation['status']}`",
        f"- reason: {validation.get('reason', '')}",
    ]
    for key in ("round", "stage", "runtime_verdict", "end_reason", "observation_complete"):
        if key in validation:
            lines.append(f"- {key.replace('_', ' ')}: `{validation[key]}`")
    failure = validation.get("failure")
    if failure:
        lines.extend([
            "", "### Failure", "",
            f"- kind: `{failure.get('kind', 'unknown')}`",
            f"- message: {failure.get('message', '')}",
        ])
        if failure.get("diagnostics"):
            lines.extend(["", "```text", str(failure["diagnostics"]), "```"])
    for key, label in (
        ("baseline_reports", "Reports also observed in the unpatched baseline"),
        ("new_reports", "Reports absent from the unpatched baseline"),
    ):
        if key in validation:
            lines.extend(["", f"### {label}", ""])
            reports = validation[key]
            lines.extend(f"- {_format_observed_report(report)}" for report in reports)
            if not reports:
                lines.append("None.")
    return "\n".join(lines) + "\n"


def _format_observed_report(observed: Mapping[str, Any]) -> str:
    functions = ", ".join(observed["functions"]) or "unknown function"
    location = f" at {observed['location']}" if observed["location"] else ""
    return f"{observed['report_type']}: {functions}{location}"
