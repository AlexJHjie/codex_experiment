from __future__ import annotations

import codecs
import logging
import shlex
import time
from dataclasses import dataclass, field, replace
from tempfile import TemporaryDirectory
from pathlib import Path

from ..builder.kernel import KernelArtifacts
from ..builder.syzkaller import SyzkallerArtifacts
from ..cache import WorkspaceLayout
from ..fetcher import FetchedArtifacts
from ..metadata import Vulnerability
from ..runtime_profile import RuntimeProfile
from .qemu import QemuVM
from .rootfs import RootfsLocator
from .symbolizer import symbolize_crash
from .syz_execprog import SyzRunResult, start_syz_repro, stop_syz_repro
from .verdict import (
    CrashFingerprint,
    CrashReport,
    ObservedReport,
    StreamMatcher,
    Verdict,
    classify,
    classify_text,
    same_crash_kind,
    split_reports,
    summarize_report,
    target_fingerprint,
)

MONITOR_INTERVAL = 0.5
CRASH_DRAIN_IDLE_TIMEOUT = 2.0
CRASH_DRAIN_MAX_WAIT = 10.0
CRASH_DRAIN_POST_MARKER_WAIT = 1.0
CRASH_DRAIN_END_MARKERS = (
    "---[ end Kernel panic",
    "---[ end trace",
    "Rebooting in",
)
NORMAL_REPRO_EXIT_CODES = frozenset({0, 124})


class _IncrementalLogScanner:
    def __init__(self, path: Path, *, start_offset: int) -> None:
        self.path = path
        self.offset = start_offset
        self.decoder = codecs.getincrementaldecoder("utf-8")("replace")

    def read_text(self) -> str | None:
        if not self.path.exists():
            return None
        if self.path.stat().st_size < self.offset:
            self.offset = 0
            self.decoder.reset()

        with self.path.open("rb") as stream:
            stream.seek(self.offset)
            chunk = stream.read()
            self.offset = stream.tell()
        if not chunk:
            return None
        return self.decoder.decode(chunk)


@dataclass(frozen=True)
class AttemptResult:
    number: int
    status: str
    matched: str | None
    reason: str
    duration_seconds: float
    logs_dir: Path
    syz: SyzRunResult | None
    error: str | None = None
    source_log: str | None = None
    report: str | None = field(default=None, repr=False, compare=False)
    log_offsets: dict[str, int] = field(default_factory=dict, repr=False, compare=False)
    end_reason: str | None = None
    observed_reports: tuple[ObservedReport, ...] = ()


@dataclass(frozen=True)
class ReproResult:
    syz: SyzRunResult | None
    verdict: Verdict
    attempts: list[AttemptResult]


class ReproductionRunner:
    def __init__(
        self,
        *,
        layout: WorkspaceLayout,
        vuln: Vulnerability,
        kernel: KernelArtifacts,
        syzkaller: SyzkallerArtifacts,
        fetched: FetchedArtifacts,
        timeout: int | None,
        runtime_profile: RuntimeProfile | None = None,
    ) -> None:
        self.layout = layout
        self.vuln = vuln
        self.kernel = kernel
        self.syzkaller = syzkaller
        self.fetched = fetched
        self.runtime_profile = runtime_profile or RuntimeProfile.empty()
        self.target: CrashFingerprint = target_fingerprint(
            fetched.crash_report,
            override=self.runtime_profile.target_crash,
        )
        self.timeout = timeout

    def run(self) -> ReproResult:
        rootfs = RootfsLocator(self.layout, self.runtime_profile).locate()
        logs_dir = self.layout.logs_dir / "attempt-01"
        started = time.monotonic()
        try:
            result = self._run_attempt(logs_dir, rootfs)
        except Exception as exc:
            result = AttemptResult(
                number=1,
                status="failed",
                matched=None,
                reason="infrastructure failure",
                duration_seconds=time.monotonic() - started,
                logs_dir=logs_dir,
                syz=None,
                error=str(exc),
                end_reason="infrastructure_error",
            )
        result = self._finalize_attempt(result)
        logging.info("reproduction finished")
        verdict = _single_attempt_verdict(result)
        return ReproResult(syz=result.syz, verdict=verdict, attempts=[result])

    def _finalize_attempt(self, result: AttemptResult) -> AttemptResult:
        if not result.log_offsets and result.status not in {"reproduced", "crashed_other"}:
            return result
        reports = _reports_from_attempt(result)
        if not reports:
            return result

        observed: list[ObservedReport] = []
        for _, report in reports:
            summary = summarize_report(report)
            if summary not in observed:
                observed.append(summary)
        result = replace(result, observed_reports=tuple(observed))
        if result.status not in {"reproduced", "crashed_other"}:
            return result

        # A raw stack can omit inline frames. Symbolize each compatible report
        # before deciding whether the target crash occurred.
        candidates = [
            (source, report) for source, report in reports
            if same_crash_kind(self.target, report.fingerprint)
        ]
        if reports[0] not in candidates:
            candidates.append(reports[0])  # Keep an artifact for an unrelated crash.
        first_symbolized: tuple[str, str] | None = None
        crash_log = result.logs_dir / "crash.log"
        with TemporaryDirectory(prefix=".symbolize-", dir=result.logs_dir) as tmp:
            for index, (source, report) in enumerate(candidates):
                try:
                    symbolized = symbolize_crash(
                        kernel=self.kernel,
                        syzkaller=self.syzkaller,
                        architecture=self.vuln.crash.architecture,
                        source_log=result.logs_dir / source,
                        target=report.fingerprint,
                        report_text=report.text,
                        output_path=Path(tmp) / f"crash-{index:02d}.log",
                        extract_target=False,
                    )
                    if symbolized is None:
                        continue
                    text = symbolized.read_text(encoding="utf-8", errors="replace")
                    parsed = split_reports(text)
                    if not parsed:
                        continue
                    complete_report = text[text.index(parsed[0].text):]
                    verdict = classify_text(self.target, text, source_log=source)
                    if verdict.status == "reproduced":
                        crash_log.write_text(complete_report, encoding="utf-8")
                        return replace(
                            result, status="reproduced", matched=verdict.matched,
                            reason="matched symbolized crash fingerprint",
                            source_log=source, report=complete_report,
                        )
                    if first_symbolized is None:
                        first_symbolized = (source, complete_report)
                except Exception as exc:
                    logging.warning("failed to symbolize crash from %s: %s", source, exc)

        if result.status == "reproduced" and result.report is not None:
            # A symbolizer can fail to recover a target already found in raw logs.
            crash_log.write_text(result.report, encoding="utf-8")
        elif first_symbolized is not None:
            source, report = first_symbolized
            crash_log.write_text(report, encoding="utf-8")
            return replace(
                result, status="crashed_other", matched=None,
                reason="other kernel crash found after symbolization",
                source_log=source, report=report,
            )
        return result  # Keep the raw verdict when symbolization is unavailable.

    def _run_attempt(self, logs_dir: Path, rootfs) -> AttemptResult:
        vm = QemuVM(
            kernel=self.kernel,
            rootfs=rootfs,
            logs_dir=logs_dir,
            runtime_profile=self.runtime_profile,
            timeout=self.timeout,
        )
        started = time.monotonic()
        process = None
        remote_command = None
        try:
            vm.start()
            vm.wait_for_ssh()
            _apply_guest_sysctls(vm, self.runtime_profile.guest_sysctls, logs_dir)
            qemu_offset = vm.qemu_log.stat().st_size if vm.qemu_log.exists() else 0
            repro_log = logs_dir / "repro.log"
            repro_offset = repro_log.stat().st_size if repro_log.exists() else 0
            offsets = {"qemu.log": qemu_offset, "repro.log": repro_offset}
            qemu_scanner = _IncrementalLogScanner(vm.qemu_log, start_offset=qemu_offset)
            repro_scanner = _IncrementalLogScanner(repro_log, start_offset=repro_offset)
            qemu_matcher = StreamMatcher(self.target, "qemu.log")
            repro_matcher = StreamMatcher(self.target, "repro.log")
            process, remote_command = start_syz_repro(
                vm=vm,
                syzkaller=self.syzkaller,
                repro_file=self.fetched.syz_reproducer,
                timeout=self.runtime_profile.repro_timeout,
                env=self.runtime_profile.repro_env,
                extra_args=self.runtime_profile.execprog_args,
            )
            deadline = time.monotonic() + self.runtime_profile.repro_timeout

            while time.monotonic() < deadline:
                serial_text = qemu_scanner.read_text()
                if serial_text is not None:
                    verdict = qemu_matcher.feed(serial_text)
                    if verdict.status == "reproduced" or (
                        verdict.status == "crashed_other" and qemu_matcher.terminal
                    ):
                        end_reason = (
                            "target_detected" if verdict.status == "reproduced" else "terminal_report"
                        )
                        exit_code = stop_syz_repro(process)
                        _drain_qemu_log_after_crash(vm.qemu_log, start_offset=qemu_offset)
                        verdict = classify(self.target, logs_dir, offsets)
                        return _attempt_result(
                            verdict, started, logs_dir, exit_code, remote_command, offsets,
                            end_reason=end_reason,
                        )

                repro_text = repro_scanner.read_text()
                if repro_text is not None:
                    verdict = repro_matcher.feed(repro_text)
                    # A report can be observed while its stack is still being written.
                    # Stop early only after the complete target signature is available.
                    if verdict.status == "reproduced":
                        exit_code = stop_syz_repro(process)
                        verdict = classify(self.target, logs_dir, offsets)
                        return _attempt_result(
                            verdict, started, logs_dir, exit_code, remote_command, offsets,
                            end_reason="target_detected",
                        )

                returncode = process.poll()
                if returncode is not None:
                    verdict = classify(self.target, logs_dir, offsets)
                    verdict = _verdict_after_repro_exit(verdict, returncode)
                    return _attempt_result(
                        verdict, started, logs_dir, returncode, remote_command, offsets,
                        end_reason=(
                            "vm_exit" if vm.process and vm.process.poll() is not None else "repro_exit"
                        ),
                    )

                if vm.process and vm.process.poll() is not None:
                    verdict = classify(self.target, logs_dir, offsets)
                    verdict = _verdict_after_vm_exit(verdict)
                    return _attempt_result(
                        verdict, started, logs_dir, process.poll(), remote_command, offsets,
                        end_reason="vm_exit",
                    )
                time.sleep(MONITOR_INTERVAL)

            end_reason = "vm_exit" if vm.process and vm.process.poll() is not None else "deadline"
            exit_code = stop_syz_repro(process)
            verdict = classify(self.target, logs_dir, offsets)
            if verdict.status == "not_reproduced":
                verdict = Verdict(
                    "not_reproduced",
                    None,
                    f"syz-execprog timed out after {self.runtime_profile.repro_timeout}s",
                    verdict.source_log,
                )
            return _attempt_result(
                verdict, started, logs_dir, exit_code, remote_command, offsets,
                end_reason=end_reason,
            )
        finally:
            if process is not None and process.poll() is None:
                stop_syz_repro(process)
            vm.stop()


def _apply_guest_sysctls(vm: QemuVM, settings: dict[str, str], logs_dir: Path) -> None:
    if not settings:
        return
    writes = [
        f"printf '%s\\n' {shlex.quote(value)} > {shlex.quote('/proc/sys/' + name.replace('.', '/'))}"
        for name, value in settings.items()
    ]
    exit_code = vm.ssh(
        "set -e; " + "; ".join(writes),
        timeout=60,
        log_path=logs_dir / "guest-setup.log",
    )
    if exit_code != 0:
        raise RuntimeError(f"guest sysctl setup failed with exit code {exit_code}")


def _read_from(path: Path, offset: int) -> str:
    if not path.exists():
        return ""
    with path.open("rb") as stream:
        stream.seek(offset)
        return stream.read().decode(errors="replace")


def _drain_qemu_log_after_crash(
    path: Path,
    *,
    start_offset: int,
    idle_timeout: float = CRASH_DRAIN_IDLE_TIMEOUT,
    max_wait: float = CRASH_DRAIN_MAX_WAIT,
    post_marker_wait: float = CRASH_DRAIN_POST_MARKER_WAIT,
    interval: float = MONITOR_INTERVAL,
    end_markers: tuple[str, ...] = CRASH_DRAIN_END_MARKERS,
) -> None:
    """Let the guest console finish flushing the matched crash before QEMU is stopped."""

    deadline = time.monotonic() + max_wait
    idle_since = time.monotonic()
    marker_seen_at: float | None = None
    marker_offset = start_offset
    marker_tail = ""
    last_size = -1

    while True:
        now = time.monotonic()
        if path.exists():
            current_size = path.stat().st_size
            if current_size != last_size:
                last_size = current_size
                idle_since = now

            if current_size > marker_offset:
                text = marker_tail + _read_from(path, marker_offset)
                marker_offset = current_size
                marker_tail = text[-max(map(len, end_markers)) :]
                if marker_seen_at is None and any(marker in text for marker in end_markers):
                    marker_seen_at = now

        if marker_seen_at is not None and now - marker_seen_at >= post_marker_wait:
            return
        if marker_seen_at is None and now - idle_since >= idle_timeout:
            return
        if now >= deadline:
            return

        sleep_for = min(interval, max(0.0, deadline - now))
        if marker_seen_at is not None:
            sleep_for = min(sleep_for, max(0.0, post_marker_wait - (now - marker_seen_at)))
        elif idle_timeout > 0:
            sleep_for = min(sleep_for, max(0.0, idle_timeout - (now - idle_since)))
        time.sleep(sleep_for)


def _attempt_result(
    verdict: Verdict,
    started: float,
    logs_dir: Path,
    exit_code: int | None,
    remote_command: str,
    log_offsets: dict[str, int],
    *,
    end_reason: str,
) -> AttemptResult:
    return AttemptResult(
        number=1,
        status=verdict.status,
        matched=verdict.matched,
        reason=verdict.reason,
        duration_seconds=time.monotonic() - started,
        logs_dir=logs_dir,
        syz=SyzRunResult(exit_code=exit_code, remote_command=remote_command),
        source_log=verdict.source_log,
        report=verdict.report,
        log_offsets=log_offsets,
        end_reason=end_reason,
    )


def _single_attempt_verdict(result: AttemptResult) -> Verdict:
    """Map the only execution's diagnostic to the public verdict vocabulary."""

    if result.status == "reproduced":
        return Verdict("reproduced", result.matched, "target crash reproduced", result.source_log)

    if result.status == "not_reproduced":
        # Older attempt artifacts can still carry the former detailed timeout
        # text. Normalize it so callers always see one of the two supported
        # not-reproduced reasons.
        for timeout_prefix in ("syz-execprog timed out after ", "repro timed out after "):
            if result.reason.startswith(timeout_prefix):
                timeout = result.reason[len(timeout_prefix) :].split("s", 1)[0]
                return Verdict(
                    "not_reproduced",
                    None,
                    f"syz-execprog timed out after {timeout}s",
                    result.source_log,
                )
        return Verdict(
            "not_reproduced",
            None,
            "no kernel crash report found",
            result.source_log,
        )

    if result.status == "crashed_other":
        reason = (
            "other kernel crash found after symbolization"
            if result.reason == "other kernel crash found after symbolization"
            else "other kernel crash found"
        )
        return Verdict("crash_other", None, reason, result.source_log)

    error_reasons = {
        "infrastructure failure",
        "syz repro exited unexpectedly with code",
        "VM exited unexpectedly during reproduction",
    }
    if result.reason.startswith("syz repro exited unexpectedly with code"):
        reason = result.reason
    elif result.reason in error_reasons:
        reason = result.reason
    else:
        # Keep the top-level vocabulary stable. The unabridged exception is
        # retained in AttemptResult.error and the attempt report.
        reason = "infrastructure failure"
    return Verdict("error", None, reason, result.source_log)


def _verdict_after_repro_exit(
    verdict: Verdict,
    exit_code: int,
) -> Verdict:
    """Preserve crash verdicts, but reject an otherwise unexplained repro failure."""

    if verdict.status != "not_reproduced" or exit_code in NORMAL_REPRO_EXIT_CODES:
        return verdict
    return Verdict(
        "failed",
        None,
        f"syz repro exited unexpectedly with code {exit_code}",
        verdict.source_log,
    )
def _verdict_after_vm_exit(verdict: Verdict) -> Verdict:
    """An early VM exit without a kernel crash is an infrastructure failure."""

    if verdict.status != "not_reproduced":
        return verdict
    return Verdict("failed", None, "VM exited unexpectedly during reproduction", verdict.source_log)


def _reports_from_attempt(result: AttemptResult) -> list[tuple[str, CrashReport]]:
    reports: list[tuple[str, CrashReport]] = []
    for source in ("qemu.log", "repro.log"):
        path = result.logs_dir / source
        if path.is_file():
            with path.open("rb") as stream:
                stream.seek(result.log_offsets.get(source, 0))
                text = stream.read().decode(errors="replace")
            reports.extend((source, report) for report in split_reports(text))
    if not reports and result.report is not None:
        reports.extend(
            (result.source_log or "qemu.log", report)
            for report in split_reports(result.report)
        )
    return reports
