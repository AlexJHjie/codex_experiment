from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
import stat
from pathlib import Path

from ..utils.command import run

STATE_VERSION = 2
TOOL_DIRECTORIES = ("tools", "scripts")


class KernelBuildCache:
    """Reuse compatible full or partial builds after restoring sources."""

    def __init__(self, tree: Path, output: Path, context: dict, *, timeout: int | None) -> None:
        self.tree = tree
        self.output = output
        self.context = context
        self.timeout = timeout
        self.state_path = output.parent / "build-state.json"
        self.previous_changes: dict[str, str] | None = None
        self.previous_sources: dict[str, tuple[str, int]] = {}
        self.tool_manifest: dict | None = None
        self.build_manifest: dict | None = None

    def begin(self) -> None:
        self.previous_changes = None
        self.previous_sources = {}
        self.tool_manifest = None
        self.build_manifest = None
        try:
            state = json.loads(self.state_path.read_text())
        except (OSError, ValueError):
            state = None
        # Source preparation and configuration are not resumable. A new
        # checkpoint is written immediately before kernel compilation starts.
        self.state_path.unlink(missing_ok=True)
        if (
            isinstance(state, dict)
            and state.get("version") == STATE_VERSION
            and state.get("context") == self.context
            and state.get("phase") in {"compile_failed", "complete"}
            and self._valid_manifest(state.get("tool_manifest"))
            and (
                state["phase"] == "complete"
                or self._valid_build_manifest(state.get("build_manifest"))
            )
            and self.tree.is_dir()
            and (self.output / ".config").is_file()
            and state.get("config") == self._config_hash()
            and state.get("head") == self._git("rev-parse", "HEAD").strip()
        ):
            self.tool_manifest = state["tool_manifest"]
            self.build_manifest = state.get("build_manifest")
            self.previous_changes = self._changes()
            for path in self.previous_changes:
                source = self.tree / path
                if source.is_file() and not source.is_symlink():
                    self.previous_sources[path] = (
                        hashlib.sha256(source.read_bytes()).hexdigest(), source.stat().st_mtime_ns,
                    )
            if state["phase"] == "compile_failed":
                self._discard_incomplete_outputs()

    def prepare(self) -> None:
        changes = self._changes()
        reuse = self.previous_changes is not None and all(
            status == "M" and Path(path).suffix in {".c", ".h"}
            for diff in (self.previous_changes, changes)
            for path, status in diff.items()
        )
        if reuse:
            # Both the old and new patch matter. In particular, a file restored
            # to baseline still needs rebuilding even if absent from this patch.
            touched = set(self.previous_changes) | set(changes)
            newest_output = max(
                (p.stat().st_mtime_ns for p in self.output.rglob("*") if p.is_file()),
                default=0,
            )
            for path in touched:
                source = self.tree / path
                if source.is_symlink() or not source.is_file():
                    reuse = False
                    break
                previous = self.previous_sources.get(path)
                if previous and hashlib.sha256(source.read_bytes()).hexdigest() == previous[0]:
                    # checkout/apply rewrites even identical candidates. Keep
                    # their old mtimes so completed objects remain reusable.
                    os.utime(source, ns=(source.stat().st_atime_ns, previous[1]))
                    continue
                source.touch()
                # Coarse filesystem timestamps or clock rollback can otherwise
                # hide a reverted edit from make. Fall back instead of guessing.
                if source.stat().st_mtime_ns <= newest_output:
                    reuse = False
                    break
        if not reuse and self.output.exists():
            shutil.rmtree(self.output)
        if not reuse:
            self.tool_manifest = None
            self.build_manifest = None
        self.output.mkdir(parents=True, exist_ok=True)
        logging.info("kernel build: %s", "incremental" if reuse else "full (no compatible build)")

    def checkpoint(self) -> None:
        # Kbuild may update an object after writing its .cmd, and successful
        # modversions processing can leave .d files. Compare a group against
        # this pre-make snapshot instead of assuming a universal write order.
        self.build_manifest = self._snapshot_build_outputs()
        self._save("building")

    def commit(self) -> None:
        # Only a successful complete build can establish trusted tool outputs.
        try:
            self.tool_manifest = self._snapshot_tools()
        except OSError:
            self.tool_manifest = None
        self.build_manifest = None
        self._save("complete")

    def fail(self, *, ordinary_compile_error: bool) -> None:
        self._save("compile_failed" if ordinary_compile_error else "interrupted")

    def _save(self, phase: str) -> None:
        state = {
            "version": STATE_VERSION,
            "phase": phase,
            "tool_manifest": self.tool_manifest,
            "build_manifest": self.build_manifest,
            "context": self.context,
            "head": self._git("rev-parse", "HEAD").strip(),
            "config": self._config_hash(),
        }
        temporary = self.state_path.with_suffix(".tmp")
        temporary.write_text(json.dumps(state, sort_keys=True))
        temporary.replace(self.state_path)

    def _discard_incomplete_outputs(self) -> None:
        assert self.tool_manifest is not None
        assert self.build_manifest is not None
        current = self._snapshot_build_outputs()
        # A replaced directory must not redirect cleanup outside this output.
        try:
            parents = {parent for relative in self.build_manifest
                       for parent in Path(relative).parents if parent.parts}
            if any((self.output / parent).is_symlink() for parent in parents):
                current = None
        except OSError:
            current = None
        if current is None:
            # Without a reliable comparison, prepare() must discard the build.
            self.previous_changes = None
            self.previous_sources = {}
            self.tool_manifest = None
            self.build_manifest = None
            return
        for name in TOOL_DIRECTORIES:
            directory = self.output / name
            expected = {
                path: value for path, value in self.tool_manifest.items()
                if path.startswith(name + "/")
            }
            # Tools have their own Makefiles; for example libsubcmd.a has no
            # .cmd file, and fixdep may legitimately leave a dependency file.
            # Verify the entire tool group against the last successful build.
            if directory.is_symlink() or self._snapshot_directory(directory) != expected:
                self._remove(directory)

        # Preserve groups unchanged by the failed make. Rebuild every changed
        # or new group conservatively, including completed work from that make.
        for relative in current.keys() | self.build_manifest.keys():
            before = self.build_manifest.get(relative)
            after = current.get(relative)
            unchanged = before is not None and before == after
            target = self.output / relative
            if unchanged and after["command"] is None and target.suffix in {".o", ".a"}:
                # Host objects outside tools/ and scripts/ may lack .cmd too.
                # Keep the existing successful-build verification for them.
                fingerprint = self._fingerprint(target)
                unchanged = fingerprint is not None and fingerprint == self.tool_manifest.get(relative)
            if not unchanged:
                for member in self._group_paths(target):
                    member.unlink(missing_ok=True)
        # A failed attempt must not supply a runnable image from an older
        # candidate. Re-link images from the retained objects on the next make.
        for target in (self.output / "vmlinux", self.output / "arch/x86/boot/bzImage"):
            target.unlink(missing_ok=True)

    @staticmethod
    def _group_paths(target: Path) -> tuple[Path, Path, Path]:
        return (
            target,
            target.with_name(f".{target.name}.cmd"),
            target.with_name(f".{target.name}.d"),
        )

    def _snapshot_build_outputs(self) -> dict | None:
        try:
            targets = set()
            for path in self.output.rglob("*"):
                relative = path.relative_to(self.output)
                if relative.parts[0] in TOOL_DIRECTORIES:
                    continue
                if path.suffix in {".o", ".a"}:
                    targets.add(relative)
                elif path.name.startswith("."):
                    if path.name.endswith(".cmd"):
                        targets.add(relative.with_name(path.name[1:-4]))
                    elif path.name.endswith(".d"):
                        targets.add(relative.with_name(path.name[1:-2]))
            manifest = {}
            for relative in sorted(targets):
                target, command, dependency = self._group_paths(self.output / relative)
                manifest[relative.as_posix()] = {
                    "target": self._file_state(target),
                    "command": self._file_state(command, hash_contents=True),
                    "dependency": self._file_state(dependency, hash_contents=True),
                }
            return manifest
        except (OSError, ValueError):
            return None

    @staticmethod
    def _stat_state(info: os.stat_result) -> dict:
        return {"size": info.st_size, "mtime_ns": info.st_mtime_ns,
                "ctime_ns": info.st_ctime_ns, "inode": info.st_ino, "device": info.st_dev}

    def _file_state(self, path: Path, *, hash_contents: bool = False) -> dict | None:
        try:
            info = path.lstat()
        except FileNotFoundError:
            return None
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f"unverifiable kernel build artifact: {path}")
        result = self._stat_state(info)
        if hash_contents:
            fingerprint = self._fingerprint(path)
            if fingerprint is None or self._stat_state(path.lstat()) != result:
                raise ValueError(f"kernel build artifact changed during snapshot: {path}")
            result["sha256"] = fingerprint["sha256"]
        return result

    @staticmethod
    def _valid_build_manifest(manifest: object) -> bool:
        if not isinstance(manifest, dict):
            return False
        metadata = {"size", "mtime_ns", "ctime_ns", "inode", "device"}
        for relative, group in manifest.items():
            if (
                not isinstance(relative, str)
                or not Path(relative).parts
                or Path(relative).is_absolute()
                or ".." in Path(relative).parts
                or Path(relative).as_posix() != relative
                or Path(relative).parts[0] in TOOL_DIRECTORIES
                or not isinstance(group, dict)
                or set(group) != {"target", "command", "dependency"}
            ):
                return False
            for name, record in group.items():
                if record is None:
                    continue
                expected = metadata if name == "target" else metadata | {"sha256"}
                if not isinstance(record, dict) or set(record) != expected:
                    return False
                if any(type(record[key]) is not int for key in metadata):
                    return False
                if any(record[key] < 0 for key in ("size", "inode", "device")):
                    return False
                if name != "target" and (
                    not isinstance(record["sha256"], str)
                    or len(record["sha256"]) != 64
                    or any(char not in "0123456789abcdef" for char in record["sha256"])
                ):
                    return False
        return True

    def _snapshot_tools(self) -> dict | None:
        manifest = {}
        for name in TOOL_DIRECTORIES:
            directory = self.output / name
            snapshot = self._snapshot_directory(directory)
            if directory.is_symlink() or snapshot is None:
                return None
            manifest.update(snapshot)
        for pattern in ("*.o", "*.a"):
            for target in self.output.rglob(pattern):
                relative = target.relative_to(self.output)
                if relative.parts[0] in TOOL_DIRECTORIES:
                    continue
                if not target.with_name(f".{target.name}.cmd").exists():
                    fingerprint = self._fingerprint(target)
                    if fingerprint is None:
                        return None
                    manifest[relative.as_posix()] = fingerprint
        return manifest

    def _snapshot_directory(self, directory: Path) -> dict | None:
        snapshot = {}
        if not directory.exists():
            return snapshot
        if not directory.is_dir() or directory.is_symlink():
            return None
        for path in directory.rglob("*"):
            if path.is_symlink():
                return None
            if path.is_file():
                fingerprint = self._fingerprint(path)
                if fingerprint is None:
                    return None
                snapshot[path.relative_to(self.output).as_posix()] = fingerprint
        return snapshot

    @staticmethod
    def _fingerprint(path: Path) -> dict | None:
        if path.is_symlink() or not path.is_file():
            return None
        try:
            digest = hashlib.sha256()
            with path.open("rb") as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(chunk)
            return {"size": path.stat().st_size, "sha256": digest.hexdigest()}
        except OSError:
            return None

    @staticmethod
    def _valid_manifest(manifest: object) -> bool:
        if not isinstance(manifest, dict):
            return False
        return all(
            isinstance(path, str)
            and bool(Path(path).parts)
            and not Path(path).is_absolute()
            and ".." not in Path(path).parts
            and isinstance(value, dict)
            and isinstance(value.get("size"), int)
            and value["size"] >= 0
            and isinstance(value.get("sha256"), str)
            and len(value["sha256"]) == 64
            and all(char in "0123456789abcdef" for char in value["sha256"])
            for path, value in manifest.items()
        )

    @staticmethod
    def _remove(path: Path) -> None:
        if path.is_symlink() or not path.is_dir():
            path.unlink(missing_ok=True)
        else:
            shutil.rmtree(path)

    def _config_hash(self) -> str:
        return hashlib.sha256((self.output / ".config").read_bytes()).hexdigest()

    def _git(self, *args: str) -> str:
        return run(["git", *args], cwd=self.tree, timeout=self.timeout).output

    def _changes(self) -> dict[str, str]:
        fields = self._git("diff", "--name-status", "--no-renames", "-z", "HEAD").split("\0")
        changes = {path: status for status, path in zip(fields[0::2], fields[1::2])}
        # Include ignored files too: the source tree is separate from outputs,
        # so any newly added file may belong to the previous candidate.
        changes.update({path: "A" for path in self._git("ls-files", "--others", "-z").split("\0") if path})
        return changes
