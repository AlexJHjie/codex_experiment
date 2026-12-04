from __future__ import annotations

import hashlib
import os
import re
import shutil
from dataclasses import dataclass
from pathlib import Path

from ..cache import WorkspaceLayout
from ..fetcher import FetchedArtifacts
from ..metadata import Vulnerability
from ..runtime_profile import RuntimeProfile
from ..utils.command import CommandError, run
from ..utils.git import ensure_mirror_commit, ensure_worktree_commit
from .container import HOST_MAKE_VARIABLES, ContainerBuild
from .incremental import KernelBuildCache
from .toolchain import Toolchain, ensure_toolchain, make_jobs, target_from_arch

DEFAULT_LINUX_REPO = "https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git"


@dataclass(frozen=True)
class KernelArtifacts:
    tree: Path
    bz_image: Path
    vmlinux: Path
    config: Path
    toolchain: Toolchain | None = None


class KernelBuilder:
    def __init__(
        self,
        layout: WorkspaceLayout,
        vuln: Vulnerability,
        fetched: FetchedArtifacts,
        *,
        patch_file: Path | None = None,
        runtime_profile: RuntimeProfile | None = None,
        timeout: int | None = None,
    ) -> None:
        self.layout = layout
        self.vuln = vuln
        self.fetched = fetched
        self.patch_file = patch_file
        self.runtime_profile = runtime_profile or RuntimeProfile.empty()
        self.timeout = timeout
        self.target = target_from_arch(vuln.crash.architecture)
        self.log_git = layout.logs_dir / "kernel-git.log"
        self.log_build = layout.logs_dir / "kernel-build.log"
        self.log_patch = layout.logs_dir / "kernel-patch.log"
        self.toolchain: Toolchain | None = None
        self.output_dir = layout.kernel_dir / "build"

    def build(self) -> KernelArtifacts:
        self.container = ContainerBuild.from_environment(
            self.runtime_profile.build_env, self.timeout, getattr(self.runtime_profile, "kernel_build_image", None),
        )
        self.toolchain = ensure_toolchain(
            self.vuln.crash.compiler_description,
            version_runner=self.container.version,
        )
        self._log_build_tools()
        self.container = self.container.configure_helper_warnings(
            self.toolchain.root, self.toolchain.library_dir, self.log_build,
        )
        self._ensure_mirror()
        cache = KernelBuildCache(
            self.layout.linux_tree, self.output_dir, self._build_context(), timeout=self.timeout,
        )
        cache.begin()
        self._ensure_tree()
        if self.patch_file:
            apply_external_patch(self.layout.linux_tree, self.patch_file, self.log_patch, self.timeout)
        cache.prepare()
        self._install_config()
        self._olddefconfig()
        cache.checkpoint()
        try:
            self._make_kernel()
        except BaseException as exc:
            cache.fail(ordinary_compile_error=_ordinary_compile_error(exc))
            raise
        cache.commit()
        return KernelArtifacts(
            tree=self.layout.linux_tree,
            bz_image=self.output_dir / "arch" / "x86" / "boot" / "bzImage",
            vmlinux=self.output_dir / "vmlinux",
            config=self.output_dir / ".config",
            toolchain=self.toolchain,
        )

    def _build_context(self) -> dict:
        if self.toolchain is None:
            raise RuntimeError("kernel toolchain was not prepared")
        image_id = run(
            ["docker", "image", "inspect", "--format", "{{.Id}}", self.container.image],
            timeout=self.timeout,
        ).output.strip()
        tools = {}
        for name, executable in {"cc": self.toolchain.cc, **self.toolchain.tools}.items():
            resolved = executable.resolve()
            stat = resolved.stat()
            tools[name] = [str(resolved), stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns]
        return {
            "version": 2,
            "repo": os.environ.get("PLATFORM_LINUX_REPO", DEFAULT_LINUX_REPO),
            "commit": self.vuln.crash.kernel_source_commit,
            "arch": self.target.kernel_arch,
            "config": hashlib.sha256(self.fetched.kernel_config.read_bytes()).hexdigest(),
            "compiler": self.vuln.crash.compiler_description,
            "tools": tools,
            "make_variables": self.toolchain.make_variables(),
            "host_variables": list(HOST_MAKE_VARIABLES),
            "image": image_id,
            "build_env": self.container.build_env,
            "make_args": self.runtime_profile.make_args,
            "helper_warning_flags": list(self.container.helper_warning_flags),
        }

    def _ensure_mirror(self) -> None:
        repo = os.environ.get("PLATFORM_LINUX_REPO", DEFAULT_LINUX_REPO)
        ensure_mirror_commit(
            repo=repo,
            mirror=self.layout.linux_mirror,
            commit=self.vuln.crash.kernel_source_commit,
            log_path=self.log_git,
            timeout=self.timeout,
        )

    def _ensure_tree(self) -> None:
        ensure_worktree_commit(
            mirror=self.layout.linux_mirror,
            tree=self.layout.linux_tree,
            commit=self.vuln.crash.kernel_source_commit,
            log_path=self.log_git,
            timeout=self.timeout,
        )

    def _install_config(self) -> None:
        # Keep the normalized configuration on compatible incremental builds.
        config = self.output_dir / ".config"
        if not config.exists():
            shutil.copy2(self.fetched.kernel_config, config)

    def _olddefconfig(self) -> None:
        if self.toolchain is None:
            raise RuntimeError("kernel toolchain was not prepared")
        env = self.toolchain.environment()
        env.update(self.runtime_profile.build_env)
        self._run_make(
            [
                "make",
                "-C", str(self.layout.linux_tree),
                f"O={self.output_dir}",
                f"ARCH={self.target.kernel_arch}",
                *self.toolchain.make_variables(),
                "olddefconfig",
            ],
            cwd=self.layout.kernel_dir,
            env=env,
            timeout=self.timeout,
            log_path=self.log_build,
        )

    def _make_kernel(self) -> None:
        if self.toolchain is None:
            raise RuntimeError("kernel toolchain was not prepared")
        env = self.toolchain.environment()
        env.update(self.runtime_profile.build_env)
        jobs = make_jobs()
        self._run_make(
            [
                "make",
                "-C", str(self.layout.linux_tree),
                f"O={self.output_dir}",
                f"ARCH={self.target.kernel_arch}",
                f"-j{jobs}",
                *self.runtime_profile.make_args,
                *self.toolchain.make_variables(),
                "bzImage",
            ],
            cwd=self.layout.kernel_dir,
            env=env,
            timeout=self.timeout,
            log_path=self.log_build,
        )

        bz_image = self.output_dir / "arch" / "x86" / "boot" / "bzImage"
        if not bz_image.is_file():
            raise FileNotFoundError(f"kernel build did not produce bzImage: {bz_image}")
        if not (self.output_dir / "vmlinux").is_file():
            raise FileNotFoundError(f"kernel build did not produce vmlinux: {self.output_dir / 'vmlinux'}")

    def _run_make(self, args: list[str], *, cwd: Path, env: dict[str, str],
                  timeout: int | None, log_path: Path) -> None:
        if self.toolchain is None:
            raise RuntimeError("kernel toolchain was not prepared")
        container = getattr(self, "container", None)
        if container is None:
            container = ContainerBuild.from_environment(
                self.runtime_profile.build_env, self.timeout, getattr(self.runtime_profile, "kernel_build_image", None),
            )
        args = container.make_command(args, self.toolchain.root, self.toolchain.library_dir, cwd)
        run(args, cwd=cwd, env=env, timeout=timeout, log_path=log_path)

    def _log_build_tools(self) -> None:
        if self.toolchain is None:
            raise RuntimeError("kernel toolchain was not prepared")
        # Arguments carry paths literally; never interpolate paths into shell code.
        script = '''
set -eu
printf 'Kernel build image: %s\n' "$3"
printf 'Kernel compiler: %s\n' "$1"
"$1" --version
printf 'Kernel linker: %s\n' "$2"
"$2" --version
printf 'Build helper compiler: /usr/bin/gcc -B/usr/bin/\n'
/usr/bin/gcc -B/usr/bin/ --version
printf 'Build helper C++ compiler: /usr/bin/g++ -B/usr/bin/\n'
/usr/bin/g++ -B/usr/bin/ --version
printf 'Build helper assembler selected by gcc: '
/usr/bin/gcc -B/usr/bin/ -print-prog-name=as
printf 'Build helper linker selected by gcc: '
/usr/bin/gcc -B/usr/bin/ -print-prog-name=ld
/usr/bin/ld --version
/usr/bin/ar --version
'''
        args = self.container.command(
            ["/bin/sh", "-ec", script, "build-tools", str(self.toolchain.cc),
             str(self.toolchain.tools.get("ld", Path("/usr/bin/ld"))), self.container.image],
            self.toolchain.root, self.toolchain.library_dir,
        )
        run(args, timeout=self.timeout, log_path=self.log_build)


def _ordinary_compile_error(exc: BaseException) -> bool:
    """Only resume a normally exited make with a concrete source diagnostic."""
    if not isinstance(exc, CommandError) or exc.result is None:
        return False
    result = exc.result
    if (
        result.returncode != 2
        or result.timed_out
        or not result.process_group_exited
        or result.log_path is None
    ):
        return False
    try:
        output = result.log_path.read_text(errors="replace")
    except OSError:
        return False
    # make also returns 2 for resource failures and terminated subprocesses.
    # Such failures must not be mistaken for an ordinary candidate error.
    if re.search(
        r"\b(?:killed|terminated|interrupted)\b|segmentation fault|bus error|"
        r"internal compiler error|out of memory|cannot allocate memory|"
        r"no space left|input/output error|error\s+(?:12[89]|13\d|14\d)\b",
        output, re.IGNORECASE,
    ):
        return False
    return bool(re.search(r"^.+:\d+(?::\d+)?:\s+(?:fatal\s+)?error:", output, re.MULTILINE))


def apply_external_patch(kernel_tree: Path, patch_file: Path, log_path: Path, timeout: int | None) -> None:
    if not patch_file.is_file():
        raise FileNotFoundError(f"patch file does not exist: {patch_file}")

    dst = kernel_tree.parent.parent / "input" / "user.patch"
    shutil.copy2(patch_file, dst)

    try:
        run(["git", "apply", "--check", str(dst)], cwd=kernel_tree, timeout=timeout, log_path=log_path)
        run(["git", "apply", str(dst)], cwd=kernel_tree, timeout=timeout, log_path=log_path)
    except CommandError:
        run(["patch", "-p1", "--forward", "-i", str(dst)], cwd=kernel_tree, timeout=timeout, log_path=log_path)
