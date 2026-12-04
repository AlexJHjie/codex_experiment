from __future__ import annotations

import os
import time
from pathlib import Path

from .command import CommandError, run


def ensure_mirror_commit(
    *,
    repo: str,
    mirror: Path,
    commit: str,
    log_path: Path,
    timeout: int | None,
) -> None:
    local_repo = _local_repo_path(repo)
    shared_mirror = local_repo is not None and local_repo == mirror.resolve()
    if not mirror.exists():
        if shared_mirror:
            raise RuntimeError(
                f"shared repository mirror does not exist: {mirror}; cannot fetch it from itself"
            )
        run(["git", "clone", "--mirror", repo, str(mirror)], timeout=timeout, log_path=log_path)
    elif not shared_mirror:
        run(["git", "remote", "set-url", "origin", repo], cwd=mirror, log_path=log_path)

    cached = mirror_has_commit(mirror, commit)
    if shared_mirror:
        if not cached:
            raise RuntimeError(
                f"shared repository mirror does not contain commit {commit}: {mirror}"
            )
        return

    refresh = os.environ.get("PLATFORM_REFRESH_REPOS") == "1"
    if cached and not refresh:
        return

    if refresh:
        _fetch_with_retries(
            ["git", "fetch", "--prune", "origin"],
            cwd=mirror,
            timeout=timeout,
            log_path=log_path,
        )
    else:
        try:
            _fetch_with_retries(
                ["git", "fetch", "origin", commit],
                cwd=mirror,
                timeout=timeout,
                log_path=log_path,
            )
        except CommandError:
            _fetch_with_retries(
                ["git", "fetch", "--prune", "origin"],
                cwd=mirror,
                timeout=timeout,
                log_path=log_path,
            )

    if not mirror_has_commit(mirror, commit):
        raise RuntimeError(f"repository does not contain commit {commit}: {repo}")


def ensure_worktree_commit(
    *,
    mirror: Path,
    tree: Path,
    commit: str,
    log_path: Path,
    timeout: int | None,
) -> None:
    if not tree.exists():
        tree.parent.mkdir(parents=True, exist_ok=True)
        run(["git", "clone", str(mirror), str(tree)], timeout=timeout, log_path=log_path)
    else:
        # Existing case worktrees may predate the single-mirror layout.
        # Repoint them before fetching so they do not retain the removed cache
        # mirror as their origin.
        run(["git", "remote", "set-url", "origin", str(mirror)], cwd=tree, log_path=log_path)

    run(["git", "fetch", "origin", commit], cwd=tree, timeout=timeout, log_path=log_path)
    run(["git", "checkout", "--force", commit], cwd=tree, timeout=timeout, log_path=log_path)
    run(["git", "reset", "--hard", commit], cwd=tree, timeout=timeout, log_path=log_path)
    run(["git", "clean", "-fdx"], cwd=tree, timeout=timeout, log_path=log_path)


def mirror_has_commit(mirror: Path, commit: str) -> bool:
    result = run(
        ["git", "cat-file", "-e", f"{commit}^{{commit}}"],
        cwd=mirror,
        check=False,
    )
    return result.returncode == 0


def _local_repo_path(repo: str) -> Path | None:
    if repo.startswith("file://"):
        path = Path(repo[7:]).expanduser()
    else:
        path = Path(repo).expanduser()
        if not path.is_absolute() and not path.exists():
            return None
    return path.resolve()


def _fetch_with_retries(
    args: list[str],
    *,
    cwd: Path,
    timeout: int | None,
    log_path: Path,
) -> None:
    attempts = max(1, int(os.environ.get("PLATFORM_GIT_RETRIES", "3")))
    for attempt in range(1, attempts + 1):
        try:
            run(args, cwd=cwd, timeout=timeout, log_path=log_path)
            return
        except CommandError:
            if attempt == attempts:
                raise
            time.sleep(2)
