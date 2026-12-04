#!/usr/bin/env bash
set -euo pipefail
experiment_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd -- "$experiment_root/.."
python_bin="${CODEX_PYTHON:-python}"
if ! command -v "$python_bin" >/dev/null 2>&1; then
  echo "找不到 Python 解释器：$python_bin" >&2
  exit 2
fi
case "${1:-}" in
  export)
    shift
    exec "$python_bin" -m codex_experiment.src.export_data "$@"
    ;;
  selftest)
    shift
    exec "$python_bin" -m codex_experiment.src.selftest "$@"
    ;;
  test)
    shift
    exec "$python_bin" -m unittest discover -s "$experiment_root/tests" -v "$@"
    ;;
  *)
    exec "$python_bin" -m codex_experiment.src.controller "$@"
    ;;
esac
