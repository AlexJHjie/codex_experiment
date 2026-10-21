#!/usr/bin/env bash
set -euo pipefail
experiment_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd -- "$experiment_root/.."
case "${1:-}" in
  export)
    shift
    exec /usr/bin/python3 -m codex_experiment.export_data "$@"
    ;;
  selftest)
    shift
    exec /usr/bin/python3 -m codex_experiment.selftest "$@"
    ;;
  test)
    shift
    exec /usr/bin/python3 -m unittest discover -s "$experiment_root/tests" -v "$@"
    ;;
  *)
    exec /usr/bin/python3 -m codex_experiment.controller "$@"
    ;;
esac
