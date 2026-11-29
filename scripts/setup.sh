#!/usr/bin/env bash
set -euo pipefail

core_only=0
case "$#:${1:-}" in
    0:) ;;
    1:--core-only) core_only=1 ;;
    1:--help|1:-h) printf '%s\n' 'Usage: bash scripts/setup.sh [--core-only]'; exit 0 ;;
    *) printf '%s\n' 'Usage: bash scripts/setup.sh [--core-only]' >&2; exit 2 ;;
esac

project=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
venv=${ANDROID_APK_MCP_VENV:-"$project/.venv"}
python="$venv/bin/python"
bootstrap_python=${ANDROID_APK_MCP_PYTHON:-python3}

compatible_python() {
    [[ -n "$1" ]] && "$1" -I -c 'import sys; sys.exit(sys.version_info < (3, 11))' >/dev/null 2>&1
}

find_uv() {
    command -v uv || bash "$project/scripts/bootstrap-python.sh"
}

if [[ -x "$python" && ! -f "$venv/pyvenv.cfg" ]]; then
    printf 'Expected a virtual environment at %s. Set ANDROID_APK_MCP_VENV to a separate directory.\n' "$venv" >&2
    exit 1
fi
if ! compatible_python "$python"; then
    if [[ -z "${ANDROID_APK_MCP_PYTHON:-}" ]] && ! compatible_python "$bootstrap_python" && compatible_python python; then
        bootstrap_python=python
    fi
    if ! compatible_python "$bootstrap_python"; then
        bootstrap_uv=$(find_uv)
        if ! bootstrap_python=$("$bootstrap_uv" python find --system --no-python-downloads '>=3.11' 2>/dev/null); then
            export UV_PYTHON_INSTALL_DIR=${UV_PYTHON_INSTALL_DIR:-"$project/.tools/python"}
            "$bootstrap_uv" python install --no-bin 3.11
            bootstrap_python=$("$bootstrap_uv" python find --managed-python 3.11)
        fi
    fi
    if [[ -f "$venv/pyvenv.cfg" ]]; then
        # An environment built with an older/removed interpreter cannot be upgraded in place.
        # Keep it recoverable, and build the new venv at its final absolute path for entry points.
        backup=$(mktemp -d "${venv%/}.old-XXXXXXXX")
        mv -- "${venv%/}" "$backup/venv"
        printf 'Preserved previous Python environment at %s\n' "$backup/venv" >&2
    elif [[ -e "$venv" && ! -d "$venv" ]] || [[ -d "$venv" && -n "$(ls -A -- "$venv")" ]]; then
        printf 'Existing path is not an empty directory or a virtual environment: %s\n' "$venv" >&2
        exit 1
    fi
    if ! "$bootstrap_python" -m venv "$venv"; then
        # Some Linux distributions ship Python without ensurepip or the venv module.
        bootstrap_uv=${bootstrap_uv:-$(find_uv)}
        "$bootstrap_uv" venv --seed --allow-existing --python "$bootstrap_python" "$venv"
    fi
fi
if ! "$python" -I -m pip --version >/dev/null 2>&1; then
    if ! "$python" -I -m ensurepip --upgrade; then
        bootstrap_uv=${bootstrap_uv:-$(find_uv)}
        "$bootstrap_uv" pip install --python "$python" pip
    fi
fi

venv=$(cd -- "$venv" && pwd -P)
python="$venv/bin/python"
"$python" -m pip install --disable-pip-version-check --editable "$project"
"$python" -I -m android_apk_mcp.cli --help >/dev/null

"$python" -I - "$project" "$python" <<'PY'
import json
import sys
from pathlib import Path

project = Path(sys.argv[1])
command = sys.argv[2]
args = ["-m", "android_apk_mcp.cli", "serve"]
name = "android-apk-library"
client_config = project / "mcp.local.json"
codex_config = project / ".codex" / "config.toml"
codex_config.parent.mkdir(exist_ok=True)

for path, content in (
    (client_config, json.dumps({"mcpServers": {name: {"command": command, "args": args}}}, indent=2)),
    (codex_config, f"[mcp_servers.{name}]\ncommand = {json.dumps(command, ensure_ascii=False)}\nargs = {json.dumps(args)}"),
):
    try:
        with path.open("x", encoding="utf-8", newline="\n") as config:
            config.write(content + "\n")
    except FileExistsError:
        print(f"Kept existing client configuration at {path}")
    else:
        print(f"Wrote client configuration to {path}")
PY

if (( ! core_only )); then
    "$python" -I -m android_apk_mcp.cli setup-engines
fi

printf 'Ready. CLI: %s\n' "$venv/bin/android-apk-mcp"
