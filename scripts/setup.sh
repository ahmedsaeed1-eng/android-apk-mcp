#!/usr/bin/env bash
set -euo pipefail

project=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
venv=${ANDROID_APK_MCP_VENV:-"$project/.venv"}
bootstrap_python=${ANDROID_APK_MCP_PYTHON:-python3}

if [[ ! -x "$venv/bin/python" ]]; then
    "$bootstrap_python" -I -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else "Python 3.11 or later is required.")'
    "$bootstrap_python" -m venv "$venv"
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

printf 'Ready. CLI: %s\n' "$venv/bin/android-apk-mcp"
