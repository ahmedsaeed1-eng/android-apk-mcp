#!/usr/bin/env bash
set -euo pipefail

usage() {
    printf '%s\n' 'Usage: bash scripts/setup-analysis.sh [--only jadx|jadart|apktool|adb] [--jadx-jar PATH]' \
        '       --jadx-only, --jadart-only and --apktool-only also select a single engine.'
}

engine=''
jadx_jar=''
while (($#)); do
    case $1 in
        -h|--help) usage; exit 0 ;;
        --jadx-only|--jadart-only|--apktool-only)
            selected=${1#--}
            selected=${selected%-only}
            ;;
        --only)
            if (($# < 2)); then usage >&2; exit 2; fi
            shift
            case $1 in
                jadx|jadart|apktool|adb) selected=$1 ;;
                *) usage >&2; exit 2 ;;
            esac
            ;;
        --jadx-jar)
            if (($# < 2)) || [[ -z "$2" ]]; then usage >&2; exit 2; fi
            jadx_jar=$2
            shift 2
            continue
            ;;
        *) usage >&2; exit 2 ;;
    esac
    if [[ -n "$engine" ]]; then usage >&2; exit 2; fi
    engine=$selected
    shift
done

project=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
venv=${ANDROID_APK_MCP_VENV:-"$project/.venv"}
python="$venv/bin/python"
if [[ ! -x "$python" ]] || ! "$python" -I -m android_apk_mcp.cli setup-engines --help >/dev/null 2>&1; then
    bash "$project/scripts/setup.sh" --core-only
fi

set -- setup-engines
if [[ -n "$engine" ]]; then set -- "$@" --only "$engine"; fi
if [[ -n "$jadx_jar" ]]; then set -- "$@" --jadx-jar "$jadx_jar"; fi
exec "$python" -I -m android_apk_mcp.cli "$@"
