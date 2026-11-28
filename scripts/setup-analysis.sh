#!/usr/bin/env bash
set -euo pipefail

usage() {
    printf '%s\n' 'Usage: bash scripts/setup-analysis.sh [--jadx-only | --jadart-only]'
}

install_jadx=1
install_jadart=1
if (($# > 1)); then
    usage >&2
    exit 2
fi
case ${1:-} in
    '') ;;
    --jadx-only) install_jadart=0 ;;
    --jadart-only) install_jadx=0 ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
esac

project=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
venv=${ANDROID_APK_MCP_VENV:-"$project/.venv"}
python="$venv/bin/python"
if [[ ! -x "$python" ]] || ! "$python" -I -m android_apk_mcp.cli --help >/dev/null 2>&1; then
    bash "$project/scripts/setup.sh"
fi

if ((install_jadx)) && [[ -z "${MCP_JADX_JAR:-}" ]]; then
    "$python" -I - "$project/.tools/jadx/jadx.jar" <<'PY'
import hashlib
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path, PurePosixPath

destination = Path(sys.argv[1])
version = "1.5.6"
archive_sha256 = "545ea2be9c242511bc145755cf4bda2485ade42966e096f8b4d3da2a230e8974"
jar_sha256 = "fe3e12c45acf75f92369685fd02d1d7a7323385dc725680a9b98a0dac0ea554b"
release = f"https://github.com/skylot/jadx/releases/download/v{version}/jadx-{version}.zip"


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verify_installed_jar():
    if destination.is_symlink() or not destination.is_file() or sha256(destination) != jar_sha256:
        sys.exit(f"A different local JADX is installed at {destination}. Set MCP_JADX_JAR to use it.")
    print(f"Verified JADX {version} at {destination}")


if destination.exists() or destination.is_symlink():
    verify_installed_jar()
    sys.exit(0)

curl = shutil.which("curl")
if curl is None:
    sys.exit("Install curl to download the pinned JADX release.")

destination.parent.mkdir(parents=True, exist_ok=True)
with tempfile.TemporaryDirectory(prefix=".install-", dir=destination.parent) as folder:
    archive = Path(folder) / "jadx.zip"
    subprocess.run(
        [curl, "--disable", "--fail", "--location", "--silent", "--show-error", "--retry", "3",
         "--connect-timeout", "15", "--max-time", "180", "--proto", "=https",
         "--proto-redir", "=https", "--output", str(archive), release],
        check=True,
    )
    if sha256(archive) != archive_sha256:
        sys.exit("JADX release checksum mismatch.")
    pinned_jar = Path(folder) / "jadx.jar"
    with zipfile.ZipFile(archive) as bundle:
        selected = [
            item for item in bundle.infolist()
            if PurePosixPath(item.filename).name == f"jadx-{version}-all.jar" and not item.is_dir()
        ]
        if len(selected) != 1:
            sys.exit("Expected one JADX CLI distribution JAR in the verified download.")
        with bundle.open(selected[0]) as source, pinned_jar.open("xb") as target:
            shutil.copyfileobj(source, target)
    if sha256(pinned_jar) != jar_sha256:
        sys.exit("JADX JAR checksum mismatch.")
    try:
        destination.hardlink_to(pinned_jar)
    except FileExistsError:
        verify_installed_jar()
    else:
        print(f"Verified JADX {version} at {destination}")
PY
    export MCP_JADX_JAR="$project/.tools/jadx/jadx.jar"
fi

if ((install_jadart)); then
    if ! command -v git >/dev/null; then
        printf '%s\n' 'Install Git to install the pinned Jadart source revision.' >&2
        exit 1
    fi
    "$python" -m pip install --disable-pip-version-check --force-reinstall \
        'Jadart[disasm] @ git+https://github.com/IR0NBYTE/Jadart.git@ad51958555a3aea1c65315eaa883f30effccc40a#subdirectory=framework'
    "$python" -I -c 'import capstone; capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)'
fi

"$python" -I - "$install_jadx" "$install_jadart" <<'PY'
import json
import sys

from android_apk_mcp.release_analysis import analysis_engines

engines = analysis_engines()
print(json.dumps(engines, indent=2))
if sys.argv[1] == "1" and engines["dex"]["status"] != "available":
    sys.exit("JADX is unavailable. Check the Java installation and JADX path.")
if sys.argv[2] == "1" and not engines["dart"]["available"]:
    sys.exit("Jadart is unavailable. Check the installation and any MCP_JADART_EXE override.")
PY
