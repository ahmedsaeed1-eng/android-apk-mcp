import os
import sys
from pathlib import Path


def checkout_root() -> Path | None:
    """Find a source checkout when the package was installed in editable mode."""
    source = Path(__file__).resolve().parent.parent
    if source.name == "src" and (source.parent / "pyproject.toml").is_file():
        return source.parent
    return None


def user_data_root() -> Path:
    if os.name == "nt":
        configured_base = os.environ.get("LOCALAPPDATA")
        base = Path(configured_base) if configured_base else Path.home() / "AppData" / "Local"
        return base / "AndroidApkMcp"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "AndroidApkMcp"
    configured_base = os.environ.get("XDG_DATA_HOME")
    base = Path(configured_base) if configured_base else Path.home() / ".local" / "share"
    return base / "android-apk-mcp"


def engine_root() -> Path:
    value = os.environ.get("ANDROID_APK_MCP_TOOLS")
    path = Path(value).expanduser() if value else user_data_root() / "engines"
    if not path.is_absolute():
        raise ValueError("ANDROID_APK_MCP_TOOLS must be an absolute directory.")
    return path
