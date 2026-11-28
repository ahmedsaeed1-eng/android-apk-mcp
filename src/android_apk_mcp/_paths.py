from pathlib import Path


def checkout_root() -> Path | None:
    """Find a source checkout when the package was installed in editable mode."""
    source = Path(__file__).resolve().parent.parent
    if source.name == "src" and (source.parent / "pyproject.toml").is_file():
        return source.parent
    return None
