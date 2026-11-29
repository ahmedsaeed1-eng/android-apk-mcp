"""Opt-in multipliers for bounded derived views written to portable projects."""


def view_factor(profile: str) -> int:
    if profile == "large":
        return 8
    if profile == "standard":
        return 1
    raise ValueError("Use the standard or large analysis profile.")
