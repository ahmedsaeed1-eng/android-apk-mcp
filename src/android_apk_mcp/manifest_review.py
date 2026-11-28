"""Review declared Android release settings and component exposure."""

from __future__ import annotations


def _boolean(settings: dict, key: str, default: bool | None) -> dict:
    if key not in settings["declared_attributes"]:
        return {
            "value": default,
            "source": "platform_default" if default is not None else "unknown",
        }
    value = settings.get(key)
    return {"value": value, "source": "manifest" if value is not None else "unresolved"}


def _guard(settings: dict, key: str, inherited: str) -> str:
    if key not in settings["declared_attributes"]:
        return inherited
    value = settings.get(key)
    if value == "@null":
        return "none"
    return "declared" if value and not value.startswith(("@", "?")) else "unresolved"


def review_manifests(manifests: list[dict], limit: int = 50, offset: int = 0) -> dict:
    """Inspect the original package declarations without inferring runtime enforcement."""
    if not 1 <= limit <= 100 or not 0 <= offset <= 100_000:
        raise ValueError("Use a limit of 1–100 and an offset of 0–100000.")
    base = next(manifest for manifest in manifests if manifest["split"] is None)
    target = base["target_sdk"]
    if target is None:
        target = base["min_sdk"] if base["min_sdk"] is not None else 1
    app = base["application"]
    findings = []
    total = 0

    def add_finding(finding: dict) -> None:
        nonlocal total
        if offset <= total < offset + limit:
            findings.append(finding)
        total += 1

    app_policy = None
    if app is not None:
        cleartext_default = target < 28 if isinstance(target, int) else None
        app_policy = {
            "debuggable": _boolean(app, "debuggable", False),
            "allow_backup": _boolean(app, "allow_backup", True),
            "uses_cleartext_traffic": _boolean(app, "uses_cleartext_traffic", cleartext_default),
            "network_security_config": app["network_security_config"],
            "full_backup_content": app["full_backup_content"],
            "data_extraction_rules": app["data_extraction_rules"],
        }
        for setting, rule in (
            ("debuggable", "debugging_enabled"),
            ("allow_backup", "backup_enabled"),
            ("uses_cleartext_traffic", "cleartext_policy_review"),
        ):
            policy = app_policy[setting]
            if policy["value"] is True:
                add_finding({"rule": rule, "split": None, "evidence": policy})
            elif policy["source"] == "unresolved":
                add_finding(
                    {"rule": "manifest_setting_unresolved", "split": None, "setting": setting}
                )
        if "network_security_config" in app["declared_attributes"]:
            add_finding(
                {
                    "rule": "network_security_config_review",
                    "split": None,
                    "evidence": {"reference": app["network_security_config"]},
                }
            )

    checked = 0
    exported = 0
    app_guard = _guard(app, "permission", "none") if app else "unresolved"
    for manifest in manifests:
        split = manifest["split"]
        for component in manifest["components"]:
            checked += 1
            kind = component["type"]
            has_filter = component["intent_filter_count"] > 0
            default = None
            if kind == "provider":
                if isinstance(target, int):
                    default = target < 17
            elif not has_filter or (isinstance(target, int) and target < 31):
                default = has_filter
            policy = _boolean(component, "exported", default)
            evidence = {
                "split": split,
                "component": component["name"],
                "component_type": kind,
                "exported": policy,
                "launcher": component["launcher"],
                "intent_filter_count": component["intent_filter_count"],
                "enabled": _boolean(component, "enabled", True),
            }
            if policy["value"] is None:
                add_finding({"rule": "exported_declaration_review", **evidence})
            if policy["value"] is not True:
                continue
            exported += 1
            inherited = "none" if kind == "activity-alias" else app_guard
            permission = _guard(component, "permission", inherited)
            if kind == "provider":
                evidence["read_access"] = _guard(component, "read_permission", permission)
                evidence["write_access"] = _guard(component, "write_permission", permission)
                evidence["grant_uri_permissions"] = component["grant_uri_permissions"]
                evidence["path_permission_count"] = component["path_permission_count"]
                guards = (evidence["read_access"], evidence["write_access"])
            else:
                evidence["permission_access"] = permission
                guards = (permission,)
            if "none" in guards or "unresolved" in guards:
                add_finding({"rule": "exported_component_review", **evidence})

    return {
        "package": base["package"],
        "target_sdk": target,
        "application": app_policy,
        "parts_reviewed": len(manifests),
        "components_reviewed": checked,
        "exported_components": exported,
        "total": total,
        "findings": findings,
    }
