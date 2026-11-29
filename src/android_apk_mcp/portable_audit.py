"""Write an offline review of release manifest declarations and a SARIF 2.1.0 report."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass
from html import escape
from itertools import chain
from pathlib import Path
from urllib.parse import quote

from . import __version__
from .android_manifest import MAX_MANIFEST_BYTES, inspect_manifest
from .manifest_review import scan_manifest_review
from .portable_browser import PAGE_ROWS, _page, _relative
from .project_decompile import _deadline, project_limits

_APPLICATION_DOC = "https://developer.android.com/guide/topics/manifest/application-element"
_EXPORTED_DOC = "https://developer.android.com/privacy-and-security/risks/android-exported"
_SCOPE = (
    "This review examines packaged manifest declarations. Warnings flag release settings to "
    "check. Notes identify defaults, references and declarations that need context. "
    "Actual network traffic, backup contents and runtime authorization require separate evidence."
)


@dataclass(frozen=True)
class Rule:
    title: str
    level: str
    help: str
    url: str

    def descriptor(self, rule_id: str) -> dict:
        return {
            "id": rule_id,
            "shortDescription": {"text": self.title},
            "help": {"text": self.help},
            "helpUri": self.url,
            "defaultConfiguration": {"level": self.level},
        }


_RULES = {
    "debugging_enabled": Rule(
        "Release debugging enabled",
        "warning",
        "Set android:debuggable to false for production builds and verify the signed release.",
        _APPLICATION_DOC + "#debug",
    ),
    "backup_enabled": Rule(
        "Backup policy review",
        "note",
        "Check fullBackupContent and dataExtractionRules against the app's data retention "
        "requirements, including cloud backups and device-to-device transfers.",
        "https://developer.android.com/identity/data/autobackup",
    ),
    "cleartext_policy_review": Rule(
        "Cleartext traffic policy review",
        "warning",
        "Review the HTTP policy and restrict cleartext exceptions to required destinations. "
        "Verify the behavior of the network libraries used by the app.",
        _APPLICATION_DOC + "#usesCleartextTraffic",
    ),
    "network_security_config_review": Rule(
        "Network security configuration declared",
        "note",
        "Inspect the referenced XML for domain-specific exceptions and trust anchors.",
        "https://developer.android.com/privacy-and-security/security-config",
    ),
    "manifest_setting_unresolved": Rule(
        "Manifest value needs resolution",
        "note",
        "Resolve the setting using the resources for the intended device configuration.",
        _APPLICATION_DOC,
    ),
    "exported_component_review": Rule(
        "Exported component permission review",
        "note",
        "Confirm that the component is intended for external callers. For nonpublic components, "
        "set android:exported to false. For public components, check caller authorization and "
        "any read, write or path-specific permission rules.",
        _EXPORTED_DOC,
    ),
    "exported_declaration_review": Rule(
        "Component export setting needs review",
        "note",
        "Verify the intended export policy and declare a literal android:exported value. "
        "Check the target SDK requirements for components with intent filters.",
        _EXPORTED_DOC,
    ),
}


def _describe(finding: dict, app: dict, target) -> tuple[str, str]:
    rule = finding["rule"]
    setting = finding.get("evidence", {})
    level = _RULES[rule].level
    origin = (
        "the platform default" if setting.get("source") == "platform_default" else "the manifest"
    )
    if rule == "debugging_enabled":
        return level, "The application declares android:debuggable=true."
    if rule == "backup_enabled":
        return level, f"Backup is enabled by {origin}. Review exclusions and device transfer rules."
    if rule == "cleartext_policy_review":
        message = f"The usesCleartextTraffic value is true according to {origin}."
        if isinstance(target, int) and target >= 38:
            return "note", message + " Android documents that this flag is ignored for this target."
        if "network_security_config" in app["declared_attributes"]:
            return (
                "note",
                message + " On API 24 and later the referenced network policy takes precedence.",
            )
        return level, message
    if rule == "network_security_config_review":
        return (
            level,
            f"android:networkSecurityConfig references {setting['reference'] or 'an unresolved value'}.",
        )
    if rule == "manifest_setting_unresolved":
        return (
            level,
            f"The value of application setting {finding['setting']} could not be resolved.",
        )

    kind = finding["component_type"]
    name = finding["component"]
    if rule == "exported_declaration_review":
        return level, f"The {kind} {name} has no resolved android:exported value."
    if kind == "provider":
        access = f"Read permission: {finding['read_access']}. Write permission: {finding['write_access']}."
        if finding["path_permission_count"]:
            access += f" Path-specific declarations: {finding['path_permission_count']}."
    else:
        access = f"Permission: {finding['permission_access']}."
    message = f"The {kind} {name} is exported. {access}"
    if finding["launcher"]:
        message += " This is a launcher entry point."
    if finding["enabled"]["value"] is False or app.get("enabled") is False:
        message += " The component or application is declared disabled."
    return level, message


def write_audit(root: Path, extraction: dict, deadline: float, *, profile: str = "large") -> dict:
    """Publish findings with portable paths back to the original base and split manifests."""
    budget = project_limits(profile).index_bytes
    manifests = {}
    for row in extraction["files"]:
        _deadline(deadline)
        if row["member"] != "AndroidManifest.xml":
            continue
        split = row["split"]
        if split in manifests:
            raise ValueError("Duplicate Android manifest for the same split.")
        manifests[split] = row
    if None not in manifests:
        raise ValueError("The portable manifest audit requires a base Android manifest.")

    def load(split):
        _deadline(deadline)
        path = _relative(root, manifests[split]["path"])
        with path.open("rb") as stream:
            parsed = inspect_manifest(stream.read(MAX_MANIFEST_BYTES + 1))
        if parsed["split"] != split:
            raise ValueError("Packaged Android manifest and extraction split differ.")
        return parsed

    base = load(None)
    app = base["application"] or {"declared_attributes": []}
    target = base["target_sdk"] if base["target_sdk"] is not None else base["min_sdk"]
    parts = chain([base], (load(split) for split in sorted(x for x in manifests if x is not None)))
    driver = {
        "name": "android-apk-mcp",
        "semanticVersion": __version__,
        "rules": [rule.descriptor(rule_id) for rule_id, rule in _RULES.items()],
    }
    levels = Counter()
    total = recorded = size = 0
    page_rows = []
    pages = []
    nav = '<nav><a href="index.html">Project</a><a href="audit.sarif" download>SARIF</a></nav>'

    def flush_page() -> None:
        filename = f"audit-{len(pages) + 1:04d}.html"
        pages.append(filename)
        back = '<nav><a href="audit.html">Manifest security review</a></nav>'
        (root / filename).write_text(
            _page("Manifest findings", back + "<h1>Manifest findings</h1>" + "".join(page_rows)),
            "utf-8",
        )
        page_rows.clear()

    with (root / "audit.sarif").open("x", encoding="utf-8") as sarif:
        sarif.write('{"version":"2.1.0","$schema":"https://json.schemastore.org/sarif-2.1.0.json",')
        sarif.write('"runs":[{"tool":{"driver":' + json.dumps(driver) + '},"results":[')

        def record(finding: dict) -> None:
            nonlocal total, recorded, size
            total += 1
            split = finding["split"]
            row = manifests[split]
            rule_id = finding["rule"]
            rule = _RULES[rule_id]
            level, message = _describe(finding, app, target)
            levels[level] += 1
            if size >= budget:
                return
            uri = quote(row["path"], safe="/")
            location = {
                "physicalLocation": {"artifactLocation": {"uri": uri}},
                "logicalLocations": [
                    {"fullyQualifiedName": finding.get("component", "manifest/application")}
                ],
            }
            result = {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": message},
                "locations": [location],
                "properties": {"manifestSha256": row["sha256"], "declaration": finding},
            }
            encoded = json.dumps(result, separators=(",", ":"))
            article = (
                f"<article><h2>{escape(rule.title)}</h2><p>{level} · "
                f'<a href="{uri}" download>{escape(split or "base")} / AndroidManifest.xml</a></p>'
                f"<p>{escape(message)}</p><p>{escape(rule.help)}</p></article>"
            )
            cost = len(encoded) + len(article.encode("utf-8"))
            if cost > budget - size:
                return
            size += cost
            sarif.write(("," if recorded else "") + encoded)
            recorded += 1
            if len(page_rows) >= PAGE_ROWS:
                flush_page()
            page_rows.append(article)

        review = scan_manifest_review(base, parts, record, lambda: _deadline(deadline))
        summary = {
            "parts_reviewed": review["parts_reviewed"],
            "components_reviewed": review["components_reviewed"],
            "exported_components": review["exported_components"],
            "findings": total,
            "reported": recorded,
            "omitted": total - recorded,
            "levels": dict(levels),
            "html": "audit.html",
            "sarif": "audit.sarif",
        }
        sarif.write('],"properties":{"auditCoverage":' + json.dumps(summary) + "}}]}")
    _deadline(deadline)
    header = (
        f"{nav}<h1>Manifest security review</h1><p>{_SCOPE}</p>"
        f'<p>{summary["parts_reviewed"]} manifests and {summary["components_reviewed"]} '
        f"component declarations reviewed. {recorded} of {total} findings included.</p>"
    )
    if recorded < total:
        header += f"<p>{total - recorded} findings omitted at the report size limit.</p>"
    if pages:
        flush_page()
        links = "".join(
            f'<li><a href="{name}">Page {i}</a></li>' for i, name in enumerate(pages, 1)
        )
        body = f"<ol>{links}</ol>"
    else:
        body = "".join(page_rows)
    (root / "audit.html").write_text(_page("Manifest security review", header + body), "utf-8")
    return summary
