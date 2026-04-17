"""
report_builder.py
Merges ZAP alerts + supplemental findings → JSON report.
"""
import json
import os
import time
from datetime import datetime
from jinja2 import Template

SEVERITY_ORDER = {"High": 1,"Info": 2}
SEVERITY_COLOR = {
    "High":     "#ff9f0a",
    "Info":     "#636366",
}



def _normalize_zap_alert(alert: dict) -> dict:
    return {
        "source": "zap",
        "type": alert.get("alert", "Unknown"),
        "severity": _map_zap_risk(alert.get("risk", "Info")),
        "detail": alert.get("description", ""),
        "url": alert.get("url", ""),
        "solution": alert.get("solution", ""),
        "evidence": alert.get("evidence", ""),
        "cwe": alert.get("cweid", ""),
        "wasc": alert.get("wascid", ""),
        "reference": alert.get("reference", ""),
    }


def _map_zap_risk(risk: str) -> str:
    mapping = {"High": "High", "Informational": "Info"}
    return mapping.get(risk, "Info")


def build_report(
    target_url: str,
    zap_alerts: list,
    supplemental: list,
    output_dir: str = "reports",
) -> dict:
    """Merge all findings, write JSON, return paths."""
    os.makedirs(output_dir, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_target = re.sub(r"[^\w\-]", "_", target_url)[:40]

    # normalise ZAP alerts
    all_findings = [_normalize_zap_alert(a) for a in zap_alerts] + supplemental

    # sort by severity
    all_findings.sort(key=lambda x: SEVERITY_ORDER.get(x.get("severity", "Info"), 99))

    # group
    groups: dict = {s: [] for s in ["High" ,"Info"]}
    counts: dict = {s: 0 for s in groups}
    for f in all_findings:
        sev = f.get("severity", "Info")
        if sev not in groups:
            sev = "Info"
        groups[sev].append(f)
        counts[sev] += 1

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S UTC")
    # html = Template(REPORT_HTML).render(
    #     target=target_url,
    #     timestamp=timestamp,
    #     total=len(all_findings),
    #     groups=groups,
    #     counts=counts,
    # )

    # html_path = os.path.join(output_dir, f"report_{safe_target}_{ts}.html")
    # json_path = os.path.join(output_dir, f"report_{safe_target}_{ts}.json")

    # with open(html_path, "w", encoding="utf-8") as fh:
    #     fh.write(html)

    with open(json_path, "w", encoding="utf-8") as fj:
        json.dump({
            "target": target_url,
            "timestamp": timestamp,
            "total": len(all_findings),
            "counts": counts,
            "findings": all_findings,
        }, fj, indent=2)

    return {"json": json_path, "counts": counts, "total": len(all_findings)}


# fix missing import
import re  # noqa: E402 (moved to end to keep file readable)
