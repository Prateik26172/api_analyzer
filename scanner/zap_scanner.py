"""
zap_scanner.py
Drives ZAP: passive/active scans, OpenAPI import, alert retrieval.
All functions emit progress via a shared dict so the Flask SSE stream
can relay it to the browser.
"""
import time
import logging
from typing import Optional

from zapv2 import ZAPv2

logger = logging.getLogger(__name__)

# ──────────────────────────────────────────────────────────────────────────────
# Shared progress state (written here, read by Flask SSE endpoint)
# ──────────────────────────────────────────────────────────────────────────────
SCAN_STATE: dict = {
    "stage": "idle",      # idle | spidering | passive | active | done | error
    "progress": 0,        # 0-100
    "log": [],            # list of log strings
    "alerts": [],         # raw ZAP alerts
    "error": None,
    "stop_requested": False,
}


def _log(msg: str) -> None:
    logger.info(msg)
    SCAN_STATE["log"].append(msg)


def reset_state() -> None:
    SCAN_STATE.update(
        stage="idle", progress=0, log=[], alerts=[], error=None, stop_requested=False
    )


class ScanCancelled(Exception):
    """Raised when a user requests scan cancellation."""


def request_stop() -> None:
    SCAN_STATE["stop_requested"] = True
    _log("[Scan] Stop requested by user.")


def _stop_zap_scans(zap: ZAPv2) -> None:
    # Best-effort stop across scan engines. Ignore individual API failures.
    for stop_call in (
        lambda: zap.spider.stop_all_scans(),
        lambda: zap.ascan.stop_all_scans(),
        lambda: zap.ajaxSpider.stop(),
    ):
        try:
            stop_call()
        except Exception:
            pass


def _check_cancel(zap: ZAPv2) -> None:
    if SCAN_STATE.get("stop_requested"):
        _stop_zap_scans(zap)
        SCAN_STATE["stage"] = "cancelled"
        _log("[Scan] Cancelled.")
        raise ScanCancelled("Scan cancelled by user.")


def _parse_int(value, label: str) -> int:
    """Parse ZAP numeric strings with a clear error for bad sentinel values."""
    try:
        return int(str(value).strip())
    except (TypeError, ValueError) as exc:
        raise RuntimeError(f"[ZAP] Expected numeric {label}, got: {value!r}") from exc


# ──────────────────────────────────────────────────────────────────────────────
# Passive spider
# ──────────────────────────────────────────────────────────────────────────────
def run_spider(zap: ZAPv2, target_url: str, context_id: str) -> None:
    SCAN_STATE["stage"] = "spidering"
    _log(f"[Spider] Starting on {target_url}")
    # scan_id = zap.spider.scan(url=target_url, contextid=context_id)
    scan_id = zap.spider.scan(target_url)

    while True:
        _check_cancel(zap)
        status = _parse_int(zap.spider.status(scan_id), "spider status")
        SCAN_STATE["progress"] = int(status * 0.30)   # spider = 0-30%
        _log(f"[Spider] {status}%")
        if status >= 100:
            break
        time.sleep(3)

    all_urls_attr = zap.spider.all_urls
    urls = all_urls_attr() if callable(all_urls_attr) else all_urls_attr
    _log(f"[Spider] Discovered {len(urls)} URL(s): {urls[:5]}{'…' if len(urls)>5 else ''}")


# ──────────────────────────────────────────────────────────────────────────────
# AJAX spider (for JS-heavy APIs / SPAs)
# ──────────────────────────────────────────────────────────────────────────────
def run_ajax_spider(zap: ZAPv2, target_url: str) -> None:
    _log("[AJAXSpider] Starting (headless browser crawl)…")
    SCAN_STATE["stage"] = "ajax_spidering"
    zap.ajaxSpider.scan(url=target_url)

    timeout = 60  # seconds max for AJAX spider
    elapsed = 0
    while zap.ajaxSpider.status == "running" and elapsed < timeout:
        _check_cancel(zap)
        time.sleep(3)
        elapsed += 3
        _log(f"[AJAXSpider] Running… ({elapsed}s)")

    zap.ajaxSpider.stop()
    _log("[AJAXSpider] Done.")


# ──────────────────────────────────────────────────────────────────────────────
# OpenAPI / Swagger import
# ──────────────────────────────────────────────────────────────────────────────
def import_openapi(zap: ZAPv2, spec_url: str, target_url: str) -> bool:
    """
    Import an OpenAPI/Swagger spec by URL so ZAP knows all API paths
    without needing to spider. Returns True on success.
    """
    try:
        _log(f"[OpenAPI] Importing spec from {spec_url}")
        result = zap.openapi.import_url(url=spec_url, hostoverride=target_url)
        if result:
            _log(f"[OpenAPI] Import result: {result}")
        _log("[OpenAPI] Import complete — ZAP now knows all API endpoints.")
        return True
    except Exception as e:
        _log(f"[OpenAPI] Import failed: {e} — falling back to spider.")
        return False


# ──────────────────────────────────────────────────────────────────────────────
# Passive scan wait
# ──────────────────────────────────────────────────────────────────────────────
def wait_for_passive_scan(zap: ZAPv2) -> None:
    SCAN_STATE["stage"] = "passive"
    _log("[Passive] Waiting for passive scan to complete…")
    while _parse_int(zap.pscan.records_to_scan, "passive records_to_scan") > 0:
        _check_cancel(zap)
        remaining = _parse_int(zap.pscan.records_to_scan, "passive records_to_scan")
        _log(f"[Passive] {remaining} records left…")
        time.sleep(3)
    _log("[Passive] Complete.")
    SCAN_STATE["progress"] = 40


# ──────────────────────────────────────────────────────────────────────────────
# Active scan
# ──────────────────────────────────────────────────────────────────────────────
def run_active_scan(
    zap: ZAPv2,
    target_url: str,
    context_id: str,
    scan_policy: Optional[str] = None,
) -> None:
    SCAN_STATE["stage"] = "active"
    _log(f"[ActiveScan] Starting on {target_url}")

    kwargs = {"url": target_url, "recurse": True}
    if context_id:
        context_id = str(context_id).strip()
    if context_id and context_id.isdigit():
        # python-owasp-zap-v2.4 expects contextid (lowercase d)
        kwargs["contextid"] = context_id
    elif context_id:
        _log(f"[ActiveScan] Ignoring non-numeric context_id={context_id!r}; scanning without context scope.")
    if scan_policy:
        kwargs["scanpolicyname"] = scan_policy

    try:
        scan_id = zap.ascan.scan(**kwargs)
    except TypeError:
        # Compatibility fallback for client versions that do not accept contextid.
        kwargs.pop("contextid", None)
        _log("[ActiveScan] contextid not supported by client; retrying without context scope.")
        scan_id = zap.ascan.scan(**kwargs)

    if str(scan_id).strip() == "url_not_in_context":
        kwargs.pop("contextid", None)
        _log("[ActiveScan] URL not in context; retrying without context scope.")
        scan_id = zap.ascan.scan(**kwargs)

    # Some ZAP responses can return sentinel strings for missing resources.
    # Detect and fail early with a clear message instead of crashing in int().
    if not str(scan_id).strip().isdigit():
        raise RuntimeError(f"[ActiveScan] Invalid scan id from ZAP: {scan_id!r}")

    while True:
        _check_cancel(zap)
        status = _parse_int(zap.ascan.status(scan_id), "active scan status")
        # map active scan 0-100 → progress 40-95
        SCAN_STATE["progress"] = 40 + int(status * 0.55)
        _log(f"[ActiveScan] {status}%")
        if status >= 100:
            break
        time.sleep(5)

    _log("[ActiveScan] Complete.")


# ──────────────────────────────────────────────────────────────────────────────
# Collect alerts
# ──────────────────────────────────────────────────────────────────────────────
def collect_alerts(zap: ZAPv2, target_url: str) -> list:
    _log("[Alerts] Collecting ZAP findings…")
    raw = zap.core.alerts(baseurl=target_url)
    # de-duplicate on (alertRef, url)
    seen = set()
    alerts = []
    for a in raw:
        key = (a.get("alertRef", ""), a.get("url", ""))
        if key not in seen:
            seen.add(key)
            alerts.append(a)

    SCAN_STATE["alerts"] = alerts
    SCAN_STATE["progress"] = 95
    SCAN_STATE["stage"] = "finalizing"
    _log(f"[Alerts] {len(alerts)} unique finding(s) collected.")
    return alerts


# ──────────────────────────────────────────────────────────────────────────────
# Full orchestrated scan
# ──────────────────────────────────────────────────────────────────────────────
def full_scan(
    zap: ZAPv2,
    target_url: str,
    context_id: str,
    openapi_spec_url: Optional[str] = None,
    run_ajax: bool = False,
    scan_strength: str = "MEDIUM",
) -> list:
    """
    Orchestrate: spider → (openapi import) → passive → active → alerts.
    Returns the deduplicated alerts list.
    """
    try:
        reset_state()
        SCAN_STATE["stage"] = "starting"
        _log(f"[Scan] Target: {target_url}")
        _log(f"[Scan] Strength: {scan_strength}")

        # 1. OpenAPI import (if spec URL provided)
        if openapi_spec_url:
            import_openapi(zap, openapi_spec_url, target_url)

        # 2. Spider
        run_spider(zap, target_url, context_id)

        # 3. Optional AJAX spider
        if run_ajax:
            run_ajax_spider(zap, target_url)

        # 4. Wait for passive scan to finish processing spidered content
        wait_for_passive_scan(zap)

        # 5. Active scan
        run_active_scan(zap, target_url, context_id)

        # 6. Collect and return
        return collect_alerts(zap, target_url)

    except ScanCancelled:
        return []
    except Exception as exc:
        SCAN_STATE["stage"] = "error"
        SCAN_STATE["error"] = str(exc)
        _log(f"[ERROR] {exc}")
        raise
