"""
app.py  — API Vulnerability Scanner
Flask web app that orchestrates ZAP + supplemental checks
and streams real-time progress to the browser via Server-Sent Events.

Run:
  docker-compose up --build       ← recommended (ZAP as a sibling container)
  OR
  python app.py                   ← requires ZAP already running on port 8090
"""
import json
import os
import threading
import time
import logging

from flask import Flask, render_template, request, jsonify, Response, send_file
from flask_cors import CORS
from flask import send_from_directory

from scanner.zap_manager import get_zap, reset_session, configure_auth_header, create_context, set_scan_strength
from scanner.zap_scanner import full_scan, SCAN_STATE, request_stop
from scanner.supplemental import run_all_supplemental
from scanner.report_builder import build_report
LAST_ZAP_STATUS = None
# ── logging ──────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
)
logger = logging.getLogger(__name__)

app = Flask(__name__)
CORS(app)

REPORTS_DIR = os.path.join(os.path.dirname(__file__), "reports")
os.makedirs(REPORTS_DIR, exist_ok=True)

# Shared state written by background thread, read by SSE stream
CURRENT_REPORT: dict = {}
_scan_lock = threading.Lock()

# wait for zap
def wait_for_zap(retries=10, delay=2):
    for _ in range(retries):
        try:
            zap = get_zap()
            _ = zap.core.version
            return zap
        except:
            time.sleep(delay)
    raise Exception("ZAP not ready after retries")
# ── helpers ───────────────────────────────────────────────────────────────────
def _run_full_scan(
    target_url: str,
    jwt_token: str,
    openapi_spec: str,
    code_snippet: str,
    scan_strength: str,
    run_ajax: bool,
    scan_mode: str,
):
    """Background thread: ZAP scan → supplemental → report."""
    global CURRENT_REPORT
    try:
        logger.info(f"[Thread] Connecting to ZAP…")
        zap = wait_for_zap()
        reset_session(zap)

        ctx_id, ctx_name = create_context(zap, target_url)

        if jwt_token:
            configure_auth_header(zap, jwt_token, ctx_id)

        major_only = (scan_mode or "full").lower() == "major"

        # Major mode keeps runtime lower and focuses output on high-impact issues.
        if major_only:
            scan_strength = "LOW"
            run_ajax = False

        set_scan_strength(zap, scan_strength)

        SCAN_STATE["stage"] = "starting"
        SCAN_STATE["log"].append(f"[App] Scan started for {target_url} (mode={scan_mode})")

        # ── ZAP scan ──────────────────────────────────────────────────────────
        zap_alerts = full_scan(
            zap=zap,
            target_url=target_url,
            context_id=ctx_id,
            openapi_spec_url=openapi_spec or None,
            run_ajax=run_ajax,
            scan_strength=scan_strength,
        )

        if major_only:
            zap_alerts = [a for a in zap_alerts if (a.get("risk", "").lower() == "high")]

        if SCAN_STATE.get("stage") == "cancelled":
            SCAN_STATE["log"].append("[App] Scan was cancelled. Skipping supplemental checks and report generation.")
            return

        SCAN_STATE["log"].append("[App] ZAP scan done. Running supplemental checks…")

        # ── Supplemental checks ───────────────────────────────────────────────
        supp = run_all_supplemental(
            url=target_url,
            jwt_token=jwt_token or None,
            code=code_snippet or None,
            check_rate=not major_only,
            major_only=major_only,
        )

        if major_only:
            supp = [
                f for f in supp
                if (f.get("severity", "").lower() in {"critical", "high"})
            ]
        SCAN_STATE["log"].append(f"[App] Supplemental: {len(supp)} finding(s).")

        # ── Build report ──────────────────────────────────────────────────────
        result = build_report(
            target_url=target_url,
            zap_alerts=zap_alerts,
            supplemental=supp,
            output_dir=REPORTS_DIR,
        )
        # CURRENT_REPORT = result
        # SCAN_STATE["stage"] = "done"
        # SCAN_STATE["progress"] = 100

        CURRENT_REPORT = result

        SCAN_STATE["stage"] = "finalizing"

        if all(os.path.exists(p) for p in [result["html"], result["json"]]):
            SCAN_STATE["stage"] = "done"
            SCAN_STATE["progress"] = 100

            SCAN_STATE["log"].append(
                f"[App] ✅ Done — {result['total']} finding(s). Report ready."
            )
            logger.info(f"[Thread] Report written: {result}")

    except Exception as exc:
        SCAN_STATE["stage"] = "error"
        SCAN_STATE["error"] = str(exc)
        SCAN_STATE["log"].append(f"[App] ❌ ERROR: {exc}")
        logger.exception("[Thread] Scan failed")


# ── routes ────────────────────────────────────────────────────────────────────
@app.route("/")
def index():
    # return render_template("index.html")
    return send_from_directory(os.path.dirname(__file__), "index.html")

@app.route("/api/scan", methods=["POST"])
def start_scan():
    """Kick off a background scan. Returns immediately with 202."""
    if not _scan_lock.acquire(blocking=False):
        return jsonify({"error": "A scan is already running. Please wait."}), 429

    data = request.get_json(force=True) or {}
    target_url   = (data.get("target_url") or "").strip()
    jwt_token    = (data.get("jwt_token") or "").strip()
    openapi_spec = (data.get("openapi_spec") or "").strip()
    code_snippet = (data.get("code_snippet") or "").strip()
    scan_strength = data.get("scan_strength", "MEDIUM").upper()
    run_ajax     = bool(data.get("run_ajax", False))
    scan_mode    = (data.get("scan_mode") or "major").strip().lower()

    if scan_mode not in {"major", "full"}:
        _scan_lock.release()
        return jsonify({"error": "scan_mode must be 'major' or 'full'."}), 400

    if not target_url:
        _scan_lock.release()
        return jsonify({"error": "target_url is required."}), 400

    # reset state before starting
    SCAN_STATE.update(stage="queued", progress=0, log=[], alerts=[], error=None, stop_requested=False)
    CURRENT_REPORT.clear()

    def run():
        try:
            _run_full_scan(target_url, jwt_token, openapi_spec, code_snippet, scan_strength, run_ajax, scan_mode)
        finally:
            _scan_lock.release()

    t = threading.Thread(target=run, daemon=True)
    t.start()

    return jsonify({"status": "started", "message": f"Scan started for {target_url}"}), 202


@app.route("/api/scan/stop", methods=["POST"])
def stop_scan():
    running_stages = {"queued", "starting", "spidering", "ajax_spidering", "passive", "active"}
    if SCAN_STATE.get("stage") not in running_stages:
        return jsonify({"status": "idle", "message": "No running scan to stop."}), 409

    request_stop()
    return jsonify({"status": "stopping", "message": "Stop requested. Cancelling scan..."}), 202


@app.route("/api/status")
def scan_status():
    """Polling endpoint — returns current scan state as JSON."""
    return jsonify({
        "stage":    SCAN_STATE.get("stage", "idle"),
        "progress": SCAN_STATE.get("progress", 0),
        "log":      SCAN_STATE.get("log", []),
        "error":    SCAN_STATE.get("error"),
        "report_ready": SCAN_STATE.get("stage") == "done" and bool(CURRENT_REPORT),
    })


@app.route("/api/stream")
def sse_stream():
    """Server-Sent Events stream — browser connects once and gets live updates."""
    def generate():
        last_log_len = 0
        while True:
            state = {
                "stage":    SCAN_STATE.get("stage", "idle"),
                "progress": SCAN_STATE.get("progress", 0),
                "error":    SCAN_STATE.get("error"),
                "new_logs": SCAN_STATE.get("log", [])[last_log_len:],
                "report_ready": SCAN_STATE.get("stage") == "done" and bool(CURRENT_REPORT),
            }
            last_log_len = len(SCAN_STATE.get("log", []))
            yield f"data: {json.dumps(state)}\n\n"

            if state["stage"] in ("done", "error", "cancelled"):
                break
            time.sleep(1)

    return Response(generate(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.route("/api/report/json")
def download_json():
    path = CURRENT_REPORT.get("json")
    if not path or not os.path.exists(path):
        return jsonify({"error": "No report available yet."}), 404
    return send_file(path, mimetype="application/json", as_attachment=True)


@app.route("/api/report/html")
def download_html():
    path = CURRENT_REPORT.get("html")
    if not path or not os.path.exists(path):
        return jsonify({"error": "No report available yet."}), 404
    return send_file(path, mimetype="text/html", as_attachment=True)


@app.route("/api/report/view")
def view_html():
    path = CURRENT_REPORT.get("html")
    if not path or not os.path.exists(path):
        return jsonify({"error": "No report available yet."}), 404
    return send_file(path, mimetype="text/html")


@app.route("/api/report/summary")
def report_summary():
    if not CURRENT_REPORT:
        return jsonify({"error": "No report yet."}), 404
    return jsonify(CURRENT_REPORT.get("counts", {}))


# @app.route("/api/zap/version")
# def zap_version():
#     """Health check — confirm ZAP is reachable."""
#     try:
#         zap = get_zap()
#         return jsonify({"zap_version": zap.core.version, "status": "connected"})
#     except Exception as e:
#         return jsonify({"status": "error", "error": str(e)}), 503
@app.route("/api/zap/version")
def zap_version():
    global LAST_ZAP_STATUS
    try:
        zap = wait_for_zap()
        current_status = "connected"
        version = zap.core.version
    except Exception as e:
        current_status = "error"
        version = None

    status_changed = current_status != LAST_ZAP_STATUS
    LAST_ZAP_STATUS = current_status

    return jsonify({
        "status": current_status,
        "zap_version": version,
        "changed": status_changed
    })

# ── main ──────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False, threaded=True)
