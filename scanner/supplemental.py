"""
supplemental.py
Extra security checks that run alongside ZAP:
  - HTTP security headers
  - CORS misconfiguration
  - JWT vulnerability analysis
  - Sensitive data in responses
  - Python code static analysis (Bandit)
  - Hardcoded secrets detection
"""
import re
import json
import subprocess
import tempfile
import os
import logging
from typing import Optional

import requests
import jwt as pyjwt

logger = logging.getLogger(__name__)

SEVERITY = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}


def _finding(ftype: str, severity: str, detail: str, extra: dict = None) -> dict:
    return {
        "source": "supplemental",
        "type": ftype,
        "severity": severity,
        "detail": detail,
        **(extra or {}),
    }


# ──────────────────────────────────────────────────────────────────────────────
# 1. Security Headers
# ──────────────────────────────────────────────────────────────────────────────
REQUIRED_HEADERS = {
    "Strict-Transport-Security":   ("High",   "HSTS missing — enforces HTTPS"),
    "X-Content-Type-Options":      ("Medium", "Missing — enables MIME sniffing"),
    "X-Frame-Options":             ("Medium", "Missing — clickjacking possible"),
    "Content-Security-Policy":     ("High",   "Missing — XSS/data injection risk"),
    "Referrer-Policy":             ("Low",    "Missing — leaks referrer info"),
    "Permissions-Policy":          ("Low",    "Missing — browser features uncontrolled"),
}

INFO_HEADERS = ["Server", "X-Powered-By", "X-AspNet-Version"]


def check_headers(url: str, auth_header: Optional[str] = None) -> list:
    findings = []
    try:
        hdrs = {"Authorization": auth_header} if auth_header else {}
        r = requests.get(url, headers=hdrs, timeout=10, verify=False)  # noqa: S501

        for h, (sev, msg) in REQUIRED_HEADERS.items():
            if h not in r.headers:
                findings.append(_finding("Missing Security Header", sev, f"{h}: {msg}"))

        for h in INFO_HEADERS:
            if h in r.headers:
                findings.append(_finding(
                    "Information Disclosure", "Low",
                    f"Header '{h}: {r.headers[h]}' reveals server technology.",
                ))

        # check plain HTTP
        if url.startswith("https://"):
            try:
                http_url = "http://" + url[8:]
                r2 = requests.get(http_url, timeout=5, allow_redirects=False)
                if r2.status_code < 300:
                    findings.append(_finding(
                        "Insecure Transport", "High",
                        "API responds over plain HTTP without redirect to HTTPS.",
                    ))
            except Exception:
                pass

    except Exception as e:
        findings.append(_finding("Header Check Error", "Info", str(e)))

    return findings


# ──────────────────────────────────────────────────────────────────────────────
# 2. CORS
# ──────────────────────────────────────────────────────────────────────────────
def check_cors(url: str, auth_header: Optional[str] = None) -> list:
    findings = []
    evil_origin = "https://evil-attacker.com"
    try:
        hdrs = {"Origin": evil_origin}
        if auth_header:
            hdrs["Authorization"] = auth_header
        r = requests.get(url, headers=hdrs, timeout=10, verify=False)  # noqa: S501
        acao = r.headers.get("Access-Control-Allow-Origin", "")
        acac = r.headers.get("Access-Control-Allow-Credentials", "false")

        if acao == "*":
            findings.append(_finding(
                "CORS Wildcard", "High",
                "Access-Control-Allow-Origin: * — any origin can read responses.",
            ))
        elif acao == evil_origin:
            msg = "CORS reflects arbitrary Origin"
            sev = "Critical" if acac.lower() == "true" else "High"
            if acac.lower() == "true":
                msg += " AND Allow-Credentials: true — cookies/tokens exposed to attacker origin."
            findings.append(_finding("CORS Misconfiguration", sev, msg))

    except Exception as e:
        findings.append(_finding("CORS Check Error", "Info", str(e)))

    return findings


# ──────────────────────────────────────────────────────────────────────────────
# 3. JWT Analysis
# ──────────────────────────────────────────────────────────────────────────────
COMMON_SECRETS = ["secret", "password", "123456", "changeme", "key", "jwt", "token"]


def check_jwt(token: str) -> list:
    findings = []
    if not token:
        return findings
    raw = token.replace("Bearer ", "").strip()
    try:
        header = pyjwt.get_unverified_header(raw)

        alg = header.get("alg", "").upper()
        if alg == "NONE":
            findings.append(_finding(
                "JWT alg=none", "Critical",
                "Token uses alg:none — signature verification completely bypassed.",
            ))
        elif alg in ("HS256", "HS384", "HS512"):
            findings.append(_finding(
                "JWT Weak Algorithm", "Medium",
                f"Algorithm {alg} is symmetric — secret could be brute-forced.",
            ))

        payload = pyjwt.decode(raw, options={"verify_signature": False})

        if "exp" not in payload:
            findings.append(_finding(
                "JWT No Expiry", "Medium",
                "Token has no 'exp' claim — it never expires.",
            ))

        for secret in COMMON_SECRETS:
            try:
                pyjwt.decode(raw, secret, algorithms=["HS256", "HS384", "HS512"])
                findings.append(_finding(
                    "JWT Weak Secret", "Critical",
                    f"Token signature verified with trivial secret: '{secret}'.",
                ))
                break
            except Exception:
                pass

        sensitive_keys = ["password", "passwd", "secret", "api_key", "ssn", "credit_card"]
        for k in sensitive_keys:
            if k in str(payload).lower():
                findings.append(_finding(
                    "Sensitive Claim in JWT", "High",
                    f"JWT payload contains sensitive-looking key: '{k}'.",
                ))

    except Exception as e:
        findings.append(_finding("JWT Parse Error", "Info", f"Could not decode token: {e}"))

    return findings


# ──────────────────────────────────────────────────────────────────────────────
# 4. Response Body — Sensitive Data
# ──────────────────────────────────────────────────────────────────────────────
PATTERNS = {
    "Email Address":        r'[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}',
    "API Key / Token":      r'(?:api[_\-]?key|apikey|token|access_token)["\s:=]+["\']?([A-Za-z0-9\-_\.]{20,})',
    "AWS Access Key":       r'AKIA[0-9A-Z]{16}',
    "Private Key Header":   r'-----BEGIN (?:RSA|EC|PGP) PRIVATE KEY-----',
    "Credit Card Number":   r'\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})\b',
    "Social Security No.":  r'\b\d{3}-\d{2}-\d{4}\b',
    "Database Password":    r'(?:db|database)[_\-]?pass(?:word)?["\s:=]+["\']?([^\s"\']{4,})',
}


def check_response_body(url: str, auth_header: Optional[str] = None) -> list:
    findings = []
    try:
        hdrs = {"Authorization": auth_header} if auth_header else {}
        r = requests.get(url, headers=hdrs, timeout=10, verify=False)  # noqa: S501
        body = r.text
        for label, pattern in PATTERNS.items():
            if re.search(pattern, body, re.I):
                findings.append(_finding(
                    f"Sensitive Data Exposed: {label}", "High",
                    f"Pattern for '{label}' found in API response body.",
                ))
    except Exception as e:
        findings.append(_finding("Response Body Check Error", "Info", str(e)))
    return findings


# ──────────────────────────────────────────────────────────────────────────────
# 5. Rate Limit Check
# ──────────────────────────────────────────────────────────────────────────────
def check_rate_limit(url: str, attempts: int = 20) -> list:
    statuses = []
    try:
        for _ in range(attempts):
            r = requests.get(url, timeout=5, verify=False)  # noqa: S501
            statuses.append(r.status_code)
        if 429 not in statuses and 503 not in statuses:
            return [_finding(
                "No Rate Limiting", "Medium",
                f"Sent {attempts} rapid requests — server never returned 429 or 503. "
                "Endpoint may be susceptible to brute-force / DoS.",
            )]
    except Exception as e:
        return [_finding("Rate Limit Check Error", "Info", str(e))]
    return []


# ──────────────────────────────────────────────────────────────────────────────
# 6. Python Code Static Analysis (Bandit)
# ──────────────────────────────────────────────────────────────────────────────
def scan_code(code: str) -> list:
    if not code.strip():
        return []
    findings = []
    with tempfile.NamedTemporaryFile(suffix=".py", delete=False, mode="w") as f:
        f.write(code)
        tmpfile = f.name
    try:
        result = subprocess.run(
            ["bandit", "-r", tmpfile, "-f", "json", "-ll"],
            capture_output=True, text=True, timeout=30,
        )
        try:
            data = json.loads(result.stdout)
            for issue in data.get("results", []):
                findings.append({
                    "source": "bandit",
                    "type": issue["test_name"],
                    "severity": issue["issue_severity"].capitalize(),
                    "detail": issue["issue_text"],
                    "extra": {
                        "line": issue["line_number"],
                        "code": issue.get("code", ""),
                        "cwe": issue.get("issue_cwe", {}).get("id", ""),
                    },
                })
        except json.JSONDecodeError:
            findings.append(_finding("Bandit Output Error", "Info", result.stderr[:500]))
    except FileNotFoundError:
        findings.append(_finding("Bandit Not Found", "Info",
                                 "Install bandit: pip install bandit"))
    finally:
        os.unlink(tmpfile)
    return findings


# ──────────────────────────────────────────────────────────────────────────────
# 7. Hardcoded Secrets (detect-secrets)
# ──────────────────────────────────────────────────────────────────────────────
def scan_secrets(code: str) -> list:
    if not code.strip():
        return []
    findings = []
    with tempfile.NamedTemporaryFile(suffix=".py", delete=False, mode="w") as f:
        f.write(code)
        tmpfile = f.name
    try:
        result = subprocess.run(
            ["detect-secrets", "scan", tmpfile],
            capture_output=True, text=True, timeout=30,
        )
        try:
            data = json.loads(result.stdout)
            for filepath, issues in data.get("results", {}).items():
                for issue in issues:
                    findings.append(_finding(
                        f"Hardcoded Secret: {issue['type']}", "Critical",
                        f"Possible secret on line {issue['line_number']}. "
                        "Verify and rotate if confirmed.",
                    ))
        except json.JSONDecodeError:
            pass
    except FileNotFoundError:
        findings.append(_finding("detect-secrets Not Found", "Info",
                                 "Install: pip install detect-secrets"))
    finally:
        os.unlink(tmpfile)
    return findings


# ──────────────────────────────────────────────────────────────────────────────
# Master runner
# ──────────────────────────────────────────────────────────────────────────────
def run_all_supplemental(
    url: str,
    jwt_token: Optional[str] = None,
    code: Optional[str] = None,
    check_rate: bool = True,
    major_only: bool = False,
) -> list:
    auth = f"Bearer {jwt_token}" if jwt_token else None
    findings = []
    findings.extend(check_headers(url, auth))
    findings.extend(check_cors(url, auth))
    if not major_only:
        findings.extend(check_response_body(url, auth))
    if check_rate and not major_only:
        findings.extend(check_rate_limit(url))
    if jwt_token:
        findings.extend(check_jwt(jwt_token))
    if code and not major_only:
        findings.extend(scan_code(code))
        findings.extend(scan_secrets(code))

    # sort by severity
    findings.sort(key=lambda x: SEVERITY.get(x.get("severity", "Info"), 99))
    return findings
