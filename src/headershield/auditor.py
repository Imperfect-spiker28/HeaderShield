"""HTTP security header, CORS, and cookie-flag analyzer."""

from __future__ import annotations

import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Dict, List, Sequence, Tuple

_SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}
_PENALTIES = {"HIGH": 25, "MEDIUM": 12, "LOW": 5}


@dataclass
class HeaderFinding:
    rule_id: str
    severity: str  # HIGH | MEDIUM | LOW
    header: str
    message: str
    remediation: str


@dataclass
class AuditResult:
    target: str
    score: int
    grade: str
    findings: List[HeaderFinding] = field(default_factory=list)

    def should_fail(self, fail_on: str) -> bool:
        threshold = _SEVERITY_RANK[fail_on.upper()]
        return any(_SEVERITY_RANK.get(f.severity, 0) >= threshold for f in self.findings)


def _grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 65:
        return "C"
    if score >= 50:
        return "D"
    return "F"


def fetch_headers(url: str, timeout_s: float = 6.0) -> List[Tuple[str, str]]:
    """Fetch response headers from an HTTP/HTTPS endpoint."""
    req = urllib.request.Request(url, method="GET", headers={"User-Agent": "HeaderShield/0.1"})
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            return list(resp.headers.items())
    except urllib.error.HTTPError as exc:
        if exc.headers:
            return list(exc.headers.items())
        raise


def audit_headers(target: str, header_pairs: Sequence[Tuple[str, str]]) -> AuditResult:
    """Evaluate normalized HTTP response headers against security rules."""
    headers_map: Dict[str, List[str]] = {}
    for k, v in header_pairs:
        headers_map.setdefault(k.strip().lower(), []).append(v.strip())

    findings: List[HeaderFinding] = []

    if "strict-transport-security" not in headers_map:
        findings.append(
            HeaderFinding(
                "HS001",
                "HIGH",
                "Strict-Transport-Security",
                "Missing HSTS header.",
                "Set Strict-Transport-Security: max-age=31536000; includeSubDomains",
            )
        )

    csp_vals = headers_map.get("content-security-policy", [])
    if not csp_vals:
        findings.append(
            HeaderFinding(
                "HS002",
                "HIGH",
                "Content-Security-Policy",
                "Missing Content-Security-Policy header.",
                "Define a restrictive CSP (e.g. default-src 'self').",
            )
        )
    else:
        csp_joined = " ".join(csp_vals).lower()
        if "'unsafe-inline'" in csp_joined or "'unsafe-eval'" in csp_joined:
            findings.append(
                HeaderFinding(
                    "HS003",
                    "MEDIUM",
                    "Content-Security-Policy",
                    "CSP allows 'unsafe-inline' or 'unsafe-eval'.",
                    "Replace inline/eval directives with nonces or hashes.",
                )
            )

    xcto = " ".join(headers_map.get("x-content-type-options", [])).lower()
    if "nosniff" not in xcto:
        findings.append(
            HeaderFinding(
                "HS004",
                "MEDIUM",
                "X-Content-Type-Options",
                "Missing X-Content-Type-Options: nosniff.",
                "Set X-Content-Type-Options: nosniff.",
            )
        )

    if "x-frame-options" not in headers_map and "frame-ancestors" not in " ".join(csp_vals).lower():
        findings.append(
            HeaderFinding(
                "HS005",
                "MEDIUM",
                "X-Frame-Options",
                "Missing clickjacking protection (X-Frame-Options or CSP frame-ancestors).",
                "Set X-Frame-Options: DENY or CSP frame-ancestors 'none'.",
            )
        )

    if "referrer-policy" not in headers_map:
        findings.append(
            HeaderFinding(
                "HS006",
                "LOW",
                "Referrer-Policy",
                "Missing Referrer-Policy header.",
                "Set Referrer-Policy: strict-origin-when-cross-origin.",
            )
        )

    if "permissions-policy" not in headers_map:
        findings.append(
            HeaderFinding(
                "HS007",
                "LOW",
                "Permissions-Policy",
                "Missing Permissions-Policy header.",
                "Restrict unused browser features via Permissions-Policy.",
            )
        )

    acao = " ".join(headers_map.get("access-control-allow-origin", [])).strip()
    acac = " ".join(headers_map.get("access-control-allow-credentials", [])).strip().lower()
    if acao == "*" and acac == "true":
        findings.append(
            HeaderFinding(
                "HS008",
                "HIGH",
                "Access-Control-Allow-Origin",
                "Wildcard CORS origin '*' combined with Allow-Credentials: true.",
                "Restrict Access-Control-Allow-Origin to explicit trusted origins.",
            )
        )

    for cookie in headers_map.get("set-cookie", []):
        low = cookie.lower()
        missing = []
        if "secure" not in low:
            missing.append("Secure")
        if "httponly" not in low:
            missing.append("HttpOnly")
        if "samesite=" not in low:
            missing.append("SameSite")
        if missing:
            findings.append(
                HeaderFinding(
                    "HS009",
                    "MEDIUM",
                    "Set-Cookie",
                    f"Cookie missing security flag(s): {', '.join(missing)}.",
                    "Add Secure; HttpOnly; SameSite=Lax (or Strict) to Set-Cookie.",
                )
            )

    if "server" in headers_map or "x-powered-by" in headers_map:
        findings.append(
            HeaderFinding(
                "HS010",
                "LOW",
                "Server / X-Powered-By",
                "Server fingerprint header exposed.",
                "Strip Server and X-Powered-By headers at the edge proxy.",
            )
        )

    penalty = sum(_PENALTIES.get(f.severity, 0) for f in findings)
    score = max(0, 100 - penalty)
    return AuditResult(target=target, score=score, grade=_grade(score), findings=findings)
