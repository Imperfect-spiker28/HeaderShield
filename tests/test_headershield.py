"""Tests for HeaderShield."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from headershield.auditor import audit_headers
from headershield.cli import main


def test_hardened_headers_score_100() -> None:
    res = audit_headers(
        "https://hardened.example",
        [
            ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
            ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
            ("X-Content-Type-Options", "nosniff"),
            ("Referrer-Policy", "strict-origin-when-cross-origin"),
            ("Permissions-Policy", "geolocation=()"),
        ],
    )
    assert res.score == 100
    assert res.grade == "A"
    assert res.findings == []


def test_detects_cors_cookie_and_missing_headers() -> None:
    res = audit_headers(
        "http://insecure.example",
        [
            ("Access-Control-Allow-Origin", "*"),
            ("Access-Control-Allow-Credentials", "true"),
            ("Set-Cookie", "sid=abc123; Path=/"),
        ],
    )
    ids = {f.rule_id for f in res.findings}
    assert {"HS001", "HS002", "HS008", "HS009"}.issubset(ids)
    assert res.grade == "F"


class _HeaderHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        self.send_response(200)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, format: str, *args: object) -> None:
        return


def test_live_http_scan_cli_json_and_fail_gate(capsys) -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _HeaderHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        rc = main(["scan", f"http://127.0.0.1:{port}/", "--fail-on", "high", "--json"])
        assert rc == 1
        payload = json.loads(capsys.readouterr().out)
        assert payload["score"] < 100
        assert any(f["rule_id"] == "HS001" for f in payload["findings"])
    finally:
        server.shutdown()
        server.server_close()


def test_from_json_fixture_passes(capsys) -> None:
    fixture = Path(__file__).resolve().parent.parent / "examples" / "headers.json"
    rc = main(["scan", "--from-json", str(fixture), "--fail-on", "low", "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["score"] == 100
