"""Tests for OTLP/HTTP metrics and trace exporting."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from yog_platform.policy import PolicyManager
from yog_platform.sidecar import Sidecar
from yog_platform.telemetry import OtlpTraceExporter, make_span, otlp_traces_payload


class _FakeEngine:
    def check(self, request: dict) -> dict:
        return {"decision": "ALLOW", "reason": "ok", "matched_line": 1, "obligations": []}

    def close(self) -> None:
        pass


def test_otlp_traces_payload_and_exporter():
    received: list[dict] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            received.append({"path": self.path, "body": body})
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        endpoint = f"http://127.0.0.1:{server.server_port}"
        exporter = OtlpTraceExporter(endpoint, service="yog-test", version="1.0.0")
        span = make_span(
            "yog.check",
            start_ns=1000,
            end_ns=2500,
            attributes={"yog.decision": "ALLOW", "http.status_code": 200},
        )
        exporter.record(span)
        assert exporter.export_once() is True
        assert exporter.exports == 1
        assert len(received) == 1
        assert received[0]["path"] == "/v1/traces"
        spans = received[0]["body"]["resourceSpans"][0]["scopeSpans"][0]["spans"]
        assert len(spans) == 1
        assert spans[0]["name"] == "yog.check"
        assert spans[0]["status"]["code"] == 1
    finally:
        server.shutdown()
        server.server_close()


def test_otlp_trace_exporter_swallows_errors_and_caps_queue():
    exporter = OtlpTraceExporter("http://127.0.0.1:1", max_queue=2, timeout=0.1)
    for i in range(4):
        exporter.record(make_span(f"s{i}", start_ns=1, end_ns=2))
    assert exporter.dropped == 2
    assert exporter.export_once() is False
    assert exporter.failures == 1


def test_sidecar_records_trace_span():
    from yog_platform import bundle, ed25519
    import os

    secret = os.urandom(32)
    pub = ed25519.public_key(secret)
    doc = bundle.build_bundle(
        {"main.yog": "version 2\nallow run_tool(A, R): true == true\n"},
        policy_version=1,
        key_id="main",
        secret=secret,
        created="2026-01-01T00:00:00Z",
        not_after="2099-01-01T00:00:00Z",
    )
    mgr = PolicyManager(lambda _text: _FakeEngine(), {"main": pub})
    mgr.load_bundle(doc)
    exporter = OtlpTraceExporter("http://127.0.0.1:1")
    sidecar = Sidecar(mgr, trace_exporter=exporter)
    status, _ = sidecar.handle_check(b'{"actor":"a","action":"run_tool","resource":"r"}')
    assert status == 200
    payload = otlp_traces_payload(exporter._pending)
    spans = payload["resourceSpans"][0]["scopeSpans"][0]["spans"]
    assert len(spans) == 1
    attrs = {a["key"]: a["value"]["stringValue"] for a in spans[0]["attributes"]}
    assert attrs["yog.decision"] == "ALLOW"
    assert attrs["http.status_code"] == "200"
