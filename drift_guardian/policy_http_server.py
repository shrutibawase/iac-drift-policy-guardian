"""Live Shift-Left Terraform Plan Webhook Server (/audit-plan) & Prometheus Exporter."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, Optional
import json
import threading

from drift_guardian.audit_orchestrator import PRPlanAndDriftAuditPipeline


def render_iac_prometheus_metrics(state: Dict[str, object]) -> str:
    """Render Prometheus OpenMetrics telemetry for PR plan audits, drift, and CIS compliance."""
    audits = state.get("plan_audits", {"PASS": 0, "WARN": 0, "BLOCK": 0})
    lines = [
        "# HELP iac_guardian_plan_audits_total Total Terraform plan audits partitioned by verdict.",
        "# TYPE iac_guardian_plan_audits_total counter",
        f'iac_guardian_plan_audits_total{{verdict="pass"}} {int(audits.get("PASS", 0))}',
        f'iac_guardian_plan_audits_total{{verdict="warn"}} {int(audits.get("WARN", 0))}',
        f'iac_guardian_plan_audits_total{{verdict="block"}} {int(audits.get("BLOCK", 0))}',
        "# HELP iac_guardian_cis_compliance_pct Latest evaluated CIS Cloud Benchmark compliance percentage.",
        "# TYPE iac_guardian_cis_compliance_pct gauge",
        f"iac_guardian_cis_compliance_pct {float(state.get('latest_cis_pct', 100.0)):.2f}",
        "# HELP iac_guardian_drifted_resources_total Out-of-band drifted cloud resources detected.",
        "# TYPE iac_guardian_drifted_resources_total gauge",
        f"iac_guardian_drifted_resources_total {int(state.get('drifted_resources', 0))}",
        "# HELP iac_guardian_shadow_resources_total Unmanaged click-ops shadow resources detected.",
        "# TYPE iac_guardian_shadow_resources_total gauge",
        f"iac_guardian_shadow_resources_total {int(state.get('shadow_resources', 0))}",
        "# HELP iac_guardian_policy_violations_total Cumulative active OPA policy violations.",
        "# TYPE iac_guardian_policy_violations_total counter",
        f'iac_guardian_policy_violations_total{{severity="deny"}} {int(state.get("deny_violations", 0))}',
        f'iac_guardian_policy_violations_total{{severity="warn"}} {int(state.get("warn_violations", 0))}',
    ]
    return "\n".join(lines) + "\n"


def create_policy_server(
    host: str = "0.0.0.0",
    port: int = 9118,
    pipeline: Optional[PRPlanAndDriftAuditPipeline] = None,
) -> ThreadingHTTPServer:
    """Create a ThreadingHTTPServer exposing /healthz, /status, /metrics, and POST /audit-plan."""
    audit_pipeline = pipeline or PRPlanAndDriftAuditPipeline()
    lock = threading.Lock()
    state: Dict[str, object] = {
        "service": "iac-drift-policy-guardian",
        "version": "1.0.0",
        "plan_audits": {"PASS": 0, "WARN": 0, "BLOCK": 0},
        "latest_cis_pct": 100.0,
        "drifted_resources": 0,
        "shadow_resources": 0,
        "deny_violations": 0,
        "warn_violations": 0,
    }

    class PolicyRequestHandler(BaseHTTPRequestHandler):
        def _send_json(self, code: int, payload: Dict[str, object]) -> None:
            raw = json.dumps(payload, indent=2).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _send_text(self, code: int, text: str, content_type: str) -> None:
            raw = text.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if self.path == "/healthz":
                self._send_json(200, {"status": "ok", "service": "iac-drift-policy-guardian", "version": "1.0.0"})
            elif self.path == "/status":
                with lock:
                    snapshot = dict(state)
                self._send_json(200, snapshot)
            elif self.path == "/metrics":
                with lock:
                    prom = render_iac_prometheus_metrics(state)
                self._send_text(200, prom, "text/plain; version=0.0.4; charset=utf-8")
            else:
                self._send_json(404, {"error": f"Unknown endpoint: {self.path}"})

        def do_POST(self) -> None:
            if self.path != "/audit-plan":
                self._send_json(404, {"error": f"Unknown POST endpoint: {self.path}"})
                return

            try:
                content_length = int(self.headers.get("Content-Length", "0"))
                raw_body = self.rfile.read(content_length).decode("utf-8")
                tfplan = json.loads(raw_body)
                if not isinstance(tfplan, dict) or "resource_changes" not in tfplan:
                    raise ValueError("Payload must be a tfplan JSON object containing 'resource_changes'")
                res = audit_pipeline.audit_pull_request(tfplan)
            except (ValueError, UnicodeDecodeError) as exc:
                self._send_json(400, {"error": f"Invalid tfplan.json payload: {exc}"})
                return

            with lock:
                audits = dict(state["plan_audits"])
                verdict = str(res["gate_verdict"])
                audits[verdict] = int(audits.get(verdict, 0)) + 1
                state["plan_audits"] = audits
                state["latest_cis_pct"] = res["cis_compliance_pct"]
                state["deny_violations"] = int(state["deny_violations"]) + int(res["active_deny_count"])
                state["warn_violations"] = int(state["warn_violations"]) + int(res["active_warn_count"])

            self._send_json(200, res)

        def log_message(self, format: str, *args: object) -> None:
            return

    return ThreadingHTTPServer((host, port), PolicyRequestHandler)


def serve_iac_guardian_http(host: str = "0.0.0.0", port: int = 9118) -> None:
    """Start blocking Terraform PR Policy Gate & Prometheus Metrics HTTP server."""
    server = create_policy_server(host=host, port=port)
    print(f"IaC Drift & Policy Guardian HTTP server listening on http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:  # pragma: no cover
        pass
    finally:
        server.server_close()
