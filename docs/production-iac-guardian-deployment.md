# Production Docker, Kubernetes Helm & Daily Drift Operations Guide

## Non-Root Container Deployment

`iac-drift-policy-guardian` packages a multi-stage Python 3.13 slim container running under unprivileged UID/GID `10001:10001`:

```bash
docker build -t ghcr.io/shrutibawase/iac-drift-policy-guardian:1.0.0 .
docker run -d -p 9118:9118 --read-only --cap-drop=ALL ghcr.io/shrutibawase/iac-drift-policy-guardian:1.0.0
curl -fsS http://127.0.0.1:9118/healthz
```

## Kubernetes Helm Chart & Daily Drift CronJob

Install the PR Plan Webhook Server + automated daily `CronJob` (`0 6 * * *`) into `platform-ops`:

```bash
helm upgrade --install iac-guardian ./deploy/helm/iac-guardian \
  --namespace platform-ops \
  --create-namespace
```

## Shift-Left CI Integration & Grafana

- Post `terraform show -json tfplan.binary` outputs to `POST /audit-plan` (`:9118`) to receive `PASS` / `WARN` / `BLOCK` verdicts, CIS grades, and ready-to-post GitHub PR Markdown.
- Prometheus scrapes `:9118/metrics`; import `deploy/grafana_iac_guardian_dashboard.json` (`uid: iac-drift-policy-guardian-v1`).
