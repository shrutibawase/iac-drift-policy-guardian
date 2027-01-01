# Security & Terraform Plan Handling Policy

## Guardrails & Cryptographic Controls

1. **Plan & State Hygiene**: Sanitize sensitive Terraform plan attributes (`client_secret`, `connection_string`, `private_key_pem`) before posting `tfplan.json` to internal CI audit webhooks.
2. **Signed Time-Bounded Waivers**: Break-glass policy waivers require HMAC-SHA256 verification (`hmac.compare_digest`), explicit rule + resource scoping, and hard TTL expiration.
3. **Destructive Change Gates**: Stateful database, key vault, and storage replacements (`["delete", "create"]`) always force `BLOCK` or `HUMAN_APPROVAL_REPAIR`.
4. **Non-Root Runtime**: Ships multi-stage container running as UID/GID `10001:10001`, compatible with `readOnlyRootFilesystem: true` and dropped Linux capabilities.

## Reporting a Vulnerability

Please report suspected vulnerabilities privately to **Shruti Bawase** (`shrutibawase01@gmail.com`) rather than opening public GitHub issues.
