# Security policy

## Design assumptions

- The service is intentionally loopback-only. Do not place it behind a public reverse proxy.
- Put upstream provider keys in the gateway process, not in Codex or Claude Code configuration.
- Use a random `PRIVACY_GATEWAY_TOKEN` even on a single-user machine.
- Set a random `PRIVACY_PSEUDONYM_KEY` before using redaction mode.
- Audit logs intentionally exclude prompts, detected values, and authorization headers.

OpenAI Privacy Filter is a detection and data-minimization aid, not an anonymization guarantee.
Evaluate it against your own languages, identifiers, and repositories before relying on it.

## Reporting

Please report vulnerabilities privately through GitHub's security advisory interface. Do not include
real credentials, personal data, or unredacted production prompts in a report.
