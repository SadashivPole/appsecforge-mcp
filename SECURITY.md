# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 4.0.x   | :white_check_mark: |
| 3.3.x   | :white_check_mark: |
| < 3.0   | :x:                |

## Reporting a Vulnerability

We appreciate your efforts to improve the security of AppSecForge-MCP. Please
report security vulnerabilities responsibly.

### How to Report

1. **Do not** create a public GitHub issue for security vulnerabilities.
2. Email the maintainers at `security@appsecforge-mcp.local` with:
   - A description of the vulnerability
   - Steps to reproduce
   - Affected versions
   - Potential impact
   - Suggested remediation (if any)
3. We will acknowledge your report within 5 business days.
4. We will provide a status update within 10 business days.
5. If accepted, we will work with you on a fix and coordinated disclosure.

### Scope

- AppSecForge-MCP source code and documentation
- Docker container images built by this project
- CLI, MCP server, and REST API interfaces

### Out of Scope

- Vulnerabilities in third-party scanner images (TruffleHog, Semgrep, Trivy, ZAP)
  should be reported to their respective maintainers.
- Issues requiring physical access to the host running AppSecForge-MCP.

### Policy

- We do not offer bounties at this time.
- We will credit reporters in release notes (unless you prefer anonymity).
- We will not pursue legal action against researchers acting in good faith.
