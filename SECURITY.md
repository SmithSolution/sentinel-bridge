# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 1.2.x   | :white_check_mark: |
| 1.1.x   | :x:                |
| < 1.1.0 | :x:                |

## Reporting a Vulnerability

The Sentinel Operator Bridge team treats all security vulnerabilities with utmost seriousness. If you believe you have discovered a security issue, please follow these guidelines:

1. **Do not report security vulnerabilities through public GitHub issues.**
2. Send a detailed report via encrypted email or GitHub Private Vulnerability Reporting.
3. Include detailed steps to reproduce, proof-of-concept payloads, and the affected version.

## Security Architecture Principles

1. **Untrusted Page Data**: All content originating from web pages is treated strictly as untrusted data.
2. **Operator Gate**: Only authenticated extension operator pages may invoke commands.
3. **No Dynamic Execution**: Remote scripts, `eval`, `Function`, and unsanitized `innerHTML` are strictly forbidden.
4. **Least Privilege**: Manifest permissions are minimized; outbound traffic is restricted via `safeFetch` and CSP `connect-src`.
5. **Secret Redaction**: Credentials, tokens, and keys are scrubbed before storage or processing.
