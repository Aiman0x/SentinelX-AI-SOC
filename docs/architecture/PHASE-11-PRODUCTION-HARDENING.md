# Phase 11 — Production Security and Reliability Hardening

## Response security

- All API responses pass through shared security-header middleware.
- Unhandled request exceptions are converted to a generic JSON 500 response; raw exception text is not sent to clients.
- The frontend static asset header policy adds a restrictive Content Security Policy, anti-framing, MIME-sniffing protection, HSTS, referrer policy and disabled unused browser permissions.
- Existing CORS allowlisting, HttpOnly/Secure/SameSite session cookies, password hashing, login rate limiting and tenant-scoped session lookup remain in place.

## Operational boundaries

- Connector operations remain audited and tenant-scoped.
- API errors do not disclose internal stack traces or connector secrets.
- The security-header middleware preserves existing CORS and route-specific headers.
- Queue processing uses durable state, bounded retries and the configured dead-letter queue from Phase 6.
- Read-only agent tools remain separated from approval-gated response actions.

## Validation

Unit tests verify that security headers are present and existing CORS/security headers and response status are preserved. CI builds the GUI, runs Worker unit tests and validates the Worker bundle without deploying.

## Remaining production controls

Production deployment still requires successful D1 migrations, verified Cloudflare secrets/bindings, a successful live health check, a real queued event test and a tested rollback path. These are deployment gates, not assumptions made by this code change.
