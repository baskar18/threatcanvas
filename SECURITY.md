# Security Policy

## Reporting a Vulnerability

**Please do not open public GitHub issues for security vulnerabilities.**

Email: security@your-org.com
PGP: [key link]

Include:
- Description of the vulnerability
- Steps to reproduce
- Potential impact
- Suggested fix (if any)

We will respond within 48 hours and aim to release a fix within 7 days.

## Supported Versions

| Version | Supported |
|---------|-----------|
| 1.x     | ✅ |

## Security Best Practices for Deployment

- Change `SECRET_KEY` from the default before deploying
- Enable `AUTH_ENABLED=true` for shared/team deployments
- Use HTTPS in production (configure via reverse proxy or ingress)
- Keep AI API keys in environment variables, never in code
- Restrict `DATABASE_URL` access to the application only
