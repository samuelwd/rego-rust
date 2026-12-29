# Security policy

## Report a vulnerability

Report vulnerabilities privately with [**Report a vulnerability**](https://github.com/samuelwd/authzen-rust/security/advisories/new) on the repository's Security tab, not in a public issue. This includes any response that `PdpService` sends, or that the client accepts, as a permit where the PDP didn't permit the request.

Include:

- The version or commit of authzen-rust
- The request and the response
- The expected and actual result

## Supported versions

Only the latest release gets security fixes.

## Production use

[Security](docs/security.md) lists the protections, and what your PDP and PEP must do, such as authentication and TLS.
