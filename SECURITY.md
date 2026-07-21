# Security Policy

Untrusted input is Veritate's threat model — a deserializer must never crash,
hang, or read out of bounds on hostile bytes. If you find a way to violate that,
please report it **privately**.

- **Do not** open a public issue for a vulnerability.
- Email **labs@exavian.com** with a description and, if possible, a reproducer.

The full policy — scope, the memory-safety and amplification-DoS guarantees, the
disclosure process, and what is in and out of scope — is in
[docs/Governance/VERIT - Security Policy.md](docs/Governance/VERIT%20-%20Security%20Policy.md).
