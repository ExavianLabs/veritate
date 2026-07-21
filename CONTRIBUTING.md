# Contributing to Veritate

Thanks for your interest — Veritate is meant to be adopted, extended, and
implemented in new languages, and contributions are welcome.

## License & sign-off — no CLA

Veritate is **Apache-2.0** (see [LICENSE](LICENSE)). Contributions are
**inbound = outbound**: by submitting a change you provide it under Apache-2.0
(License §5, including its patent grant). **There is no CLA to sign.**

Please **sign off your commits** so provenance is clear:

```bash
git commit -s     # adds a Signed-off-by line
```

The sign-off is a [Developer Certificate of Origin](https://developercertificate.org)
attestation — you're certifying you have the right to contribute the work.

## Before you start

- **Wire changes** must keep the format's central invariant: all implementations
  agree byte-for-byte. A change to the bytes lands with updated
  [golden vectors](engine/tests/vectors/), all ports updated, and — for a new
  wire feature — an ADR. See the
  [Wire Specification](docs/Architecture/VERIT%20-%20Wire%20Specification.md)
  (normative) and [Contributing](docs/Governance/VERIT%20-%20Contributing.md)
  (the full guide: scope, design principles, review bar).
- **Discuss non-trivial designs in a decision record first** — see
  [docs/decisions/](docs/decisions/) ([ADR-0001](docs/decisions/ADR-0001%20-%20Foundational%20Decisions.md)
  sets the format). Propose the ADR in the pull request that needs it.
- **Honest measurement.** A performance claim ships with a benchmark run, and
  names where a competitor still wins.

## The gate

A change is ready when this is green:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test -p verit --features derive        # the optional derive
./deploy/ci/emitter_conformance.sh     # cross-language emitters agree
./ports/cobol/conformance.sh               # the COBOL reader/writer (needs GnuCOBOL)
```

For a full six-implementation run, `pwsh deploy/ci/run_all.ps1` drives the
interop matrix; CI runs all of the above on every push.

## Reporting bugs & security issues

- Bugs / questions: see
  [Reporting Issues](docs/Governance/VERIT%20-%20Reporting%20Issues.md).
- Security: **do not** open a public issue — follow the
  [Security Policy](docs/Governance/VERIT%20-%20Security%20Policy.md).
