# Decision records

Architecture Decision Records (ADRs) — the load-bearing choices behind Veritate
and the reasoning for each. A change that alters the wire format, the safety
model, or a public contract lands with an ADR.

- [ADR-0001 — Foundational decisions for the Alpha](ADR-0001%20-%20Foundational%20Decisions.md)
  — the trilemma bet, wire-format-as-product, correctness by byte-identity, the
  untrusted-input safety model, zero dependencies, Apache-2.0, and what Alpha
  commits to.
- [ADR-0002 — The `.verit` file format](ADR-0002%20-%20The%20verit%20File%20Format.md)
  — one file format holding N messages, superseding `.vertc`; append-only commits
  with a CRC'd footer instead of in-place page mutation; delete unlinks rather
  than erases; schemas stored once per file; readers in every port with writers
  staged; feature bits instead of a version wall.

New records follow ADR-0001's shape: **Status / Milestone / Date / Deciders**,
then numbered decisions each stating the choice and the *why*. Propose one in the
pull request that needs it.
