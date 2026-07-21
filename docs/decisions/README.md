# Decision records

Architecture Decision Records (ADRs) — the load-bearing choices behind Veritate
and the reasoning for each. A change that alters the wire format, the safety
model, or a public contract lands with an ADR.

- [ADR-0001 — Foundational decisions for the Alpha](ADR-0001%20-%20Foundational%20Decisions.md)
  — the trilemma bet, wire-format-as-product, correctness by byte-identity, the
  untrusted-input safety model, zero dependencies, Apache-2.0, and what Alpha
  commits to.

New records follow ADR-0001's shape: **Status / Milestone / Date / Deciders**,
then numbered decisions each stating the choice and the *why*. Propose one in the
pull request that needs it.
