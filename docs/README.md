# docs — public documentation

This tree contains **only public documentation** for Exavian Veritate. Content
documents use the naming convention **`VERIT - <Title>.md`**; decision records use
**`ADR-NNNN - <Title>.md`**.

Development artifacts — roadmaps, checklists, decision drafts — live in
`workspace/`, which is **not** git-tracked.

```
docs/
├── Architecture/
│   ├── VERIT - Introduction and Vision.md    # what it is / is not; the design principles
│   ├── VERIT - System Architecture.md        # crate map, engine modules, resolver + codegen
│   ├── VERIT - Wire Specification.md          # NORMATIVE byte layout, versioning, evolution, "safe"
│   └── VERIT - Traversal Budget Parity.md     # the amplification-DoS budget, identical across ports
├── Governance/
│   ├── VERIT - Contributing.md
│   ├── VERIT - Releasing.md
│   ├── VERIT - Reporting Issues.md
│   └── VERIT - Security Policy.md
├── Benchmarks/
│   ├── VERIT - Benchmarks.md                  # method, results, and the honest losses
│   ├── benchmark-report.html                  # the same data as a standalone visual report
│   └── Logs/                                   # curated run logs
└── decisions/
    ├── README.md                              # index of decision records (ADRs)
    └── ADR-0001 - Foundational Decisions.md   # the Alpha's load-bearing choices
```

The **Wire Specification** is normative: it is the document every implementation
conforms to, and where the design docs and this repo disagree, it wins. Every
content doc opens with the header block (Author / Date / Status / Scope), two
horizontal rules, an **Abstract**, then numbered **Parts**.
