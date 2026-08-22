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
│   ├── VERIT - File Format Specification.md   # NORMATIVE .verit file: layout, commit, recovery
│   └── VERIT - Traversal Budget Parity.md     # the amplification-DoS budget, identical across ports
├── Governance/
│   ├── VERIT - Contributing.md
│   ├── VERIT - Releasing.md
│   ├── VERIT - Reporting Issues.md
│   └── VERIT - Security Policy.md
├── Benchmarks/
│   ├── VERIT - Benchmarks.md                  # method, results, and the honest losses
│   ├── VERIT - File Format Benchmarks.md      # .verit open/append/lookup curves
│   ├── benchmark-report.html                  # the same data as a standalone visual report
│   └── Logs/                                   # curated run logs
└── decisions/
    ├── README.md                              # index of decision records (ADRs)
    ├── ADR-0001 - Foundational Decisions.md   # the Alpha's load-bearing choices
    └── ADR-0002 - The verit File Format.md    # .verit: one file, append-only, footer-committed
```

Two documents are normative: the **Wire Specification** (the message) and the
**File Format Specification** (the `.verit` file around them). They are the
documents every implementation conforms to, and where the design docs and this
repo disagree, they win. Every
content doc opens with the header block (Author / Date / Status / Scope), two
horizontal rules, an **Abstract**, then numbered **Parts**.
