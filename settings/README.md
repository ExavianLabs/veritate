# settings

Parameters for the project's **tooling**, in `.toml` files rather than scattered
constants.

```
settings/
└── benchmark/    # parameters the benchmark harness uses (shapes, timing, contenders)
```

## Note: the library is configuration-free

Unlike a typical Exavian engine, `verit` has **no runtime settings**. The wire
format is deterministic from the schema, and behavior is a property of the bytes,
not of a config file — there is nothing to tune at read/write time. So this tree
holds only tool/benchmark parameters, and the umbrella crate ships **no**
`settings` loader.

`benchmark/default.toml` documents the values the harness in
`engine/examples/bench` uses; keep it in sync with the harness so the
[Benchmarks doc](../docs/Benchmarks/VERIT%20-%20Benchmarks.md) stays honest.
