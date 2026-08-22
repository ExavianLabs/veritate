# deploy

CI and packaging plumbing for Exavian Veritate.

| File | Purpose |
| :-- | :-- |
| `ci/ci.yml` | GitHub Actions: the Rust quality gate + the five-language byte-identity proof. Copy to `.github/workflows/ci.yml`. |
| `ci/run_all.ps1` | The cross-language proof, runnable locally: every implementation's unit suite, the full 5×5 interop matrix, and a byte-for-byte diff across all five encoders. |
| `Dockerfile` | Reproducible build of the `verit` CLI into a minimal runtime image. |
| `mime/` | `file(1)` magic and freedesktop MIME types, so a `.verit` file is identifiable outside our own tools. See [mime/README.md](mime/README.md). |

## The proof is the product

Veritate's central claim is that five independent implementations agree
byte-for-byte. CI re-verifies that on every push: `run_all.ps1` builds and runs
the Rust, Python, C++, Go, and TypeScript suites, has each language transcode
every other's fixtures, and diffs all five encoders' output. A divergence is a
hard failure. Run it locally before any wire change:

```sh
pwsh deploy/ci/run_all.ps1            # add -KeepArtifacts to inspect fixtures
```

It installs nothing — it resolves whatever toolchains are on PATH (cargo,
python3, zig for `zig c++`, go, node) and skips any language whose toolchain is
absent, so a partial run is still useful locally.
