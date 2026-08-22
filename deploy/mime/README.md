# mime — OS file-type registration

How the outside world identifies Veritate artifacts: `file(1)` magic and
freedesktop MIME types. Nothing here is needed to *use* the format — it is for
making a `.verit` file identifiable in a file manager, a web server, or a `file`
invocation.

```
deploy/mime/
├── veritate.magic   # file(1) magic entries
└── veritate.xml     # freedesktop shared-mime-info
```

## file(1)

```bash
file -m deploy/mime/veritate.magic path/to/thing      # without installing
cat deploy/mime/veritate.magic >> ~/.magic            # or install for good
```

Covers all four artifacts, identified by content: the `.verit` file (`VRTF`), a
bare message (`VRT2`, reporting whether it is self-describing or hash-only), a
schema bundle (`VRSB`), and the deprecated `.vertc` container (`VRTC`).

## MIME

```bash
xdg-mime install --mode user deploy/mime/veritate.xml
```

Types: `application/vnd.veritate` (file), `application/vnd.veritate.message`,
`application/vnd.veritate.schema-bundle`.

## Extensions

| Extension | Type | What it is |
| :-- | :-- | :-- |
| `.verit` | `application/vnd.veritate` | The binary data file — many messages plus their schemas |
| `.vsc` | `text/vnd.veritate.schema` | The text schema IDL that `verit build` compiles |
| `.vrsb` | `application/vnd.veritate.schema-bundle` | A schema distribution bundle |

`.verit` named the schema IDL until 0.2.0; it now names the data file, and the
IDL moved to `.vsc` (echoing the `VSC1` canonical-schema magic). One extension
cannot usefully name both a text source file and a binary data file — see
ADR-0002 §10.

Binary types are matched by **magic**, which takes priority over globs, so a
mislabelled file is still identified correctly. The `.vsc` IDL is plain text
with no magic, so it is glob-matched only.
