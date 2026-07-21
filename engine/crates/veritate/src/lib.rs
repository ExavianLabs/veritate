//! # veritate — the project name, aliased to [`verit`]
//!
//! This crate is a thin re-export of [`verit`], so `use veritate::…` works and
//! the full project name is owned on crates.io. Everything lives in `verit`:
//!
//! ```
//! use veritate::prelude::*;
//!
//! let schema = SchemaBuilder::new()
//!     .add_struct("Point", vec![(1, "x", Dt::F64), (2, "y", Dt::F64)])
//!     .build("Point")?;
//! let bytes = encode(&schema, &Value::Struct(vec![
//!     (1, Value::F64(1.5)), (2, Value::F64(-0.5)),
//! ]), SchemaMode::Inline)?;
//! assert_eq!(dump_json(&bytes)?, r#"{"x":1.5,"y":-0.5}"#);
//! # Ok::<(), veritate::Error>(())
//! ```
//!
//! **Prefer depending on [`verit`] directly** — it is shorter, and
//! `#[derive(Verit)]` generates code that references `::verit`, so the derive is
//! only wired up when you depend on `verit` (with its `derive` feature). Use this
//! `veritate` alias when you want the full-name spelling for the runtime API.
#![forbid(unsafe_code)]

pub use verit::*;
