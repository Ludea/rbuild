//! Dockerfile parser and variable expansion.
//!
//! - [`parse`] turns a Dockerfile into an AST ([`Dockerfile`]).
//! - [`Dockerfile::stages`] groups instructions into build stages.
//! - [`expand`] resolves `$VAR` / `${VAR:-default}` and quotes at build time.
//!
//! The parser keeps values raw (quotes and `$` untouched): expansion needs the
//! ARG/ENV state of the build, so it is done by the build engine.

pub mod ast;
pub mod error;
pub mod expand;
mod json;
mod parse;
mod stages;

pub use ast::*;
pub use error::ParseError;
pub use parse::parse;
pub use stages::{Stage, Stages};
