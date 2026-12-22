//! Rule-matching support: field path resolution, rule indexing, and the
//! evaluation engine.

pub mod engine;
mod index;
mod literal;
pub mod path;
mod project;

pub use engine::{Decision, Engine};
pub use literal::LiteralValue;
pub use path::{Path, PathParseError, Segment, literal_path, parse_path, resolve, visit_values};
