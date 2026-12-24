//! Core data models, hashing, entropy, strings, universal identification, and engine loop.

pub mod brand;
pub mod engine;
pub mod entropy;
pub mod error;
pub mod hash;
pub mod identify;
pub mod model;
pub mod strings;
pub mod verdict;

pub use engine::{Analyzer, AnalyzerContext, AnalyzerRegistry, Engine};
pub use error::ViewpointError;
pub use model::*;
