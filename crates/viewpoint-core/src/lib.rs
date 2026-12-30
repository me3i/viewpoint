//! Core data models, hashing, entropy, strings, universal identification, and engine loop.

#![forbid(unsafe_code)]

pub mod brand;
pub mod capabilities;
pub mod engine;
pub mod entropy;
pub mod error;
pub mod hash;
pub mod identify;
pub mod model;
pub mod strings;
pub mod timeline;
pub mod verdict;

pub use engine::{Analyzer, AnalyzerContext, AnalyzerRegistry, Engine};
pub use error::ViewpointError;
pub use model::*;
