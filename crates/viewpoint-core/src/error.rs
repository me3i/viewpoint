use thiserror::Error;

/// Errors returned by `viewpoint-core` operations.
#[derive(Debug, Error)]
pub enum ViewpointError {
    #[error("I/O error on {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },

    #[error("input exceeds configured size limit ({actual} bytes > {limit} bytes)")]
    SizeLimitExceeded { actual: u64, limit: u64 },

    #[error("malformed input in {context}: {detail}")]
    Malformed {
        context: &'static str,
        detail: String,
    },

    #[error("recursion/depth limit exceeded ({depth} > {limit})")]
    DepthLimitExceeded { depth: usize, limit: usize },

    #[error("analysis cancelled")]
    Cancelled,

    #[error("unsupported format: {0}")]
    Unsupported(String),
}
