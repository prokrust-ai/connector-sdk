//! Neutral provider-side storage and logical staging helpers. Native table
//! resolution, delete semantics and row provenance remain provider-owned.
mod avro;
mod catalog;
mod logical;
mod storage;

pub use avro::avro_budget;
pub use catalog::{
    CatalogClient, CatalogDialect, CatalogPolicies, CatalogSource, catalog_identifier,
};
pub use logical::{LogicalOutput, row_schema};
pub use storage::{ScopedStore, SourceStorage, safe_path};
