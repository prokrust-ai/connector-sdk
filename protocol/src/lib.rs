//! Provider wire contract, canonical encoding and connector identities.
#![allow(non_camel_case_types)]
// Generated code follows the pinned generator, including its lint conventions.
#[allow(clippy::derivable_impls, clippy::match_single_binding)]
pub mod prokrust {
    pub mod connector {
        pub mod v1 {
            include!("generated/prokrust.connector.v1.rs");
            include!("generated/connect/prokrust.connector.v1.rs");
        }
    }
}
mod canonical;
pub use canonical::*;
