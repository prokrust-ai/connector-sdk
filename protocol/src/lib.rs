//! Connector and table profile wire contracts, canonical encoding and identities.
//! Keep the service and message paths stable across generated SDK versions.
pub mod prokrust {
    pub mod connector {
        pub mod v1 {
            pub use messages::prokrust::connector::v1::*;
            pub use services::prokrust::connector::v1::*;
        }
    }

    pub mod profile {
        pub mod v1 {
            pub use messages::prokrust::profile::v1::*;
            pub use services::prokrust::profile::v1::*;
        }
    }
}

mod canonical;
pub use canonical::*;
