//! The tables the control plane reads and writes, as SeaORM entities. Columns
//! follow the schema of [`super::migration`]; columns not listed here stay as
//! they are.

pub mod account;
pub mod api_token;
pub mod node;
pub mod pool;
pub mod record;
pub mod setup_key;
pub mod zone;
pub mod zone_key;
pub mod zone_pool;
