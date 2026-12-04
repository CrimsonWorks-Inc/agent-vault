//! Ports of the JavaScript store tests (see rust/crates/av-store/PORTED.md).
//!
//! The JS tests replace `Date.now` to move the clock; here `util::at` fixes
//! this thread's clock. The JS tests edit records in memory to corrupt them;
//! here the tests write the row through the connection instead.

mod helpers;

mod activity;
mod audit_witness;
mod backup;
mod companion;
mod factors;
mod folders;
mod gaps;
mod hygiene;
mod integrity;
mod invariants;
mod key_material;
mod ledger;
mod migrate;
mod next;
mod notify;
mod passphrase;
mod pending;
mod pins;
mod review_r2;
mod review_r3;
mod review_store_1;
mod rotate;
mod scrub;
mod slice_a;
mod sources;
mod store_fixes;
mod templates;
