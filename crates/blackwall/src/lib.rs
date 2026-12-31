//! The Blackwall: a default-deny wall around AI agent sandboxes.
//!
//! The sandbox has no network of its own. Its only way out is a listener that
//! this crate serves from outside the box, one per zone:
//!
//! - [`policy`] says what each zone may reach, and what a zone could reach if
//!   it took over everything it is allowed to talk to.
//! - [`gate`] enforces that policy on live connections.
//! - [`dial`] makes the outbound connection, refusing non-public addresses.
//! - [`dns`] refuses name lookups made inside the box, and reports them.
//! - [`log`] records every decision. If it can't record, the gate refuses.
//!
//! See `DESIGN.md` for the threat model and for what isn't built yet.

pub mod dial;
pub mod dns;
pub mod gate;
pub mod log;
pub mod policy;
