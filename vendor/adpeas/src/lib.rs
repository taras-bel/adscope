// adpeas library surface: the binary modules (Kerberos stack, PKINIT,
// SMB2 client) reused by sibling tools (certipy, certsync) via path
// dependency. The adpeas binary itself declares the same modules from
// main.rs, so both crates compile the identical sources.

#![allow(unused_mut, unused_assignments, dead_code)]

pub mod aes;
#[allow(unused_variables)]
pub mod krb;
pub mod pac;
pub mod pkinit;
pub mod samr;
pub mod scmr;
pub mod sd;
pub mod smb;
pub mod srvsvc;
