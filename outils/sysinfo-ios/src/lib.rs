//! Redirection vers `sysinfo` 0.39 pour la compilation iOS.
//!
//! Voir `Cargo.toml` : `tor-memquota` impose `sysinfo 0.38.4`, dont l'appel à
//! `libc::proc_pidinfo` ne compile pas pour iOS. La 0.39 a retiré cet appel ;
//! ce paquet en réexporte l'API sous le nom et la version attendus.

pub use amont::*;
