//! Journalisation pour le service Windows TorDNS.
//!
//! Sous Windows, les messages sont enregistrés dans le journal d'événements
//! Windows (source `TorDNS`, journal Application) et écrits sur la sortie d'erreur.
//! En environnement hors Windows (tests, simulation), ils sont écrits sur la sortie d'erreur.
//!
//! Règle absolue du projet : zéro journal des requêtes DNS ou noms de domaine.

#[cfg(windows)]
use std::ffi::c_void;
#[cfg(windows)]
use std::os::windows::ffi::OsStrExt;
#[cfg(windows)]
use std::ptr;

#[cfg(windows)]
type Handle = *mut c_void;

#[cfg(windows)]
#[link(name = "advapi32")]
extern "system" {
    fn RegisterEventSourceW(serveur: *const u16, source: *const u16) -> Handle;
    fn ReportEventW(
        journal: Handle,
        type_evt: u16,
        categorie: u16,
        id_evt: u32,
        sid: *const c_void,
        nb_chaines: u16,
        taille_brute: u32,
        chaines: *const *const u16,
        brut: *const c_void,
    ) -> i32;
    fn DeregisterEventSource(journal: Handle) -> i32;
}

#[cfg(windows)]
fn large(texte: &str) -> Vec<u16> {
    std::ffi::OsStr::new(texte)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// Identifie le type d'événement Windows : 1 pour Erreur, 4 pour Information.
pub fn type_evenement(message: &str) -> u16 {
    if message.starts_with("erreur") || message.starts_with("envoi WinTun") {
        1 // EVENTLOG_ERROR_TYPE
    } else {
        4 // EVENTLOG_INFORMATION_TYPE
    }
}

/// Écrit le message dans le journal d'événements Windows et sur stderr.
pub fn journal(message: &str) {
    eprintln!("tordns: {message}");

    #[cfg(windows)]
    {
        let source_w = large("TorDNS");
        let handle = unsafe { RegisterEventSourceW(ptr::null(), source_w.as_ptr()) };
        if !handle.is_null() {
            let msg_w = large(message);
            let chaines = [msg_w.as_ptr()];
            let type_evt = type_evenement(message);
            let id_evt = if type_evt == 1 { 1u32 } else { 2u32 };
            unsafe {
                ReportEventW(
                    handle,
                    type_evt,
                    0,
                    id_evt,
                    ptr::null(),
                    1,
                    0,
                    chaines.as_ptr(),
                    ptr::null(),
                );
                DeregisterEventSource(handle);
            }
        }
    }
}
