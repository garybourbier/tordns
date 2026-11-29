//! Résolution sécurisée des exécutables système dans System32.

use std::path::PathBuf;

/// Renvoie le chemin absolu vers un exécutable situé dans System32.
///
/// Sous Windows, interroge `GetSystemDirectoryW` (avec repli sur `%SystemRoot%\System32`
/// ou `C:\Windows\System32`) pour éviter que `CreateProcess` ne cherche l'exécutable
/// dans le répertoire de travail ou d'installation, ce qui prévient le détournement
/// d'exécutables système (ex. netsh, reg, sc, icacls).
pub fn chemin_system32(programme: &str) -> PathBuf {
    let nom = if programme.ends_with(".exe") {
        programme.to_string()
    } else {
        format!("{programme}.exe")
    };
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStringExt;
        #[link(name = "kernel32")]
        extern "system" {
            fn GetSystemDirectoryW(tampon: *mut u16, taille: u32) -> u32;
        }
        let mut tampon = [0u16; 260];
        let len = unsafe { GetSystemDirectoryW(tampon.as_mut_ptr(), tampon.len() as u32) };
        if len > 0 && (len as usize) < tampon.len() {
            let base = std::ffi::OsString::from_wide(&tampon[..len as usize]);
            return PathBuf::from(base).join(nom);
        }
    }
    let racine = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("windir"))
        .unwrap_or_else(|| "C:\\Windows".into());
    PathBuf::from(racine).join("System32").join(nom)
}
