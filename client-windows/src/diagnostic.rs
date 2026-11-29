//! Diagnostic des fuites DNS sous Windows.
//!
//! Les fonctions d'analyse sont pures et testables partout ; `executer` lit
//! `netsh` et le registre. Aucun nom de domaine n'est consulté ni journalisé.

use std::net::IpAddr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Constat {
    pub fuite: bool,
    pub texte: String,
}

fn constat(fuite: bool, texte: impl Into<String>) -> Constat {
    Constat {
        fuite,
        texte: texte.into(),
    }
}

/// Extrait les adresses des sorties `netsh interface ipv4/ipv6 show dnsservers`.
pub fn serveurs(texte: &str) -> Vec<IpAddr> {
    let mut vus = Vec::new();
    for mot in texte.split_whitespace() {
        let propre =
            mot.trim_matches(|c: char| !c.is_ascii_hexdigit() && c != '.' && c != ':' && c != '%');
        if let Ok(ip) = propre.parse::<IpAddr>() {
            if !vus.contains(&ip) {
                vus.push(ip);
            }
        }
    }
    vus
}

pub fn valeur_registre(sortie: &str, nom: &str) -> Option<String> {
    sortie.lines().find_map(|l| {
        let champs: Vec<&str> = l.split_whitespace().collect();
        if champs.len() >= 3 && champs[0].eq_ignore_ascii_case(nom) {
            Some(champs[2].to_string())
        } else {
            None
        }
    })
}

pub fn actif(valeur: Option<&String>) -> bool {
    matches!(
        valeur.map(|v| v.to_ascii_lowercase()).as_deref(),
        Some("1") | Some("0x1") | Some("2") | Some("0x2") | Some("yes") | Some("oui")
    )
}

/// Analyse les sorties déjà collectées : serveurs IPv4/IPv6, DoH système,
/// politiques navigateur et « Smart Multi-Homed Name Resolution ».
pub fn analyser(
    ipv4: &str,
    ipv6: &str,
    doh_systeme: &str,
    doh_navigateur: Option<&str>,
    smhnr: &str,
) -> Vec<Constat> {
    let mut constats = Vec::new();
    let mut tous = Vec::new();
    for (famille, texte) in [("IPv4", ipv4), ("IPv6", ipv6)] {
        let serveurs = serveurs(texte);
        for ip in &serveurs {
            let tordns = *ip == IpAddr::V4(std::net::Ipv4Addr::new(10, 111, 222, 1));
            if tordns {
                constats.push(constat(false, format!("{famille} : {ip} (TorDNS).")));
            } else if ip.is_loopback() {
                constats.push(constat(
                    true,
                    format!(
                        "{famille} : {ip} n'est pas écouté par TorDNS sous Windows ; \
                         utiliser 10.111.222.1 (adresse du tunnel TorDNS)."
                    ),
                ));
            } else {
                constats.push(constat(
                    true,
                    format!(
                        "{famille} : résolveur {ip} hors TorDNS ; le remplacer par 10.111.222.1 \
                         dans les propriétés de la carte."
                    ),
                ));
            }
            tous.push(*ip);
        }
    }
    if tous.is_empty() {
        constats.push(constat(
            false,
            "aucun résolveur statique déclaré ; vérifier que le tunnel annonce bien 10.111.222.1.",
        ));
    }

    let doh = doh_systeme.to_ascii_lowercase();
    let auto_doh = valeur_registre(doh_systeme, "EnableAutoDoh")
        .map(|v| actif(Some(&v)))
        .unwrap_or(false);
    if auto_doh
        || doh.contains("yes")
        || doh.contains("enabled")
        || doh.contains("oui")
        || doh.contains("activ")
    {
        constats.push(constat(
            true,
            "DoH système Windows actif : Paramètres → Réseau → DNS sécurisé → désactivé \
             (ou EnableAutoDoh=0).",
        ));
    } else {
        constats.push(constat(
            false,
            "DoH système Windows non détecté comme actif.",
        ));
    }

    if let Some(mode) = doh_navigateur {
        if !mode.eq_ignore_ascii_case("off") && !mode.is_empty() {
            constats.push(constat(
                true,
                format!(
                    "DoH d'un navigateur activé par politique ({mode}) : le passer à « off » \
                     (Chrome/Edge : DnsOverHttpsMode=off ; Firefox : network.trr.mode=5)."
                ),
            ));
        }
    }

    let desactive = valeur_registre(smhnr, "DisableSmartNameResolution")
        .map(|v| actif(Some(&v)))
        .unwrap_or(false);
    if desactive {
        constats.push(constat(
            false,
            "Smart Multi-Homed Name Resolution désactivé.",
        ));
    } else {
        constats.push(constat(
            true,
            "Smart Multi-Homed Name Resolution actif : Windows peut interroger plusieurs cartes. \
             Le désactiver (DisableSmartNameResolution=1) et ne laisser que le tunnel.",
        ));
    }
    constats
}

/// Analyse la présence d'une règle NRPT racine pour diriger les résolutions vers TorDNS.
pub fn analyser_nrpt(sortie: &str) -> Constat {
    let lower = sortie.to_ascii_lowercase();
    let a_serveur = lower.contains("10.111.222.1");
    let a_racine = lower.contains("namespace")
        && (lower.contains(" : .") || lower.contains(" : \".\"") || lower.contains(" : *"));
    let a_tordns = lower.contains("tordns");
    if a_serveur && (a_racine || a_tordns) {
        constat(
            false,
            "NRPT : règle racine « . » active vers 10.111.222.1 (TorDNS).",
        )
    } else {
        constat(
            true,
            "NRPT : règle racine manquante ; Windows peut interroger ou se replier vers les cartes physiques.",
        )
    }
}

fn commande(programme: &str, args: &[&str]) -> String {
    let chemin = crate::system32::chemin_system32(programme);
    match std::process::Command::new(chemin).args(args).output() {
        Ok(s) => String::from_utf8_lossy(&s.stdout).into_owned(),
        Err(_) => String::new(),
    }
}

#[cfg(windows)]
fn registre(cle: &str, valeur: &str) -> String {
    commande("reg", &["query", cle, "/v", valeur])
}

/// Exécute le diagnostic Windows réel. `--diagnostic` l'appelle puis quitte.
pub fn executer() -> Vec<Constat> {
    #[cfg(windows)]
    {
        let ipv4 = commande("netsh", &["interface", "ipv4", "show", "dnsservers"]);
        let ipv6 = commande("netsh", &["interface", "ipv6", "show", "dnsservers"]);
        let doh = commande("netsh", &["dns", "show", "encryption"]);
        let auto = registre(
            r"HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters",
            "EnableAutoDoh",
        );
        let doh_systeme = format!("{doh}\n{auto}");
        let chrome = registre(r"HKLM\SOFTWARE\Policies\Google\Chrome", "DnsOverHttpsMode");
        let edge = registre(r"HKLM\SOFTWARE\Policies\Microsoft\Edge", "DnsOverHttpsMode");
        let mode_chrome = valeur_registre(&chrome, "DnsOverHttpsMode");
        let mode_edge = valeur_registre(&edge, "DnsOverHttpsMode");
        let mode = mode_chrome.or(mode_edge);
        let smhnr = registre(
            r"HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters",
            "DisableSmartNameResolution",
        );
        let nrpt = commande(
            "powershell",
            &[
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Get-DnsClientNrptRule",
            ],
        );
        let mut constats = analyser(&ipv4, &ipv6, &doh_systeme, mode.as_deref(), &smhnr);
        constats.push(analyser_nrpt(&nrpt));
        constats
    }
    #[cfg(not(windows))]
    {
        let _ = actif;
        let _ = valeur_registre;
        let _ = commande;
        vec![constat(
            false,
            "diagnostic Windows disponible uniquement dans le binaire compilé pour Windows ; \
             les tests d'analyse tournent sur cet hôte.",
        )]
    }
}

pub fn afficher(constats: &[Constat]) -> usize {
    let mut fuites = 0;
    for c in constats {
        if c.fuite {
            fuites += 1;
            println!("[FUITE] {}", c.texte);
        } else {
            println!("[OK] {}", c.texte);
        }
    }
    if fuites == 0 {
        println!("Bilan : aucune fuite détectée.");
    } else {
        println!("Bilan : {fuites} fuite(s) à fermer.");
    }
    fuites
}
