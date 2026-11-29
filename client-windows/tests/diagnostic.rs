use std::net::IpAddr;
use tordns_win::diagnostic::{actif, afficher, analyser, analyser_nrpt, serveurs, valeur_registre};

const IPV4: &str =
    "Configuration for interface \"Ethernet\"\n    Statically Configured DNS Servers: 192.0.2.53\n";
const IPV6: &str = "Configuration for interface \"Ethernet\"\n    Statically Configured DNS Servers: 2001:db8::53\n";

#[test]
fn serveurs_parsees() {
    assert_eq!(
        serveurs(IPV4),
        vec!["192.0.2.53".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(
        serveurs("DNS Servers : 127.0.0.1, ::1\n"),
        vec![
            "127.0.0.1".parse::<IpAddr>().unwrap(),
            "::1".parse::<IpAddr>().unwrap()
        ]
    );
    assert!(serveurs("aucune adresse").is_empty());
}

#[test]
fn machine_qui_fuit() {
    let c = analyser(IPV4, IPV6, "Encryption: Yes", Some("secure"), "");
    let fuites: Vec<_> = c.iter().filter(|c| c.fuite).collect();
    assert!(fuites.len() >= 5, "{c:#?}");
    let texte = c
        .iter()
        .map(|c| c.texte.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(texte.contains("192.0.2.53"));
    assert!(texte.contains("2001:db8::53"));
    assert!(texte.contains("DoH système"));
    assert!(texte.contains("navigateur"));
    assert!(texte.contains("Smart Multi-Homed"));
}

#[test]
fn machine_corrigee() {
    let c = analyser(
        "DNS Servers: 10.111.222.1\n",
        "",
        "Encryption: No",
        Some("off"),
        "DisableSmartNameResolution    REG_DWORD    0x1",
    );
    assert!(c.iter().all(|c| !c.fuite), "{c:#?}");
    assert_eq!(afficher(&c), 0);
}

#[test]
fn registre_est_lu() {
    let sortie = "    DisableSmartNameResolution    REG_DWORD    0x1\n";
    assert_eq!(
        valeur_registre(sortie, "DisableSmartNameResolution").as_deref(),
        Some("0x1")
    );
    assert!(actif(Some(&"0x1".to_string())));
}

#[test]
fn resolveur_tunnel_reconnu_sans_fuite() {
    let c = analyser(
        "DNS Servers: 10.111.222.1\n",
        "",
        "Encryption: No",
        Some("off"),
        "DisableSmartNameResolution    REG_DWORD    0x1",
    );
    let resolveurs: Vec<_> = c
        .iter()
        .filter(|c| c.texte.contains("10.111.222.1"))
        .collect();
    assert_eq!(resolveurs.len(), 1);
    assert!(!resolveurs[0].fuite);
    assert!(resolveurs[0].texte.contains("(TorDNS)"));
}

#[test]
fn analyse_nrpt_detecte_regle_racine() {
    let sortie_active = "Namespace: .\nNameServers: 10.111.222.1\nDisplayName: TorDNS\n";
    let c_ok = analyser_nrpt(sortie_active);
    assert!(!c_ok.fuite);
    assert!(c_ok.texte.contains("active"));

    let sortie_manquante = "Namespace: .corp\nNameServers: 192.168.1.1\n";
    let c_ko = analyser_nrpt(sortie_manquante);
    assert!(c_ko.fuite);
    assert!(c_ko.texte.contains("manquante"));

    let c_vide = analyser_nrpt("");
    assert!(c_vide.fuite);
}

#[test]
fn resolveur_loopback_signale_comme_fuite_sans_ecoute() {
    let c = analyser(
        "DNS Servers: 127.0.0.1\n",
        "",
        "Encryption: No",
        Some("off"),
        "DisableSmartNameResolution    REG_DWORD    0x1",
    );
    let resolveurs: Vec<_> = c.iter().filter(|c| c.texte.contains("127.0.0.1")).collect();
    assert_eq!(resolveurs.len(), 1);
    assert!(resolveurs[0].fuite);
    assert!(resolveurs[0].texte.contains("10.111.222.1"));
    assert!(resolveurs[0].texte.contains("pas écouté par TorDNS"));
}

#[test]
fn resolveur_externe_recommande_tunnel_et_non_loopback() {
    let c = analyser(
        "DNS Servers: 192.168.1.1\n",
        "",
        "Encryption: No",
        Some("off"),
        "DisableSmartNameResolution    REG_DWORD    0x1",
    );
    let resolveurs: Vec<_> = c
        .iter()
        .filter(|c| c.texte.contains("192.168.1.1"))
        .collect();
    assert_eq!(resolveurs.len(), 1);
    assert!(resolveurs[0].fuite);
    assert!(resolveurs[0].texte.contains("10.111.222.1"));
    assert!(!resolveurs[0].texte.contains("127.0.0.1"));
}
