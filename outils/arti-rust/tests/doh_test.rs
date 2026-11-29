use std::time::Duration;
use tordns_tor::{
    arreter, content_length, demarre, doh, telecharger, trouver, verifier_onion,
    verifier_taille_reponse_doh, MAX_REPONSE_DOH,
};

const ONION: &str = "exempleexempleexempleexempleexempleexempleexempleexemple.onion";

#[test]
fn adresses_onion_acceptees_et_refusees() {
    assert!(verifier_onion(ONION).is_ok());
    for mauvais in [
        "",
        "a.onion",
        "exemple.onion ",
        "exemple onion",
        "exemple.onion/chemin",
        "exemple.fr",
    ] {
        assert!(
            verifier_onion(mauvais).is_err(),
            "« {mauvais} » aurait dû être refusé"
        );
    }
}

#[test]
fn requete_vide_refusee_sans_reseau() {
    let e = doh(ONION, &[], Duration::from_secs(1)).unwrap_err();
    assert_eq!(e, "requête DNS vide");
}

#[test]
fn chemin_invalide_refuse_sans_reseau() {
    assert_eq!(
        telecharger(ONION, "maj/manifeste", 1024).unwrap_err(),
        "chemin HTTP invalide"
    );
    assert_eq!(
        telecharger(ONION, "/maj/ manifeste", 1024).unwrap_err(),
        "chemin HTTP invalide"
    );
    assert_eq!(
        telecharger(ONION, "/maj/manifeste", 0).unwrap_err(),
        "taille maximale invalide"
    );
}

#[test]
fn tor_non_demarre_refuse_la_requete() {
    arreter();
    let e = doh(ONION, &[0x12, 0x34], Duration::from_secs(1)).unwrap_err();
    assert_eq!(e, "Tor n'est pas encore démarré");
    assert!(!demarre());
}

#[test]
fn en_tetes_http_analyses() {
    let entetes =
        b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 42\r\n\r\n";
    assert_eq!(content_length(entetes).unwrap(), 42);
    let casse = b"HTTP/1.1 200 OK\r\ncontent-length:   7\r\n\r\n";
    assert_eq!(content_length(casse).unwrap(), 7);
    assert!(content_length(b"HTTP/1.1 200 OK\r\n\r\n").is_err());
    assert!(content_length(b"HTTP/1.1 200 OK\r\nContent-Length: gros\r\n\r\n").is_err());
}

#[test]
fn corps_delimite_par_les_entetes() {
    let reponse = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc";
    let p = trouver(reponse, b"\r\n\r\n").unwrap();
    assert_eq!(&reponse[p + 4..], b"abc");
    assert_eq!(trouver(b"abcdef", b"zz"), None);
}

#[test]
fn reponse_doh_plafond_udp_ipv4() {
    // 65 507 octets est le maximum absolu pour une charge UDP IPv4 (65535 - 20 - 8).
    assert_eq!(MAX_REPONSE_DOH, 65_507);
    assert!(verifier_taille_reponse_doh(65_507).is_ok());
    assert!(verifier_taille_reponse_doh(65_508).is_err());
    assert!(verifier_taille_reponse_doh(64 * 1024).is_err());
}
