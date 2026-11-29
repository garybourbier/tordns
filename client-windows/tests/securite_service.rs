//! Tests de sécurité de l'installation et du service Windows TorDNS.

use tordns_win::chemin_system32;

#[test]
fn installateur_nsi_chemin_service_et_droits_securises() {
    let nsi = include_str!("../installateur/tordns.nsi");

    // 1. binPath doit échapper les guillemets pour éviter un chemin non protégé (unquoted service path)
    assert!(
        nsi.contains(r#"binPath= "\"$INSTDIR\tordns-client.exe\"""#),
        "binPath= doit avoir des guillemets échappés pour que sc crée un chemin avec guillemets"
    );

    // 2. Le service doit démarrer automatiquement (start= auto) et non manuellement (demand)
    assert!(
        nsi.contains("start= auto"),
        "le service TorDNS doit être configuré en start= auto"
    );
    assert!(
        !nsi.contains("start= demand"),
        "aucun start= demand ne doit subsister pour le service TorDNS"
    );

    // 3. icacls doit être appliqué sur $INSTDIR pour verrouiller les droits si installé hors Program Files
    assert!(
        nsi.contains(r#""$SYSDIR\icacls.exe" "$INSTDIR""#),
        "icacls doit restreindre les droits sur $INSTDIR"
    );

    // 3 bis. Le dossier verrouillé par icacls /T est toujours un sous-dossier TorDNS dédié,
    // jamais un dossier existant choisi par l'utilisateur.
    let garde = nsi
        .find(r#"StrCmp $0 "\TorDNS" dossier_dedie"#)
        .expect("garde du sous-dossier TorDNS absente");
    let icacls = nsi.find(r#""$SYSDIR\icacls.exe" "$INSTDIR""#).unwrap();
    assert!(
        garde < icacls,
        "la garde du sous-dossier doit précéder icacls sur $INSTDIR"
    );

    // 4. Chemins absolus vers System32 pour sc, icacls, schtasks
    assert!(
        nsi.contains(r#""$SYSDIR\sc.exe""#),
        "sc doit être appelé via son chemin absolu $SYSDIR"
    );
    assert!(
        nsi.contains(r#""$SYSDIR\schtasks.exe""#),
        "schtasks doit être appelé via son chemin absolu $SYSDIR"
    );

    // 5. Enregistrement de la source d'événements EventLog pour Application/TorDNS
    assert!(
        nsi.contains(r#"EventLog\Application\${SERVICE}"#)
            || nsi.contains(r#"EventLog\Application\TorDNS"#),
        "la source d'événements EventLog doit être enregistrée dans le registre"
    );
}

#[test]
fn chemins_system32_securises() {
    for outil in ["netsh", "reg", "sc", "icacls"] {
        let p = chemin_system32(outil);
        let s = p.to_string_lossy();
        assert!(
            s.ends_with(&format!(r"System32\{outil}.exe"))
                || s.ends_with(&format!("System32/{outil}.exe")),
            "chemin_system32({outil}) doit pointer sous System32 avec extension .exe (obtenu: {s})"
        );
    }
}

#[test]
fn journal_classification_evenements() {
    assert_eq!(
        tordns_win::journal::type_evenement("erreur de configuration"),
        1
    );
    assert_eq!(
        tordns_win::journal::type_evenement("envoi WinTun : tampon plein"),
        1
    );
    assert_eq!(
        tordns_win::journal::type_evenement("relais DNS démarré sur l'adaptateur WinTun"),
        4
    );
    assert_eq!(
        tordns_win::journal::type_evenement("arrêt : 10 requêtes, 0 nom journalisé"),
        4
    );
}
