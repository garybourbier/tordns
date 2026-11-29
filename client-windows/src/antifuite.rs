//! Protection anti-fuite DNS sous Windows (NRPT et registre).
//!
//! Configure la table NRPT (Name Resolution Policy Table) pour diriger tout
//! l'espace de noms racine (« . ») vers le résolveur local TorDNS (10.111.222.1),
//! interdisant le repli en clair vers les cartes physiques (Wi-Fi, Ethernet).
//! Désactive également la résolution parallèle multi-cartes (SMHNR).

pub const SERVEUR_DNS_DEFAUT: &str = "10.111.222.1";
pub const NOM_REGLE_NRPT: &str = "TorDNS";

/// Commande PowerShell pour poser la règle NRPT racine.
pub fn commande_nrpt_poser(serveur_dns: &str) -> (&'static str, Vec<String>) {
    (
        "powershell",
        vec![
            "-NoProfile".into(),
            "-NonInteractive".into(),
            "-ExecutionPolicy".into(),
            "Bypass".into(),
            "-Command".into(),
            format!(
                "Get-DnsClientNrptRule | Where-Object {{ $_.DisplayName -eq '{NOM_REGLE_NRPT}' }} | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue; \
                 Add-DnsClientNrptRule -Namespace '.' -NameServers '{serveur_dns}' -DisplayName '{NOM_REGLE_NRPT}' -Comment 'TorDNS anti-fuite'"
            ),
        ],
    )
}

/// Commande PowerShell pour retirer la règle NRPT racine.
pub fn commande_nrpt_retirer() -> (&'static str, Vec<String>) {
    (
        "powershell",
        vec![
            "-NoProfile".into(),
            "-NonInteractive".into(),
            "-ExecutionPolicy".into(),
            "Bypass".into(),
            "-Command".into(),
            format!(
                "Get-DnsClientNrptRule | Where-Object {{ $_.DisplayName -eq '{NOM_REGLE_NRPT}' }} | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue"
            ),
        ],
    )
}

/// Commandes de registre pour désactiver la résolution parallèle multi-cartes (SMHNR).
pub fn commandes_smhnr_desactiver() -> Vec<(&'static str, Vec<String>)> {
    vec![
        (
            "reg",
            vec![
                "add".into(),
                r"HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters".into(),
                "/v".into(),
                "DisableSmartNameResolution".into(),
                "/t".into(),
                "REG_DWORD".into(),
                "/d".into(),
                "1".into(),
                "/f".into(),
            ],
        ),
        (
            "reg",
            vec![
                "add".into(),
                r"HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters".into(),
                "/v".into(),
                "DisableSmartMultiHomedNameResolution".into(),
                "/t".into(),
                "REG_DWORD".into(),
                "/d".into(),
                "1".into(),
                "/f".into(),
            ],
        ),
    ]
}

/// Commandes de registre pour retirer les clés SMHNR posées.
pub fn commandes_smhnr_retirer() -> Vec<(&'static str, Vec<String>)> {
    vec![
        (
            "reg",
            vec![
                "delete".into(),
                r"HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters".into(),
                "/v".into(),
                "DisableSmartNameResolution".into(),
                "/f".into(),
            ],
        ),
        (
            "reg",
            vec![
                "delete".into(),
                r"HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters".into(),
                "/v".into(),
                "DisableSmartMultiHomedNameResolution".into(),
                "/f".into(),
            ],
        ),
    ]
}

/// Exécute l'activation complète de l'anti-fuite (SMHNR + NRPT).
pub fn activer<F>(mut executer: F, serveur_dns: &str) -> Result<(), String>
where
    F: FnMut(&str, &[&str]) -> Result<(), String>,
{
    for (prog, args) in commandes_smhnr_desactiver() {
        let args_ref: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        executer(prog, &args_ref)?;
    }
    let (prog, args) = commande_nrpt_poser(serveur_dns);
    let args_ref: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    executer(prog, &args_ref)?;
    Ok(())
}

/// Exécute le retrait complet de l'anti-fuite (NRPT + SMHNR).
pub fn desactiver<F>(mut executer: F) -> Result<(), String>
where
    F: FnMut(&str, &[&str]) -> Result<(), String>,
{
    let (prog, args) = commande_nrpt_retirer();
    let args_ref: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    let _ = executer(prog, &args_ref);

    for (prog, args) in commandes_smhnr_retirer() {
        let args_ref: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        let _ = executer(prog, &args_ref);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commande_nrpt_poser_contient_racine_et_serveur() {
        let (prog, args) = commande_nrpt_poser("10.111.222.1");
        assert_eq!(prog, "powershell");
        let commande = args.join(" ");
        assert!(commande.contains("Add-DnsClientNrptRule"));
        assert!(commande.contains("-Namespace '.'"));
        assert!(commande.contains("-NameServers '10.111.222.1'"));
        assert!(commande.contains("DisplayName 'TorDNS'"));
        assert!(commande.contains("Remove-DnsClientNrptRule"));
    }

    #[test]
    fn commande_nrpt_retirer_cible_tordns() {
        let (prog, args) = commande_nrpt_retirer();
        assert_eq!(prog, "powershell");
        let commande = args.join(" ");
        assert!(commande.contains("Remove-DnsClientNrptRule"));
        assert!(commande.contains("DisplayName -eq 'TorDNS'"));
    }

    #[test]
    fn commandes_smhnr_couvrent_les_deux_cles() {
        let desactiver = commandes_smhnr_desactiver();
        assert_eq!(desactiver.len(), 2);
        let textes: Vec<String> = desactiver.iter().map(|(_, a)| a.join(" ")).collect();
        assert!(textes[0].contains("DisableSmartNameResolution"));
        assert!(textes[1].contains("DisableSmartMultiHomedNameResolution"));

        let retirer = commandes_smhnr_retirer();
        assert_eq!(retirer.len(), 2);
        let textes_retrait: Vec<String> = retirer.iter().map(|(_, a)| a.join(" ")).collect();
        assert!(textes_retrait[0].contains("delete"));
        assert!(textes_retrait[0].contains("DisableSmartNameResolution"));
        assert!(textes_retrait[1].contains("DisableSmartMultiHomedNameResolution"));
    }

    #[test]
    fn cycle_activer_puis_desactiver() {
        let mut journal = Vec::new();
        let resultat = activer(
            |prog, args| {
                journal.push(format!("{prog} {}", args.join(" ")));
                Ok(())
            },
            "10.111.222.1",
        );
        assert!(resultat.is_ok());
        assert_eq!(journal.len(), 3); // 2 reg add + 1 powershell NRPT

        let mut journal_retrait = Vec::new();
        let resultat_retrait = desactiver(|prog, args| {
            journal_retrait.push(format!("{prog} {}", args.join(" ")));
            Ok(())
        });
        assert!(resultat_retrait.is_ok());
        assert_eq!(journal_retrait.len(), 3); // 1 powershell NRPT remove + 2 reg delete
    }
}
