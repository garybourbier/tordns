//! Configuration simple `clé = valeur`, sans dépendance TOML.

use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub onion: String,
    pub socks: String,
    pub tun: String,
    pub cache: usize,
    pub anti_fuite: bool,
    pub ttl_max_s: u64,
    pub delai_s: u64,
    /// `coeur` (défaut), `secours` (cœur puis communauté) ou `communaute`.
    pub mode_adresse: String,
    /// Validation DNSSEC locale (activée par défaut).
    pub dnssec: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            onion: String::new(),
            socks: "127.0.0.1:9050".into(),
            tun: "TorDNS".into(),
            cache: 4096,
            anti_fuite: true,
            ttl_max_s: 3600,
            delai_s: 15,
            mode_adresse: "coeur".into(),
            dnssec: true,
        }
    }
}

impl Config {
    /// Fichier par défaut : `%ProgramData%\TorDNS\client.conf`.
    pub fn chemin_defaut() -> std::path::PathBuf {
        let base = std::env::var_os("PROGRAMDATA")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from(r"C:\ProgramData"));
        base.join("TorDNS").join("client.conf")
    }

    pub fn charger(chemin: &std::path::Path) -> Result<Self, String> {
        let texte = std::fs::read_to_string(chemin)
            .map_err(|e| format!("lecture de {} : {e}", chemin.display()))?;
        Self::analyser(&texte)
    }

    pub fn analyser(texte: &str) -> Result<Self, String> {
        let mut c = Config::default();
        let mut vues: HashMap<String, usize> = HashMap::new();
        for (numero, brute) in texte.lines().enumerate() {
            let ligne = brute.split(['#', ';']).next().unwrap_or("").trim();
            if ligne.is_empty() {
                continue;
            }
            let (cle, valeur) = ligne
                .split_once('=')
                .ok_or_else(|| format!("ligne {} : « clé = valeur » attendu", numero + 1))?;
            let cle = cle.trim().to_ascii_lowercase();
            let valeur = valeur.trim();
            *vues.entry(cle.clone()).or_insert(0) += 1;
            match cle.as_str() {
                "onion" => c.onion = valeur.to_ascii_lowercase(),
                "socks" => c.socks = valeur.to_string(),
                "tun" => c.tun = valeur.to_string(),
                "cache" => c.cache = valeur.parse().map_err(|_| "cache invalide")?,
                "anti_fuite" => c.anti_fuite = booléen(valeur)?,
                "ttl_max" => c.ttl_max_s = valeur.parse().map_err(|_| "ttl_max invalide")?,
                "delai" => c.delai_s = valeur.parse().map_err(|_| "delai invalide")?,
                "dnssec" => c.dnssec = booléen(valeur)?,
                "mode_adresse" => {
                    let v = valeur.to_ascii_lowercase();
                    if !matches!(v.as_str(), "coeur" | "secours" | "communaute") {
                        return Err(format!("mode_adresse invalide : {valeur}"));
                    }
                    c.mode_adresse = v;
                }
                autre => return Err(format!("clé inconnue : {autre}")),
            }
        }
        if c.onion.is_empty() {
            return Err("clé onion manquante".into());
        }
        if !c.onion.ends_with(".onion") {
            return Err("onion doit se terminer par .onion".into());
        }
        verifier_socks(&c.socks)?;
        if c.cache == 0 {
            return Err("cache doit être supérieur à zéro".into());
        }
        if let Some((cle, _)) = vues.iter().find(|(_, n)| **n > 1) {
            return Err(format!("clé dupliquée : {cle}"));
        }
        Ok(c)
    }
}

fn verifier_socks(socks: &str) -> Result<(), String> {
    if socks.is_empty() {
        return Err("socks ne doit pas être vide".into());
    }
    let (hote, port_str) = if socks.starts_with('[') {
        let fin_hote = socks
            .find(']')
            .ok_or_else(|| "socks : format IPv6 [::1]:port attendu".to_string())?;
        if !socks[fin_hote..].starts_with("]:") {
            return Err("socks : port manquant après ']'".to_string());
        }
        (&socks[1..fin_hote], &socks[fin_hote + 2..])
    } else {
        socks
            .rsplit_once(':')
            .ok_or_else(|| "socks doit être hôte:port".to_string())?
    };

    let port: u16 = port_str
        .parse()
        .map_err(|_| "port socks invalide".to_string())?;
    if port == 0 {
        return Err("port socks ne doit pas être 0".to_string());
    }

    if hote.eq_ignore_ascii_case("localhost") {
        return Ok(());
    }

    if let Ok(ip) = hote.parse::<std::net::IpAddr>() {
        if ip.is_loopback() {
            return Ok(());
        }
    }

    Err(format!(
        "socks doit être sur la boucle locale (127.0.0.1, localhost, [::1]) : {socks}"
    ))
}

fn booléen(valeur: &str) -> Result<bool, String> {
    match valeur.to_ascii_lowercase().as_str() {
        "oui" | "true" | "1" => Ok(true),
        "non" | "false" | "0" => Ok(false),
        _ => Err(format!("booléen invalide : {valeur}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configuration_complete() {
        let c = Config::analyser(
            "# commentaire\nonion = AAAA.onion\nsocks=127.0.0.1:9150\ncache = 128\nanti_fuite = oui\nmode_adresse = communaute\n",
        )
        .unwrap();
        assert_eq!(c.onion, "aaaa.onion");
        assert_eq!(c.socks, "127.0.0.1:9150");
        assert_eq!(c.cache, 128);
        assert!(c.anti_fuite);
        assert_eq!(c.tun, "TorDNS");
        assert_eq!(c.mode_adresse, "communaute");
        assert!(c.dnssec);
    }

    #[test]
    fn refuse_erreurs() {
        assert!(Config::analyser("socks=127.0.0.1:9050\n").is_err());
        assert!(Config::analyser("onion=a.onion\ninconnue=1\n").is_err());
        assert!(Config::analyser("onion=a.onion\nonion=b.onion\n").is_err());
        assert!(Config::analyser("onion=a.onion\ncache=0\n").is_err());
        assert!(Config::analyser("onion=a.onion\nanti_fuite=peut-être\n").is_err());
        assert!(Config::analyser("onion=a.onion\nmode_adresse=inconnu\n").is_err());
    }

    #[test]
    fn commentaires_et_valeurs() {
        let c = Config::analyser("onion = x.onion ; fin\nanti_fuite = non\n").unwrap();
        assert!(!c.anti_fuite);
    }

    #[test]
    fn anti_fuite_active_par_defaut() {
        let defaut = Config::default();
        assert!(defaut.anti_fuite, "anti_fuite doit être actif par défaut");

        let analyse = Config::analyser("onion = x.onion\n").unwrap();
        assert!(
            analyse.anti_fuite,
            "anti_fuite doit être actif par défaut à l'analyse"
        );
    }
}
