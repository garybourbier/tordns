use tordns_win::config::Config;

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
fn refuse_socks_hors_boucle_locale() {
    assert!(Config::analyser("onion=a.onion\nsocks=192.168.1.1:9050\n").is_err());
    assert!(Config::analyser("onion=a.onion\nsocks=10.0.0.1:9050\n").is_err());
    assert!(Config::analyser("onion=a.onion\nsocks=attaquant.example:1080\n").is_err());
    assert!(Config::analyser("onion=a.onion\nsocks=0.0.0.0:9050\n").is_err());
    assert!(Config::analyser("onion=a.onion\nsocks=[2001:db8::1]:9050\n").is_err());
}

#[test]
fn accepte_socks_boucle_locale() {
    assert!(Config::analyser("onion=a.onion\nsocks=127.0.0.1:9050\n").is_ok());
    assert!(Config::analyser("onion=a.onion\nsocks=127.0.0.2:9150\n").is_ok());
    assert!(Config::analyser("onion=a.onion\nsocks=localhost:9050\n").is_ok());
    assert!(Config::analyser("onion=a.onion\nsocks=[::1]:9050\n").is_ok());
}
