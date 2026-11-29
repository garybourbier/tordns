#[test]
fn test_cle_de_test_detectee() {
    assert_eq!(
        tordns_manifeste::CLE_PUBLIQUE_TEST,
        "3b6ed1b0c0d0f7a05b1a5c3f1bb1a0b1b1b0c0d0e0f00112233445566778899a"
    );
    assert!(tordns_manifeste::est_cle_de_test());
}
