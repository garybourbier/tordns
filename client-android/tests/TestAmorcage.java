package org.tordns.client;

import java.io.File;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Tests JVM de la résilience d'amorçage Tor (nouvelles tentatives avec attente croissante,
 * arrêt propre de Tor et gestion SERVFAIL pendant les pannes temporaires de réseau).
 */
public final class TestAmorcage {
    private static int verifications;

    private static void ok(boolean condition, String message) {
        verifications++;
        if (!condition) {
            throw new AssertionError("ÉCHEC : " + message);
        }
    }

    private static byte[] requeteSimple(String domaine) {
        java.io.ByteArrayOutputStream o = new java.io.ByteArrayOutputStream();
        o.write(0x12);
        o.write(0x34);
        o.write(0x01); // RD = 1
        o.write(0x00);
        o.write(0);
        o.write(1); // QDCOUNT = 1
        for (int i = 0; i < 6; i++) {
            o.write(0);
        }
        for (String partie : domaine.split("\\.")) {
            o.write(partie.length());
            o.writeBytes(partie.getBytes(java.nio.charset.StandardCharsets.ISO_8859_1));
        }
        o.write(0);
        o.write(0);
        o.write(1); // Type A
        o.write(0);
        o.write(1); // Class IN
        return o.toByteArray();
    }

    public static void main(String[] args) throws Exception {
        System.out.println("== Tests de l'amorçage Tor Android ==");
        File tmpDir = new File(System.getProperty("java.io.tmpdir", "/tmp"), "tordns-test-" + System.currentTimeMillis());
        tmpDir.mkdirs();

        Resolveur r = Resolveur.INSTANCE;
        r.configurer("testamorcage.onion");
        r.setDelaisTentatives(25L, 100L);

        // 1. Amorçage qui échoue deux fois (ex: mode avion) puis réussit à la 3e tentative
        AtomicInteger tentatives = new AtomicInteger(0);
        r.setAmorceur(new Resolveur.Amorceur() {
            @Override
            public String demarrer(String etatDir, String cacheDir) {
                int count = tentatives.incrementAndGet();
                if (count < 3) {
                    return "erreur réseau temporaire (mode avion)";
                }
                return null; // Succès
            }

            @Override
            public void arreter() {}
        });

        ok(!r.pret(), "Tor non prêt initialement");
        ok("Tor arrêté".equals(r.etat()), "État initial Tor arrêté");

        // Démarrage : l'amorçage doit persister et réussir à la 3e tentative
        r.demarrer(tmpDir, tmpDir, null);

        // Avant que la 3e tentative n'aboutisse, une requête DNS doit renvoyer SERVFAIL
        byte[] req = requeteSimple("example.com");
        byte[] rep = r.resoudre(req);
        ok(DnsMessage.rcode(rep) == 2, "SERVFAIL tant que l'amorçage n'a pas abouti");

        // Attente de l'aboutissement des retries
        long limite = System.currentTimeMillis() + 3000L;
        while (!r.pret() && System.currentTimeMillis() < limite) {
            Thread.sleep(20L);
        }

        ok(r.pret(), "Tor devient prêt après les retentatives réussies");
        ok("Tor prêt".equals(r.etat()), "État final Tor prêt");
        ok(tentatives.get() >= 3, "Au moins 3 tentatives effectuées (" + tentatives.get() + ")");

        // 2. Arrêt de Tor (Resolveur.arreter())
        AtomicBoolean arretAppele = new AtomicBoolean(false);
        r.setAmorceur(new Resolveur.Amorceur() {
            @Override
            public String demarrer(String etatDir, String cacheDir) {
                return "erreur permanente";
            }

            @Override
            public void arreter() {
                arretAppele.set(true);
            }
        });

        // Relance avec échec permanent
        r.arreter();
        ok(!r.pret(), "Tor n'est plus prêt après arrêt");
        ok("Tor arrêté".equals(r.etat()), "État est 'Tor arrêté'");

        r.demarrer(tmpDir, tmpDir, null);
        Thread.sleep(50L);
        ok(!r.pret(), "Tor non prêt pendant les échecs");

        // Arrêt pendant les retries
        r.arreter();
        ok(arretAppele.get(), "Amorceur.arreter() a bien été appelé");
        ok(!r.pret(), "Tor arrêté après Resolveur.arreter()");
        ok("Tor arrêté".equals(r.etat()), "État rétabli à 'Tor arrêté'");

        // Après arrêt, les requêtes reçoivent SERVFAIL
        byte[] repArret = r.resoudre(req);
        ok(DnsMessage.rcode(repArret) == 2, "SERVFAIL après arrêt");

        // Nettoyage
        r.setAmorceur(null);
        r.setDelaisTentatives(1000L, 60_000L);
        tmpDir.delete();

        System.out.println("OK : " + verifications + " vérifications d'amorçage passées");
    }
}
