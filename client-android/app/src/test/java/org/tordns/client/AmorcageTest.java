package org.tordns.client;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import java.io.File;
import java.io.IOException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

/**
 * Test unitaire JUnit (Android / JVM) validant la résilience de l'amorçage Tor :
 * 1. Nouvelles tentatives d'amorçage avec attente croissante lors d'échecs initiaux (mode avion, timeout).
 * 2. Réponse SERVFAIL maintenue tant que Tor n'a pas abouti son amorçage.
 * 3. Arrêt propre de Tor et interruption des tentatives lors de l'appel à Resolveur.arreter().
 */
public class AmorcageTest {

    private File tmpDir;
    private Resolveur resolveur;

    @Before
    public void setUp() {
        tmpDir = new File(System.getProperty("java.io.tmpdir", "/tmp"), "tordns-junit-" + System.currentTimeMillis());
        tmpDir.mkdirs();
        resolveur = Resolveur.INSTANCE;
        resolveur.configurer("testamorcage.onion");
        resolveur.setDelaisTentatives(20L, 50L);
    }

    @After
    public void tearDown() {
        resolveur.arreter();
        resolveur.setAmorceur(null);
        resolveur.setDelaisTentatives(1000L, 60_000L);
        if (tmpDir != null && tmpDir.exists()) {
            tmpDir.delete();
        }
    }

    @Test
    public void testAmorcageRetenteApresEchecsInitiaux() throws Exception {
        AtomicInteger tentatives = new AtomicInteger(0);
        resolveur.setAmorceur(new Resolveur.Amorceur() {
            @Override
            public String demarrer(String etatDir, String cacheDir) {
                int c = tentatives.incrementAndGet();
                if (c < 3) {
                    return "erreur réseau (mode avion)";
                }
                return null; // Succès à la 3e tentative
            }

            @Override
            public void arreter() {}
        });

        assertFalse("Tor ne doit pas être prêt initialement", resolveur.pret());

        // Lancement de l'amorçage
        resolveur.demarrer(tmpDir, tmpDir, null);

        // Tant que non prêt, resoudre() doit renvoyer SERVFAIL
        byte[] req = requeteDns("example.com");
        byte[] rep = resolveur.resoudre(req);
        assertEquals("SERVFAIL attendu tant que Tor n'est pas prêt", 2, DnsMessage.rcode(rep));

        // Attente de l'aboutissement des retries
        long limite = System.currentTimeMillis() + 3000L;
        while (!resolveur.pret() && System.currentTimeMillis() < limite) {
            Thread.sleep(15L);
        }

        assertTrue("Tor doit être devenu prêt après les nouvelles tentatives", resolveur.pret());
        assertEquals("Tor prêt", resolveur.etat());
        assertTrue("Au moins 3 tentatives d'amorçage doivent avoir été exécutées", tentatives.get() >= 3);
    }

    @Test
    public void testArreterInterromptTentativesEtReinitialiseTor() throws Exception {
        AtomicBoolean arretAppele = new AtomicBoolean(false);
        resolveur.setAmorceur(new Resolveur.Amorceur() {
            @Override
            public String demarrer(String etatDir, String cacheDir) {
                return "échec permanent";
            }

            @Override
            public void arreter() {
                arretAppele.set(true);
            }
        });

        resolveur.demarrer(tmpDir, tmpDir, null);
        Thread.sleep(40L);
        assertFalse("Tor ne doit pas être prêt en cas d'erreur", resolveur.pret());

        // Arrêt explicite
        resolveur.arreter();

        assertTrue("Amorceur.arreter() doit avoir été invoqué", arretAppele.get());
        assertFalse("Tor ne doit plus être prêt", resolveur.pret());
        assertEquals("Tor arrêté", resolveur.etat());

        // Toute requête ultérieure reçoit SERVFAIL
        byte[] rep = resolveur.resoudre(requeteDns("example.com"));
        assertEquals("SERVFAIL après arrêt", 2, DnsMessage.rcode(rep));
    }

    private static byte[] requeteDns(String nom) {
        java.io.ByteArrayOutputStream o = new java.io.ByteArrayOutputStream();
        o.write(0xab);
        o.write(0xcd);
        o.write(0x01);
        o.write(0x00);
        o.write(0);
        o.write(1);
        for (int i = 0; i < 6; i++) {
            o.write(0);
        }
        for (String partie : nom.split("\\.")) {
            o.write(partie.length());
            o.writeBytes(partie.getBytes(java.nio.charset.StandardCharsets.ISO_8859_1));
        }
        o.write(0);
        o.write(0);
        o.write(1);
        o.write(0);
        o.write(1);
        return o.toByteArray();
    }
}
