package org.tordns.client;

import java.io.File;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Cœur partagé entre l'interface et le service VPN : un seul bootstrap Tor,
 * un cache mémoire, et des appels DoH sérialisés par un pool borné.
 */
final class Resolveur {
    interface Ecouteur {
        void surEtat(String message);
    }

    interface Amorceur {
        String demarrer(String etatDir, String cacheDir);
        void arreter();
    }

    static final Resolveur INSTANCE = new Resolveur();

    private final ExecutorService pool = Executors.newFixedThreadPool(16);
    private final DnsCache cache = new DnsCache(512, 3600_000L);
    private final AtomicBoolean demarrage = new AtomicBoolean(false);
    private final AtomicLong total = new AtomicLong();
    private final AtomicLong hits = new AtomicLong();
    private final AtomicLong erreurs = new AtomicLong();
    private volatile boolean pret = false;
    private volatile boolean actif = false;
    private volatile String etat = "Tor arrêté";
    private volatile String onion = "";
    private volatile boolean dnssec = true;
    private Thread filBootstrap;
    private volatile long delaiInitialMs = 1000L;
    private volatile long delaiMaxMs = 60_000L;

    private Amorceur amorceur = new Amorceur() {
        @Override
        public String demarrer(String etatDir, String cacheDir) {
            return Arti.demarrer(etatDir, cacheDir);
        }

        @Override
        public void arreter() {
            Arti.arreter();
        }
    };

    private Resolveur() {}

    void setAmorceur(Amorceur a) {
        this.amorceur = (a != null) ? a : new Amorceur() {
            @Override
            public String demarrer(String etatDir, String cacheDir) {
                return Arti.demarrer(etatDir, cacheDir);
            }

            @Override
            public void arreter() {
                Arti.arreter();
            }
        };
    }

    void setDelaisTentatives(long initialMs, long maxMs) {
        this.delaiInitialMs = initialMs;
        this.delaiMaxMs = maxMs;
    }

    String onion() {
        return onion;
    }

    void configurer(String adresse) {
        onion = adresse == null ? "" : adresse.trim().toLowerCase(java.util.Locale.ROOT);
    }

    void setDnssec(boolean actif) {
        dnssec = actif;
    }

    boolean pret() {
        return pret;
    }

    String etat() {
        return etat;
    }

    long total() {
        return total.get();
    }

    long hits() {
        return hits.get();
    }

    long erreurs() {
        return erreurs.get();
    }

    int tailleCache() {
        return cache.taille();
    }

    private static void log(String message) {
        try {
            Class<?> logClass = Class.forName("android.util.Log");
            logClass.getMethod("i", String.class, String.class).invoke(null, "TorDNS", message);
        } catch (Throwable ignored) {
            // Environnement sans runtime Android (tests JVM hôte).
        }
    }

    static boolean estServiceActif() {
        try {
            Class<?> vpnClass = Class.forName("org.tordns.client.TorVpnService");
            java.lang.reflect.Method m = vpnClass.getDeclaredMethod("actif");
            return Boolean.TRUE.equals(m.invoke(null));
        } catch (Throwable ignored) {
            return false;
        }
    }

    /** Démarre Tor ; retente avec attente croissante tant que le service est actif. */
    synchronized void demarrer(Object contexte, Ecouteur ecouteur) {
        boolean dansService = false;
        File filesDir = null;
        File cacheDir = null;
        if (contexte != null) {
            try {
                dansService = "org.tordns.client.TorVpnService".equals(contexte.getClass().getName());
                filesDir = (File) contexte.getClass().getMethod("getFilesDir").invoke(contexte);
                cacheDir = (File) contexte.getClass().getMethod("getCacheDir").invoke(contexte);
            } catch (Exception ignore) {
            }
        }
        if (filesDir == null) {
            filesDir = new File(System.getProperty("java.io.tmpdir", "/tmp"));
        }
        if (cacheDir == null) {
            cacheDir = new File(System.getProperty("java.io.tmpdir", "/tmp"));
        }
        demarrer(new File(filesDir, "arti-etat"), new File(cacheDir, "arti-cache"), ecouteur, dansService);
    }

    synchronized void demarrer(File etatDir, File cacheDir, Ecouteur ecouteur) {
        demarrer(etatDir, cacheDir, ecouteur, false);
    }

    synchronized void demarrer(File etatDir, File cacheDir, Ecouteur ecouteur, boolean dansService) {
        if (pret) {
            if (ecouteur != null) {
                ecouteur.surEtat(etat);
            }
            return;
        }
        if (!demarrage.compareAndSet(false, true)) {
            if (ecouteur != null) {
                ecouteur.surEtat(etat);
            }
            return;
        }
        if (onion.isEmpty()) {
            demarrage.set(false);
            actif = false;
            etat = "Adresse .onion manquante";
            if (ecouteur != null) {
                ecouteur.surEtat(etat);
            }
            return;
        }
        actif = true;
        etat = "Bootstrap Tor…";
        if (ecouteur != null) {
            ecouteur.surEtat(etat);
        }
        filBootstrap = new Thread(() -> {
            long attenteMs = delaiInitialMs;
            try {
                while (actif && !pret && !Thread.currentThread().isInterrupted()) {
                    log("bootstrap : appel Arti");
                    etatDir.mkdirs();
                    cacheDir.mkdirs();
                    String erreur = amorceur.demarrer(etatDir.getAbsolutePath(), cacheDir.getAbsolutePath());
                    log("bootstrap : retour " + (erreur == null ? "OK" : erreur));
                    if (erreur == null) {
                        pret = true;
                        etat = "Tor prêt";
                        if (ecouteur != null) {
                            ecouteur.surEtat(etat);
                        }
                        break;
                    }
                    etat = erreur;
                    if (ecouteur != null) {
                        ecouteur.surEtat(etat);
                    }
                    if (!actif || Thread.currentThread().isInterrupted()) {
                        break;
                    }
                    if (dansService && !estServiceActif()) {
                        break;
                    }
                    try {
                        Thread.sleep(attenteMs);
                    } catch (InterruptedException e) {
                        break;
                    }
                    attenteMs = Math.min(attenteMs * 2, delaiMaxMs);
                }
            } finally {
                demarrage.set(false);
            }
        }, "arti-bootstrap");
        filBootstrap.setDaemon(true);
        filBootstrap.start();
    }

    synchronized void arreter() {
        actif = false;
        pret = false;
        etat = "Tor arrêté";
        if (filBootstrap != null) {
            filBootstrap.interrupt();
            try {
                filBootstrap.join(1000);
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            }
            filBootstrap = null;
        }
        demarrage.set(false);
        amorceur.arreter();
    }

    /** Bloquant : renvoie la réponse DNS, ou SERVFAIL si le relais échoue. */
    byte[] resoudre(byte[] requete) {
        total.incrementAndGet();
        try {
            String cle = DnsMessage.cle(requete);
            int id = DnsMessage.id(requete);
            byte[] enCache = cache.obtenir(cle, id);
            if (enCache != null) {
                hits.incrementAndGet();
                return enCache;
            }
            if (!pret) {
                erreurs.incrementAndGet();
                return DnsMessage.servfail(requete);
            }
            byte[] reponse;
            if (dnssec) {
                try {
                    reponse = Dnssec.valider(onion, requete);
                } catch (java.io.IOException e) {
                    // Signature fausse ou chaîne rompue : on ne renvoie surtout
                    // pas la réponse du nœud, même si elle semble bien formée.
                    erreurs.incrementAndGet();
                    return DnsMessage.servfail(requete);
                }
            } else {
                reponse = Arti.doh(onion, requete, 20000);
            }
            if (reponse == null || reponse.length < 12 || (reponse[2] & 0x80) == 0) {
                erreurs.incrementAndGet();
                return DnsMessage.servfail(requete);
            }
            cache.poser(cle, reponse);
            return DnsMessage.avecId(reponse, id);
        } catch (RuntimeException e) {
            erreurs.incrementAndGet();
            return DnsMessage.servfail(requete);
        }
    }

    ExecutorService pool() {
        return pool;
    }

    void viderCache() {
        cache.vider();
    }
}
