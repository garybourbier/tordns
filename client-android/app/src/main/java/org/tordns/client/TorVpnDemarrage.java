package org.tordns.client;

/**
 * Logique pure (sans dépendance au framework Android) pour l'évaluation
 * des intentions de démarrage, d'arrêt ou de redémarrage de {@link TorVpnService}.
 */
public final class TorVpnDemarrage {
    public static final String ACTION_START = "org.tordns.client.START";
    public static final String ACTION_STOP = "org.tordns.client.STOP";
    public static final String ACTION_VPN_SERVICE = "android.net.VpnService";

    public enum Decision {
        IGNORER_NON_STICKY,
        IGNORER_STICKY,
        ARRETER,
        DEMARRER
    }

    public static final class Resultat {
        public final Decision decision;
        public final String onion;
        public final boolean antifuite;

        public Resultat(Decision decision, String onion, boolean antifuite) {
            this.decision = decision;
            this.onion = onion;
            this.antifuite = antifuite;
        }
    }

    private TorVpnDemarrage() {}

    /**
     * Résout l'adresse .onion selon la préférence manuelle et le mode choisi
     * (cœur, communauté, secours).
     */
    public static String choisirAdresse(String manuelle, String mode, String coeur, String communaute) {
        boolean c = coeur != null && coeur.endsWith(".onion");
        boolean m = communaute != null && communaute.endsWith(".onion");
        if ("communaute".equals(mode)) {
            return m ? communaute : (c ? coeur : manuelle);
        }
        if ("secours".equals(mode)) {
            return c ? coeur : (manuelle != null && !manuelle.isEmpty() ? manuelle
                    : (m ? communaute : manuelle));
        }
        // « cœur seulement » ne bascule jamais silencieusement sur un bénévole.
        return c ? coeur : manuelle;
    }

    /**
     * Évalue l'action demandée et l'état courant.
     *
     * @param action Intent.getAction(), ou null si redémarrage START_STICKY après mort du processus.
     * @param intentOnion EXTRA_ONION porté par l'intention, ou null si absent.
     * @param aIntentAntifuite true si EXTRA_ANTIFUITE est présent dans l'intention.
     * @param intentAntifuite valeur de EXTRA_ANTIFUITE si présent.
     * @param dejaActif true si le tunnel est actuellement actif.
     * @param prefActif true si l'utilisateur avait activé la protection (enregistré dans les préférences).
     * @param prefOnion adresse saisie enregistrée.
     * @param prefMode mode d'adresse enregistré (coeur, communaute, secours).
     * @param prefCoeur adresse cœur enregistrée.
     * @param prefCommunaute adresse communauté enregistrée.
     * @param prefAntifuite réglage anti-fuite enregistré.
     */
    public static Resultat evaluer(
            String action,
            String intentOnion,
            boolean aIntentAntifuite,
            boolean intentAntifuite,
            boolean dejaActif,
            boolean prefActif,
            String prefOnion,
            String prefMode,
            String prefCoeur,
            String prefCommunaute,
            boolean prefAntifuite) {

        if (ACTION_STOP.equals(action)) {
            return new Resultat(Decision.ARRETER, null, false);
        }

        if (dejaActif) {
            return new Resultat(Decision.IGNORER_STICKY, null, false);
        }

        boolean demarrageManuel = ACTION_START.equals(action);
        boolean demarrageSysteme = (action == null) || ACTION_VPN_SERVICE.equals(action);

        if (!demarrageManuel && !demarrageSysteme) {
            return new Resultat(Decision.IGNORER_NON_STICKY, null, false);
        }

        // Redémarrage automatique du processus par Android (action == null) :
        // seulement si l'utilisateur l'avait activé avant la mort du processus.
        if (action == null && !prefActif) {
            return new Resultat(Decision.IGNORER_NON_STICKY, null, false);
        }

        String onion = (demarrageManuel && intentOnion != null && !intentOnion.isEmpty())
                ? intentOnion
                : choisirAdresse(prefOnion, prefMode, prefCoeur, prefCommunaute);

        if (onion == null || !onion.endsWith(".onion") || onion.length() < 16) {
            return new Resultat(Decision.IGNORER_NON_STICKY, null, false);
        }

        boolean antifuite = (demarrageManuel && aIntentAntifuite)
                ? intentAntifuite
                : prefAntifuite;

        return new Resultat(Decision.DEMARRER, onion, antifuite);
    }
}
