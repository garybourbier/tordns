# Journal du chantier 2

Une entrée par mission : fait, reste, demandé à qui.

## Mission 7 — Durcissement (22/11/2026)

- **Fait** : limite de débit par circuit Tor via PROXY v2 (Tor → Caddy →
  passerelle, table bornée en mémoire, purge, plafond global conservé) ;
  `SocksPort 0` et client Tor de test séparé (profil `test`, aucun port
  publié) ; PoW, `HiddenServiceMaxStreams 64` avec fermeture du circuit,
  `VanguardsLiteEnabled 1` ; preuve de bout en bout (`example.com` AD,
  `dnssec-failed.org` SERVFAIL, 429 sur un circuit puis 200 sur un autre,
  journaux sans nom de domaine) ; README serveur et racine remis d'accord
  avec le code.
- **Reste** : l'effet réel de la PoW derrière Onionbalance n'est pas mesuré
  (prévu mission 9) ; l'installation et le service Windows restent non
  prouvés hors Windows (missions 5-6) ; aucun test sur un VPS distant.
- **Demandé à qui** : rien de bloqué, aucune demande. La question PoW/Onionbalance
  revient à la mission 9 (Gary/Claude pour la relecture).

## Mission 13 — Clients : cache, fuites, paquets hostiles (22/11/2026)

- **Fait** : les trois caches (Linux, Windows, Android) expirent au plus petit
  TTL de la section réponse, et NXDOMAIN/NODATA suivent le TTL négatif du SOA
  (minimum du TTL et de MINIMUM, RFC 2308), avec plafond 1 h, TTL nul non caché
  et TTL servi décroissant. Diagnostic de fuites : Linux `--diagnostic`
  (resolv.conf IPv4/`::1`/stub systemd, politiques DoH) avec code 1 s'il reste
  une fuite ; Windows `--diagnostic` (netsh IPv4/IPv6, DoH système et
  navigateur, SMHNR) ; Android lit le DNS privé (DoT) et guide vers
  « Désactivé ». Chaque client absorbe 10 000 paquets aléatoires sans panique.
  `scripts/verifier-m13.sh` passe en entier (27 tests Windows, 33 vérifications
  Android, tests Go, compilation Android, diagnostic sur fixture qui fuit puis
  corrigée).
- **Reste** : le diagnostic Windows réel (netsh/registre) et le bandeau DoT sur
  un appareil Android n'ont pas été exécutés ici (aucun hôte Windows/Android) ;
  le DoH des profils de navigateur n'est pas lisible de façon fiable, seules
  les politiques d'entreprise et le réglage Android sont inspectés.
- **Demandé à qui** : rien de bloqué. Pour une preuve sur matériel réel,
  demander à Gary un passage Windows 11 et un appareil Android (DNS privé
  activé puis désactivé) ; sinon la relecture Claude suffit.

## Mission 8 — Nœud installable (22/11/2026)

- **Fait** : `noeud/installer.sh` (POSIX sh, idempotent) vérifie Debian 12/13
  et la RAM, installe Docker depuis les paquets Debian, crée l'utilisateur
  système `tordns`, `/opt/tordns` et `/var/lib/tordns` (0700), génère le
  `torrc`, laisse Tor créer l'identité du service caché, pose
  `tordns.service` et affiche l'adresse d'instance (`tordns-adresse`).
  `--maitresse` écrit `ob_config` et active
  `HiddenServiceOnionbalanceInstance 1` (préparation mission 9), sans jamais
  toucher aux clés, y compris quand on le retire. `desinstaller.sh` retire
  service, conteneurs et code mais **conserve les clés** ; leur suppression
  exige `--supprimer-cles` et la confirmation tapée « SUPPRIMER ». Page
  publique `/.well-known/tordns/etat` (version, Unbound, Tor,
  charge faible/moyenne/forte) sans aucun compteur. Stack bornée à 640 Mio de
  mémoire et CPU plafonné, journaux Docker coupés. Preuve
  `scripts/verifier-m08.sh` : installation réelle dans une racine jetable,
  identité Tor réelle, DoH POST par le `.onion` (HTTP 200, ID conservé,
  RCODE 0), page d'état lue par Tor, relance avec clé et adresse identiques,
  préparation Onionbalance, désinstallation gardant les clés puis suppression
  après confirmation.
- **Reste** : l'installation des paquets Docker par `apt`, l'activation réelle
  de systemd et une exécution dans un conteneur/VM Debian vierge n'ont pas pu
  être faites ici (ni root ni Debian jetable) ; le bac à sable utilise le
  Docker de la machine de développement. Onionbalance et les mises à jour sont
  hors mission 8.
- **Demandé à qui** : à Gary, un passage `sudo ./noeud/installer.sh` sur un
  VPS Debian 12/13 vierge pour valider apt et systemd ; sinon la relecture
  Claude des scripts suffit.

## Mission 9 — Redondance Onionbalance (22/11/2026)

- **Fait** : contrôleur séparé (`controleur/`) avec Tor et onionbalance 0.2.4,
  authentification au contrôle Tor par socket Unix, génération de
  `maitresse.key`/`maitresse.onion` (0600/0700) et d'une config depuis un pool
  texte. `noeud/installer.sh` accepte `--prefixe` et `--sous-reseau`, et
  `noeud/docker-compose.yml` est paramétrable : trois nœuds complets
  (`tordns-m09-1..3`) tournent sur la même machine, chacun avec son réseau et
  son instance. Caddy autorise le CIDR complet par variable. Documentation
  `docs/redondance.md` (schéma, ajout/retrait d'un nœud, pertes, sauvegarde
  `age`, rotation de clé, plafond de 10 instances, PoW). Preuve
  `scripts/verifier-m09.sh` : publication réelle de l'adresse maîtresse en
  63–78 s, DoH par le `.onion` maître (10/10, ID conservé, RCODE 0), trois
  instances à 3 points d'introduction chacune, descripteur maître à 6 points,
  durée déclarée 180 min, PoW présente sur les instances et absente du maître,
  arrêt d'un nœud (10/10 immédiatement, 10/10 après 300 s, 2 des 6 points
  encore au descripteur), arrêt du contrôleur (10/10 encore servies).
- **Reste** : les trois nœuds partagent un seul hôte, pas trois VPS distincts ;
  la survie du descripteur au-delà des quelques minutes mesurées après la
  perte du contrôleur n'a pas été attendue en entier (seule la durée déclarée
  de 180 min est connue) ; la tenue au-delà de trois instances n'est pas
  testée ; la restauration réelle d'une sauvegarde chiffrée n'a pas été
  exécutée.
- **Demandé à qui** : à Gary, trois VPS distincts (ou au moins deux) pour
  mesurer la perte d'un site réel, et un test de restauration `age` sur une
  machine hors ligne ; sinon la relecture Claude de `docs/redondance.md`
  suffit.

## Mission 11 — Mises à jour signées (22/11/2026)

- **Fait** : bibliothèque `outils/manifeste` (signature Ed25519 sur les octets
  exacts, expiration, taille/SHA-256, images obligatoirement
  `nom@sha256:…`, refus de rejeu, rotation par `cle_suivante`) et outil
  `outils/publier` (`cle`, `manifeste`, `verifier`, hors ligne, stdlib seule).
  `noeud/maj` applique un manifeste récupéré par Tor : tirage Docker par
  empreinte via un override compose, sonde de santé, retour automatique aux
  images précédentes si elle échoue. `client-linux/cmd/maj` fait de même pour
  le binaire, remplacement atomique puis retour arrière si le service ne
  redémarre pas. Units `tordns-maj.service`/`.timer` (6 h, décalage aléatoire
  de 30 min) et équivalent client, miroir `/maj/` servi par Caddy depuis
  `/var/lib/tordns/maj`, client Tor dédié dont le SOCKS n'écoute que sur la
  boucle locale, installeur et désinstalleur mis à jour, documentation de
  publication et de rotation. Preuve `scripts/verifier-m11.sh` : tests Go des
  quatre modules, v2 appliquée au nœud et au client, rejeu v1 refusé, manifeste
  altéré refusé, image par étiquette refusée, image cassée → v1 rétablie, service
  client en échec → binaire précédent rétabli.
- **Reste** : le transport Tor réel, un vrai registre Docker (tirage par
  empreinte non exécuté contre un registre), un redémarrage systemd réel, la
  construction de `tordns-maj` par l'installeur sur un Debian vierge, et une
  rotation de clé sur un parc réel n'ont pas été prouvés ; les tests utilisent
  HTTP local, un docker et un systemctl factices.
- **Demandé à qui** : à Gary, un registre d'images (GHCR) avec des empreintes
  réelles et un VPS Debian pour l'installation complète ; sinon la relecture
  Claude du format et des refus suffit.

## Mission 10 — Registre et admission des bénévoles (23/11/2026)

- **Fait** : registre Go dans `controleur/registre` (inscription en deux temps,
  défi aléatoire vérifié sur `/.well-known/tordns/defi`, limites par circuit Tor
  via PROXY v2 et par jour, état persistant, page publique sans contact), sondes
  à domaines tirés au hasard comparant adresses A, RCODE et bit AD à Unbound,
  admission après quarantaine (72 h par défaut) et éviction immédiate sur
  mensonge DNSSEC/fausse IP ou indisponibilité prolongée. Pool communauté écrit
  par le registre, second Onionbalance avec clé distincte, rechargement par
  timer de deux minutes. Côté nœud : route de défi dans Caddy/etat, outil
  `tordns-inscrire`, option `installer.sh --rejoindre`. Preuve
  `scripts/verifier-m10.sh` : tests Go (honnête admis, menteur évincé, fausse
  IP évincée, défi absent refusé, limites, PROXY), inscription réelle
  registre+nœud factice avec admission et pool, page publique, configuration du
  second Onionbalance, compose valide.
- **Reste** : le transport Tor réel, l'émission effective du PROXY v2 par Tor,
  la publication du service caché du registre et du second descripteur, des
  nœuds bénévoles réels, la résolution DNSSEC réelle (AD/SERVFAIL simulés) et
  l'exécution de `installer.sh --rejoindre` sur un Debian vierge n'ont pas été
  prouvés. Les limites par circuit utilisent le PROXY v2 ; sans Tor, la source
  réseau sert de repli.
- **Demandé à qui** : à Gary, une instance du contrôleur avec Tor et un VPS
  bénévole pour vérifier la publication du second descripteur et le PROXY v2 ;
  sinon relecture Claude du registre et du format d'inscription.

## Mission 12 — Mises à jour Windows/Android, adresses signées, DNSSEC (23/11/2026)

- **Fait** : vérification du manifeste partagée en Rust entre Windows et Android
  (`outils/manifeste-rust`), mise à jour Windows (`--maj`, téléchargement par
  Tor, SHA-256, installateur silencieux, cache de retour arrière, tâche
  planifiée NSIS) et Android (vérification en arrière-plan, notification,
  session `PackageInstaller`, même clé APK documentée, piste F-Droid). Liste
  d'adresses cœur/communauté lue dans le dernier manifeste vérifié, avec modes
  « cœur seulement » (défaut), « secours » et « communauté » dans les trois
  clients. DNSSEC validé côté Linux (`miekg/dns`, chaîne DS/DNSKEY depuis la
  racine), Windows (`hickory-proto`) et Android (`dnsjava`) ; une fausse
  adresse ou une signature altérée devient SERVFAIL. Preuve
  `scripts/verifier-m12.sh` : tests Go/Rust/Java, exe Windows croisé et lancé
  sous Wine, APK v2 signé avec symboles JNI et dnsjava, manifeste signé par
  l'outil Go accepté par Rust puis rejeu/signature altérée refusés.
- **Reste / non prouvé** : installation réelle Windows et redémarrage du
  service (pas de VM Windows), installation réelle de l'APK et session
  PackageInstaller (pas d'appareil), téléchargements par Tor réels (sources
  locales), validation DNSSEC contre l'Internet réel (fixtures signées en
  mémoire), preuves de négation NSEC/NSEC3 complètes côté Linux, rotation de
  clé sur parc réel, dépôt F-Droid.
- **Demandé à qui** : à Gary, une VM Windows pour l'installateur/tâche
  planifiée et un appareil Android pour la session d'installation ; à Claude,
  une relecture des chemins de retour arrière Windows et de la conservation de
  la clé APK. Les preuves de négation NSEC/NSEC3 restent à confier à Claude.

## Vérification intégrée après la mission 12 (23/11/2026)

- **Fait** : les sept scripts `scripts/verifier-m07.sh` à `verifier-m13.sh`
  ont été rejoués sur l'arbre final. Plusieurs défauts d'intégration sont corrigés.
  (1) Le contrôleur ne démarrait plus : Tor 0.4.9 refuse une cible de service
  caché par nom non résolvable (`registre:8080`), alors que le registre attend
  Tor sain — cycle cassé en épinglant le registre en `172.28.58.10` et en
  ciblant cette IP dans `torrc`. (2) Unbound du contrôleur redémarrait en
  boucle : rootfs en lecture seule et `cap_drop: ALL` empêchaient l'entrypoint
  de préparer `/var/lib/unbound` ; ajout des mêmes capacités que le nœud
  (`CHOWN`, `DAC_OVERRIDE`, `SETUID`, `SETGID`) et d'un `tmpfs` inscriptible.
  (3) Les preuves M09 (accent « maîtresse »), M11 (cache de manifeste hors de
  `/var/lib`) et M13 (jars `dnsjava` au classpath) suivaient encore l'ancien
  comportement.
- **Preuves** : M07, M08, M10, M11, M12 et M13 `code=0` ; M09 `code=0` avec
  vraie publication Tor (maître joignable en 60 s, 10/10 DoH, continuité après
  arrêt d'un nœud et perte du contrôleur).
- **Reste / non prouvé** : les limites déjà notées pour M09 (un seul hôte,
  trois instances, survie mesurée quelques minutes) et M12 (VM Windows,
  appareil Android, DNSSEC contre l'Internet réel, NSEC/NSEC3 Linux) restent
  inchangées.
- **Demandé à qui** : à Gary, un second hôte pour M09 et une VM Windows/appareil
  Android pour M12 ; à Claude, la relecture des preuves de négation NSEC/NSEC3.

## DNSSEC Linux : négation NSEC/NSEC3 (23/11/2026)

- **Fait** : le validateur Linux suit désormais uniquement les vraies
  délégations (un DS absent sur un nom d'hôte ne fait plus passer la zone pour
  non signée) et vérifie les preuves de négation : NXDOMAIN avec absence du nom
  et du wildcard, NODATA au nom ou via un wildcard, délégation sans DS par NSEC
  ou NSEC3 opt-out. Les RRset non signés ajoutés à une réponse signée sont
  refusés ; une cible de CNAME située dans une zone non signée reste acceptée
  en mode `auto`. Les tests couvrent aussi un nom d'hôte, un NSEC3 qui annonce
  le type demandé, un NXDOMAIN sans preuve de wildcard et une injection de
  RRset non signé.
- **Reste / non prouvé** : les fixtures sont générées en mémoire, aucun échange
  avec les racines ou les zones réelles n'est exécuté ici ; le cas NSEC3
  opt-out d'un nom vide non terminal peut être classé comme délégation non
  signée (comportement conservateur, à confirmer sur des zones réelles).
- **Demandé à qui** : à Claude, relecture des preuves de négation et de la
  classification opt-out ; à Gary, un essai contre quelques zones signées
  réelles (NSEC et NSEC3) avant diffusion.

## Relecture Claude du chantier 2 (23/11/2026)

- **Corrigé** (tests d'attaque rouges avant le correctif) :
  - `06c4048` DNSSEC Linux : les signatures hors de leur période de validité
    étaient acceptées (rejeu sans fin), et une zone pouvait signer une zone
    voisine (`example.test` signait `badexample.test` : miekg/dns ne compare
    que des suffixes de chaîne).
  - `b084858` Windows : `C:\ProgramData\TorDNS\maj` était inscriptible par
    tout utilisateur alors que la tâche SYSTEM y lit l'état, la clé de
    rotation et les installateurs → élévation en SYSTEM. Droits verrouillés
    (NSIS + re-verrouillage avant chaque mise à jour), temporaire recréé en
    exclusivité ; l'installateur initial est désormais déposé (sans lui la
    première mise à jour était toujours refusée).
  - `9c1aa4e` Registre : `/etat` publiait le contact et le défi des candidats.
- **Reste / non prouvé** : l'effet réel d'icacls (Wine n'a pas d'ACL NTFS) ;
  la sonde du registre exige des IP identiques à la référence (un domaine à
  réponses variables, CDN, peut disqualifier un bénévole honnête : comparer
  RCODE/AD et exiger une intersection) ; une mise à jour Linux refusée par le
  service est retentée à chaque passage du minuteur.
- **Demandé à qui** : à Gary, une VM Windows pour vérifier les droits de
  `maj\` après installation.

## Mission 19 — Restes de la relecture du 23/11 (23/11/2026)

- **Fait** : la sonde du registre accepte désormais une intersection d'adresses
  A (CDN et tourniquets), refuse un RCODE ou un bit AD différent, et traite un
  ensemble disjoint comme un mensonge sur une réponse signée mais comme un
  simple doute sur une réponse non signée. Les doutes sont comptés sur des
  domaines distincts, conservés sous forme d'empreintes (aucun nom dans l'état
  public) et disqualifient au seuil configurable `-doutes-max` (3 par défaut).
  Les trois mécanismes de mise à jour retiennent la version rejetée
  (`rejetee: N`) : le client Linux et le nœud après un retour arrière, le client
  Windows après le relancement de l'installateur précédent ; une version
  supérieure est toujours essayée. Preuve `scripts/verifier-m19.sh` : tests Go
  et Rust ciblés, puis M10, M11 et M12 rejouées vertes.
- **Reste / non prouvé** : les CDN et tourniquets réels, l'Internet réel
  (`dnssec-failed.org` est imité localement), le seuil de doutes sur un parc
  réel, un redémarrage systemd réel, un service Windows réel et ses droits
  NTFS, le transport Tor des mises à jour. Les tests d'installation utilisent
  un serveur HTTP local et un `systemctl` factice.
- **Demandé à qui** : à Gary, un essai contre quelques domaines CDN réels et
  une VM Windows pour le service ; à Claude, une relecture du seuil de doutes
  et de la conservation de `rejetee` après un retour arrière.

## Mission 14 — CI de toutes les plateformes (23/11/2026)

- **Fait** : scripts `scripts/ci/` pour Linux (amd64, arm64, armv7, binaires
  statiques, archives et .deb), Windows (exe x86_64/aarch64 et installateur
  NSIS, wintun.dll 0.14.1 aux SHA-256 épinglés), Android (arm64-v8a,
  armeabi-v7a, x86_64, APK par ABI et universel, `.so` en LOAD 0x4000 et
  zipalign 16 Kio) et images Docker du nœud, du serveur et du contrôleur en
  amd64/arm64. Workflow `ci.yml` avec actions épinglées par empreinte,
  permissions `contents: read`, concurrence, artifacts de 7 jours et caches ;
  `dependabot.yml` hebdomadaire. `scripts/ci/lint.sh` couvre actionlint,
  shellcheck, gofmt, go vet et cargo fmt ; `client-linux --version` ajouté
  pour le test du paquet. Preuve `scripts/verifier-m14.sh` : lint vert, trois
  binaires Linux statiques, .deb amd64 installé dans un Debian propre,
  exe/installateur Windows x86_64, APK des trois ABI, images amd64/arm64
  inspectées.
- **Reste / non prouvé** : les runners `ubuntu-24.04-arm` et
  `windows-11-arm`, l'exécution réelle du workflow, des caches et des
  artifacts (à vérifier au premier push) ; l'installateur aarch64 et son refus
  réel sur x64 (pas de chaîne ARM64 locale) ; les versions de Rust/JDK/SDK du
  runner peuvent différer de cette machine.
- **Demandé à qui** : à Gary, pousser la branche et vérifier le premier run
  GitHub ainsi que le téléchargement des artifacts ; à Claude, relire les
  empreintes d'actions et les scripts de packaging.

## Mission 15 — Client macOS (23/11/2026)

- **Fait** : le cœur du client est désormais dans `client-linux/relais`
  (relais, cache, DNS, DNSSEC, DoH, adresses signées), partagé par Linux et
  macOS sans duplication. `client-macos` ajoute un service launchd, le réglage
  DNS de chaque service actif par `networksetup` avec sauvegarde/restauration
  (`dns-original.json`, root:wheel 0700), un diagnostic `scutil --dns`, le
  refus de démarrer sans SOCKS Tor, et une mise à jour signée avec remplacement
  atomique, `launchctl kickstart -k` et `rejetee`. Binaires amd64/arm64
  compilés, universel via `lipo` sur macOS, `.pkg` non signé via `pkgbuild` et
  scripts d'installation/désinstallation. `scripts/verifier-m15.sh` teste le
  cœur, les analyseurs sur fixtures, les deux Mach-O et vérifie launchd/scutil/
  networksetup/SOCKS. Le workflow ajoute `macos-latest` et `macos-15-intel`
  (`macos-13` n'est plus un label GitHub en 2026).
- **Reste / non prouvé** : lancement réel sur un Mac, `launchd`,
  `networksetup`/`scutil`, restauration DNS après arrêt, binaire universel
  (`lipo` absent ici), `.pkg`, signature Developer ID et notarisation Apple.
  Aucun secret Apple n'est utilisé.
- **Demandé à qui** : à Gary, un Mac Intel et un Mac Apple Silicon pour le
  lancement réel et le `.pkg` ; à Claude, relire la sauvegarde/restauration DNS
  et le chemin de mise à jour launchd.

## Mission 16 — CD, release brouillon et images GHCR (23/11/2026)

- **Fait** : `.github/workflows/release.yml` ne se déclenche que sur un tag
  `v*.*.*`, vérifie que le tag correspond à `noeud/VERSION`, réutilise les
  scripts `scripts/ci/`, construit Linux/Windows/macOS/Android, pousse les
  images multi-arch sur GHCR avec `images-release.sh`, écrit `images.txt` avec
  les empreintes, assemble les noms `tordns-<produit>-<version>-<os>-<arch>`,
  `SHA256SUMS`, les attestations de provenance et crée la release **brouillon**
  avec les notes de `CHANGELOG.md`. `tordns-signer manifeste --depuis-release`
  vérifie les sommes (et les attestations avec `--attestations`), déduit les
  cibles et les images ; `outils/signer-apk.sh` signe les APK, vérifie avec
  `apksigner verify` et recalcule les sommes. Le nœud accepte
  `--images ghcr` (ou `TORDNS_IMAGES=ghcr`) avec les images épinglées de
  `images.txt` ; la construction locale reste le défaut. Procédure complète
  dans `docs/publier-une-version.md`. `scripts/verifier-m16.sh` est vert et
  M14/M15/M19 ont été rejouées vertes après ces changements.
- **Reste / non prouvé** : exécution réelle du workflow sur un tag, attestations
  GitHub, connexion et push GHCR multi-arch, création du brouillon, `gh release
  download`, vérification `gh attestation verify`, publication finale. Aucun
  tag n'a été poussé et aucune release n'a été publiée. `actions/attest-build-provenance`
  couvre tous les fichiers de `dist/release/*` en une invocation ; à confirmer
  au premier tag que chaque fichier reçoit bien son attestation.
- **Demandé à qui** : à Gary, pousser le premier tag et contrôler le brouillon
  et GHCR ; à Claude, relire `release-assembler.sh` et `images-release.sh` au
  premier passage réel.

## Mission 17 — Site de présentation sur GitHub Pages (23/11/2026)

- **Fait** : `site/` contient une page française et une page anglaise
  complètes, du CSS local, un schéma SVG et un petit script de mise en avant de
  la plateforme, sans cookie, stockage, police distante ni traceur. Les 13
  noms de téléchargements viennent de `site/telechargements.json`, aussi
  utilisé par `release-locale.sh` et `release-assembler.sh`. Les liens pointent
  vers `releases/latest/download/`, avec `SHA256SUMS` et la commande
  `gh attestation verify`. `.github/workflows/pages.yml` génère puis déploie
  `site/` sur `master` avec `pages: write` et `id-token: write` sur le seul job
  de déploiement. `SECURITY.md` ne donne aucune adresse personnelle et renvoie
  au signalement privé GitHub. `scripts/verifier-m17.sh` vérifie les liens, les
  URLs (toutes github.com), l'absence de traceur, la génération idempotente et
  capture les deux pages à 360 et 1280 px : aucun débordement horizontal.
- **Reste / non prouvé** : la page en ligne, car Gary doit activer Pages avec
  la source « GitHub Actions » dans les réglages du dépôt. `tidy`/`vnu` ne sont
  pas installés ici ; la validation HTML se limite à l'analyseur Python et au
  rendu Chromium. Les captures utilisent `scripts/ci/site-capture.py` et
  `websocket-client` (présent localement).
- **Demandé à qui** : à Gary, activer Pages et vérifier l'URL publiée ; à
  Claude, relire les textes de sécurité et les liens de téléchargement au
  premier déploiement.

## Mission 18 — README à jour (23/11/2026)

- **Fait** : README réécrit dans l'ordre demandé : présentation et badges,
  tableau des téléchargements par plateforme/architecture, démarrage rapide
  Linux/Windows/macOS/Android, nœud et images GHCR, architecture Onionbalance /
  registre / mises à jour, modèle de menace et limites reprises du journal,
  développement, historique des missions 1 à 19 et licence MIT. Les 13 noms de
  téléchargements viennent de `site/telechargements.json`, donc de la même
  source que la release. Les README des quatre clients et du nœud renvoient aux
  téléchargements de la release ; le nœud documente `--images ghcr`.
  `scripts/verifier-m18.sh` vérifie les sections, l'absence des formulations
  marketing, les liens relatifs, l'alignement exact des 13 liens avec la liste
  de release et les renvois des composants.
- **Reste / non prouvé** : le rendu réel du README et des badges sur GitHub, et
  les liens externes (GitHub, shields.io, page Pages), ne sont pas visités ici.
- **Demandé à qui** : à Gary, jeter un œil au README rendu après le premier
  push ; à Claude, relire le modèle de menace et la liste des limites.

## Mission 20 — Fuzzing de l'analyse DNS (23/11/2026)

- **Fait** : cinq cibles Go (`FuzzPasserelleDoH`, `FuzzRelaisClient`,
  `FuzzValiderDNSSEC`, `FuzzEnTeteProxy`, `FuzzManifeste`) avec corpus de
  départ dans `testdata/fuzz` (15 fichiers : A, réponses, paquets courts,
  pointeurs de compression en boucle, PROXY v2 IPv4, manifeste). Deux cibles
  `cargo-fuzz` : décodeur DNS Windows et `tordns_manifeste::verifier`.
  `scripts/ci/fuzz.sh` lance Go ou Rust ; `.github/workflows/fuzz.yml` tourne
  chaque lundi, 10 min par cible, avec `permissions: contents: read` et
  archivage du corpus. Preuve `FUZZ_DUREE=2m ./scripts/verifier-m20.sh` :
  5 cibles Go × 2 min et 2 cibles Rust × 2 min, environment nightly 1.102 et
  cargo-fuzz 0.13.2 installés localement, aucun plantage ; tests de régression
  Go/Rust verts. Aucun correctif de plantage n'a été nécessaire.
- **Reste / non prouvé** : la durée réelle de 10 min par cible dans GitHub
  Actions et l'archivage des corpus générés par la CI ; les cibles Rust
  exigent nightly + cargo-fuzz, absents d'une machine sans ces outils.
- **Demandé à qui** : à Gary, lancer une fois le workflow Fuzz à la main et
  conserver les corpus s'ils grossissent ; à Claude, relire les cibles Rust et
  la classification des entrées non valides.

## Mission 21 — Compilations reproductibles (24/11/2026)

- **Fait** : Go est forcé à 1.23.7 par `GOTOOLCHAIN=go1.23.7` et
  `toolchain go1.23.7` (Linux, macOS), Rust à 1.96.1 par
  `client-windows/rust-toolchain.toml`, et les bases Docker sont épinglées par
  empreinte. Linux utilise `-buildvcs=false`, `ar rcsD`, `tar --mtime` et
  `gzip -n` ; Windows ajoute `--locked`, le remappage des chemins, un
  horodatage PE normalisé (`pe-timestamp.py`) et `touch` des entrées NSIS ;
  Android trie les entrées ZIP et les date avec `SOURCE_DATE_EPOCH`. Les APK
  publiés sont désormais réellement non signés (`-NON-SIGNE-POUR-PUBLICATION`),
  la copie debug restant séparée. `scripts/ci/reproduire.sh` et
  `docs/reproduire.md` reconstruisent le tag en conteneur et documentent les
  limites. Preuve `./scripts/verifier-m21.sh` : deux constructions successives
  donnent les mêmes octets pour Linux, Windows x86_64 et les quatre APK ;
  `./scripts/ci/lint.sh` est vert. M14, M15 et M19 ont été rejouées vertes
  après ces changements.
- **Reste / non prouvé** : macOS et le `.pkg`, la signature Developer ID et la
  notarisation, les images multi-arch (Buildx local sans
  `--rewrite-timestamp`), et l'exécution réelle des workflows CI/release. Aucun
  tag n'a été créé ni poussé ; `reproduire.sh` n'a donc pas été lancé sur un
  tag. Les empreintes des images de base et de Go/Rust devront être vérifiées
  lors du premier passage CI.
- **Demandé à qui** : à Gary, pousser un tag et lancer la CI/release pour
  confirmer la reproductibilité sur macOS, les images multi-arch et le runner
  Windows ; à Claude, relire `reproduire.sh`, `pe-timestamp.py` et les
  Dockerfiles épinglés.

## Mission 22 — Page publique de l'état du réseau (24/11/2026)

- **Fait** : le registre agrège ses sondes cœur et communauté dans
  `/donnees/etat-reseau.json` : nœuds admis et joignables, délais médian et p95
  sur 24 h, taux de réponses DNSSEC correctes et dernière tentative de
  publication du descripteur. L'historique est borné à 720 agrégats horaires
  (30 jours), avec plafond d'échantillons et purge. Les sondes mesurent
  désormais la latence et la justesse sans conserver les noms de domaine. Le
  pool cœur est relu à chaque passe. Les endpoints `/reseau` (HTML, SVG côté
  serveur, aucun JavaScript) et `/reseau.json` servent des données agrégées ;
  les adresses d'instance sont tronquées aux huit premiers caractères, sans
  contact, défi, domaine demandé ni compteur de trafic. La date de publication
  est lue sur le socket de statut d'Onionbalance, avec repli sur un fichier.
  Le pool cœur est recopié dans le volume, et le socket de statut partage un
  volume `run/` entre Onionbalance et le registre. La copie GitHub Pages est
  conditionnée par `TORDNS_PUBLIER_ETAT_RESEAU=oui` et lit `/reseau.json` par
  Tor ; l'adresse `.onion` vient de `TORDNS_REGISTRE_ONION`, avec repli vers
  l'adresse configurée. Preuve `scripts/verifier-m22.sh` : tests d'agrégation,
  de fenêtre et de purge, page et JSON sans adresse complète, sans contact ni
  défi, HTML/SVG sans JavaScript, lint vert. M10, M17, M18 et M19 ont été
  rejouées vertes après ces changements.
- **Reste / non prouvé** : la publication réelle du service caché et la lecture
  par Tor (aucun Tor lancé dans la preuve), le socket d'Onionbalance réel, les
  variables de dépôt et l'exécution du workflow Pages, les délais sur de vrais
  nœuds (mesures simulées). La date affichée est la dernière **tentative** de
  publication rapportée par Onionbalance, pas une confirmation d'upload.
- **Demandé à qui** : à Gary, définir les deux variables de dépôt et lancer le
  workflow Pages une fois avec Tor ; à Claude, relire la conservation des
  échantillons et l'interprétation des dates Onionbalance.

## Mission 23 — Paquet OpenWrt (24/11/2026)

- **Fait** : paquet `client-openwrt/` construit avec les SDK OpenWrt 25.12.6
  épinglés par SHA-256 (ramips/mt7621, mediatek/filogic, x86/64), au format
  `apk` de la version stable actuelle (plus d'`.ipk`). Binaires Go statiques
  `-s -w` (sans UPX) pour mipsel_24kc, mips_24kc, arm_cortex-a7,
  aarch64_cortex-a53 et x86_64, de 4,5 à 5,1 Mo. Service procd
  (`START=95`, redémarrage automatique, rechargé si `/etc/config/tordns`
  change), configuration UCI (adresse, mode, DNSSEC, cache, SOCKS, port,
  dnsmasq, anti-fuite, interface LAN). Le transfert dnsmasq est réglé dans
  l'UCI (`noresolv`, `server=127.0.0.1#5353`), pas dans `/etc/dnsmasq.d` que
  dnsmasq d'OpenWrt ne lit pas ; les serveurs ajoutés par l'utilisateur sont
  conservés et le service les rétablit à l'arrêt. Chaîne nftables
  `tordns_anti_fuite` (hook forward) : rejet du port 53 hors du routeur et du
  DoT 853 depuis le LAN, désactivable par l'option `anti_fuite`. Page LuCI
  minimale (état, adresse, test de fuite, bouton démarrer/arrêter). Job
  `openwrt` ajouté à la CI et à la release, entrées de téléchargement sur le
  site et dans le README.
- **Preuve** `scripts/verifier-m23.sh` : cinq binaires `file` statiques, trois
  paquets `apk` construits par le SDK, contenu du paquet conforme, syntaxes
  shell/JavaScript/JSON, puis image OpenWrt 25.12.6 x86_64 lancée dans QEMU
  (`alpine` + `qemu-system-x86_64`, conteneur **non privilégié**, aucun
  `/dev`, aucun init OpenWrt) : WAN, paquet installé, service actif, relais à
  l'écoute sur 5353, dnsmasq transférant vers `127.0.0.1#5353`, chaîne
  nftables présente, DNS direct et DoT bloqués depuis un client du LAN
  simulé, témoin anti-fuite désactivée autorisant puis réactivée bloquant,
  transfert prouvé par un stub DNS répondant `93.184.216.34`, et aucun nom de
  domaine dans `logread` ni dans la sortie du service. `scripts/ci/lint.sh`
  vert.
- **Reste / non prouvé** : vrai routeur matériel (flash, RAM réelle, Tor qui
  tient dans 256 Mo), Tor et résolution par le `.onion` sur le routeur, paquets
  installés sur mips/arm (seuls les binaires y sont vérifiés), page LuCI
  construite et affichée, rendu nftables sur mips/arm, exécution des workflows
  CI/release. Les essais système n'utilisent aucune adresse réelle.
- **Demandé à qui** : à Gary, flasher un routeur (ramips/mt7621 ou
  mediatek/filogic) et confirmer RAM, Tor et anti-fuite en conditions réelles ;
  à Claude, relire le service procd (restauration des serveurs dnsmasq à
  l'arrêt) et le template nftables.

## Mission 27 — Dossier pour un audit de sécurité externe (24/11/2026)

- **Fait** : `docs/securite/modele-de-menace.md` (4 actifs, 7 adversaires,
  chaque défense renvoyant au fichier qui l'implémente et au vérificateur qui
  la teste, hors périmètre explicite) ; `docs/securite/perimetre-audit.md`
  (tableau des composants, environnement de test hors ligne, hors périmètre,
  8 questions précises à l'auditeur, priorité suggérée) ;
  `docs/securite/problemes-connus.md` (tout le NON PROUVÉ du journal, classé
  par gravité, chaque élément renvoyant à une mission) ;
  `docs/securite/demande-otf.md` (brouillon en anglais, à relire et envoyer
  par Gary) ; `SECURITY.md` complété (versions prises en charge, délais
  d'accusé, d'évaluation et de divulgation coordonnée à 90 jours, renvoi au
  dossier). Aucun contact ni envoi n'a été fait.
- **Preuve** `scripts/verifier-m27.sh` : les cinq documents existent et ont
  leurs sections ; les 84 chemins cités existent ; chaque problème connu
  renvoie à une mission présente au journal (17 missions citées) ; aucune clé,
  aucune adresse `.onion` complète, aucun courriel ; lint vert.
- **Reste / non prouvé** : l'audit lui-même, l'acceptation par un auditeur ou
  par l'OTF, et la pertinence des questions posées (à valider par un tiers).
  Le commit à auditer reste à figer au moment de la demande.
- **Demandé à qui** : à Gary, relire `demande-otf.md`, y mettre la date et le
  commit, puis déposer lui-même la demande ; à Claude, relire le modèle de
  menace et le classement des problèmes connus.

## Mission 24 — image nœud Raspberry Pi (24/11/2026)

- **Fait** : `noeud/raspberry/` (outil de clés `.onion` au format Tor, page
  d'état `/` et `/etat`, `premier-demarrage.sh`, `inscription.sh`, pare-feu
  nftables, unités systemd, `README.md` du matériel), `scripts/ci/image-rpi.sh`
  + `rpi-partitions.py` + `rpi-outils.Dockerfile`. Image `0.8.0` de 614 Mio
  compressés, ajoutée à `site/telechargements.json`, aux gabarits du site et à
  la release (tâche `noeud-rpi`).
- **Comment, sans root** : partitions de Raspberry Pi OS Lite extraites en
  fichiers, éditées par `debugfs` et `mtools` dans un conteneur non privilégié
  (`--user uid:gid`, sans montage ni périphérique), puis réinsérées et
  arrondies à 4 Gio.
- **Choix** : clés générées au premier démarrage (jamais dans l'image),
  SSH et `userconfig` coupés, ce dernier **masqué** (`/dev/null`) car un preset
  le réactive ; partition racine portée à 3 Gio à la construction ; QEMU
  `raspi3b` avec `WatchdogDevice=/dev/watchdog666` dans la copie d'essai
  seulement (le chien de garde émulé redémarre sinon toutes les 13 s).
- **Différence assumée** : l'installation du nœud par `installer.sh --images
  ghcr` se fait au premier démarrage, pas dans l'image — impossible d'exécuter
  Docker dans le rootfs sans privilèges pendant la construction. Le premier
  démarrage attend Docker et avertit si `noeud/images.txt` manque.
- **Preuve** `scripts/verifier-m24.sh` : image sous 2 Go et empreinte vérifiée ;
  inspection hors ligne (aucune clé, aucun marqueur, aucun compte à mot de
  passe, SSH et `userconfig` désactivés, hôte `tordns`, pare-feu en `policy
  drop` sauf le port 80) ; deux démarrages QEMU complets avec « pare-feu
  appliqué » et « terminé », deux clés de 96 octets différentes ; Tor 0.4.9 de
  l'hôte lit la clé et publie une adresse ; lint vert. `code=0`.
- **Reste / non prouvé** : vrai Pi (démarrage, chien de garde, SD, SSD,
  consommation), extension de partition sur carte réelle, installation par
  images GHCR (aucune image publiée correspondant à `noeud/images.txt`),
  inscription réelle au registre, page `tordns.local` vue d'un autre appareil,
  et la tâche `noeud-rpi` de la release, jamais exécutée ici.
- **Demandé à qui** : à Gary, flasher une carte et rapporter le journal série
  du premier démarrage ; à Claude, relire `premier-demarrage.sh` et le
  durcissement des unités systemd.

## Mission 25 — Publication sur F-Droid (24/11/2026)

- **Fait** : `metadata/org.tordns.client.yml` (MIT, NDK `r26b`, Rust par
  `sudo`/`prebuild`, construction confiée à `client-android/scripts/construire.sh`,
  `commit:` sur le SHA de la mission, AutoUpdateMode `Version`, UpdateCheckMode
  `Tags`), métadonnées fastlane fr-FR et en-US (titre, résumés, description,
  journal `800`), `docs/fdroid.md` (procédure de soumission à la main, c'est
  Gary qui ouvre la demande), `client-android/DEPENDANCES.md` (licences et
  empreintes), `scripts/verifier-m25.sh`.
- **Choix** : pas de Gradle. F-Droid accepte des commandes `build:`
  arbitraires, donc la recette appelle le script maison ; il a fallu y dériver
  la version du tag (`scripts/ci/version.sh`) et écrire le manifeste dans une
  copie temporaire, `aapt2` 2.20 ignorant `--version-code`/`--version-name`
  quand le manifeste les déclare.
- **Obstacle** : `fdroid build` refuse les `.jar` versionnés (« Found Fichier
  Java JAR »). `client-android/libs/` disparaît au profit de
  `client-android/scripts/telecharger-libs.sh`, qui récupère dnsjava 3.6.3 et
  slf4j-api 2.0.16 sur Maven Central avec empreintes SHA-256 épinglées dans
  `client-android/build/libs/` (cache local, remplacement d'un jar corrompu
  vérifié).
- **Seconde obstruction** : l'APK portait `debuggable` (option `--debug-mode`
  d'`aapt2 link`), refusé par F-Droid. La construction de publication ne
  l'active plus ; `DEBUG=oui` la remet pour le diagnostic adb documenté.
- **Preuve** `scripts/verifier-m25.sh` : `fdroid lint` officiel sans remarque ;
  `fdroid build --test` officiel (fdroidserver 2.4.2 sous Python 3.14) sur un
  dépôt servi en HTTP local, produisant `0.8.0 (800)` avec trois ABI, dnsjava
  et `TorVpnService` dans le dex ; `fdroid scanner` sans classe non libre ;
  aucune archive Java dans les sources. `code=0`.
- **Non prouvé** : l'acceptation par F-Droid et la construction dans leur
  buildserver (ni libvirt ni leur image ici) ; `sudo`/`prebuild` de la recette
  sont retirés localement puisque Rust, le SDK et le NDK sont déjà installés ;
  aucune capture d'écran fastlane (pas d'appareil) ; la comparaison
  reproductible avec l'APK signé par Gary n'est pas faite.
- **Demandé à qui** : à Gary, ouvrir la demande sur fdroiddata (MR avec
  `metadata/org.tordns.client.yml` et `fastlane/`), puis pousser le tag `v0.8.0`
  que `UpdateCheckMode: Tags` attend ; à Claude, relire la recette et les
  métadonnées avant envoi.

## Mission 26 — Client iOS (24/11/2026)

- **Fait** : la logique Tor/DoH quitte `client-android/rust` pour un crate
  partagé `outils/arti-rust` (`tordns-tor`) ; Android ne garde que le pont JNI,
  iOS un pont C (`client-ios/rust`, ABI de `rust/include/tordns.h`). Livrés
  aussi : application SwiftUI (marche/arrêt, adresses, DNSSEC, test de fuite,
  empreinte mémoire), extension `NEPacketTunnelProvider` limitée au DNS,
  `project.yml` pour `xcodegen` (trois cibles, aucun `.xcodeproj` versionné),
  entitements `packet-tunnel-provider` et groupe d'applications partagé,
  tests de paquets DNS, `scripts/ci/client-ios.sh` et job CI `ios` sur
  `macos-latest` (secrets Apple facultatifs, étape sautée sinon),
  `scripts/verifier-m26.sh`.
- **Choix** : `NEDNSProxyProvider` écarté. La documentation Apple (TN3134 et
  la page du proxy DNS) le réserve aux appareils supervisés, avec un profil
  `com.apple.dnsProxy.managed` installé par MDM depuis iOS 15 : une application
  grand public ne pourrait pas l'activer. Le tunnel de paquets n'inclut aucune
  route (`includedRoutes = []`), annonce un seul serveur DNS et n'attrape donc
  que l'UDP/53 ; ce qui n'y passe pas par Tor est abandonné, jamais relayé en
  clair. Le manifeste signé ne sert qu'à sa liste d'adresses : l'App Store est
  le seul canal de mise à jour, aucune clé n'est sur l'appareil.
- **Obstacle** : `cargo check --target aarch64-apple-ios` échoue ici — `ring`
  compile du C et exige `xcrun` et le SDK iOS. La cible Rust s'installe, la
  compilation non. Deux pièges du vérificateur, déjà connus de la mission 25 :
  `cargo test | grep -q` tue cargo par SIGPIPE, et `nm | grep -q` fait de même ;
  les deux sorties sont désormais capturées avant filtrage.
- **Preuve** `scripts/verifier-m26.sh` : 6 tests du crate partagé et 6 du pont
  C verts sur l'hôte ; 9 fonctions C déclarées dans l'en-tête, exportées et
  liées dans `libtordns_ios.a` ; plists et entitements lus, tunnel de paquets
  conforme, aucun `dns-proxy` ; `project.yml` en YAML valide dont le chemin
  Rust correspond au script ; Swift n'appelle que l'ABI déclarée ; non-
  régression Android (APK arm64 reconstruit, quatre symboles JNI exportés) ;
  `actionlint` vert sur `ci.yml` ; aucune clé ni adresse `.onion` réelle.
  `code=0`. `scripts/ci/lint.sh` et `scripts/verifier-m25.sh` rejoués verts
  après le déplacement du crate.
- **Non prouvé** : compilation Swift, projet `xcodegen`, extension et tests
  simulateur (aucun macOS ici) ; archive signée, TestFlight et exécution du
  job `ios` ; mémoire réelle d'Arti dans l'extension (limite iOS ≈ 50 Mo) et
  éventuel déplacement d'Arti dans l'application ; activation du tunnel sur un
  appareil réel ; sortie du DNS en TCP/53, non traitée.
- **Demandé à qui** : à Claude, avec un Mac, lancer
  `scripts/ci/client-ios.sh`, corriger ce que la compilation Swift révélera et
  mesurer la mémoire de l'extension ; à Gary, l'équipe Apple, l'ouverture des
  capacités Network Extensions et le choix de publier ou non sur l'App Store.

## Relecture après la mission 26 — les preuves des missions précédentes (24/11/2026)

- **Fait** : les vérificateurs qui compilent le client Android ont été rejoués
  après le déplacement du crate Tor. `scripts/verifier-m12.sh`,
  `scripts/verifier-m13.sh`, `scripts/verifier-m25.sh` et
  `scripts/verifier-m26.sh` restent verts.
- **Régression trouvée et corrigée** : `scripts/verifier-m18.sh` échouait —
  l'image Raspberry Pi de la mission 24 était dans `site/telechargements.json`
  et dans `release.yml`, mais absente du tableau de téléchargement du README.
  La ligne et le renvoi vers `noeud/raspberry/README.md` sont ajoutés ;
  le vérificateur repasse (`code=0`, 16 liens identiques à la release).
- **Reproductibilité revérifiée à la main** : deux constructions successives de
  `scripts/ci/client-android.sh` donnent quatre APK identiques octet pour octet
  (arm64-v8a `f7aada8b…`, armeabi-v7a `fdedef9e…`, x86_64 `a3537834…`,
  universel `72513819…`), donc le nouveau crate ne casse pas le déterminisme.
- **Non prouvé** : `scripts/verifier-m14.sh` (section 4) et
  `scripts/verifier-m21.sh` (section 3) ne peuvent plus finir ici — `makensis`
  n'est pas installé et n'existe dans aucun dépôt de cette machine (Arch a
  retiré le paquet `nsis`, Manjaro ne le propose pas) ; l'installation demande
  root. Leurs preuves d'origine restent dans les commits des missions 14 et 21 ;
  à rejouer sur une machine avec `nsis`.
- **Demandé à qui** : à Gary, fournir `makensis` (paquet `nsis`) pour rejouer
  m14 et m21 en entier.

## Relecture Claude des missions 18, 24, 25, 26 et fusion avec les correctifs DNSSEC (25/11/2026)

- **Fait** : fusion de `master` (missions 18, 24, 25, 26) dans la branche des correctifs de la
  relecture externe, sans conflit. Recherche de secrets sur tout ce qui n'était pas publié : aucune
  clé, aucune adresse `.onion` réelle, aucune donnée personnelle.
- **Vérifié** : 11 modules Go verts, `cargo test` vert dans `client-windows` (43) et
  `outils/arti-rust` (6) ; `scripts/verifier-m25.sh`, `scripts/verifier-m26.sh`,
  `scripts/verifier-m27.sh` verts depuis un clone sans construction préalable.
- **Deux défauts trouvés et corrigés** :
  - `scripts/verifier-m25.sh` comparait le jar remplacé à `client-android/build/libs/`, qui n'existe
    que dans un arbre déjà construit : faux échec sur tout clone propre. Il compare maintenant à
    l'empreinte épinglée de `client-android/scripts/telecharger-libs.sh`.
  - `scripts/ci/image-rpi.sh` copiait `noeud`, `serveur` et `outils` tels quels dans l'image. Depuis
    la mission 26, `outils/arti-rust` est un crate : un `cargo build` préalable y laisse un `target/`
    de plusieurs Gio, qui remplissait la partition racine (« No space left on device » sur
    `/etc/machine-id`, premier démarrage jamais terminé). Seuls les fichiers suivis par git sont
    copiés désormais. `scripts/verifier-m24.sh` repasse avec les `target/` présents.
- **Non prouvé ici** : rien de neuf par rapport aux comptes rendus des missions (vrai Pi, Apple,
  soumission F-Droid) ; mission 28 toujours à faire.

## Mission 28 — durcissement DNSSEC : preuves et cas communs (27/11/2026)

- **Windows, zone non signée (point 2)** : `est_zone_non_signee` acceptait une
  réponse non signée sur la seule **présence** d'un RRSIG couvrant le type, sans
  vérifier ni la couverture ni la validité. Elle exige désormais une preuve
  retenue par le validateur (`valide`, et non le seul buffer brut) : NSEC couvrant
  le nom demandé ou NSEC3 dont l'empreinte hachée tombe dans l'intervalle, bitmap
  sans DS, opt-out pour NSEC3. Le nom est haché par `Nsec3HashAlgorithm` et
  comparé en base32hex ; un NSEC/NSEC3 annonçant DS est refusé comme preuve.
- **Preuve du correctif** : sept tests ajoutés dans `client-windows/src/dnssec.rs`
  (NSEC accepté, NSEC annonçant DS refusé, NSEC hors intervalle refusé, preuve
  absente du message retenu refusée, NSEC3 opt-out accepté, NSEC3 sans opt-out
  refusé, NSEC3 annonçant DS refusé). `cargo test --locked` : **51 tests verts**.
- **Cas communs aux trois validateurs (point 4)** : `testvectors/dnssec_vectors.json`
  ne contient plus de fausses signatures (`base64_encoded_signature` n'était lu
  par aucun validateur, seule sa structure était comptée). C'est maintenant une
  liste de 10 cas avec le verdict attendu **par plateforme** et les cas non
  applicables marqués `n/a`, avec justification. Les trois suites lisent le
  fichier et échouent si un cas applicable n'a pas de fixture, si une fixture
  n'a pas de cas, ou si le verdict observé diffère :
  - `client-linux/relais/vecteurs_test.go` (`TestDNSSECVecteursCommuns`, 9 cas) ;
  - `client-windows/src/dnssec.rs` (`dnssec::tests::vecteurs_communs`, 7 cas) ;
  - `client-android/tests/TestDnssec.java` (`vecteursCommuns`, 5 cas applicables).
- **Non-vacuité vérifiée** : en déclarant `accept` pour le cas
  `forged_address_in_signed_zone` côté Linux, le test échoue avec
  `verdict Linux "reject", attendu "accept"` ; fichier restauré ensuite.
- **Écart assumé et documenté** : Android refuse les deux cas de zone non signée
  (`reject`) là où Linux et Windows acceptent la délégation non signée dont
  l'absence de DS est prouvée (`accept_unsigned`). Ce n'est pas une acceptation
  sans preuve : c'est une politique plus stricte, inscrite dans le fichier commun.
- **Vérificateur** : `scripts/verifier-m28.sh` ne compte plus les vecteurs, il
  exige que chaque suite cite le fichier et exécute les cas ; Android passe de
  5 à **21 vérifications DNSSEC**. L'étape 1 cherchait la chaîne exacte
  « 5 vérifications », désormais « vérifications DNSSEC Android passées ».
- **Vérifié** : `scripts/ci/lint.sh` code 0 ; `scripts/verifier-m28.sh` code 0
  (rejeu de m10, m11, m12, m19 compris) ; `go test ./...` vert dans
  `client-linux` ; `cargo test --locked` vert dans `client-windows` (51) ;
  `scripts/tester.sh` Android vert (33 locales + 21 DNSSEC).
- **NON PROUVÉ** :
  - zone non signée servie par un **vrai** nœud : rien ne garantit ici que
    hickory conserve le NSEC/NSEC3 du parent dans le message validé, condition
    du nouveau contrôle ; à rejouer contre un domaine non signé réel ;
  - validation DNSSEC contre de vrais domaines signés, transport Tor des
    requêtes DNSSEC (les tests restent en HTTP direct) ;
  - couverture NSEC3 des cas de wildcard et de zone non signée multi-niveaux.
- **À confier à Claude si besoin** : écrire des fixtures Android pour
  `signed_zone_valid`, `expired_signature` et `signature_by_wrong_zone`
  (aujourd'hui `n/a`) et une validation des réponses négatives côté Windows et
  Android.

## Mission 28 — points 5 à 7 : diagnostic réel, textes, calendrier racine (27/11/2026)

- **Le diagnostic DNSSEC n'existait pas** : l'étape 5 du vérificateur se
  contentait de chercher `diagnostic` dans `client-linux/main.go`, or ce drapeau
  inspecte les fuites DNS (resolv.conf, DoH des navigateurs) et n'envoie aucune
  requête. La preuve annonçait donc un diagnostic DNSSEC qui n'était pas écrit.
- **`tordns-verifier-dnssec` ajouté** (`client-linux/cmd/verifier-dnssec`) :
  interroge un nom en A avec le bit DO via un résolveur DoH choisi, puis
  applique la même chaîne que le relais (`relais.ValiderNom`, ancres IANA
  compilées, DS/DNSKEY, RRSIG, preuves de négation). Trois verdicts : accepté,
  zone non signée (délégation sans DS), refusé avec le motif. Le nom est envoyé
  au résolveur DoH indiqué : outil d'audit, pas le chemin du client (TorDNS
  résout via Tor), et aucun nom n'est journalisé par l'outil.
- **Preuve réelle du 27/11/2026** (`-doh https://cloudflare-dns.com/dns-query`) :
  `cloudflare.com` → accepté DNSSEC ; `dnssec-failed.org` → REFUSÉ (aucune
  DNSKEY ne correspond au DS) ; `google.com` → zone non signée reconnue. La
  même preuve est rejouable par `TORDNS_M28_RESEAU=1 scripts/verifier-m28.sh`.
- **Tests hors ligne** : `TestValiderNomPoseDOEtDemandeA` (question A, bit DO,
  erreur de transport propagée) et `TestValiderNomRefuseNomInvalide` (le
  transport n'est pas appelé). `go test ./...` vert dans `client-linux`.
- **Calendrier racine (point 7)** : `docs/calendrier-racine.md` documente
  KSK-2024 (38696, active depuis le 11/10/2026), KSK-2017 (20326, révoquée le
  11/01/2027, retirée le 22/03/2027), l'emplacement des ancres dans les trois
  clients et la livraison réelle : une nouvelle ancre arrive par une **release
  signée** (binaires), pas par le manifeste — celui-ci ne porte aucun champ
  d'ancre. Une rotation doit donc être livrée avant le retrait de l'ancienne.
- **Textes (point 6)** : le README racine et `client-linux/README.md` citent le
  diagnostic, la rotation et les limites exactes ; la ligne « DNSSEC contre les
  racines réelles » des preuves manquantes vaut désormais pour Windows et
  Android seulement. La mention précédente « validation DNSSEC contre de vrais
  domaines signés » est donc levée pour Linux et reste au journal pour le reste.
- **Vérificateur** : les étapes 5 à 7 ne lisent plus le fichier de mission. Elles
  compilent l'outil, exécutent son test hors ligne, vérifient les promesses dans
  les README utilisateur et le contenu de `docs/calendrier-racine.md` (dates,
  tags, absence de livraison à chaud). Le réseau reste optionnel pour ne pas
  rendre la preuve dépendante d'un tiers.
- **Vérifié** : `scripts/ci/lint.sh` code 0 ; `scripts/verifier-m28.sh` code 0
  avec et sans `TORDNS_M28_RESEAU=1` ; `go test ./...` et `go vet ./...` verts
  dans `client-linux`.
- **NON PROUVÉ** : DNSSEC contre la racine réelle côté Windows et Android ;
  rotation d'ancre sur un parc réel ; diagnostic à travers Tor (les essais
  passent par HTTPS direct) ; le manifeste ne transporte toujours pas d'ancre.

## Mission 28 — reste DNSSEC, audit des preuves et pré-release (27/11/2026)

- **Trois cas Android `n/a` levés** (`signed_zone_valid`, `expired_signature`,
  `signature_by_wrong_zone`) : le validateur acceptait déjà une ancre injectée
  en test, mais une seule requête était partagée par toutes les fixtures. Le
  harnais porte maintenant requête, transport et ancre par cas. Chaîne signée
  complète → `accept` ; signature dont la fenêtre de validité est entièrement
  passée → `reject` ; adresse de `victime.test.` signée par la clé d'une autre
  zone, **même ancrée** → `reject`.
- **Réponses négatives, Windows et Android** :
  - Windows refusait tout NODATA comme « réponse validée vide » et classait
    une NXDOMAIN/NODATA signée comme « zone non signée », ce qui sautait le
    contrôle d'horloge. `est_zone_non_signee` exclut désormais les réponses
    portant une SOA ; `nodata_prouve` exige un NSEC AU NOM DEMANDÉ dont le
    bitmap n'annonce pas le type, `nxdomain_prouve` une SOA et un NSEC retenus.
    Un NSEC d'un autre nom, une preuve absente et une signature périmée sont
    refusés (trois tests).
  - Android valide NXDOMAIN et NODATA avec SOA + NSEC signés ; un NSEC hors
    intervalle et un NODATA dont le bitmap annonce A sont refusés (deux tests).
  - `testvectors/dnssec_vectors.json` passe en version 3 : les dix cas sont
    applicables aux trois plateformes (sauf `no_do_bit_request`, qui n'a de
    sens que côté Android puisque Linux et Windows posent DO eux-mêmes).
- **Preuve de non-vacuité de la garde Windows** : en neutralisant la condition
  qui exclut les réponses négatives de `est_zone_non_signee`, le test
  `negatif_a_signature_perimee_refuse` échoue ; fichier restauré ensuite.
- **Ancres racine** : `les_ancres_du_roulement_coexistent` (Windows) exige
  KSK-2024 **et** toutes les ancres par défaut de hickory, au moins deux au
  total ; Android expose `ancresLivrees()` et le test lit les deux DS (key tags
  20326 et 38696). `docs/calendrier-racine.md` porte l'invariant des trois
  plateformes et la procédure de la prochaine rotation. Le manifeste ne
  transporte toujours aucune ancre : ajouter ce champ change le modèle de
  confiance, c'est une décision de Gary (`docs/a-faire-gary.md`).
- **Audit des preuves par `grep`** : les étapes 1 à 3 de `verifier-m28.sh` ne
  prouvaient que l'existence d'identifiants dans le source. Elles exécutent
  désormais les tests (ancres Android, ancres et réponses négatives Windows,
  cinq tests du registre) et vérifient que chaque test apparaît en `--- PASS`.
  Les `grep` restants portent sur des contrats de document (une section
  existe), sur la consommation du fichier de vecteurs, ou sur l'absence d'un
  motif : aucun ne remplace un test de comportement.
- **Deux défauts réels trouvés dans le registre pendant cet audit** :
  - une référence DNSSEC injoignable (faute du contrôleur) incrémentait
    `SondesKO` du bénévole et pouvait l'évincer : elle lève maintenant
    `errReference`, la passe est abandonnée et aucun compteur ne bouge ;
  - l'éviction pour indisponibilité était devenue du code mort (la condition
    testait `errIndisponible` dans une branche qui l'excluait), donc un nœud
    mort restait admis indéfiniment. Un champ `echecs_consecutifs` (candidat et
    admis) compte les échecs de suite, remis à zéro par un succès ;
    `SondesKO` reste l'historique qui alimente la disponibilité publiée.
  - **Le quota journalier n'était appliqué nulle part** : `TotalJour`
    s'incrémentait à la confirmation sans jamais être comparé à
    `MaxInscriptionsJour`. La confirmation est maintenant refusée au-delà.
- **Cinq tests de comportement** remplacent les cinq `grep` du registre :
  `TestReferenceInjoignableNAllereAucunCompteur`,
  `TestIndisponibilitesConsecutivesPuisEviction`,
  `TestQuotaJournalierALaConfirmation`,
  `TestRetentionPurgeCandidatsEtEvinces`,
  `TestSondeIdentifiantDNSAleatoire`. Couverture du paquet : 68,7 % → **70,8 %**.
- **Preuve instable corrigée** : `verifier-m12.sh` « falsifiait » la signature du
  manifeste en écrivant `0x01` sur son premier octet. Une fois sur 256, cet
  octet valait déjà `0x01` : la signature restait intacte et le test échouait
  sur un vérificateur sain (observé le 27/11). L'octet est maintenant remplacé
  par son complément, donc toujours différent, et la longueur attendue
  (64 octets bruts) est vérifiée.
- **Limite NSEC3 figée par un test** : `nxdomain_nsec3_seul_refuse`
  (`client-windows/src/dnssec.rs`) encode un NXDOMAIN dont la seule preuve est
  un NSEC3 signé et exige le refus. La limite passe ainsi du commentaire à une
  assertion : le jour où la validation acceptera NSEC3, le test échouera et la
  limite devra être levée dans `nxdomain_prouve`, `nodata_prouve` et les docs.
- **Docs** : `Kotlin` → `Java` dans le périmètre d'audit et la demande OTF ;
  `docs/missions/00-lire-moi.md` liste la mission 28 et son état ;
  `docs/a-faire-gary.md` regroupe les actions externes ;
  `docs/checklist-release-0.8.0.md` porte la passe de pré-release ;
  `docs/securite/problemes-connus.md` note la limite NSEC3 des réponses
  négatives Windows.
- **Pré-release 0.8.0 (27/11/2026)** : `scripts/ci/lint.sh` vert (actionlint,
  shellcheck, gofmt, `go vet`, `cargo fmt`), `verifier-version-tag.sh v0.8.0`
  vert, `notes-release.sh v0.8.0` non vide, `verifier-m16.sh`,
  `verifier-m25.sh` et `verifier-m28.sh` verts. `verifier-m14.sh` et
  `verifier-m21.sh` échouent sur « makensis absent » : tout le reste de leurs
  étapes passe.
- **Vérifié** : `go test ./...` dans `client-linux` (tous les paquets),
  `go test ./...` dans `controleur/registre`, `cargo test --locked` dans
  `client-windows` (**56 tests**), `client-android/scripts/tester.sh`
  (**33 vérifications DNSSEC**, 33 locales), `scripts/ci/lint.sh` code 0,
  `scripts/verifier-m28.sh` code 0.
- **NON PROUVÉ** :
  - réponses négatives contre de vrais domaines signés, en particulier
    NSEC3 : Windows les refuse par construction (limite hickory 0.24), donc
    un NXDOMAIN réel en zone NSEC3 reste en SERVFAIL côté Windows ;
  - DNSSEC contre la racine réelle côté Windows et Android (fixtures hors
    ligne seulement) ;
  - première rotation d'ancre réellement livrée à un parc ;
  - premier passage GitHub Actions, signature APK, notarisation, attestations
    et images GHCR (voir `docs/checklist-release-0.8.0.md`).

## Mission 28 — le point 2 n'était pas atteint : zones non signées Windows (27/11/2026)

- **Défaut trouvé en relisant hickory 0.24** : `est_zone_non_signee` était bien
  écrite et testée, mais jamais atteinte sur le chemin réel. Dans
  `xfer/dnssec_dns_handle.rs`, `verify_default_rrset` renvoie
  `RrsigsNotPresent` quand un RRset n'a aucune signature, et `verify_rrsets`
  renvoie l'erreur dès qu'aucun RRset n'a été validé : une réponse de zone non
  signée échoue donc AVANT `controler`. Les tests du point 2 appelaient
  `est_zone_non_signee` ou `controler` directement, jamais `valider` de bout en
  bout : le correctif était inerte en production, et toute zone non signée
  restait en SERVFAIL — exactement ce que le point 2 devait corriger.
- **Preuve du défaut** : nouveau test
  `zone_non_signee_prouvee_acceptee_de_bout_en_bout` (parent signé, NSEC du
  parent annonçant NS sans DS, réponse A de l'enfant sans RRSIG). Sans le
  correctif il échoue avec
  `validation DNSSEC : rrsigs are not present for record set name:
  unsigned.example.test. record_type: A` ; avec, il passe.
- **Correctif** : quand hickory refuse, `accepter_non_signee` remonte les labels
  du nom demandé et interroge le DS de chacun **par le même validateur**
  (`Delegation::Signee` / `SansDs` / `Indetermine`) : un DS prouve une zone
  signée (refus conservé), un NSEC au nom de la délégation annonçant NS sans DS
  prouve une zone non signée. La réponse reçue est alors servie, réduite à la
  question et aux enregistrements de la zone prouvée ; toute preuve absente ou
  ambiguë laisse le refus de hickory intact, et une réponse vide est refusée.
  Rien n'est accepté sur un simple échec du validateur.
- **NSEC3 sous le parent** : hickory 0.24 ne valide aucune négation NSEC3, donc
  la preuve d'absence de DS n'arrive pas et le chemin complet refuse (échec
  fermé). Nouveau test `zone_non_signee_sous_parent_nsec3_refusee`, et le
  vecteur commun `unsigned_zone_nsec3_opt_out` déclare désormais `reject` côté
  Windows : il annonçait `accept_unsigned` sur la seule fonction
  `est_zone_non_signee`, pas sur le chemin réel. **Levé le 28/11/2026** :
  `delegation_nsec3` vérifie la preuve lui-même, voir plus bas.
- **Vérifié** : `cargo test --locked` dans `client-windows` (**60 tests**,
  dont 3 nouveaux de bout en bout et un de refus NSEC3).
- **NON PROUVÉ** :
  - aucun essai contre la vraie racine ici : le chemin DS + reprise n'a été
    exercé qu'avec des fixtures ; `google.com` (zone non signée réelle) reste à
    essayer avant diffusion ;
  - NSEC3 sous le parent, donc une partie des zones non signées réelles, reste
    en SERVFAIL côté Windows (limite hickory, figée par test) ;
  - une réponse non signée atteinte par CNAME depuis une zone signée était
    encore refusée : le chemin DS portait sur le nom demandé, pas sur la cible
    (corrigé ci-dessous).

## Mission 28 — CNAME d'une zone signée vers une zone non signée (27/11/2026)

- **Défaut** : quand une zone signée répond par un CNAME vers une zone non
  signée, hickory valide le CNAME puis retire du message l'enregistrement de la
  cible, qui n'a aucune signature à vérifier. Le message restait accepté mais
  ne portait plus que le CNAME : l'adresse demandée disparaissait, et un
  client qui ne suit pas lui-même la chaîne ne recevait rien d'utile. Le chemin
  de secours `accepter_non_signee` ne s'appliquait pas, hickory n'ayant pas
  renvoyé d'erreur.
- **Correctif** (`completer_zone_non_signee`) : après `controler`, les
  enregistrements de la section réponse présents dans le message brut mais
  retirés du message validé sont repris **uniquement** si la zone de leur nom
  n'a pas de DS, prouvé par le même `delegation` (DS du parent, NSEC NS-sans-DS)
  que pour une réponse non signée directe. Un DS (zone signée) ou une preuve
  indéterminée fait échouer la requête : la donnée retirée n'est jamais rendue
  sans preuve. Seule la section réponse est reprise, jamais les RRSIG ni les
  sections autorité/additionnelle.
- **Tests** : `cname_vers_zone_non_signee_complete_la_reponse` (CNAME signé +
  adresse non signée de la cible : les deux sont rendus) et
  `cname_vers_zone_signee_refuse` (le parent sert un DS pour la cible : refus).
  **Non-vacuité vérifiée** : en neutralisant l'appel à
  `completer_zone_non_signee`, les deux tests échouent (le premier sur
  l'adresse absente, le second parce que la réponse creuse était acceptée) ;
  fichier restauré ensuite.
- **Vérifié** : `cargo test --locked --offline` dans `client-windows`
  (**62 tests**), `scripts/ci/lint.sh` code 0.
- **NON PROUVÉ** : la chaîne CNAME contre de vrais domaines signés et non
  signés (fixtures seulement) ; une cible sous parent NSEC3 reste refusée, comme
  toute zone non signée déléguée en NSEC3 (limite hickory, corrigée le
  28/11 ci-dessous) ; une chaîne de plusieurs CNAME n'est couverte que tant que
  chaque cible est prouvée zone par zone — aucune limite de profondeur n'est
  nécessaire ici puisque chaque maillon est validé indépendamment, mais aucun
  cas réel à trois maillons n'a été essayé.

## Mission 28 — réponses négatives NSEC3 côté Windows (28/11/2026)

- **Défaut** : hickory 0.24 ne valide aucune négation NSEC3. Pour un NXDOMAIN
  ou un NODATA dans une zone signée en NSEC3 (la plupart des zones sous
  `.com`), il rend une erreur ; `valider` basculait alors sur
  `accepter_non_signee`, qui ne prouve que l'absence de DS et refusait. Tout
  nom inexistant dans une telle zone répondait SERVFAIL.
- **Correctif** (`servir_negatif_nsec3`) : sur le chemin d'erreur (et quand le
  message validé est vide), le client relit la réponse brute et n'en croit rien
  sans trois contrôles indépendants :
  1. la SOA appartient à une zone ancêtre du nom demandé et son RRSIG est
     vérifié avec une DNSKEY validée jusqu'à une ancre racine ;
  2. chaque NSEC3 a un RRSIG de cette zone vérifié de la même façon, horloge
     et numéro de clé compris ; un RRset sans signature valide ne sert pas de
     preuve ;
  3. la preuve suit RFC 5155 (`negation_nsec3_prouvee`) : plus proche enclos
     prouvé par un NSEC3 au nom de l'ancêtre, « nom suivant » couvert, wildcard
     couvert pour NXDOMAIN ; pour NODATA, NSEC3 au nom demandé dont le bitmap
     n'annonce ni le type ni CNAME, ou wildcard correspondant/couvert. Une
     requête DS garde la règle de `delegation_nsec3` (NS sans SOA ni DS, ou
     opt-out couvrant).
  La réponse servie ne contient que la question, le code de réponse et la SOA
  authentifiée (le TTL négatif RFC 2308 reste exploité par le cache) ; aucune
  réponse positive n'est reconstruite. Une preuve incomplète, non signée ou
  périmée laisse le refus.
- **Tests** : `nxdomain_nsec3_prouve_accepte` (trois NSEC3 : enclos, nom
  suivant, wildcard ; NXDOMAIN servi avec sa SOA), `nodata_nsec3_au_nom_accepte`,
  et quatre refus : `nxdomain_nsec3_incomplet_refuse` (remplace
  `nxdomain_nsec3_seul_refuse`), `nodata_nsec3_annoncant_le_type_refuse`,
  `negatif_nsec3_a_signature_invalide_refuse` (clé jamais publiée),
  `negatif_nsec3_a_signature_perimee_refuse`. **Non-vacuité vérifiée** : en
  neutralisant les deux appels à `servir_negatif_nsec3`, les deux tests
  d'acceptation échouent et les refus passent ; fichier restauré ensuite.
- **Docs** : `docs/securite/problemes-connus.md` ne décrit plus un refus des
  négatifs NSEC3 mais l'absence d'essai contre une vraie zone ;
  `docs/missions/00-lire-moi.md` et le commentaire de `nxdomain_prouve` sont
  alignés.
- **Vérifié** : `cargo test --locked --offline` dans `client-windows`
  (**72 tests**), `scripts/ci/lint.sh` code 0, `scripts/verifier-m28.sh` code 0.
- **NON PROUVÉ** :
  - aucune réponse négative NSEC3 réelle n'a été rejouée : les fixtures sont
    signées en mémoire. Un nom inexistant sous `.com` reste à essayer ;
  - le cas opt-out d'un NXDOMAIN est accepté comme côté Linux, par
    conformité RFC 5155 (le nom peut être une délégation non signée non
    publiée) : non mesuré sur une zone réelle ;
  - les paramètres NSEC3 (sel, itérations) ne sont pas confrontés d'une preuve
    à l'autre ; chaque preuve est vérifiée indépendamment.


## Mission 28 — preuve d'absence de DS par NSEC3 côté Windows (28/11/2026)

- **Défaut** : hickory 0.24 ne valide aucune négation NSEC3 (« As of now, only
  NSEC is supported »), et `delegation` ne lisait la preuve d'absence de DS que
  dans le message validé. Conséquence qui n'était pas un cas de bord : pour
  toute zone non signée déléguée par un parent signé en NSEC3 — l'immense
  majorité des zones sous `.com`, par exemple — `accepter_non_signee` remontait
  les labels, trouvait un DS chez le grand-parent et refusait. Toutes ces zones
  finissaient en SERVFAIL.
- **Correctif** (`delegation_nsec3`) : quand hickory refuse la réponse DS (ou
  n'en retient aucune preuve), la réponse brute est relue et la preuve NSEC3
  n'est crue que si elle passe deux contrôles indépendants :
  1. la zone signataire est le plus proche ancêtre du nom qui a signé un NSEC3,
     et le nom est un **enfant direct** de cette zone (une preuve rendue par une
     zone plus haute ne dit rien de ce DS) ;
  2. le RRSIG du NSEC3 est vérifié ici, avec une DNSKEY de cette zone que
     hickory a validée jusqu'à une ancre racine (`cles_zone`), horloge et
     numéro de clé compris. Un RRset sans signature valide est ignoré.
  Puis, RFC 5155 : NSEC3 au nom de la délégation annonçant NS sans SOA ni DS →
  `SansDs` ; sinon NSEC3 opt-out couvrant l'empreinte du nom → `SansDs`.
  Tout le reste (signature invérifiable ou périmée, bitmap annonçant DS,
  couverture sans opt-out, NSEC3 absent) rend `Indetermine` : le refus de
  hickory est conservé. Rien n'est accepté sans preuve authentifiée.
- **Tests** : `zone_non_signee_sous_parent_nsec3_acceptee` (flip de l'ancien
  test de refus, de bout en bout : l'adresse 192.0.2.7 est bien servie),
  `nsec3_opt_out_couvrant_accepte` (délégation absente de la chaîne NSEC3,
  couverte par un opt-out), et quatre refus : `nsec3_couvrant_sans_opt_out_refuse`,
  `nsec3_annoncant_ds_pour_une_delegation_refuse`,
  `nsec3_a_signature_invalide_refuse` (clé jamais publiée),
  `nsec3_a_signature_perimee_refuse`. **Non-vacuité vérifiée** : en neutralisant
  les deux appels à `delegation_nsec3`, les deux tests d'acceptation échouent
  et les refus passent toujours ; fichier restauré ensuite.
- **Vecteurs communs** : `testvectors/dnssec_vectors.json` passe en version 4,
  `unsigned_zone_nsec3_opt_out` déclare `accept_unsigned` côté Windows (comme
  Linux) ; Android reste `reject`, écart assumé et décrit.
- **Vérifié** : `cargo test --locked --offline` dans `client-windows`
  (**67 tests**), `scripts/ci/lint.sh` code 0, `scripts/verifier-m28.sh` code 0.
- **NON PROUVÉ** :
  - aucun essai contre une vraie racine : la preuve NSEC3 n'a été exercée que
    sur des fixtures signées en mémoire ;
  - les réponses **négatives** NSEC3 (NXDOMAIN/NODATA dans une zone signée en
    NSEC3) restent refusées : `nxdomain_nsec3_seul_refuse` n'est pas levé,
    faute d'avoir validé ici la preuve à trois NSEC3 (plus proche enclos,
    nom suivant, wildcard) — **levé le 28/11/2026**, voir ci-dessus ;
  - les paramètres NSEC3 (sel, itérations) ne sont pas confrontés d'un
    enregistrement à l'autre : chaque preuve est vérifiée indépendamment, ce
    qui ne peut pas affaiblir la validation mais ne détecte pas une zone
    incohérente.

## Publication sur GitHub et CI/CD réels (29/11/2026)

Gary a demandé, dans cette session, de pousser `master`, d'activer la CI/CD
GitHub et de mettre à jour le README et la page de téléchargement. C'est une
autorisation explicite qui lève, pour cette session, la règle « pas de push »
de `docs/missions/00-lire-moi.md` ; aucun tag, aucune release et aucune
connexion à un serveur de Gary n'ont eu lieu.

- **Push** : `master` local était 9 commits devant `origin/master` et divergeait
  d'un commit (`9456b1f`, la « première passe » de la mission 28, refusée en
  relecture et remplacée). Ce commit est conservé dans la branche distante
  `archive/m28-premiere-passe` ; `master` a été poussé avec
  `--force-with-lease` sur `7f2213a` puis par pushes simples.
- **GitHub Pages** : le site n'était pas activé (404 sur l'URL et sur l'API
  Pages) ; les exécutions planifiées de `pages.yml` échouaient toutes sur
  « Ensure GitHub Pages has been enabled ». Pages est maintenant activé en
  source « GitHub Actions » (`build_type: workflow`) ; le déploiement passe et
  `https://garybourbier.github.io/tordns/` et `/en/` répondent 200.
- **CI** : première exécution réelle sur le code de la mission 28, 15 jobs.
  Huit défauts ont été corrigés, tous vérifiés par une exécution ultérieure :
  - `setup-android` échouait à accepter les licences du SDK préinstallé
    (`sdkmanager 16.0` rend la main sur « Review licenses ») ; les paquets
    épinglés sont installés directement, licences acceptées par `yes`.
  - Le job Android compilait sans les cibles Rust Android : `rustup target add`
    ajouté (workflow de CI et de release).
  - iOS visait `iPhone 16`, absent des images macOS 26 : le premier iPhone
    disponible est choisi, `DESTINATION` restant prioritaire.
  - Erreur Swift 6 réelle dans `FournisseurTunnel.swift` : le closure de `map`
    ignorait implicitement son argument, écrit `{ _ in }`.
  - L'extension lie `-ltordns_ios` sans porter la phase de précompilation Rust :
    elle est ajoutée, et la phase appelle `$SRCROOT/scripts/construire-rust.sh`
    (déclarée par `path:`, xcodegen la recopiait dans `DerivedData`).
  - `sysinfo 0.38.4`, imposé par `tor-memquota` (arti 0.48), appelle
    `libc::proc_pidinfo` et `proc_fdinfo`, absents d'iOS : redirection locale
    `outils/sysinfo-ios` vers 0.39, qui a retiré cet appel, avec seulement la
    fonctionnalité `system` (la 0.39 par défaut active `network`, qui utilise
    `RTM_IFINFO2`, absent d'iOS aussi).
  - `xcodegen` réécrit tout plist déclaré par `info.path` : `NSExtension`
    disparaissait de l'extension et le simulateur refusait de l'installer. Les
    cibles pointent `INFOPLIST_FILE` et `CODE_SIGN_ENTITLEMENTS` vers les
    fichiers du dépôt.
  - Deux tests iOS échouaient dès leur première exécution : la fixture allait
    du port 53 vers 4444, sens d'une réponse, alors que l'analyseur ne lit que
    les requêtes vers le port 53. La fixture est corrigée, pas l'analyseur.
- **Vérifié** : `scripts/ci/lint.sh` code 0 ; CI GitHub verte sur
  `92a93f5` (exécution 46257789625, puis `fd235df`), 15 jobs sur 15, dont Linux croisé et natif,
  Windows x86_64 et aarch64, macOS, Android, OpenWrt, images, iOS simulateur
  (compilation, installation et tests) ; Pages vert.
- **NON PROUVÉ** :
  - `release.yml` n'a jamais été déclenché : aucun tag n'a été poussé, donc la
    construction des paquets de release, la release brouillon et les
    attestations de provenance ne sont pas exercées ;
  - les liens de téléchargement du site et du README renvoient 404 tant que la
    release `v0.8.0` n'est pas publiée ; la page le dit désormais ;
  - la page en ligne n'a été contrôlée qu'en HTTP (200 sur `/`, `/en/` et
    `style.css`), pas visuellement ;
  - la signature Developer ID, la notarisation et les secrets Apple restent
    hors CI ;
  - `m14`/`m21` échouent toujours localement faute de `makensis`.

## Mission 101 — TorDNS, cœur n° 2 : lecture du protocole PROXY v1 par le registre (29/11/2026)

- **Constat vérifié** : Tor avec la directive `HiddenServiceExportCircuitID haproxy` émet une ligne PROXY v1 texte (`"PROXY TCP6 fc00:dead:beef:4dad::ffff:ffff ::1 65535 42\r\n"`), documentée dans `man tor` et le format HAProxy v1. Le registre ne reconnaissait que la signature binaire PROXY v2 (`\r\n\r\n\x00\r\nQUIT\n`) : la ligne texte v1 n'était pas consommée et parvenait directement au serveur `net/http` comme ligne de requête HTTP, provoquant une réponse HTTP 400 Bad Request sur toutes les requêtes arrivant par le service caché (inscription, `/`, `/etat`, `/reseau.json`).
- **Fait** :
  - Support de la version 1 texte du protocole PROXY dans `controleur/registre/proxyproto.go` (`analyserProxyV1`), en plus de la version 2 binaire (`analyserProxyV2`).
  - Dérivation de l'identifiant global de circuit à partir des 32 derniers bits de l'adresse source IPv6 (ou IPv4), selon la spécification de Tor et de manière identique à `circuitDepuisEntete` de la passerelle.
  - Gestion du cas `PROXY UNKNOWN` (connexions internes/sondes locales).
  - Mise à jour de la documentation et des commentaires (`controleur/README.md`, `controleur/registre/http.go`, `controleur/registre/main.go`, `docs/a-faire-gary.md`, `docs/securite/problemes-connus.md`, `docs/securite/perimetre-audit.md`, `docs/securite/demande-otf.md`).
- **Tests** :
  - `controleur/registre/proxyproto_test.go` : `TestAnalyserProxyV1TorIPv6` (format exact de Tor, circuit 4294967295 et reste HTTP préservé), `TestAnalyserProxyV1AutreCircuit`, `TestAnalyserProxyV1IPv4`, `TestAnalyserProxyV1Unknown`, et `TestConnexionTorAvecProxyV1NeProvoquePas400` (serveur HTTP avec `ecouteurProxy`, confirmation de la réponse 200 OK et de la transmission du circuit dans le contexte).
  - Non-vacuité vérifiée : sans le correctif dans `proxyproto.go`, les tests échouent (`code HTTP 400 (attendu 200)`).
  - Fuzzing de `analyserProxy` (`FuzzEnTeteProxy`) exécuté avec succès (plus de 160 000 exécutions).
- **NON PROUVÉ** :
  - Comportement avec un vrai démon Tor en service caché réel (les tests utilisent les en-têtes exacts documentés par `man tor` et simulés en flux réseau TCP).
## Mission 102 — TorDNS, cœur (nœud, registre, passerelle) n° 3 (29/11/2026)

- **Constat** : vérifié sur `controleur/registre/registre.go`. L'appel à `inscrire`
  sur une adresse déjà candidate supprimait sans condition le candidat existant
  (`delete(r.etat.Candidats, adresse)`), confirmé ou non, générait un nouveau
  défi et remettait `Depuis` à l'instant courant. Un tiers observant l'adresse
  d'un candidat sur `/etat` pouvait appeler `/inscription` toutes les 71 heures
  pour repousser indéfiniment la fin de quarantaine d'un bénévole ou casser un
  défi en cours de pose.
- **Correctif** :
  - Si l'adresse est déjà candidate et confirmée (`c.Confirme`), `inscrire` renvoie
    une erreur (`candidat déjà confirmé : inscription refusée`), sans toucher à
    `r.etat.Candidats` ni à `Depuis`.
  - Si l'adresse est candidate non encore confirmée, `inscrire` renvoie le candidat
    et son défi existant sans en générer un nouveau ni modifier `Depuis` ou `Contact`.
- **Preuve** :
  - Test `TestInscriptionSurCandidatConfirmeRefuseeEtDepuisInchange` dans
    `controleur/registre/registre_test.go` vérifiant le rejet d'une réinscription
    sur candidat confirmé avec maintien strict de `Depuis`, et la conservation du
    défi et de `Depuis` sur un candidat non encore confirmé.
  - Contre-épreuve : le test échoue sur le code avant correctif (`réinscription d'un candidat confirmé acceptée`).
  - Validation par la preuve automatisée :
    `python3 scripts/preuves/generique.py --mission 102 --permis controleur/,docs/ --code`.
- **NON PROUVÉ** :
  - Aucun essai avec un service caché Tor réel et un réseau distribué distant
    (test unitaire en mémoire avec faux nœud HTTP local).


## Mission 103 — panne contrôleur et pool communauté (29/11/2026)

- **Constat vérifié** :
  - `controleur/registre/registre.go:398-402` n'abandonnait la passe que sur une
    erreur réseau (`err != nil`) vers la référence. Si la référence répondait
    SERVFAIL (RCODE 2) pour un nom signé (`ietf.org`, `nlnetlabs.nl`, etc. :
    horloge fausse, ancre KSK expirée, filtrage du contrôleur), `interrogerReference`
    ne levait pas d'erreur. Les nœuds honnêtes répondant NOERROR (0) avec AD=1
    étaient alors traités comme « menteurs » (`errMensonge` à la ligne 411).
  - Comme `EchecsMax` vaut 1 par défaut, chaque nœud admis était immédiatement
    évincé du pool (`r.etat.Evinces`), interdisant sa réinscription pendant 30
    jours, et les candidats étaient supprimés.
  - De plus, un SERVFAIL passager côté nœud honnête (charge d'Unbound, coupure
    amont) était lui aussi qualifié de `errMensonge` et provoquait l'éviction
    immédiate de ce nœud.
- **Correctif** :
  - Dans `sonderAvecMesures` (`controleur/registre/registre.go`), si la référence
    répond SERVFAIL (RCODE 2) sur un domaine attendu signé (ou une réponse non
    SERVFAIL sur le domaine invalide `dnssec-failed.org`), l'erreur est qualifiée
    de `errReference`. La passe est abandonnée immédiatement sans toucher aucun
    compteur de bénévole (ni admis, ni candidat).
  - Si un nœud répond SERVFAIL (RCODE 2) alors que la référence a répondu
    correctement (RCODE != 2), l'échec est qualifié de `errIndisponible` et non de
    `errMensonge`. Le nœud n'est évincé qu'après `IndispoMax` (6) échecs consécutifs.
- **Tests** :
  - `TestReferenceServfailSurNomSigneAbandonnePasseEtNAltereAucunCompteur` : une
    référence qui renvoie RCODE 2 face à un nœud honnête (RCODE 0, AD=1) lève
    `errReference`, interrompt la passe et n'altère ni les compteurs des admis ni
    les candidats.
  - `TestNoeudServfailPassagerEstIndisponibleEtNonMensonge` : un nœud renvoyant
    temporairement RCODE 2 incrémente son compteur d'indisponibilité consécutive
    sans être évincé immédiatement.
- **Contre-épreuve** : en neutralisant les deux gardes dans `registre.go`, les
  deux tests échouent (`r.passe()` ne renvoie pas `errReference` et évince le nœud ;
  le SERVFAIL du nœud l'évince immédiatement).
- **Vérifié** : `go vet ./...` et `go test -count=1 ./...` dans `controleur/registre`,
  preuve générique (`python3 scripts/preuves/generique.py --mission 103 --permis controleur/,docs/ --code`).
- **NON PROUVÉ** :
  - comportement en présence d'un vrai résolveur Unbound local en panne ou désynchronisé.

## Mission 104 — Sondes d'admission et identifiant DNS aléatoire sur le câble (29/11/2026)

- **Constat vérifié** :
  - Dans `controleur/registre/registre.go:397`, un identifiant DNS aléatoire
    `dnsID := uint16(mathrand.Intn(65535) + 1)` était tiré et enregistré dans la
    structure `mesureSonde`, mais n'était jamais transmis à `interrogerReference`
    ni à `interrogerDoH`.
  - `requeteA` dans `controleur/registre/dns.go:37` posait toujours l'identifiant 0
    sur le câble (`binary.BigEndian.PutUint16(m[0:2], 0)`), et `lireEntete` (ligne 96)
    exigeait que la réponse porte obligatoirement l'identifiant 0.
  - Le test `TestSondeIdentifiantDNSAleatoire` ne vérifiait que le champ en mémoire
    `mesures[0].DnsID != 0`, sans contrôler ce qui était réellement posé sur le
    câble ni rejeter une réponse désynchronisée.
  - De plus, `controleur/domaines.txt` contient 7 domaines publics et
    `controleur/registre/registre.go:493` affirmait à tort qu'« un nœud ne peut pas
    savoir quels domaines seront testés ». Un menteur ciblé pouvait répondre
    correctement à la liste publique tout en mentant sur des zones non testées.
- **Correctif** :
  - `requeteA` (`controleur/registre/dns.go`) accepte l'identifiant DNS souhaité et
    le pose effectivement dans l'en-tête envoyé sur le câble.
  - `lireEntete` (`controleur/registre/dns.go`) vérifie que l'identifiant de la réponse
    correspond à l'identifiant attendu posé sur le câble (et rejette tout identifiant
    inattendu, y compris 0 si un ID aléatoire a été tiré).
  - `interrogerDoH` et `interrogerReference` propagent l'identifiant tiré dans la
    requête et vérifient la réponse.
  - `sonderAvecMesures` (`controleur/registre/registre.go`) passe le `dnsID` aléatoire
    aux interrogations du nœud et de la référence.
  - Le commentaire dans `controleur/registre/registre.go` et le modèle de menace
    (`docs/securite/modele-de-menace.md`) sont clarifiés : les sondes du registre
    prouvent la **disponibilité** et la conformité DNSSEC sur les domaines testés,
    pas l'honnêteté absolue d'un bénévole malveillant sur des zones non testées
    (la protection contre le mensonge repose en premier lieu sur la validation
    DNSSEC locale côté client).
- **Tests** :
  - `TestSondeIdentifiantDNSAleatoire` : vérifie que l'identifiant DNS posé sur le
    câble et reçu par le nœud est non nul, correspond exactement au `DnsID` enregistré
    dans la mesure, et varie entre les sondes.
  - `TestSondeReponseIdentifiantZeroRejeteeQuandDnsIDNonNul` : vérifie qu'une réponse
    renvoyant l'identifiant 0 alors qu'un identifiant non nul a été tiré est rejetée
    comme réponse invalide.
- **Contre-épreuve** :
  - Sur le code initial (ou avec le correctif retiré), `TestSondeIdentifiantDNSAleatoire`
    échoue (`identifiant DNS posé sur le câble est nul : 0`) et
    `TestSondeReponseIdentifiantZeroRejeteeQuandDnsIDNonNul` échoue (la réponse avec ID=0
    était acceptée à tort par `lireEntete`).
- **Vérifié** :
  - `go vet ./...` et `go test -count=1 ./...` dans `controleur/registre` (tous les tests verts).
  - `python3 scripts/preuves/generique.py --mission 104 --permis controleur/,docs/ --code` validé avec succès.
- **NON PROUVÉ** :
  - Comportement avec un vrai service Tor caché distant (testé sur mock HTTP/TCP local).
## Mission 108 — Limitation sur /inscription/confirmer et plafond de candidats (29/11/2026)

- **Constat vérifié** :
  1. `/inscription/confirmer` appelait `verifierDefi` sans aucune limite de fréquence : un appelant pouvait rappeler l'URL en boucle pour déclencher une requête HTTP/Tor sortante (délai 20 s) à chaque appel, chargeant le proxy SOCKS du contrôleur et l'instance Tor partagée avec Onionbalance.
  2. Aucun plafond global ne limitait le nombre de candidats non confirmés en attente : chaque inscription réécrivait tout l'état sous le verrou et `/etat` les restituait tous.
  3. Le service caché du registre dans `controleur/tor/torrc` n'activait pas la défense PoW (`HiddenServicePoWDefensesEnabled 1`).

- **Fait** :
  1. Limitation de débit à la confirmation (`controleur/registre/registre.go`, `http.go`) : au maximum une tentative par minute par source (circuit Tor PROXY v2 ou IP distante) et par adresse candidate. L'horodatage de la tentative est enregistré avant toute connexion sortante : les requêtes subséquentes sous le délai sont immédiatement rejetées en HTTP 429 Too Many Requests sans ouvrir de connexion SOCKS/Tor vers le nœud.
  2. Plafond global de candidats non confirmés (`MaxCandidatsNonConfirmes`, 100 par défaut, configurable via le drapeau `-max-candidats`) : les nouvelles inscriptions au-delà du plafond sont rejetées en HTTP 429 (`trop de candidats non confirmés en attente`).
  3. Protection PoW activée sur le service caché du registre dans `controleur/tor/torrc` (`HiddenServicePoWDefensesEnabled 1`).
  4. Test de régression `TestLimitesConfirmationEtPlafondCandidats` dans `controleur/registre/registre_test.go` : prouve le rejet en 429, l'absence de requête sortante supplémentaire lors du rejet par source et par adresse, la réouverture après expiration de la minute, et le respect strict du plafond de candidats non confirmés.

- **Preuve** :
  - `python3 scripts/preuves/generique.py --mission 108 --permis controleur/,docs/ --code` : code 0 (contre-épreuve validée, régression prouvée).
  - `scripts/verifier-m10.sh` : code 0.

- **NON PROUVÉ** :
  - La défense PoW sur le service caché du registre en conditions Tor réelles avec trafic adverse (vérification de configuration seule exécutée ici).
## Mission 111 — Plafond d'admission au registre et file d'attente (29/11/2026)

- **Fait** :
  - Constat 12 vérifié sur le code : aucun critère ne lie un nœud à un opérateur et le registre admettait sans plafond les candidats confirmés ayant passé la quarantaine, risquant de saturer le pool communauté au-delà de 10 instances (seuil où le descripteur maître v3 Onionbalance à 20 points d'introduction devient inconstructible/rejeté).
  - Ajout du paramètre `MaxAdmis` dans la configuration du registre et du drapeau `-max-admis` (10 par défaut) dans `controleur/registre/main.go`.
  - Implémentation de la file d'attente FIFO (`c.Depuis`) dans `passe()` de `controleur/registre/registre.go` : les candidats éligibles ne sont admis que dans la limite des places libres (`MaxAdmis - len(Admis)`). Les candidats excédentaires restent en file d'attente (sondés régulièrement) et sont automatiquement promus lors de l'éviction d'un nœud admis.
  - Test unitaire `TestPlafondAdmisEtFileAttente` dans `controleur/registre/registre_test.go` : prouve le blocage du 11e nœud en file d'attente avec le plafond par défaut de 10 (échouait avec 11 admis avant le correctif), l'absence de ce 11e nœud dans le fichier de pool communauté sur disque, la promotion automatique après éviction d'un menteur, et le comportement avec un plafond configurable (`MaxAdmis = 2`).
  - Documentation de la menace et de la limitation dans `docs/securite/modele-de-menace.md`, `docs/securite/problemes-connus.md` et `docs/redondance.md`.
- **Preuve** : `python3 scripts/preuves/generique.py --mission 111 --permis controleur/,scripts/,docs/ --code` code 0 (tests Go `go vet` + `go test` passants, contre-épreuve sans le correctif rouge).
- **Reste / non prouvé** :
  - La limite effective d'Onionbalance sur le réseau Tor réel avec plus de 10 instances n'est pas mesurée (bancs locaux avec faux nœuds).
  - La diversité effective des opérateurs n'est pas garantie par le registre (aucun KYC ni contrôle d'identité ; le pool communauté reste vulnérable à une saturation par un acteur contrôlant plusieurs machines). Le pool cœur reste protégé par son administration manuelle.
- **Demandé à qui** : à Claude, relecture du modèle de file d'attente ; à Gary, une mesure réseau réelle de la taille maximale de descripteur Onionbalance.

## Mission 100 — TorDNS, cœur : mise à jour signée du nœud (remplacement effectif des images) (29/11/2026)

- **Constat validé** :
  1. `noeud/installer.sh` n'écrivait jamais `maj-etat.json`, provoquant le refus systématique de `tordns-maj` (« aucune version précédente connue : retour arrière impossible »).
  2. `maj-images.yml` était généré par `tordns-maj`, mais n'était passé ni par `dockerCompose` dans `tordns-maj` ni par l'unité systemd `tordns.service` : compose ne lisait que `docker-compose.yml`, conservant les images initiales sans appliquer le fichier d'override.
  3. Le manifeste généré par `--depuis-release` portait les slugs de release (`serveur-unbound`, `noeud-tor`…) au lieu des noms de services docker-compose (`unbound`, `tor`…), aboutissant à une intersection vide avec les services du compose et à la création de services orphelins sans mise à jour des conteneurs réels.
- **Correctif** :
  1. `outils/manifeste/manifeste.go` : définition de la table de correspondance unique `ServicesNoeud` et fonction `NomServiceNoeud` traduisant slugs de release et noms directs vers les services compose du nœud (`unbound`, `passerelle`, `etat`, `tor`, `maj-tor`).
  2. `outils/publier/release.go` : `manifesteDepuisRelease` filtre et mappe les entrées de `images.txt` avec `NomServiceNoeud` vers les noms de services compose, ignorant les images sans correspondance dans le nœud (ex. contrôleur).
  3. `noeud/maj/main.go` : `dockerComposeArgs` et `dockerCompose` passent `-f maj-images.yml` dès que ce fichier existe ; `appliquer` normalise les clés vers les services compose et assure la mise à jour conjointe de `maj-tor` et `tor-client`.
  4. `noeud/installer.sh` : lors d'une installation `--images ghcr`, initialisation de `maj-etat.json` (version 0 avec les images initiales épinglées) et de `maj-images.yml` ; pour une installation locale, initialisation de `maj-images.yml` avec `services: {}` ; passage explicite de `-f docker-compose.yml -f maj-images.yml` dans `tordns.service`, `tordns-maj.service`, `construire()` et `demarrer()`.
- **Tests** :
  - `outils/manifeste` : `TestNomServiceNoeud` vérifie la table de projection des images vers les services compose.
  - `outils/publier` : `TestManifesteDepuisReleaseMappeServicesNoeud` vérifie la conversion des slugs en noms compose et l'exclusion des images hors nœud.
  - `noeud/maj` : `TestDockerComposeArgs` vérifie l'ajout de `-f maj-images.yml`, `TestAppliquerMappeSlugsEtOverride` vérifie le contenu de `maj-images.yml`, et `TestDockerComposeConfigAvecOverride` valide par un vrai `docker compose config` que l'image du service compose est effectivement remplacée sans créer de service orphelin.
  - `scripts/verifier-m11.sh` enrichi avec la vérification de l'override `-f maj-images.yml` passé à docker et des contrôles sur l'installeur.
- **Preuve** : `python3 scripts/preuves/generique.py --mission 100 --permis noeud/,outils/,scripts/,docs/ --code` code 0 (contre-épreuve validée). `scripts/verifier-m11.sh` code 0.
- **NON PROUVÉ** :
  - Cycle complet de mise à jour sous systemd avec redémarrage effectif de conteneurs sur un hôte Debian de production (la preuve locale teste la configuration compose réelle via `docker compose config` et la logique de substitution d'images, mais pas le démon systemd de production).
## Mission 105 — Sonde de santé d'une mise à jour de nœud (29/11/2026)

- **Constat vérifié** :
  Dans `noeud/installer.sh`, l'option `--maitresse` définissait
  `TORDNS_MAJ_SANTE="http://$MAITRESSE/healthz"`. Derrière Onionbalance,
  cette requête était distribuée par Tor sur n'importe quel nœud vivant du pool.
  De plus, `noeud/maj/main.go` acceptait une unique réponse HTTP 200 sur 15
  essais pour valider la mise à jour. Un nœud rendu muet ou défaillant après sa
  mise à jour était donc validé par ses voisins sains, inscrivant la nouvelle
  version dans son état sans jamais déclencher de retour arrière.
- **Fait** :
  - `noeud/installer.sh` : `TORDNS_MAJ_SANTE` n'est plus configuré sur l'adresse
    maîtresse mais sur l'adresse d'instance locale (`http://$ADRESSE/healthz`)
    dès sa publication. `TORDNS_MAJ_MAITRESSE` enregistre l'adresse du pool si
    l'option `--maitresse` est utilisée.
  - `noeud/maj/main.go` :
    - `verifierSanteURL` interdit formellement à la sonde de santé de cibler
      l'adresse maîtresse du pool (que celle-ci provienne de `cfg.Maitresse`, de
      la variable `TORDNS_MAJ_MAITRESSE`, de l'option `-maitresse`, ou du fichier
      `ob_config` de Tor). Une sonde ciblant le pool est rejetée avant toute
      modification des conteneurs ainsi qu'à la sonde.
    - `sonder()` exige désormais 3 succès consécutifs (par défaut, paramétrable
      via `TORDNS_MAJ_SUCCES_SANTE`), avec réinitialisation à zéro dès qu'un
      échec HTTP ou réseau survient.
    - `TORDNS_MAJ_INTERVALLE_SONDE` et `TORDNS_MAJ_TENTATIVES_SONDE` permettent
      d'ajuster l'intervalle et le plafond d'essais (ex. 1 ms dans les tests).
  - Tests unitaires ajoutés dans `noeud/maj/main_test.go` :
    - `TestSondePlusieursSuccesExiges` : prouve qu'une sonde répondant 200 une
      seule fois puis échouant en 500 est rejetée et rétablit la version précédente.
    - `TestSondeRefuseMaitressePool` : prouve le refus d'une sonde ciblant la
      maîtresse configurée par variable d'environnement.
    - `TestSondeRefuseMaitresseObConfig` : prouve le refus d'une sonde ciblant la
      maîtresse déclarée dans `ob_config`.
  - Documentation mise à jour dans `noeud/README.md`.
- **Preuves** :
  - `python3 scripts/preuves/generique.py --mission 105 --permis noeud/,docs/ --code`
    passe avec succès (contre-épreuve validée).
  - `scripts/verifier-m11.sh` code 0.
  - `scripts/ci/lint.sh` code 0.
- **NON PROUVÉ** :
  - La sonde d'une adresse d'instance réelle derrière un réseau Tor multi-nœuds
    avec contrôleur Onionbalance actif n'a pas été exécutée dans cette session
    (environnement local sans réseau Tor public de production).
## Mission 106 — Borner les requêtes en cours par circuit et délai amont passerelle (29/11/2026)

- **Constat vérifié** : dans `serveur/passerelle/main.go`, la limitation par circuit ne portait que sur le débit en requêtes par seconde (seau à jetons). Un circuit interrogeant des noms lents sur une autorité muette pouvait occuper l'intégralité du canal de parallélisme global (`MAX_CONCURRENTS=64`), affamant tous les autres circuits avec des erreurs HTTP 429. De plus, le délai amont vers Unbound (`delai = 5 s`) cumulé en UDP puis TCP atteignait 10 s, soit exactement le `WriteTimeout` du serveur HTTP, risquant une coupure brutale de la connexion au lieu d'un HTTP 502 propre.
- **Fait** :
  - `limiteurCircuits` suit désormais le nombre de requêtes simultanées en cours (`enCours`) par circuit, borné par `maxEnCours` (`LIMITE_CIRCUIT_CONCURRENCE`, valeur par défaut 4).
  - La méthode `liberer(circuit)` libère la place du circuit dès que la requête DoH se termine ou est rejetée par une étape ultérieure (plafond global, parallélisme global), via un `defer` systématique.
  - La purge périodique des circuits inactifs préserve les entrées ayant encore des requêtes en cours (`enCours > 0`).
  - Le délai de résolution amont est passé à 4 s (`DELAI_AMONT_S`, valeur par défaut 4), de sorte que le pire cas (4 s UDP + 4 s TCP = 8 s) reste strictement inférieur au `WriteTimeout` de 10 s, garantissant le retour d'un HTTP 502 Bad Gateway propre.
  - `serveur/.env.example`, `serveur/docker-compose.yml` et `serveur/README.md` documentent les nouvelles variables et l'isolation du parallélisme par circuit.
- **Preuve** :
  - Tests unitaires et d'intégration dans `serveur/passerelle/main_test.go` :
    - `TestLimiteurCircuitsBorneEnCours` : vérifie qu'un circuit est borné à ses places simultanées même s'il lui reste des jetons, que le circuit 2 n'est pas bloqué, et que la libération fonctionne.
    - `TestIsolationCircuitLentHandler` : vérifie avec le gestionnaire HTTP et un résolveur amont muet qu'un circuit lent est bridé à son plafond en cours (HTTP 429 sur sa 3e requête) sans saturer le parallélisme global, permettant à un autre circuit d'être servi normalement.
    - `TestDelaiAmontInferieurAWriteTimeout` : vérifie que le pire cas amont UDP + TCP reste strictement inférieur au délai d'écriture HTTP.
  - Preuve générique `python3 scripts/preuves/generique.py --mission 106 --permis serveur/,docs/ --code` : passe avec succès (tests verts avec le correctif, contre-épreuve rouge sans le correctif).
- **NON PROUVÉ** :
  - Comportement avec un vrai démon Tor et un résolveur Unbound complet sous charge réelle (simulé ici par les tests unitaires et d'intégration HTTP Go).
## Mission 107 — Table des circuits pleine : éviction LRU au lieu du refus des nouveaux venus (29/11/2026)

- **Constat vérifié** : dans `serveur/passerelle/main.go:286-290`, lorsque la table des circuits atteignait sa capacité maximale (`LIMITE_CIRCUITS_MAX=4096`), la passerelle purgeait les circuits inactifs (`> TTL`), et si la table restait pleine, elle refusait tout circuit inconnu (`return false` entraînant HTTP 429). Un attaquant ouvrant 34 circuits neufs par seconde (une requête par circuit) pouvait remplir la table en 120 s et bloquer indéfiniment tout nouveau client légitime.
- **Fait** :
  - Dans `serveur/passerelle/main.go`, modification de la politique à saturation : si la table reste pleine après la purge des entrées expirées, le circuit le moins récemment actif (`minVu`, LRU) est évincé afin d'admettre le nouveau venu tout en respectant la taille maximale de la table.
  - Dans `serveur/passerelle/main_test.go`, mise à jour de `TestLimiteurCircuitsTableBornee` : vérifie qu'avec une table pleine, un nouveau circuit est admis par éviction LRU du circuit le moins récemment actif, que les circuits actifs récemment sont conservés, et que la taille de la table ne dépasse jamais la borne.
  - Documentation mise à jour dans `serveur/.env.example`, `serveur/README.md` et `docs/redondance.md` pour préciser l'éviction LRU à saturation et rappeler les limites face à une attaque distribuée saturant le plafond global (200 req/s) sans PoW maîtresse.
- **Preuve** :
  - `cd serveur/passerelle && go vet ./... && go test -v -count=1 ./...` : passe avec succès.
  - Preuve générique `python3 scripts/preuves/generique.py --mission 107 --permis serveur/,docs/ --code` : passe avec succès (test rouge lors de la contre-épreuve sans le correctif, vert avec le correctif).
- **NON PROUVÉ** :
  - Le coût réel côté Tor pour un attaquant d'ouvrir 34 circuits de rendez-vous par seconde n'est pas mesuré sur le réseau Tor de production.

## Mission 109 — Raspberry : persistance du pare-feu, isolation Docker et filtrage LAN (29/11/2026)

- **Constat vérifié** :
  - `noeud/raspberry/premier-demarrage.sh:57` n'appliquait `nft -f /etc/tordns/pare-feu.nft` qu'au premier démarrage ; après redémarrage, le marqueur `/var/lib/tordns/premier-demarrage.ok` arrêtait le script et aucune unité ne rechargeait les règles nftables.
  - `noeud/raspberry/pare-feu.nft:8` utilisait `flush ruleset`, effaçant l'ensemble des règles de l'hôte et de Docker au premier démarrage.
  - `noeud/raspberry/tordns-etat-local.service` écoutait sur `0.0.0.0:80` et servait l'adresse d'instance sans filtrage de l'adresse source, risquant de lier l'IP publique au nœud en cas de DMZ ou d'IPv6 entrante.
- **Correctifs** :
  - Pare-feu nftables : suppression de `flush ruleset` au profit d'une réinitialisation atomique de la table propre au projet (`table inet tordns; delete table inet tordns; table inet tordns { ... }`), préservant les tables de Docker. Ajout de `lan6` (`fc00::/7`, `fe80::/10`) et autorisation d'ICMPv6.
  - Persistance : création de l'unité `noeud/raspberry/tordns-pare-feu.service`, intégrée et activée au démarrage dans `scripts/ci/image-rpi.sh` et vérifiée par `scripts/verifier-m24.sh`.
  - Page d'état : `tordns-etat-local` écoute sur `:80` et filtre strictement les requêtes avec `estLAN` (`ip.IsPrivate()`, `ip.IsLoopback()`, `ip.IsLinkLocalUnicast()`). Les accès externes reçoivent 403 Forbidden sans aucune donnée.
- **Preuve** :
  - Tests Go dans `noeud/raspberry/etat-local/main_test.go` (`TestEstLAN`, `TestGestionnaireRefuseAccesExterne`, `TestGestionnaireAccepteLAN`) ;
  - Contre-épreuve `generique.py --mission 109 --permis noeud/,scripts/,docs/ --code` verte ;
  - `scripts/ci/lint.sh` code 0.
- **NON PROUVÉ** :
  - Démarrage et persistance des règles nftables après un second redémarrage sur une carte physique Raspberry Pi ;
  - Exposition réelle derrière une DMZ avec passerelle de routage IPv6 externe.
## Mission 110 — Cohérence des clés Tor et de l'inscription Raspberry Pi (29/11/2026)

- **Fait** :
  - Constat confirmé sur le code :
    - `noeud/raspberry/premier-demarrage.sh` écrivait l'identité générée par `tordns-cles-onion` dans `/var/lib/tordns/tor/hs`, alors que Tor est configuré par l'installeur commun avec `HiddenServiceDir /var/lib/tor/hidden_service` (monté depuis `/var/lib/tordns/tor/hidden_service`). Tor générait une autre identité et écrivait `hostname` dans `hidden_service/hostname`.
    - `noeud/raspberry/inscription.sh` attendait `tor/hs/hostname` (qui n'apparaissait jamais), n'activait pas le conteneur `maj-tor` (profil `maj` nécessaire pour ouvrir le SOCKS 127.0.0.1:19050), et passait le paramètre `-registre` sans préfixe `http://` (rejeté par `tordns-inscription`).
    - `noeud/raspberry/etat-local/main.go` cherchait `hostname` dans `tor/hs/hostname`, affichant « en préparation » en permanence, et désérialisait `version` en `string` dans `maj-etat.json` alors que `tordns-maj` sérialise un entier `int64`, provoquant l'affichage « illisible ».
  - Correction :
    - `noeud/raspberry/premier-demarrage.sh` écrit désormais les clés dans `tor/hidden_service` (avec migration automatique si `tor/hs` préexistait).
    - `noeud/raspberry/inscription.sh` scrute `tor/hidden_service/hostname` (avec fallback `tor/hs/hostname`), démarre `maj-tor` via docker compose pour le temps de l'inscription (avec arrêt garanti par trap), préfixe le registre par `http://`, réessaie jusqu'à 8 fois avec délai de 5 s, et enregistre l'état dans `/var/lib/tordns/registre.json`.
    - `noeud/raspberry/etat-local/main.go` prend en charge `hidden_service` en priorité, et accepte une version entière ou chaîne pour `maj-etat.json`.
    - `noeud/raspberry/README.md` mis à jour pour documenter `tor/hidden_service`.
  - Tests :
    - `TestAdresseHiddenService` et `TestMiseAJourVersionEntiere` ajoutés dans `noeud/raspberry/etat-local/main_test.go` ; ils échouent sur le code non corrigé et passent avec la correction.
- **Preuve** :
  - `python3 scripts/preuves/generique.py --mission 110 --permis noeud/,docs/ --code` validé avec contre-épreuve automatique.
- **NON PROUVÉ** :
  - Démarrage complet et inscription sur un Raspberry Pi physique connecté à un registre Tor réel (dépend de matériel dédié et d'un registre en ligne).
## Mission 120 — TorDNS : requêtes sans bit DO vers une zone signée (29/11/2026)

- **Constat vérifié** :
  Un résolveur standard (glibc, musl, dnsmasq sous OpenWrt, Go, navigateurs) n'émet pas
  le bit DO (DNSSEC OK). Le relais transmettait la requête telle quelle sans DO vers
  l'amont (Unbound via DoH). En conformité avec la RFC 4035, Unbound ne joignait donc
  aucune signature RRSIG. Le validateur DNSSEC du relais (`r.valider`), actif par défaut
  en mode `auto`, constatait l'absence de signature sur une zone pourtant signée et
  rejetait la réponse, transformée en SERVFAIL par `Traiter`. Tout domaine d'une zone
  signée était donc inaccessible sur Linux, macOS et OpenWrt sans client posant DO.
- **Fait** :
  - `client-linux/relais/dns.go` : `question` mémorise la présence d'un OPT (`q.opt`)
    et adapte la clé de cache (`sans-dnssec` vs `sans-dnssec+opt`) pour séparer les
    réponses avec ou sans métadonnées EDNS.
  - `client-linux/relais/relais.go` : lorsque la validation DNSSEC est active
    (`r.valider != nil`) et que le client n'a pas posé le bit DO, `poserDO` injecte
    l'en-tête EDNS0 avec DO=1 sur la requête transmise à l'amont DoH. La réponse est
    validée cryptographiquement avec l'ancre racine. Une fois validée,
    `nettoyerReponseSansDO` filtre les enregistrements DNSSEC (RRSIG, NSEC, NSEC3)
    avant de servir le client. L'OPT est retiré si le client n'en avait pas (RFC 6891),
    ou son bit DO remis à zéro s'il en avait un ; le bit AD est également effacé si le
    client ne l'avait pas demandé (RFC 6840).
  - `client-linux/relais/dnssec_test.go` : mise à jour de `fauxResolveur.interroger` pour
    refléter le comportement RFC 4035 d'un résolveur amont (signatures émises seulement si
    le bit DO est présent).
  - `client-linux/relais/relais_test.go` : test unitaire complet `TestTraiterRequeteSansDOZoneSignee`
    validant le scénario d'une requête sans DO sur zone signée (NOERROR, enregistrement A,
    absence de RRSIG/OPT), le cache, le cas avec OPT sans DO, le cas avec DO, et le rejet
    (SERVFAIL) d'une réponse falsifiée même pour un client sans DO.
- **Preuve** :
  `python3 scripts/preuves/generique.py --mission 120 --permis client-linux/,scripts/,serveur/,docs/ --code`
  Vérification de la contre-épreuve : le test `TestTraiterRequeteSansDOZoneSignee` échoue
  en SERVFAIL lorsque le correctif dans `relais.go`/`dns.go` est retiré.
- **NON PROUVÉ** :
  Comportement en conditions réelles avec un démon Tor actif et le résolveur Unbound de
  production (testé en simulation de transport DoH/SOCKS5 local avec validation cryptographique
  réelle ECDSA P-256).

## Mission 122 — Zéro nom de domaine dans les journaux (29/11/2026)

- **Constat vérifié** : `client-linux/relais/relais.go:139` et `:148`
  journalisaient `%v` de l'erreur sur la sortie standard/erreur. Dans
  `client-linux/relais/dnssec.go`, les erreurs incluaient le nom ou la zone
  (`RRset non signé … %s`, `zone %s`, `DS de %s`, `DNSKEY de %s`,
  `absence de DS pour %s`, etc.). Tout refus DNSSEC ou erreur de résolution
  exposait donc le nom demandé ou sa zone dans journald, `logread` (OpenWrt)
  et `/var/log/tordns-client.log` (macOS), en violation de la règle 6
  (« zéro journal »).
- **Fait** :
  1. `client-linux/relais/relais.go` : `log.Printf` ne journalise plus jamais
     l'objet `err` brut (`%v`). Les fonctions `classeErreurResolution` et
     `classeErreurDNSSEC` traduisent les erreurs en une énumération textuelle
     fixe sans aucun nom (`signature invalide`, `signature absente`,
     `signature expirée`, `chaîne de confiance rompue`, `preuve d'absence invalide`,
     `zone non signée`, `réponse mal formée`, `proxy socks`, `délai dépassé`, etc.).
  2. `client-linux/relais/dnssec.go` : suppression de tous les noms de domaine
     et de zone dans les messages d'erreur formatés par le validateur.
  3. `client-macos` : permission restrictive `0600` appliquée à
     `/var/log/tordns-client.log` à l'installation (`installer.sh` et
     `installer-pkg/postinstall`), et suppression dans `desinstaller.sh`.
  4. Tests : `client-linux/relais/relais_test.go` capture la sortie `log` et
     vérifie l'absence de nom de domaine lors d'un échec DNSSEC et d'une
     erreur de résolution ; `client-linux/relais/dnssec_test.go` vérifie
     l'absence de nom de domaine dans les erreurs du validateur.
- **Preuve** : `python3 scripts/preuves/generique.py --mission 122 --permis client-linux/,client-macos/,client-openwrt/,docs/ --code`
  (contre-épreuve validée : sans le correctif, `TestRelaisZeroJournalNomDeDomaineDNSSEC`
  rougit immédiatement car le nom demandé est écrit dans le journal).
- **NON PROUVÉ** :
  - La rotation du journal macOS `/var/log/tordns-client.log` (géré par launchd) ;
  - Comportement en conditions réelles sur machine macOS et routeur OpenWrt
    physique (validé par tests unitaires Go et builds croisés).
## Mission agy 125 — TorDNS : proxy SOCKS local non authentifié et transport en clair (29/11/2026)

- **Constat vérifié** :
  Le proxy SOCKS local était contacté exclusivement en TCP (`127.0.0.1:9050`) sans méthode d'authentification
  dans `client-linux/relais/doh.go` et `client-windows/src/doh.rs`. Sur un système multi-utilisateurs, le port
  9050 n'étant pas privilégié, un processus local d'un autre utilisateur pouvait écouter sur 9050 avant Tor ou
  après un arrêt de Tor, recevoir en clair toutes les requêtes DNS des autres comptes et forger des réponses
  pour les zones non signées. Le code ne supportait aucun transport sécurisé par permissions de fichier.
- **Fait** :
  - `client-linux/relais/doh.go` : `reseauEtAdresseSocks` détecte le préfixe `unix:` / `unix://` ou un chemin
    absolu (`/…`) ou relatif (`./…`) pour connecter le dialer SOCKS via une socket Unix de domaine local (`unix`).
  - `client-linux/relais/relais.go` : `ProxyJoignable` utilise également `reseauEtAdresseSocks` pour vérifier la
    disponibilité du SOCKS sur socket Unix avant démarrage.
  - `client-linux/relais/proxy_test.go` : ajouts de `TestProxyJoignableUnix` (vérification de la sonde sur socket
    Unix avec chemin direct et préfixe `unix:`) et `TestClientDoHUnix` (serveur factice SOCKS5 + HTTP DoH sur
    socket Unix éphémère avec poignée de main complète et validation de réponse DoH).
  - Documentation mise à jour (`client-linux/README.md`, `client-macos/README.md`, `client-windows/README.md`,
    `docs/securite/modele-de-menace.md`, `docs/securite/problemes-connus.md`) pour documenter l'option socket Unix
    sous Linux/macOS et expliciter la limite sous Windows.
- **Preuve** :
  `python3 scripts/preuves/generique.py --mission 125 --permis client-linux/,client-macos/,client-windows/,docs/ --code`
  Contre-épreuve validée : les tests `TestProxyJoignableUnix` et `TestClientDoHUnix` échouent (« missing port in address »)
  lorsque le correctif dans `doh.go` et `relais.go` est retiré.
- **NON PROUVÉ** :
  - Fonctionnement avec un démon Tor réel configuré avec `SocksPort unix:/run/tor/socks WorldWritable` sur machine de production.
  - Comportement réel sous macOS avec Homebrew et launchd (validé par build unitaire croisé `GOOS=darwin`).
  - Sous Windows, isolation face à un processus tiers local squattant le port 9050 : Tor ne fournissant pas de socket Unix sous Windows, l'atténuation repose sur un environnement mono-utilisateur ou une réservation de port.
## Mission agy 128 — TorDNS, clients de bureau n° 9 : recherches inverses IPv6 (29/11/2026)

- **Constat** : vérifié sur le code actuel. `client-linux/relais/dns.go:66` incrémentait
  la variable `sauts` à chaque label (au lieu des seuls sauts de compression). Un nom
  de recherche inverse IPv6 sous `ip6.arpa` (RFC 3596) comptant 34 labels, `lireNom`
  échouait avec `errForme`. `Traiter` (`client-linux/relais/relais.go:126-129`)
  renvoyait `nil`, laissant le client sans aucune réponse jusqu'à expiration du délai.
- **Fait** :
  - `client-linux/relais/dns.go` : `sauts` ne compte plus que les redirections par
    pointeur de compression (`case l&0xC0 == 0xC0`), bornées à 16 comme sous Windows
    et Android (`client-windows/src/dns.rs:54`). La taille totale du nom reconstruit
    est bornée à 255 octets wire (`sb.Len() > 254`) selon RFC 1035.
  - `client-linux/relais/dns_test.go` : ajout de `TestLireNomRechercheInverseIPv6`
    (nom PTR IPv6 à 34 labels) et `TestLireNomLimitesEtBoucles` (nom valide de 255
    octets accepté, nom invalide de 256 octets refusé, boucle infinie de compression
    rejetée).
  - `client-windows/src/dns.rs` : ajout du test `recherche_inverse_ipv6_acceptee`
    validant le décodage d'un nom PTR IPv6 à 34 labels côté Windows.
- **Preuve** :
  - `go test -v ./...` et `go vet ./...` passent dans `client-linux` ;
  - `cargo test` passe dans `client-windows` (73 tests) ;
  - Contre-épreuve vérifiée : sans le correctif dans `client-linux/relais/dns.go`,
    `TestLireNomRechercheInverseIPv6` et `TestLireNomLimitesEtBoucles` échouent ;
  - `python3 scripts/preuves/generique.py --mission 128 --permis client-linux/,client-windows/,docs/ --code` validé.
- **NON PROUVÉ** :
  - résolution DNS de bout en bout d'un nom inverse IPv6 avec un résolveur
    système configuré dans `/etc/resolv.conf` sur machine de production ;
  - exécution du binaire Windows sur machine Windows réelle.
- **Demandé à qui** : rien de bloqué.

## Mission agy 121 — Windows : protection anti-fuite par NRPT et activation par défaut (29/11/2026)

- **Constat confirmé** :
  - `Config::default().anti_fuite` valait `false` (`client-windows/src/config.rs`) ;
  - Le réglage optionnel `anti_fuite` ne faisait que poser `DisableSmartNameResolution` et `DisableSmartMultiHomedNameResolution` dans le registre, sans bloquer les requêtes DNS partant vers les cartes physiques ;
  - Lors d'un délai Tor ou d'un SERVFAIL (absence de réseau Tor ou domaine non validé), le résolveur système de Windows se repliait vers les serveurs DNS DHCP des autres cartes réseau (Wi-Fi, Ethernet), émettant les requêtes en clair vers le FAI ou le réseau local ;
  - `README.md` comportait une contradiction entre « Aucun paquet DNS n'est émis en clair » et « anti-fuite partiel ».
- **Fait** :
  - `anti_fuite` est désormais activé par défaut (`anti_fuite: true` dans `Config::default()`, modèle de configuration dans `main.rs`, NSIS et README) ;
  - Création du module `client-windows/src/antifuite.rs` (compilé et testé sur toutes les cibles) :
    - Pose d'une règle NRPT (Name Resolution Policy Table) pour l'espace de noms racine (« . ») ciblant `10.111.222.1` via PowerShell (`Add-DnsClientNrptRule -Namespace '.' -NameServers '10.111.222.1' -DisplayName 'TorDNS'`), interdisant le repli vers les autres adaptateurs ;
    - Pose des clés registre `DisableSmartNameResolution` et `DisableSmartMultiHomedNameResolution` ;
    - Retrait propre de la règle NRPT (`Remove-DnsClientNrptRule`) et suppression des clés registre lors de l'arrêt du service ou en cas d'erreur de démarrage ;
  - `client-windows/src/wintun.rs` appelle `antifuite::activer` à l'initialisation et `antifuite::desactiver` à l'arrêt ;
  - `client-windows/src/diagnostic.rs` :
    - Reconnaissance de `10.111.222.1` comme résolveur légitime TorDNS (au lieu de le signaler comme fuite) ;
    - Ajout de la fonction `analyser_nrpt` pour détecter la présence ou l'absence de la règle NRPT racine ;
  - `client-windows/README.md` et installateur NSIS mis à jour avec `anti_fuite = oui` par défaut et explication de la protection NRPT.
- **Preuve** :
  - Test rouge initial `config::tests::anti_fuite_active_par_defaut` échouant sur le code d'origine (`false` attendu `true`), passant après correction ;
  - Tests unitaires ajoutés dans `antifuite.rs` (composition des commandes PowerShell NRPT de pose et retrait, clés de registre SMHNR, cycle mocké `activer` et `desactiver`) et `diagnostic.rs` (résolveur tunnel 10.111.222.1, présence de règle NRPT) ;
  - `cargo test` dans `client-windows` : **79 tests verts** (contre 72 auparavant) ;
  - `cargo check --target x86_64-pc-windows-gnu` : code 0 ;
  - `scripts/ci/lint.sh` : code 0 ;
  - `python3 scripts/preuves/generique.py --mission 121 --permis client-windows/,docs/ --code` : code 0.
- **NON PROUVÉ** :
  - Exécution réelle de `Add-DnsClientNrptRule` et `netsh`/registre sous un vrai Windows avec privilèges administrateur (seule la génération et l'enchaînement des commandes sont testés sur cet hôte Linux) ;
  - Capture réseau sur carte physique sous Windows démontrant l'absence d'émission en clair lors d'un SERVFAIL simulé (à vérifier sur machine Windows réelle).
## Mission agy 124 — TorDNS, clients de bureau n° 5 (29/11/2026)

- **Constat** :
  - Sur Windows, un utilisateur standard (autorisé par défaut à créer des dossiers
    dans `C:\ProgramData`) pouvait pré-créer `C:\ProgramData\TorDNS\` avant
    l'installation et y déposer un `client.conf` (avec `socks = hôte:port` externe
    et `dnssec = non`) ainsi que `maj\maj.json` (avec sa clé publique).
  - L'installateur NSIS (`client-windows/installateur/tordns.nsi`) reprenait les
    droits via `icacls`, mais conservait le `client.conf` préexistant et le
    dossier `maj\`.
  - Au démarrage du service, `client-windows/src/config.rs` acceptait tout hôte
    pour `socks`, et `client-windows/src/maj.rs` substituait la clé de `maj.json`
    à la clé publique épinglée, permettant le détournement du trafic DNS ou
    l'exécution d'un binaire de mise à jour sous SYSTEM vérifié par la fausse clé.
- **Fait** :
  - `client-windows/src/config.rs` : restriction stricte du paramètre `socks` à la
    boucle locale (`127.0.0.0/8`, `localhost` insensible à la casse, ou IPv6
    `[::1]`). Tout hôte distant ou port invalide est immédiatement rejeté à
    l'analyse.
  - `client-windows/installateur/tordns.nsi` : avant installation, si le dossier
    `$COMMONPROGRAMDATA\TorDNS` préexiste, l'installateur contrôle le SID de son
    propriétaire via PowerShell. S'il n'appartient ni à SYSTEM (`S-1-5-18`) ni aux
    Administrateurs (`S-1-5-32-544`), le dossier est considéré suspect :
    `client.conf` est supprimé et `maj\` est vidé (`RMDir /r`) avant le verrouillage
    des droits. L'installateur génère ainsi le `client.conf` sain par défaut et
    repart sur un état de mise à jour vierge.
  - `client-windows/tests/config.rs` : tests d'intégration complets validant le
    refus des adresses SOCKS hors boucle locale (`192.168.1.1`, `10.0.0.1`,
    `attaquant.example`, `0.0.0.0`, `[2001:db8::1]`) et l'acceptation de la boucle
    locale (`127.0.0.1`, `127.0.0.2`, `localhost`, `[::1]`).
- **Preuve** :
  - Test rouge avant correctif : `refuse_socks_hors_boucle_locale` échouait sur le
    code d'origine.
  - Tests verts après correctif : `cargo test --manifest-path client-windows/Cargo.toml`
    (74 tests exécutés et réussis : 69 unitaires + 5 intégration).
  - `scripts/ci/lint.sh` code 0.
  - `python3 scripts/preuves/generique.py --mission 124 --permis client-windows/,docs/ --code` code 0.
- **NON PROUVÉ** :
  - L'évaluation réelle de la commande PowerShell de lecture de SID du propriétaire
    et des ACL NTFS sous Windows réel (Wine ne gérant pas les ACL NTFS).

## Mission 123 — Clé de publication en CI et mise à jour des clients (29/11/2026)

- **Constat vérifié** :
  - `outils/manifeste-rust/src/lib.rs` figeait `CLE_PUBLIQUE_EPINGLEE` sous forme de `const` sans `option_env!`.
  - Les scripts de CI (`scripts/ci/client-linux.sh`, `scripts/ci/client-macos.sh`, `scripts/ci/client-openwrt.sh`) ne passaient aucun `-X tordns/manifeste.ClePubliqueEpinglee=`.
  - Côté clients : `client-linux/cmd/maj/main.go` échouait si `TORDNS_MAJ_MANIFESTE` n'était pas posé même avec `TORDNS_ONION` configuré, et sa cible par défaut était figée à `client-linux-amd64` sur toutes les architectures ; l'unité `tordns-maj-client.service` ne lisait pas `/etc/tordns/client.env`.
  - Côté Windows : `client-windows/src/maj.rs` échouait si `TORDNS_MAJ_MANIFESTE` n'était pas posé dans l'environnement, alors que la tâche planifiée SYSTEM NSIS lance `--maj` sans cette variable et lit `client.conf`.
  - `client-macos/` et `client-openwrt/` : `client-macos` n'a pas de minuteur launchd et OpenWrt n'a pas de metteur à jour (noté hors périmètre modifiable de la mission).
- **Fait** :
  - `outils/manifeste-rust` : `CLE_PUBLIQUE_EPINGLEE` lit désormais `option_env!("TORDNS_CLE_PUBLICATION")` (avec repli sur `option_env!("TORDNS_CLE_PUBLIQUE")` et défaut sur la clé factice de test `CLE_PUBLIQUE_TEST`). Fonction `est_cle_de_test()` ajoutée.
  - `scripts/ci/client-linux.sh`, `scripts/ci/client-macos.sh`, `scripts/ci/client-openwrt.sh` : injection de `-X tordns/manifeste.ClePubliqueEpinglee=$CLE_PUBLICATION` à la compilation Go quand `TORDNS_CLE_PUBLICATION` est défini.
  - `scripts/ci/client-windows.sh` : export de `TORDNS_CLE_PUBLICATION` pour la compilation Rust.
  - `scripts/ci/verifier-cle-release.sh` : script de vérification qui s'assure qu'aucun binaire de publication ne contient la clé de test factice `3b6ed1b0c0d0f7a05b1a5c3f1bb1a0b1b1b0c0d0e0f00112233445566778899a`.
  - `client-linux/cmd/maj/main.go` : `cibleParDefaut()` dérive la cible selon l'architecture d'exécution (`client-linux-arm64`, `client-linux-armv7`, `client-linux-amd64`) ; dérivation automatique de `ManifesteURL` et `SignatureURL` depuis `TORDNS_ONION`, l'option `-onion` ou `/etc/tordns/client.env`.
  - `client-linux/tordns-maj-client.service` : inclusion de `EnvironmentFile=-/etc/tordns/client.env`.
  - `client-windows/src/maj.rs` : `ConfigMaj::depuis` dérive automatiquement `manifeste_url` et `signature_url` depuis `Config.onion` si `TORDNS_MAJ_MANIFESTE` est absent.
  - `docs/publier-une-version.md` : documentation de `TORDNS_CLE_PUBLICATION` (variable de dépôt) et du contrôle par `verifier-cle-release.sh`.
- **Preuve** :
  - Tests unitaires ajoutés : `outils/manifeste-rust/tests/cle_publication_test.rs`, `client-linux/cmd/maj/main_test.go` (`TestCiblePourArch`, `TestDeriverManifesteURL`), `client-windows/src/maj.rs` (`manifeste_derive_depuis_onion_si_variable_absente`).
  - `scripts/ci/lint.sh` code 0 (actionlint, shellcheck, gofmt, go vet, cargo fmt).
  - `scripts/verifier-m16.sh` code 0.
  - `generique.py --mission 123 --permis client-linux/,client-windows/,outils/,scripts/,docs/ --code` vérifié avec succès, y compris contre-épreuve (les tests échouent sans le correctif).
- **NON PROUVÉ** :
  - Exécution de la tâche planifiée sous un vrai Windows SYSTEM (test unitaire de la dérivation logique validé sous `cargo test`).
  - Déclenchement de `launchd` sur macOS et compilation sur vrai runner macOS ou Windows ARM.
## Mission 126 — OpenWrt : protection maintenue à l'arrêt et restauration à la désinstallation (29/11/2026)

Le constat 7 de la relecture Pierroons a été vérifié sur le code :
`stop_service` dans `client-openwrt/files/etc/init.d/tordns` écrivait `noresolv='0'`
dans l'UCI dhcp, supprimait la règle nftables anti-fuite `/etc/nftables.d/10-tordns.nft`
et committait en flash à chaque arrêt. Au redémarrage (ou après un `stop`), dnsmasq
partant à `START=19` avant tordns à `START=95`, le LAN résolvait en clair chez le FAI
sans aucune protection anti-fuite. De plus, `retirer_serveurs` supprimait indistinctement
tout `127.0.0.1#*`, écrasant les relais locaux configurés préalablement (ex. DoH local sur 5053).

- **Correctif** :
  - `client-openwrt/files/etc/init.d/tordns` : `stop_service` ne touche plus ni à
    la configuration dnsmasq ni à la règle nftables (fail-closed).
  - L'état initial de dnsmasq (`noresolv`, liste des serveurs) est sauvegardé dans
    `/etc/tordns/dnsmasq.orig` avant toute modification.
  - `retirer_serveurs` ne filtre désormais que notre propre transfert (`127.0.0.1#$PORT`),
    préservant les relais locaux préexistants sur d'autres ports.
  - Une commande `restaurer` est ajoutée au service init.d pour réappliquer l'état d'origine
    et nettoyer la règle nftables.
  - `client-openwrt/Makefile` : ajout de `Package/tordns/prerm` appelant `tordns stop` puis
    `tordns restaurer` lors de la désinstallation du paquet.
  - `client-openwrt/testdata/qemu-test.sh` : test 6b ajouté pour vérifier le maintien
    de `noresolv=1` et de la règle nftables après arrêt du service.
  - Tests unitaires Go dans `client-openwrt/` (`securite.go`, `securite_test.go`) validant
    statiquement et en simulation shell la conformité du service et du Makefile.

- **Preuve** :
  - `python3 scripts/preuves/generique.py --mission 126 --permis client-openwrt/,docs/ --code` : code 0.
  - Contre-épreuve validée : les tests échouent sans le correctif.

- **NON PROUVÉ** :
  - Comportement réel sous coupure d'alimentation brutale ou flash défaillante sur routeur physique.

## Mission 127 — macOS : DNS en clair au démarrage et état d'origine figé (29/11/2026)

- **Constat validé** :
  - À l'arrêt (`SIGTERM` envoyé par `launchd`), `main_darwin.go:187` restaurait
    les DNS d'origine. Au démarrage, `tordns-client` vérifie le proxy SOCKS de Tor
    (`relais.ProxyJoignable`), qui échoue si Tor (Homebrew) ne démarre qu'après
    l'ouverture de session utilisateur. Le client quittait donc en boucle avant
    d'avoir appliqué `127.0.0.1`, laissant la machine résoudre en clair vers le résolveur réseau.
  - De plus, `preparerEtatAvec` ignorait tout service réseau apparu après le premier
    lancement (`dns-original.json`), et `restaurerDNSAvec` ne parcourait que les
    services présents dans le fichier d'état. Tout service apparu ultérieurement
    (VPN, adaptateur USB) était pointé sur `127.0.0.1` au démarrage et restait
    bloqué sans DNS lors de la désinstallation.
- **Fait** :
  - `client-macos/main_darwin.go` : suppression de la restauration DNS à l'arrêt du
    démon. Le DNS reste pointé sur `127.0.0.1`, empêchant toute fuite en clair au
    démarrage avant que Tor ne soit joignable.
  - `client-macos/dns_plan.go` :
    - `preparerEtatAvec` conserve les services déjà enregistrés (pour ne pas
      enregistrer `127.0.0.1` comme valeur d'origine), mais détecte les nouveaux
      services actifs apparus depuis, lit leurs résolveurs réels (en filtrant la
      boucle locale `127.0.0.1` et `::1`) et met à jour le fichier d'état.
    - `restaurerDNSAvec` prend désormais la liste des services actifs actuels :
      tout service présent dans l'état est rétabli à sa valeur initiale, et tout
      service actif absent de l'état est réinitialisé à la valeur standard « Empty » (DHCP).
    - `sauvegarderDNSAvec` filtre également `127.0.0.1` et `::1` pour ne jamais figer
      la boucle locale comme valeur d'origine.
  - `client-macos/dns_darwin.go` : `restaurerDepuisEtat` relève les services réseau
    actifs, restaure les DNS via `restaurerDNSAvec` et supprime `dns-original.json`
    après une restauration réussie. Si le fichier d'état est absent, les services
    actifs sont réinitialisés à « Empty ».
  - `client-macos/installer.sh` & `desinstaller.sh` : installation de `desinstaller.sh`
    dans `/usr/local/bin/tordns-desinstaller` et `/Library/Application Support/TorDNS/desinstaller.sh`,
    suppression propre lors de la désinstallation.
  - `client-macos/README.md` : documentation mise à jour sur la persistance de `127.0.0.1`
    à l'arrêt et les commandes de désinstallation.
- **Tests** :
  - `TestEtatDNSExistantCompleteParNouveauxServices` dans `dns_plan_test.go` : vérifie
    que les nouveaux services apparus complètent le fichier d'état sans altérer les
    existants ni capturer `127.0.0.1`.
  - `TestRestaurationServicesAbsentsDeLEtatSontVides` : vérifie qu'un service absent
    de l'état est réinitialisé à `Empty`.
  - `TestRestaurationSansEtatVideServicesActuels` : vérifie qu'une restauration sans
    fichier d'état réinitialise les services actuels à `Empty`.
  - `go test -v ./...` passe dans `client-macos` (8 tests dans `client-macos`, 6 dans `maj`).
  - `GOOS=darwin go vet ./...` et `GOOS=darwin go build ./...` validés.
- **Preuve** :
  - `python3 scripts/preuves/generique.py --mission 127 --permis client-macos/,docs/ --code` code 0.
- **NON PROUVÉ** :
  - NON PROUVÉ à l'exécution sur machine macOS réelle : `launchd`, `networksetup` et
    `scutil` n'ont été exercés qu'au travers des tests unitaires et des simulateurs/fixtures
    de commandes sur Linux.
## Mission 129 — macOS : binaires du démon root dans /Library/Application Support/TorDNS/bin (29/11/2026)

Constat n° 10 de Pierroons vérifié et corrigé : sur Mac Intel avec Homebrew, `/usr/local/bin` appartient à l'utilisateur standard. L'installation antérieure des exécutables du démon root sous `/usr/local/bin` et `/usr/local/libexec` permettait à l'utilisateur de remplacer ou renommer l'exécutable pour escalader ses privilèges à root via le `KeepAlive` de launchd, tout en cassant les permissions de Homebrew lors de l'installation par `chown root:wheel`.

- **Fait** :
  - Déplacement des binaires (`tordns-client`, `tordns-client-maj`) et du script wrapper launchd (`tordns-client-darwin`) vers `/Library/Application Support/TorDNS/bin/` (propriétaire `root:wheel`, permissions `0755`).
  - `/Library/Application Support/TorDNS/` passe en `0755` pour permettre à l'utilisateur d'exécuter `tordns-client -diagnostic` sans droits root, tandis que les sous-dossiers et fichiers sensibles restent protégés (`maj/` en `0700`, `client.env` en `0600`, `dns-original.json` en `0600`).
  - `client-macos/launchd/org.tordns.client.plist` pointe sur `/Library/Application Support/TorDNS/bin/tordns-client-darwin`.
  - `client-macos/launchd/tordns-client-wrapper.sh` exécute `"/Library/Application Support/TorDNS/bin/tordns-client"`.
  - `client-macos/maj/main.go` adopte par défaut `/Library/Application Support/TorDNS/bin/tordns-client` au lieu de `/usr/local/bin/tordns-client`.
  - `client-macos/installer.sh`, `client-macos/installer-pkg/postinstall`, `client-macos/desinstaller.sh` et `scripts/ci/client-macos.sh` installent, empaquettent et nettoient sous `/Library/Application Support/TorDNS/bin/` sans toucher à `/usr/local`. Le désinstalleur nettoie également les anciens chemins s'ils existent.
  - `client-macos/README.md` documente le nouveau chemin de diagnostic.
- **Tests & Preuve** :
  - Tests unitaires Go ajoutés dans `client-macos/maj/main_test.go` : `TestBinaireParDefautHorsUsrLocal` et `TestEmplacementsFichiersSecurises` vérifient que ni le binaire par défaut, ni le plist, ni le wrapper, ni l'installateur ne référencent `/usr/local`. Échec initial confirmé avant correction (`FAIL: TestBinaireParDefautHorsUsrLocal`, `FAIL: TestEmplacementsFichiersSecurises`).
  - `scripts/verifier-m15.sh` code 0 (vérification de `org.tordns.client.plist`, compilation Mach-O amd64/arm64, analyseurs DNS).
  - `scripts/ci/lint.sh` code 0 (shellcheck, actionlint, gofmt, cargo fmt).
  - `python3 scripts/preuves/generique.py --mission 129 --permis client-macos/,scripts/,docs/ --code` code 0.
- **NON PROUVÉ** :
  - Lancement réel sous `launchd` sur un Mac physique (Intel et Apple Silicon).

## Mission 112 — `/etat` et `/` publient les adresses entières (29/11/2026)

- **Fait** : correction du modèle de menace (`docs/securite/modele-de-menace.md`)
  pour refléter ce que le code fait réellement. La page publique (`/`) publie
  les adresses d'instance complètes des nœuds admis (sans contact, défi ni nom
  demandé) : `controleur/registre/http.go:209`. L'endpoint `/etat` sert aussi
  les adresses complètes des candidats, admis et évincés (sans contact, défi ni
  domaines de sondage) : `controleur/registre/registre.go:677-705`. Seul
  `/reseau` tronque les adresses.
- **Reste** : rien — le texte dit maintenant ce que le code fait.
- **Demandé à qui** : rien de bloqué.
- **Récupéré par Claude** : l'agent avait lancé `git init` dans son worktree ; le commit du lanceur était parti dans ce dépôt isolé. Contenu vérifié (`controleur/registre/http.go:197-215`) et repris tel quel.

## Mission 154 — TorDNS, mobiles et chaîne de publication n° 15

- **Fait** : analyse du modèle de menace pour Android. Le document `docs/securite/modele-de-menace.md:34` indique que « Android « exige » le DNS privé désactivé », mais le code (`client-android/app/MainActivity.java:391` et `:280`) n'affiche que l'information, sans bloquer l'activation. Le README du client est exact (« détecté et signalé »). Le texte du modèle de menace a été corrigé pour refléter ce que le code fait réellement : il affiche une alerte, mais ne refuse pas l'activation. Correction de Claude : les fichiers Java existent bien (`MainActivity.java:395-401`, `Diagnostic.java:12`), la référence est rétablie.
- **Reste** : rien — le texte dit maintenant ce que le code fait.
- **Demandé à qui** : rien de bloqué.

## Mission 146 — Android : DNSSEC coché par défaut rend SERVFAIL pour toute zone non signée (29/11/2026)

- **Constat vérifié** :
  - Sur Android, l'option « Valider DNSSEC localement » est cochée par défaut (`client-android/app/src/main/java/org/tordns/client/MainActivity.java:132`).
  - Lorsque l'option est active, la méthode `Dnssec.valider` rejette avec `IOException("réponse DNSSEC refusée : bit AD absent")` toute réponse positive sans bit AD (`client-android/app/src/main/java/org/tordns/client/Dnssec.java:221-224`).
  - `client-android/app/src/main/java/org/tordns/client/Resolveur.java:140-147` intercepte cette exception et renvoie `SERVFAIL` (`DnsMessage.servfail(requete)` à la ligne 146).
  - Ce rejet des zones non signées est vérifié par le test unitaire JVM `client-android/tests/TestDnssec.java:266-274` et documenté dans `testvectors/dnssec_vectors.json:26-28`.
  - En contradiction avec ce comportement, `client-android/README.md:180` indiquait : « Une zone non signée reste acceptée (comme en mode auto côté Linux) ».
- **Fait** :
  - `client-android/README.md` : correction du texte (`client-android/README.md:180`) pour refléter le comportement réel du code (`MainActivity.java:132`, `Dnssec.java:221-224`, `Resolveur.java:146`, `TestDnssec.java:266-274`). Le document explique désormais que l'implémentation Android applique une politique stricte exigeant le bit AD, rendant SERVFAIL pour toute zone non signée si la case est cochée, et que l'utilisateur doit décocher l'option DNSSEC pour résoudre les zones non signées.
  - `docs/securite/problemes-connus.md` : ajout de l'entrée documentant ce comportement et son impact pratique dans les problèmes connus.
  - `docs/securite/modele-de-menace.md` : précision du comportement strict de validation DNSSEC sur Android.
- **Preuve** :
  - `python3 scripts/preuves/generique.py --mission 146 --permis client-android/,docs/` code 0.
  - `./client-android/scripts/tester.sh` code 0 (33 vérifications locales et 33 vérifications DNSSEC Android passées).
- **NON PROUVÉ** :
  - Comportement en conditions réelles sur un appareil Android physique ou un émulateur connecté à un réseau externe (non testable sur cet environnement).
## Mission 148 — TorDNS, mobiles et chaîne de publication n° 9 (29/11/2026)

- **Constat vérifié** :
  - Dans `metadata/org.tordns.client.yml:34` et `docs/fdroid.md:32`, la recette F-Droid demandait le NDK `r26b`.
  - La CI (`.github/workflows/ci.yml:159`, `release.yml:128`) et le script de compilation (`client-android/scripts/construire.sh:15`) utilisent le NDK `26.3.11579264`, qui correspond à la révision `r26d` (et non `r26b`, qui est 26.1.10909125).
  - Dans `scripts/verifier-m25.sh:110`, le vérificateur masquait l'écart en déclarant `r26b: $NDK` avec `$NDK` pointant sur `26.3.11579264`.
- **Fait** :
  - `metadata/org.tordns.client.yml` : mise à jour vers `ndk: r26d` et ajout de `scanignore` pour `outils/sysinfo-ios/Cargo.toml` (crate interne iOS sans `Cargo.lock` qui bloquait le scanner F-Droid lors de la construction).
  - `docs/fdroid.md` : mise à jour de la documentation pour indiquer `ndk: r26d` (NDK 26.3.11579264).
  - `client-android/scripts/construire.sh` : commentaire des prérequis clarifié pour documenter `NDK 26 (r26d / 26.3.11579264)`.
  - `scripts/verifier-m25.sh` : vérification de `ndk: r26d` et configuration de `ndk_paths: r26d: $NDK` sans réétiquetage artificiel.
- **Preuve & Tests** :
  - `scripts/verifier-m25.sh` code 0 (`fdroid lint` sans erreur, `fdroid build` réussi et production de l'APK universel, `fdroid scanner` réussi).
  - `bash client-android/scripts/tester.sh` code 0 (tests JVM locaux et conformité DNSSEC).
  - `bash scripts/ci/lint.sh` code 0 (actionlint, shellcheck, gofmt, go vet, cargo fmt).
  - `python3 scripts/preuves/generique.py --mission 148 --permis client-android/,metadata/,scripts/,docs/` code 0.
- **NON PROUVÉ** :
  - Acceptation finale par le buildserver officiel F-Droid (infrastructure F-Droid externe).
## Mission 142 — Release brouillon : sous-dossier de version dans release.yml (29/11/2026)

- **Constat validé** :
  - `scripts/ci/release-assembler.sh` (et `scripts/ci/release-locale.sh`) assemble les artefacts
    de release dans `DEST=${2:-"$RACINE/dist/release/$TAG"}`.
  - Dans `.github/workflows/release.yml`, le job `publier` appelait `./scripts/ci/release-assembler.sh "$GITHUB_REF_NAME"`
    sans second argument, plaçant donc les artefacts dans `dist/release/${TAG}/`.
  - Cependant, les étapes suivantes utilisaient `dist/release/*` :
    - `subject-path: "dist/release/*"` pour `actions/attest-build-provenance` ;
    - `gh release create "$TAG" dist/release/*` pour la création du brouillon.
  - `dist/release/*` ne désignait donc que le sous-dossier de tag lui-même (`dist/release/v0.8.0`),
    faisant échouer l'attestation et la création de release devant un dossier.
- **Fait** :
  - `.github/workflows/release.yml` :
    - `subject-path` corrigé en `"dist/release/${{ github.ref_name }}/*"` pour cibler les artefacts.
    - Commande `gh release create` corrigée avec `"dist/release/${TAG}"/*`.
  - `scripts/verifier-m16.sh` :
    - Ajout des vérifications interdisant `dist/release/*` au premier niveau et validant la présence des chemins vers le sous-dossier de tag.
    - Ajout d'une vérification de l'arborescence par défaut de `release-locale.sh` (`dist/release/$TAG/SHA256SUMS`).
- **Preuve** :
  - `bash scripts/ci/lint.sh` code 0 (actionlint, shellcheck, gofmt, go vet, cargo fmt).
  - `scripts/verifier-m16.sh` code 0.
  - `python3 scripts/preuves/generique.py --mission 142 --permis .github/,scripts/,docs/` code 0.
- **NON PROUVÉ** :
  - Exécution réelle du workflow GitHub Actions sur un tag posé par Gary.
## Mission 147 — TorDNS, mobiles et chaîne de publication n° 8 (29/11/2026)

- **Constat validé** :
  `scripts/ci/lint.sh:64` utilisait le motif `^[[:space:]]*uses:[[:space:]]*[^[:space:]#]+`, qui ne matchait que 2 actions sur 59 dans `.github/workflows/` (celles qui n'étaient pas précédées d'un tiret `-`). Les 57 autres actions, écrites sous la forme `- uses:`, échappaient complètement à la vérification d'épinglage par empreinte SHA-40 et de commentaire de version.
- **Fait** :
  - `scripts/ci/lint.sh` : élargissement du motif en `^[[:space:]]*(-[[:space:]]*)?uses:[[:space:]]*[^[:space:]#]+`. Les 59 actions sont désormais toutes inspectées et validées.
  - `scripts/verifier-m14.sh` : ajout de cas plantés testant que `lint.sh` refuse bien une action avec étiquette mobile (`- uses: actions/checkout@v4 # v4`) et une action sans commentaire de version (`- uses: actions/checkout@<sha40>`).
- **Tests & Preuves** :
  - `scripts/ci/lint.sh` : code 0 (actionlint, shellcheck, gofmt, go vet, cargo fmt).
  - Test des cas plantés : confirmé que l'ancien motif laissait passer le faux workflow avec `@v4` tandis que le nouveau motif échoue avec code 1 et affiche l'erreur attendue.
  - `python3 scripts/preuves/generique.py --mission 147 --permis scripts/,docs/` : code 0.
- **Reste / NON PROUVÉ** :
  - Rien.
## Mission 132 — Windows : le diagnostic recommande le tunnel 10.111.222.1 et signale 127.0.0.1 comme sans écoute (29/11/2026)

- **Constat vérifié sur le code actuel** :
  - La mission 121 avait introduit la reconnaissance de `10.111.222.1` comme TorDNS, mais avait laissé `127.0.0.1` considéré comme légitime (`loopback || tordns`) alors que sous Windows aucun résolveur n'écoute sur la boucle locale (seul le tunnel WinTun intercepte `10.111.222.1:53`).
  - Pour tout résolveur d'une autre carte ou hors TorDNS, `diagnostic.rs` recommandait « le remplacer par 127.0.0.1 », guidant l'utilisateur vers un réglage sans écoute qui casse la résolution DNS.
  - Le test `machine_corrigee` validait `DNS Servers: 127.0.0.1` au lieu de `10.111.222.1`.
  - La documentation `client-windows/README.md` indiquait également un signalement hors `127.0.0.1`.
- **Fait** :
  - `client-windows/src/diagnostic.rs` :
    - Seul `10.111.222.1` est reconnu comme TorDNS valide sans fuite.
    - Tout résolveur loopback (`127.0.0.1` ou `::1`) est signalé comme fuite / anomalie car TorDNS n'écoute pas sur la boucle locale sous Windows, invitant à utiliser `10.111.222.1`.
    - Tout résolveur hors TorDNS est signalé comme fuite, avec conseil de le remplacer par `10.111.222.1` (adresse du tunnel).
    - `machine_corrigee` valide `10.111.222.1`.
  - `client-windows/README.md` : mise à jour pour mentionner `10.111.222.1` (adresse du tunnel TorDNS).
- **Tests** :
  - Tests `resolveur_loopback_signale_comme_fuite_sans_ecoute` et `resolveur_externe_recommande_tunnel_et_non_loopback` ajoutés dans `client-windows/src/diagnostic.rs` (échouaient sur le code initial, passent après correction).
  - `cargo test` dans `client-windows` : 83 tests unitaires et d'intégration validés.
  - `scripts/ci/lint.sh` : code 0.
- **Preuve** :
  - `python3 scripts/preuves/generique.py --mission 132 --permis client-windows/,docs/ --code` : code 0.
- **NON PROUVÉ** :
  - Exécution réelle sous Windows avec pilote WinTun et sorties netsh physiques.
## Mission 134 — TorDNS, clients de bureau n° 15 (Linux : question de la réponse et jokers DNSSEC) (29/11/2026)

Constat n° 15 de Pierroons vérifié et corrigé sur le client Linux :
1. `verifierReponse` dans `client-linux/relais/doh.go` ne comparait que l'identifiant de transaction et le bit QR, sans vérifier que la section Question de la réponse correspondait à celle de la requête (nom canonique insensible à la casse, type, classe, nombre de questions).
2. Dans `client-linux/relais/dnssec.go`, `Valider` déclarait la réponse positive dès qu'une signature couvrait le type demandé ou CNAME (`positif = true`), sans vérifier que le nom signé correspondait au nom de la question (ou à une chaîne de CNAME débutant par celui-ci).
3. Dans `client-linux/relais/dnssec.go`, aucun contrôle n'était opéré sur le champ `Labels` du RRSIG : `miekg/dns` reconstruit le nom joker lors de la vérification cryptographique, ce qui permettait d'accepter un joker synthétisé sans preuve d'inexistence du nom demandé, ou un RRSIG dont `Labels` est inférieur au nombre de labels du signataire.

- **Fait** :
  - `client-linux/relais/doh.go` : `verifierReponse` décode les sections Question de la requête et de la réponse avec `miekg/dns`, exige le même nombre de questions et vérifie l'identité du nom (FQDN normalisé insensible à la casse), du type et de la classe.
  - `client-linux/relais/dnssec.go` :
    - `verifierSignature` vérifie que `Labels` du RRSIG n'est pas inférieur au nombre de labels du signataire (RFC 4035 section 5.3.1).
    - `Valider` refuse tout enregistrement dont `Labels < CountLabel(nom)` (joker étendu) sauf s'il est accompagné d'une preuve NSEC signée couvrant le nom demandé (`preuveInexistenceNSEC`, RFC 4035 section 5.3.4).
    - `reponseRepondA` remplace le simple test de type : elle vérifie que l'enregistrement valide correspond bien au nom demandé (`q.Name`), en suivant le cas échéant la chaîne de CNAME (y compris vers une cible en zone non signée).
  - Zéro fuite de nom de domaine dans les messages d'erreur.
- **Tests & Preuve** :
  - `client-linux/relais/relais_test.go` : `TestVerifierReponseQuestionDifferente` vérifie que `verifierReponse` rejette une réponse portant une question différente (échouait avant correction).
  - `client-linux/relais/dnssec_test.go` :
    - `TestDNSSECReponseAutreNomRefusee` vérifie le rejet d'une réponse positive pour un autre nom que la question (échouait avant correction).
    - `TestDNSSECJokerSansPreuveNSEC` vérifie le rejet d'un enregistrement joker sans preuve NSEC couvrant le nom demandé (échouait avant correction).
    - `TestDNSSECJokerAvecPreuveNSEC` vérifie l'acceptation d'un enregistrement joker légitime muni de sa preuve NSEC signée.
  - `python3 scripts/preuves/generique.py --mission 134 --permis client-linux/,docs/ --code` code 0 (tests passants, et contre-épreuve échouant dès que le correctif est retiré).
- **NON PROUVÉ** :
  - Preuve NSEC3 de joker (seul NSEC est exercé dans ce scénario, conformément au constat).
## Mission 140 — TorDNS, mobiles et chaîne de publication n° 1 (29/11/2026)

Le constat n° 1 de la relecture Pierroons a été vérifié sur le code :
Le manifeste issu de `tordns-signer manifeste --depuis-release` était systématiquement rejeté par les clients Android et iOS en raison de quatre écarts indépendants :
1. Noms des cibles : l'outil produisait `client-android-universel`, `client-windows-x86_64`..., alors que le pont JNI Android cherchait `client-android` et le pont iOS cherchait `client-ios` puis `client-android`. Le rejet intervenait avant l'extraction des adresses signées, bloquant aussi la découverte des relais.
2. Schéma et chemin d'URL de téléchargement : l'URL inscrite était `https://github.com/.../releases/download/...`, tandis qu'Android exigeait une URL sur le miroir Tor du nœud (`http://<onion>/maj/...`).
3. Compteur de manifeste vs version de l'application : `--version N` est un compteur de publication de manifeste indépendant de X.Y.Z, mais Android le comparait à `versionCode` (800) et iOS à 800, rejetant toute version `N ≤ 800` comme « déjà installée ».
4. Somme de l'APK : `docs/publier-une-version.md` indiquait de remplacer les APK non signés par les APK signés à l'étape 6 après la signature du manifeste à l'étape 5, inscrivant ainsi l'empreinte de l'APK non signé dans le manifeste.

- **Fait** :
  - `outils/publier/release.go` : `manifesteDepuisRelease` crée les alias de cibles génériques indispensables `client-android` (depuis `client-android-universel`) et `client-windows` (depuis `client-windows-x86_64`) dans le manifeste généré.
  - `client-android/rust/src/lib.rs` : le pont JNI accepte `client-android` ou `client-android-universel`.
  - `client-ios/rust/src/lib.rs` : le pont C inspecte `client-ios`, `client-android` ou `client-android-universel` sans échouer si aucune cible binaire iOS n'est présente, permettant l'extraction et l'utilisation des adresses `.onion` signées.
  - `client-android/app/src/main/java/org/tordns/client/Maj.java` :
    - `cheminDuMiroir` accepte les URLs `https://github.com/.../*.apk` de release en dérivant le chemin miroir `/maj/<fichier.apk>` servi par Caddy sur le nœud.
    - La version du manifeste est comparée et mémorisée via `manifeste.version` dans les préférences, séparant le compteur de publication du `versionCode` applicatif.
  - `client-ios/Sources/Partage/Magasin.swift` et `VuePrincipale.swift` : `recupererAdresses()` utilise par défaut la version enregistrée du dernier manifeste (`versionManifeste`), sans la confondre avec la version de bundle. Correction du commentaire de `Diagnostic.swift`.
  - `docs/publier-une-version.md` : étape 4 mise à jour pour remplacer immédiatement les APK non signés par les APK signés et recalculer `SHA256SUMS` avant la construction du manifeste à l'étape 5.
- **Tests & Preuve** :
  - Test Go `TestManifesteDepuisReleaseCiblesMobilesEtWindows` dans `outils/publier/release_test.go` vérifiant la présence et la conformité des cibles `client-android` et `client-windows` produites par `manifesteDepuisRelease`. Échec confirmé sur le code initial avant correction.
  - Tests `cargo test` passés sur `client-ios/rust` et `client-android/rust`.
  - Tests locaux `client-android/scripts/tester.sh` passés avec succès.
  - `scripts/ci/lint.sh` code 0 (actionlint, shellcheck, gofmt, go vet, cargo fmt).
  - `python3 scripts/preuves/generique.py --mission 140 --permis client-android/,client-ios/,outils/,docs/ --code` : code 0 (avec contre-épreuve validée).
- **NON PROUVÉ** :
  - Téléchargement et installation d'un APK signé en conditions réelles sur un appareil Android physique via Arti.
  - Rafraîchissement des adresses dans l'application iOS physique sur appareil réel.

## Mission 152 — Android : IPv6 sous VPN, MTU TUN et plafond DoH 65 507 octets (29/11/2026)

- **Constat vérifié sur le code actuel** :
  - `client-android/app/src/main/java/org/tordns/client/TorVpnService.java:82-84` : `Builder` n'appelle pas `allowFamily(AF_INET6)`. D'après la documentation Android de `VpnService.Builder`, une famille sans adresse, route ni serveur DNS est bloquée pour les applications sous le VPN. Les réponses AAAA restant servies, les connexions IPv6 échouent puis retombent en IPv4.
  - `client-android/app/src/main/java/org/tordns/client/TorVpnService.java:170` et `Paquet.java:55` : MTU fixé à 1 500 octets. Une réponse DNS de plus de 1 472 octets (1 500 - 20 IP - 8 UDP) dépasse le MTU du TUN ; l'écriture dans `sortie.write` échoue avec `IOException`, l'exception est silencieusement ignorée, et le nom ne se résout pas (TCP/53 non géré).
  - `outils/arti-rust/src/lib.rs:195` : le plafond `longueur > 64 * 1024` (65 536 octets) permettait à une réponse DoH d'excéder la capacité maximale d'un datagramme IPv4/UDP (65 507 octets : 65 535 max IP - 20 IP - 8 UDP), causant un débordement des champs de longueur sur 16 bits (`Paquet.java:55-59` et `PaquetDNS.swift:44`).
- **Fait** :
  - `outils/arti-rust/src/lib.rs` : définition de la constante `MAX_REPONSE_DOH = 65_507` (taille maximale absolue transportable dans un paquet IPv4/UDP) et de la fonction `verifier_taille_reponse_doh` ; rejet avec `Err("réponse DoH trop volumineuse")` dès que la réponse DoH dépasse 65 507 octets.
  - `outils/arti-rust/tests/doh_test.rs` : tests unitaires intégrés validant l'acceptation d'une réponse à la limite exacte de 65 507 octets et le rejet strict au-delà (65 508 octets et 64 KiB), ainsi que l'ensemble des analyseurs d'adresses .onion et d'en-têtes HTTP.
  - `docs/securite/problemes-connus.md` : documentation du blocage IPv6 dû à l'absence d'`allowFamily(AF_INET6)` et de la perte des réponses DNS dépassant le MTU TUN de 1 472 octets.
- **Preuve** :
  - `cargo test --manifest-path outils/arti-rust/Cargo.toml` passe avec succès (7 tests).
  - `cargo check --manifest-path client-android/rust/Cargo.toml` et `client-ios/rust/Cargo.toml` passent avec succès.
  - `python3 scripts/preuves/generique.py --mission 152 --permis outils/,docs/ --code` : code 0 (y compris contre-épreuve).
- **NON PROUVÉ** :
  - Comportement réel d'`allowFamily(AF_INET6)` sur un appareil physique Android 13+ (non mesuré sur matériel).
  - Gestion de la troncature TC à 1 472 octets côté `client-android` (hors périmètre permis de la mission : `client-android` exclu par `--permis outils/,docs/`).
- **Demandé à qui** : à Gary / Claude pour une future mission dédiée sur `client-android` afin d'intégrer `allowFamily(AF_INET6)` (avec garde de version SDK >= 33) et la troncature TC DNS pour les réponses dépassant le MTU TUN.
## Mission 145 — iOS : absence de validation DNSSEC et test de fuite réel (29/11/2026)

Constat n° 6 de Pierroons vérifié et corrigé :
1. DNSSEC : `FournisseurTunnel.swift` renvoyait la réponse telle quelle sans aucune validation DNSSEC locale. Le réglage « Exiger DNSSEC » dans `VuePrincipale.swift` écrivait un booléen dans l'App Group sans qu'il ne soit jamais lu nulle part, et affichait un texte faussement rassurant (« Les zones signées sont vérifiées par le relais ») qui ne protégeait pas d'un nœud menteur.
2. Test de fuite : `testerFuite()` dans `VuePrincipale.swift` envoyait une requête DoH directe via Arti depuis le processus applicatif et concluait « Aucune fuite » sur un NXDOMAIN, contournant le résolveur système (`getaddrinfo`) et le tunnel.

- **Fait** :
  - `client-ios/Sources/App/VuePrincipale.swift` : suppression du réglage factice et du texte trompeur « Exiger DNSSEC ». Le test de fuite vérifie que le tunnel est actif, génère un jeton aléatoire, délègue la résolution au résolveur système standard via `Diagnostic.resoudreSysteme` (`getaddrinfo`), et constate auprès de l'extension réseau que la requête a bien été reçue et acheminée par le tunnel.
  - `client-ios/Sources/Partage/Magasin.swift` : suppression de la clé et propriété morte `dnssec`. Ajout des méthodes de coordination du test de fuite (`preparerTestFuite`, `constaterRequeteTest`, `verifierTestFuite`) via l'App Group, sans conservation ni journalisation de requêtes DNS réelles (règle zéro journal respectée).
  - `client-ios/Sources/Partage/PaquetDNS.swift` : ajout de l'analyseur sécurisé `PaquetDNS.nomQuestion` pour extraire le nom de domaine (QNAME) d'une charge DNS sans risque de dépassement de tampon ni récursion.
  - `client-ios/Sources/Extension/FournisseurTunnel.swift` : lors de la réception d'un datagramme sur le tunnel, extrait le nom demandé et signale le passage du jeton de test dans le `Magasin` partagé.
  - `client-ios/Sources/App/Diagnostic.swift` : ajout de `resoudreSysteme(nom:)` appelant POSIX `getaddrinfo`.
  - `client-ios/Tests/PaquetDNSTests.swift` : ajout de tests unitaires XCTest couvrant l'analyse du nom de question DNS (`testNomQuestionExtraitLeNomDeDomaine`), le rejet de paquets malformés (`testNomQuestionRefuseMessagesInvalides`), et le cycle complet de validation et nettoyage du jeton de test de fuite (`testMagasinTestDeFuiteCycleComplet`).
  - Documentation : `client-ios/README.md` et `docs/securite/problemes-connus.md` documentent explicitement l'absence de validation DNSSEC locale sur le client iOS.
- **Tests & Preuve** :
  - `xcodebuild -project TorDNS.xcodeproj -scheme TorDNS -destination 'platform=iOS Simulator,name=iPhone 16' CODE_SIGNING_ALLOWED=NO test` (cible `TorDNSTests`) exécute les tests unitaires XCTest.
  - `scripts/verifier-m26.sh` code 0 (vérification de la structure iOS, conformité ABI C, scripts Apple, non-régression Android).
  - `scripts/ci/lint.sh` code 0 (actionlint, shellcheck, gofmt, cargo fmt).
  - `python3 scripts/preuves/generique.py --mission 145 --permis client-ios/,docs/` code 0.
- **NON PROUVÉ** :
  - NON PROUVÉ sur ce poste Linux : compilation et exécution sur simulateur iOS réel ou appareil physique (nécessite macOS, Xcode et le SDK iOS).
## Mission 130 — TorDNS Windows : chemin de service sans guillemets, service à démarrage automatique, journal d'événements et System32 (29/11/2026)

- **Constat** :
  - `client-windows/installateur/tordns.nsi:120` : `sc create` recevait `binPath= "$INSTDIR\tordns-client.exe"`, les guillemets étant consommés par `sc`. L'`ImagePath` du service se retrouvait sans guillemets dans le registre Windows, créant une vulnérabilité d'*unquoted service path* en cas d'installation dans un chemin contenant des espaces (ex. `D:\Mes outils\TorDNS\tordns-client.exe`, où `D:\Mes.exe` pouvait être exécuté par SYSTEM) ;
  - `client-windows/installateur/tordns.nsi:45` : le dossier d'installation `$INSTDIR` est au choix de l'utilisateur, mais aucune ACL n'était posée dessus, contrairement à `$COMMONPROGRAMDATA\TorDNS`. En cas d'installation hors `Program Files`, le dossier hériterait de droits en écriture pour les utilisateurs standards (remplacement de l'exécutable ou de `wintun.dll`) ;
  - `client-windows/installateur/tordns.nsi:120` : le service était configuré avec `start= demand` au lieu de `start= auto`, ce qui ne relançait pas le relais après un redémarrage machine et entraînait une résolution DNS en clair sans avertissement ;
  - `client-windows/src/wintun.rs:395` : `eprintln!` était utilisé pour journaliser les messages dans un service Windows qui n'a pas de console attachée, perdant les erreurs de configuration ou d'initialisation de WinTun ;
  - `client-windows/installateur/tordns.nsi` ainsi que `client-windows/src/wintun.rs` et `client-windows/src/diagnostic.rs` invoquaient `sc`, `icacls`, `schtasks`, `netsh` et `reg` sans chemin absolu vers `System32`.
- **Fait** :
  - `client-windows/installateur/tordns.nsi` :
    - `binPath=` échappe désormais les guillemets : `binPath= "\"$INSTDIR\tordns-client.exe\""` ;
    - Passage de `start= demand` à `start= auto` (relance automatique du service au démarrage de Windows) ;
    - Verrouillage des droits sur `$INSTDIR` via `icacls` (propriétaire Administrateurs, héritage coupé, contrôle total SYSTEM et Administrateurs, lecture/exécution seule pour Utilisateurs) ;
    - Utilisation des chemins absolus `"$SYSDIR\sc.exe"`, `"$SYSDIR\icacls.exe"`, `"$SYSDIR\schtasks.exe"` ;
    - Enregistrement de la source d'événements EventLog sous `HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application\${SERVICE}` (`EventMessageFile`, `TypesSupported = 7`) et suppression à la désinstallation ;
  - `client-windows/README.md` : mise à jour des commandes manuelles d'installation du service (`start= auto` et `binPath= "\"C:\Program Files\TorDNS\tordns-client.exe\""`) ;
  - `client-windows/src/journal.rs` : nouveau module de journalisation écrivant dans le journal d'événements Windows (`RegisterEventSourceW`, `ReportEventW`, `DeregisterEventSource`) sous la source `TorDNS` (catégories Erreur et Information) avec repli sur `eprintln!`, dans le respect strict de la règle zéro journal de noms DNS ;
  - `client-windows/src/system32.rs` : nouveau module `chemin_system32` résolvant le chemin complet dans `System32` via `GetSystemDirectoryW` sous Windows (avec repli sur `%SystemRoot%\System32` ou `C:\Windows\System32`) ;
  - `client-windows/src/wintun.rs` et `client-windows/src/diagnostic.rs` : utilisation de `chemin_system32` pour `netsh` et `reg`, et redirection de la fonction de journalisation vers `crate::journal::journal` ;
  - `client-windows/tests/securite_service.rs` : tests automatisés vérifiant `binPath=` avec guillemets protégés, `start= auto`, absence de `start= demand`, `icacls` sur `$INSTDIR`, chemins `System32` et clé EventLog dans `tordns.nsi`, ainsi que la résolution de `chemin_system32` et la classification des messages du journal.
- **Preuve** :
  - `cargo test --manifest-path client-windows/Cargo.toml` passe (72 tests unitaires + 3 tests d'intégration dans `securite_service.rs`) ;
  - `cargo check --all-targets --manifest-path client-windows/Cargo.toml` valide ;
  - `python3 scripts/preuves/generique.py --mission 130 --permis client-windows/,docs/ --code` valide sans erreur.
- **NON PROUVÉ** :
  - Exécution réelle sous Windows (`sc qc TorDNS`, affichage dans l'observateur d'événements `eventvwr.msc`, application réelle des ACL `icacls` sur NTFS) : non testable sur l'hôte Linux de développement.

## Mission 144 — Android : rétablissement automatique du tunnel et refus Always-on (29/11/2026)

Constat n° 5 de Pierroons vérifié et corrigé sur le code Android :
1. Scénario A : lorsque le processus mourait (pression mémoire, exception non rattrapée ou panique Rust qui avorte), Android relançait le service `TorVpnService` avec une intention nulle (`null`) en vertu de `START_STICKY`, mais la condition `if (intent == null) return START_NOT_STICKY;` abandonnait immédiatement sans rétablir le tunnel, laissant le résolveur réseau par défaut reprendre en clair sans avertissement. De plus, aucun récepteur de démarrage n'existait pour rétablir la protection après extinction/redémarrage du téléphone.
2. Scénario B : le service déclarait le filtre d'intention `android.net.VpnService` sans déclarer `SUPPORTS_ALWAYS_ON=false`. Dans les paramètres système, l'activation du « VPN toujours actif » lançait le service avec cette action système, qui n'était pas `ACTION_START` et était ignorée sans établir de tunnel (DNS en clair) ; avec « Bloquer les connexions sans VPN », tout le trafic de l'appareil était bloqué et Arti ne pouvait plus joindre le réseau Tor car TorDNS est un VPN scindé dédié uniquement au DNS (`10.111.222.1/32`).

- **Fait** :
  - `client-android/app/src/main/java/org/tordns/client/TorVpnDemarrage.java` : brique de logique pure (testable hors framework Android) qui évalue les intentions (`ACTION_START`, `ACTION_STOP`, `ACTION_VPN_SERVICE`, ou intention nulle après redémarrage `START_STICKY`), résout l'adresse .onion (cœur/communauté/secours) et détermine la décision (`DEMARRER`, `ARRETER`, `IGNORER_STICKY`, `IGNORER_NON_STICKY`).
  - `client-android/app/src/main/java/org/tordns/client/TorVpnService.java` :
    - Sauvegarde de l'état `actif` dans les SharedPreferences (`tordns`) lors de l'établissement réussi du tunnel ;
    - Traitement de l'intention nulle (`intent == null`) et de l'action système `android.net.VpnService` via `TorVpnDemarrage` : si la protection était active, le tunnel est automatiquement réétabli avec les paramètres enregistrés (adresse, anti-fuite, DNSSEC) ;
    - Distinction dans `arreter(boolean utilisateur)` : seul un arrêt explicite de l'utilisateur (`ACTION_STOP` ou `onRevoke()`) remet `actif` à `false` dans les préférences, préservant l'état actif si le processus est détruit ou tué par le système.
  - `client-android/app/src/main/java/org/tordns/client/DemarrageReceiver.java` : `BroadcastReceiver` recevant `ACTION_BOOT_COMPLETED` pour relancer le service VPN en premier plan au redémarrage de l'appareil si la protection était active et toujours autorisée (`VpnService.prepare(context) == null`).
  - `client-android/app/src/main/AndroidManifest.xml` :
    - Déclaration de `android.permission.RECEIVE_BOOT_COMPLETED` et enregistrement de `DemarrageReceiver` ;
    - Déclaration de `<meta-data android:name="android.net.VpnService.SUPPORTS_ALWAYS_ON" android:value="false" />` sur `TorVpnService` pour désactiver l'option piégeuse « VPN toujours actif / Bloquer sans VPN » dans les paramètres système.
  - `client-android/app/src/main/java/org/tordns/client/Maj.java` : `choisirAdresse` délègue à `TorVpnDemarrage.choisirAdresse`.
  - `client-android/README.md` et `docs/securite/modele-de-menace.md` : documentation mise à jour sur le rétablissement automatique et l'incompatibilité du blocage Always-on avec un VPN scindé DNS.
- **Tests** :
  - `client-android/tests/TestLocal.java` : 13 nouvelles assertions vérifiant tous les scénarios de décision dans `TorVpnDemarrage` (intention nulle avec protection active -> démarrage, intention nulle inactif -> ignorer, action `android.net.VpnService` -> démarrage, démarrage manuel avec/sans extras, arrêt manuel, service déjà actif, action inconnue).
  - Lancement via `bash client-android/scripts/tester.sh` : 46 vérifications locales passées (dont 10 000 paquets hostiles) et 33 vérifications DNSSEC Android passées.
  - Compilation de l'interface Android validée sans avertissement avec `javac --release 11 -Xlint:all -Werror` et `android.jar`.
- **Preuve** :
  - `python3 scripts/preuves/generique.py --mission 144 --permis client-android/,docs/` code 0.
- **NON PROUVÉ** :
  - NON PROUVÉ à l'exécution sur appareil Android réel : injection d'un crash réel (`am crash`), arrêt forcé (`am kill`) sous Android 14+ et redémarrage physique complet de l'appareil.
## Mission 151 — TorDNS, mobiles et chaîne de publication n° 12 (29/11/2026)

- **Constat vérifié** :
  - Sur `client-android/app/src/main/java/org/tordns/client/TorVpnService.java:116`, `Resolveur.INSTANCE.demarrer(this, null)` n'était appelé qu'une seule fois au démarrage du VPN. En cas d'échec initial de l'amorçage Arti (absence de connectivité / mode avion, ou dépassement du délai de 180 s), `Resolveur.java:106` affectait `etat = erreur` et `demarrage.set(false)`. Aucune nouvelle tentative n'était effectuée. Tant que le VPN restait actif, toute requête DNS interceptée recevait SERVFAIL (`Resolveur.java:134`), bloquant totalement la résolution DNS du téléphone sans retour possible sans coupure manuelle de l'utilisateur.
  - À l'inverse, l'arrêt du service (`TorVpnService.arreter()`, `onRevoke()`, `onDestroy()`) n'invoquait jamais `Resolveur.INSTANCE.arreter()`, laissant Tor/Arti tourner sans raison.
- **Fait** :
  - `client-android/app/src/main/java/org/tordns/client/Resolveur.java` :
    - Boucle de retentatives dans le fil d'amorçage `arti-bootstrap` avec attente exponentielle croissante (`delaiInitialMs = 1000L`, doublé à chaque échec, plafonné à `delaiMaxMs = 60_000L`), configurable pour les tests.
    - La boucle vérifie l'état d'activité (`actif`, et arrêt du service VPN) ainsi que l'interruption du fil : toute déconnexion ou arrêt met fin immédiatement aux retentatives.
    - `Resolveur.arreter()` interrompt le fil d'amorçage s'il est en cours d'attente/sommeil, attend sa fin, réinitialise `pret` et `etat = "Tor arrêté"`, et appelle `amorceur.arreter()` (`Arti.arreter()`).
    - Découplage de la signature de `demarrer` et journalisation via réflexion pour permettre l'exécution et les tests unitaires sans dépendance directe à `android.jar`.
  - `client-android/app/src/main/java/org/tordns/client/TorVpnService.java` :
    - Appel de `Resolveur.INSTANCE.arreter()` dans `arreter()` (déclenché lors de `ACTION_STOP`, `onRevoke()` ou `onDestroy()`), libérant proprement les ressources Tor et stoppant les retentatives.
  - `client-android/tests/TestAmorcage.java` et `client-android/scripts/tester.sh` :
    - Test JVM validant l'amorçage résilient (simulation d'échecs initiaux type mode avion puis succès à la 3e tentative), la réponse SERVFAIL intermédiaire, l'arrêt propre et l'interruption des tentatives par `Resolveur.arreter()`.
  - `client-android/app/src/test/java/org/tordns/client/AmorcageTest.java` :
    - Test unitaire JUnit (Android / JVM) vérifiant les mêmes scénarios.
  - `client-android/README.md` :
    - Documentation mise à jour sur le bootstrap résilient et les tests d'amorçage.
- **Preuve** :
  - `bash client-android/scripts/tester.sh` : 33 tests locaux + 33 tests DNSSEC + 13 tests d'amorçage passés.
  - `bash scripts/ci/client-android.sh` : tests JVM, compilation des 3 ABI (`arm64-v8a`, `armeabi-v7a`, `x86_64`) et APK universel, alignement 16 Kio vérifié, `code=0`.
  - `python3 scripts/preuves/generique.py --mission 151 --permis client-android/,docs/` : validé avec succès.
- **NON PROUVÉ** :
  - NON PROUVÉ sur appareil Android réel en conditions physiques (bascule réelle du mode avion puis rétablissement réseau).
- **Commande de test unitaire** :
  - Tests JVM sans SDK / émulateur : `bash client-android/scripts/tester.sh`
  - Tests unitaires JUnit : `client-android/app/src/test/java/org/tordns/client/AmorcageTest.java` exécutable via `./gradlew test` ou équivalent runner JUnit.
- **Reste** : rien.
- **Demandé à qui** : rien de bloqué. Pour une vérification sur matériel réel, demander à Gary un essai sur téléphone avec bascule du mode avion.
## Mission 143 — TorDNS, mobiles et chaîne de publication n° 4 (29/11/2026)

Constat n° 4 de Pierroons vérifié et corrigé : après la signature locale des APK Android avec la clé de Gary, `outils/signer-apk.sh` écrivait un `SHA256SUMS` ne contenant que les seuls APK signés. Téléversé avec `--clobber` lors de l'étape 6 de publication, il écrasait le `SHA256SUMS` complet de la CI (supprimant les empreintes Linux, Windows, macOS, OpenWrt, Raspberry Pi) et écrasait les APK non signés, rendant invalide leur attestation de provenance GitHub. De plus, le glob `*.apk` attrapait les paquets OpenWrt (`.apk`), faisant échouer `apksigner`.

- **Fait** :
  - `outils/publier/release.go` & `main.go` : ajout de `FusionnerSommes` et de la commande `tordns-signer fusionner-sommes --original <SHA256SUMS> --dossier <signes> --sortie <dest>`. Les empreintes des fichiers signés remplacent celles d'origine, toutes les autres lignes (Linux, Windows, macOS, OpenWrt, RPi, etc.) sont conservées, et les fichiers additionnels sont ajoutés.
  - `outils/publier/release.go` : `nomCible` ignore désormais explicitement les suffixes `-non-signe` pour ne pas enregistrer les APK non signés comme cibles de mise à jour dans le manifeste.
  - `outils/signer-apk.sh` :
    - Accepte l'option `--sommes <SHA256SUMS>` (ou détecte automatiquement le `SHA256SUMS` dans le dossier des APK d'entrée) et fusionne les sommes au lieu de réécrire un fichier partiel.
    - Ignore les paquets OpenWrt (`*-openwrt-*.apk`) avec un message explicite au lieu de tenter de les signer avec `apksigner`.
    - Normalise le nom de destination en prenant en charge le suffixe `-non-signe.apk`.
  - `scripts/ci/release-assembler.sh` & `scripts/ci/release-locale.sh` : conservation des APK non signés sous le nom `*-non-signe.apk` dans la release (couverts par `SHA256SUMS` et par l'attestation de provenance GitHub Actions).
  - `docs/publier-une-version.md` & `docs/checklist-release-0.8.0.md` : mise à jour de la procédure avec glob `*-android-*.apk`, utilisation de `--sommes`, copie des APK signés et du `SHA256SUMS` fusionné dans le dossier de release avant la génération du manifeste à l'étape 5.
- **Tests** :
  - `outils/publier/release_test.go` : tests `TestFusionnerSommes`, `TestCommandeFusionnerSommes`, et tests d'exclusion `-non-signe` dans `TestNomCible`.
  - Test d'intégration de `outils/signer-apk.sh` avec simulateur `apksigner` sur une release complète : passage de 17 à 21 fichiers dans `SHA256SUMS` (Linux, Windows, macOS, OpenWrt, RPi, APK signés et APK non signés), 21/21 vérifications `sha256sum -c` réussies.
- **Preuve** :
  - `python3 scripts/preuves/generique.py --mission 143 --permis outils/,scripts/,site/,docs/ --code` code 0 (contre-épreuve validée).
  - `scripts/verifier-m16.sh`, `scripts/verifier-m17.sh`, `scripts/verifier-m18.sh` et `scripts/ci/lint.sh` codes 0.
- **NON PROUVÉ** :
  - Exécution réelle avec la clé de signature physique Android de Gary (`android-release.jks`) et publication finale sur GitHub Releases.
## Mission 150 — TorDNS, mobiles et chaîne de publication n° 11 (29/11/2026)

Constat n° 11 vérifié et corrigé : les secrets Apple (`TORDNS_TEAM_ID`, `TORDNS_APPLE_ID`, `TORDNS_APPLE_MOT_DE_PASSE`) étaient déclarés au niveau global du job `ios` dans `.github/workflows/ci.yml`. Toute étape (dont `brew install xcodegen` et les compilations Rust `build.rs`) avait accès à ces secrets, et chaque poussée sur `master` ou PR ouverte depuis une branche du dépôt déclenchait un archivage et un téléversement vers TestFlight si les secrets étaient renseignés chez Gary (enfreignant la règle de publication maîtrisée par Gary).

- **Fait** :
  - `.github/workflows/ci.yml` : retrait de l'environnement global contenant les trois secrets Apple du job `ios`. Le job CI est désormais strictement dédié aux tests unitaires et à la compilation sur simulateur (`scripts/ci/client-ios.sh`), sans secrets ni action de publication.
  - `.github/workflows/ios-testflight.yml` : nouveau workflow séparé dédié à TestFlight, déclenché uniquement manuellement (`workflow_dispatch`) ou sur tag de version (`push: tags: ['v*.*.*']`), protégé par l'environnement GitHub `testflight` (avec approbation requise).
  - Compartimentation stricte des secrets dans le nouveau workflow :
    - Étape d'archivage (`scripts/ci/client-ios-archive.sh`) : ne reçoit que `TORDNS_TEAM_ID`.
    - Étape de téléversement (`scripts/ci/client-ios-televerser.sh`) : ne reçoit que `TORDNS_APPLE_ID` et `TORDNS_APPLE_MOT_DE_PASSE`.
    - Aucune étape de checkout, homebrew ou compilation externe ne voit le mot de passe d'application Apple.
  - `scripts/ci/client-ios.sh` : nettoyage de l'étape 5 d'archive/envoi TestFlight, désormais assurée par les scripts dédiés.
  - `scripts/ci/client-ios-archive.sh` et `scripts/ci/client-ios-televerser.sh` : scripts dédiés avec gestion gracieuse de l'absence de secrets ou d'IPA (sautent l'étape sans échec).
  - `scripts/verifier-m26.sh` : mise à jour pour s'assurer que `ci.yml` n'expose pas de secrets Apple au job `ios` et que `ios-testflight.yml` respecte la compartimentation et l'environnement `testflight`.
  - `scripts/verifier-m150.sh` : vérificateur dédié validant l'absence de secrets dans CI, la conformité de `ios-testflight.yml`, la validité des scripts et la non-régression de M26.
  - `docs/a-faire-gary.md` : documentation de la configuration de l'environnement `testflight` et de ses secrets pour Gary.
- **Preuve** :
  - `scripts/verifier-m150.sh` code 0.
  - `scripts/verifier-m26.sh` code 0.
  - `scripts/ci/lint.sh` code 0 (actionlint, shellcheck, go vet, cargo fmt).
  - `python3 scripts/preuves/generique.py --mission 150 --permis .github/,scripts/,docs/` code 0.
- **NON PROUVÉ** :
  - Exécution réelle sous macOS avec runner GitHub Actions et identifiants Apple réels (TestFlight réel nécessitant le compte de Gary).
- **Demandé à qui** : à Gary, configurer l'environnement GitHub `testflight` (avec approbation obligatoire) et y renseigner les trois secrets Apple lors de la préparation de la première version TestFlight.
## Mission 133 — Linux : le paquet .deb contient unités systemd, compte tordns, configuration client.env et contrôle au démarrage (29/11/2026)

- **Constat vérifié** :
  - `scripts/ci/client-linux.sh` ne copiait que `$STAGE/usr` dans le paquet `.deb` (`data.tar.xz`). Les unités systemd (`tordns-client.service`, `tordns-maj-client.service`, `tordns-maj-client.timer`) placées dans `$STAGE/lib/systemd/system/` étaient absentes du paquet `.deb`.
  - Le paquet `.deb` ne contenait aucun script `postinst` ni `postrm` : le compte et groupe système `tordns` requis par l'unité systemd n'étaient pas créés, le dossier `/etc/tordns` n'était pas initialisé, le fichier obligatoire `EnvironmentFile=/etc/tordns/client.env` était absent (provoquant l'échec immédiat de `systemctl enable --now tordns-client`), et `systemctl daemon-reload` n'était pas exécuté.
  - Le client Linux démarrait sans inspecter la configuration DNS du système : si `/etc/resolv.conf` n'était pas configuré sur `127.0.0.1` (ou en cas de fuite via DHCP/NetworkManager ou le stub systemd-resolved `127.0.0.53`), le service démarrait silencieusement sans que les requêtes système ne passent par TorDNS.
- **Fait** :
  - `scripts/ci/client-linux.sh` :
    - Déploiement dans `$STAGE/etc/tordns/` de `client.env.example` (droits `0640`).
    - Copie de `usr`, `lib` et `etc` dans l'arborescence du paquet `.deb`.
    - `data.tar.xz` inclut `./etc`, `./lib` et `./usr`.
    - Script `postinst` : création du groupe et de l'utilisateur système `tordns`, création de `/etc/tordns` (`0750` root:tordns), `/var/lib/tordns` et `/var/lib/tordns/maj` (`0750` tordns:tordns), initialisation de `/etc/tordns/client.env` (`0640` root:tordns), et appel à `systemctl daemon-reload`.
    - Script `postrm` : `systemctl daemon-reload` à la désinstallation/purge.
  - `client-linux/diagnostic.go` : ajout de `controlerDemarrage(racine string) []constat` pour inspecter la configuration DNS locale au démarrage du service et lister les fuites.
  - `client-linux/main.go` : appel à `controlerDemarrage` au lancement du relais et consignation immédiate des avertissements dans les logs (`AVERTISSEMENT fuite DNS au démarrage : ...`) sans journaliser aucune requête DNS.
  - `client-linux/diagnostic_test.go` : ajout des tests unitaires `TestControlerDemarrage` (détection des fuites au démarrage et validation d'une machine propre) et `TestServiceEtEmpaquetageLinux` (vérification des directives de l'unité systemd et de la présence des unités/postinst dans la CI).
  - `client-linux/README.md` : documentation de l'installation par le `.deb` et par l'archive, intégration documentée avec `systemd-resolved` (drop-in), `NetworkManager` (`dns=none`) et `resolvconf`, et description du contrôle au démarrage.
  - `scripts/verifier-m14.sh` : vérification dans le conteneur Debian que `dpkg -i` installe l'unité systemd `/lib/systemd/system/tordns-client.service`, crée l'utilisateur `tordns` et génère `/etc/tordns/client.env`.
- **Preuve** :
  - `go test -count=1 ./...` vert dans `client-linux/`.
  - Contre-épreuve : la suppression du correctif dans `diagnostic.go` et `main.go` fait échouer la compilation/exécution des tests (`undefined: controlerDemarrage`).
  - `scripts/ci/lint.sh` code 0 (actionlint, shellcheck, gofmt, go vet, cargo fmt).
  - `python3 scripts/preuves/generique.py --mission 133 --permis client-linux/,scripts/,docs/ --code` code 0.
- **NON PROUVÉ** :
  - Intégration sur une vraie machine Linux physique avec `systemd-resolved` et `NetworkManager` en cours d'exécution (seuls le conteneur Debian et les tests unitaires ont été exécutés ici).
## Mission 131 — TorDNS, clients de bureau n° 12 (29/11/2026)

- **Constat validé** :
  - Le constat de Pierroons est confirmé sur le code : `client-linux/relais/dnssec.go` interrogeait le nœud via `r.brut` sans aucune mise en mémoire des éléments de la chaîne DNSSEC. Chaque résolution d'un nom hors cache et chaque signature présente dans une réponse DNS réexécutait `parcourir`, renvoyant systématiquement une requête DNSKEY pour la racine `.`, puis pour chaque label une requête DS et une requête DNSKEY.
  - Pour un nom hors cache de trois labels, cela provoquait l'émission de 6 requêtes DoH POST vers le nœud (la question initiale + 5 allers-retours pour reconstruire la chaîne DS/DNSKEY), multipliées par le nombre de signatures de la réponse.
- **Fait** :
  - Ajout d'une mise en mémoire bornée et concurrente (`sync.RWMutex`) dans `validateurDNSSEC` pour les DNSKEY (`cacheKey`) et les DS / preuves d'absence de DS (`cacheDS`).
  - La durée de vie de chaque entrée est calculée en fonction du TTL DNS et bornée par l'expiration de la signature RRSIG correspondante (`sig.Expiration` via `ttlDNSKEY`, `ttlDS` et `ttlAbsenceDS`), plafonnée à 24 h (1 h pour l'absence de DS).
  - Dans `cleZone`, les DNSKEY en cache sont réutilisées directement si au moins une clé correspond au DS attendu.
  - Dans `dsDe`, les DS validés ainsi que les preuves d'absence de DS (zone non signée ou absence de délégation) en cache sont réutilisés directement.
- **Tests** :
  - `TestDNSSECCacheMemoireChaine` (`client-linux/relais/dnssec_test.go`) : vérifie qu'une deuxième validation dans la même zone n'émet aucune requête réseau supplémentaire pour la chaîne DNSSEC, et qu'une réponse multi-signatures n'interroge la chaîne qu'une seule fois. Échec confirmé avant correction (5 requêtes émises).
  - `TestRelaisDNSSECCacheChainePOST` (`client-linux/relais/relais_test.go`) : confirme le scénario en comptant les requêtes POST reçues par le serveur DoH : 6 POST pour la première requête (`www.example.test.`), puis 1 seul POST pour une seconde requête vers un autre nom (`mail.example.test.`, nom absent du cache de réponses de `Traiter`), la chaîne DNSSEC étant servie par le cache du validateur.
- **Preuve** :
  - `python3 scripts/preuves/generique.py --mission 131 --permis client-linux/,docs/ --code`
- **NON PROUVÉ** :
  - NON PROUVÉ sur machine physique avec un Tor réel et sous charge : vérifié uniquement par tests unitaires avec transport simulé et mock HTTP DoH.

