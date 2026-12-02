# Calinda pour macOS

L'application macOS native, publiée pour la première fois avec la version 1.5.2 : le moteur
Rust de la version GNOME (`rust/annuaire-core`, `rust/annuaire-views`) derrière un pont
uniffi, et une interface SwiftUI. Elle a les mêmes écrans que la version GNOME (comptes,
ordinateurs et contacts, fiche et ses onglets, objets supprimés, import CSV et modifications
en masse, DNS et santé DNS, sécurité et délégation, stratégies de groupe et éditeur de leur
contenu, partages et droits NTFS), avec le même aperçu des écritures, l'historique et Cmd+Z ;
ce qui manque encore est listé à la fin. Tout ce qui est propre au Mac vit ici, dans un
workspace Cargo à part : les paquets Linux, l'archive des crates et la CI ne lisent que
`rust/`.

    macos/
      Cargo.toml, Cargo.lock    workspace (mêmes [patch.crates-io] que rust/)
      bridge/                   crate calinda-bridge : l'API offerte à Swift
        build.rs                embarque po/fr.po (sans msgfmt)
        src/lib.rs              initialisation, traduction, profils, ticket, diagnostic
        src/domain.rs           domaine ouvert, arbre
        src/dns.rs              fenêtre DNS : DnsState sur un fil propre à la fenêtre
        src/dns_writes.rs       dialogue d'un enregistrement, suppressions et corrections
        src/dns_health.rs       santé DNS : lecture sur le PDC, diagnostic, corrections
        src/gpo.rs              stratégies de groupe : GpoWindowModel, gestes, dialogues
        src/gpo_editor*.rs      éditeur de contenu d'une GPO : modèles, sécurité, préférences
        src/listing.rs          liste lue par paquets, tri d'annuaire-views
        src/machine.rs          convention des machines à états (voir plus bas)
        src/writes.rs           porte des écritures, historique, Cmd+Z, reprise
        src/sheet.rs            fiche d'un objet
        src/accounts.rs         actions sur les comptes : formulaires, sélection, suites
        src/sheet_account.rs    onglets de compte de la fiche, protection contre la suppression
        src/sheet_attributes.rs onglet « Attributs » de la fiche (éditeur d'attributs)
        src/security.rs         onglet « Sécurité » : droits, entrées, SDDL, délégation
        src/policy.rs           onglet « Stratégie » : stratégie résultante des GPO
        src/deleted.rs          fenêtre « Objets supprimés » et restauration
        src/bulk.rs             export, import CSV, modifications en masse, séries
        src/resolver.rs         SRV par DNS-SD (résolveurs par domaine de macOS)
        src/profiles.rs         profils en JSON sous ~/Library/Application Support/Calinda
        src/catalog.rs, kerberos.rs, error.rs, blocking.rs
      bindgen/                  uniffi-bindgen-swift, à la version du pont
      app/                      paquet SwiftPM
        Sources/CalindaBridge   liaisons générées (Generated/, hors dépôt) et identités
        Sources/Calinda         l'application
        Sources/calinda-essai   essais de bout en bout sans fenêtre
      build.sh                  tout, de la crate au bundle signé
      package.sh                l'image disque
      source-archive.sh         l'archive des sources (BUILDING-macOS.md.in : son mode d'emploi)

## Construire

Sur un Mac avec Xcode et une chaîne Rust (rustup, cible `aarch64-apple-darwin`) :

    macos/build.sh --test

produit `macos/build/Calinda.app` (signature ad hoc, identifiant
`io.github.f3nr1l.Calinda`) et `macos/build/calinda-essai`. Après une première construction,
`macos/app/Package.swift` s'ouvre dans Xcode. OpenSSL est compilé depuis ses sources et lié
statiquement (feature `vendored-openssl` du pont) : le binaire ne dépend que du système, ce
que la dernière ligne du script vérifie par `otool -L`.

Le paquet SwiftPM avec un bundle assemblé par le script a été préféré à un projet Xcode :
rien à générer ni à tenir à jour hors des sources, et la construction entière passe en ligne
de commande, par ssh.

## Empaqueter

    macos/package.sh

construit l'application puis `macos/build/Calinda-<version>-arm64.dmg` : l'image disque
habituelle, avec `Calinda.app` et un lien vers `/Applications` où la glisser. La signature
est ad hoc : l'image s'ouvre sans avertissement sur le Mac qui l'a construite, et Gatekeeper
la refuse sur un autre. La distribution demande un certificat Developer ID et la
notarisation de l'image ; les commandes sont en tête du script.

`macos/source-archive.sh` produit l'archive des sources,
`macos/build/calinda-<version>-macos-source.tar.xz`, avec les crates Rust copiées par
`cargo vendor` : l'application s'en construit hors ligne (`BUILDING-macOS.md` dans l'archive).
Si `cargo-vendor-filterer` est installé (`cargo install cargo-vendor-filterer`), seules les
crates des cibles macOS (arm64 et x86_64) sont gardées, les autres vidées ; sinon le script le
dit et copie celles de toutes les plateformes.

Installée dans `/Applications`, l'application range ses profils et son journal des écritures
dans `~/Library/Application Support/Calinda`, son cache dans `~/Library/Caches/Calinda`.

## Essayer

    calinda-essai resolve lab.test
    calinda-essai ticket lab.test Administrator < mot-de-passe
    calinda-essai run lab.test --container 'OU=Départs,OU=Labo,DC=lab,DC=test' --search dupont
    calinda-essai edit lab.test --dn 'CN=Alice Essai,OU=ef-essais,OU=Labo,DC=lab,DC=test' \
        --attribute description --value essai \
        --group 'CN=ef-groupe,OU=ef-essais,OU=Labo,DC=lab,DC=test' --member ef-bob
    calinda-essai dns lab.test --name dc1 --filter 192.168.1.27 --health
    calinda-essai accounts lab.test --dc dc1.lab.test --base 'OU=Labo,DC=lab,DC=test'
    calinda-essai gpo lab.test --steps read
    calinda-essai gpo lab.test --steps build,restore,clean --folder ~/essai-gpo \
        --principal 'Domain Adm' --unfilter 'Authenticated Users'
    calinda-essai gpo-edit lab.test --steps templates,raw,security,preferences,clean \
        --principal 'Domain Adm'
    calinda-essai dns-write lab.test --address 192.168.1.243 --address2 192.168.1.244 \
        --reverse 1.168.192.in-addr.arpa
    calinda-essai shares lab.test --server fs1.lab.test \
        --steps create,edit,rights,folders,ntfs,audit,propagate,undo,access,clean
    calinda-essai attributes lab.test --dc dc1.lab.test --base 'OU=Labo,DC=lab,DC=test'
    calinda-essai security lab.test --dc dc1.lab.test --base 'OU=Labo,DC=lab,DC=test'
    calinda-essai deleted lab.test --dc dc1.lab.test --base 'OU=Labo,DC=lab,DC=test'
    calinda-essai bulk lab.test --dc dc1.lab.test --base 'OU=Labo,DC=lab,DC=test'
    calinda-essai policy lab.test --dc dc1.lab.test --dn 'CN=Administrator,CN=Users,DC=lab,DC=test' \
        --computer dc1

Le troisième ouvre le domaine par le pont, lit l'arbre, un conteneur et une recherche, puis
donne les mesures (première mise à jour, durée, temps processeur, coût du passage de pont,
mémoire, fils restants après fermeture). Le quatrième passe par la porte des écritures comme
la fenêtre : fiche lue, valeur saisie, aperçu, application, relecture, « Annuler », relecture ;
puis un membre ajouté au groupe et retiré par Cmd+Z. Le cinquième joue les actions sur les
comptes comme la fenêtre, dans une OU `ec-essais` créée sous `--base` et retirée à la fin :
chaque formulaire rempli champ par champ (valeurs proposées affichées), refusé puis accepté,
aperçu, application, relecture par la fiche ; puis désactivation et « Annuler », mot de passe,
renommage, déplacement, suppression et Cmd+Z. Les mots de passe des comptes créés sont tirés
au hasard et jamais affichés. Ses profils et son journal des écritures vont dans un dossier
temporaire ; son profil y est rendu inscriptible.
Un autre essai (`dns-write`) joue les écritures de la fenêtre DNS et de la santé DNS
(`calinda-essai/EssaiDns.swift`), chacune relue par `dig` sur le DC des écritures ; il n'écrit
que des noms en `ex-` et n'en laisse aucun.

L'application se mesure elle-même sur demande (`app/Sources/Calinda/Trace.swift`) :

    CALINDA_TRACE=1 Calinda.app/Contents/MacOS/Calinda -CalindaOpen lab.test -CalindaSearch lab.test

`-CalindaTable swiftui` remplace la table NSTableView par la `Table` de SwiftUI, pour comparer.

## Réseau local

Lancée comme une application (Finder, `open`), Calinda relève de la confidentialité du réseau
local de macOS : tant que la demande « rechercher des appareils sur votre réseau local » n'a
pas été acceptée (Réglages Système, Confidentialité et sécurité, Réseau local), toute connexion
vers un DC du réseau local échoue par « No route to host », et l'écran dit qu'aucun contrôleur
n'a répondu. `Info.plist` porte le texte de cette demande (`NSLocalNetworkUsageDescription`).
Un outil en ligne de commande lancé depuis un terminal, comme `calinda-essai`, n'y est pas
soumis.

## Conventions du pont

Une machine à états d'`annuaire-views` (aperçu d'une écriture, et demain les autres) traverse
le pont toujours de la même façon ; `bridge/src/machine.rs` le dit en tête et `WritePreview`
(`bridge/src/writes.rs`) en est l'exemple :

1. Un objet uniffi garde la machine derrière un verrou ; Swift ne la voit jamais.
2. Les gestes de l'interface sont un enum d'événements (Appliquer, Arrêter, Fermé) donnés à
   `send(événement)`, synchrone, qui rend la liste des effets à exécuter dans l'ordre, sous
   forme d'enum d'enregistrements.
3. Un effet qui porte un travail bloquant (`Effect::Run(Job)`) ne traverse pas : l'objet le
   lance lui-même sur un fil nommé (`Jobs::spawn`), avec l'événement à rendre si le fil est
   perdu.
4. L'interface attend `next()` en boucle : les effets du prochain travail fini, une fois son
   événement traité par la machine ; `nil` quand plus rien ne tourne. La boucle reprend après
   un `send` qui a lancé un travail (`PreviewModel.awaitJobs` en Swift).
5. Un seul appelant de `next()` à la fois ; le verrou n'est jamais tenu pendant un `await`.
6. Un effet qui appelle une suite chez le pont porte un objet (une `Proposal` pour
   « Annuler »), jamais un type du moteur. Un changeset ne traverse jamais : ce que Swift peut
   proposer d'écrire, c'est une `Proposal` fabriquée par le pont, que `Domain::propose` envoie
   vers l'aperçu, une notice ou une alerte.
7. Ce qui bouge sans événement (progression d'une propagation) se lit par une méthode simple,
   interrogée tant que l'écran le montre.

Un modèle sans travaux propres (la fiche, `bridge/src/sheet.rs`) suit la forme voisine : un
objet, une méthode synchrone par geste qui rend ce qu'il faut montrer, une méthode `async`
par lecture, qui rend `nil` si une relecture l'a dépassée. Un secret ne traverse jamais dans
un enregistrement : la ligne porte un rang, et la valeur se demande à l'affichage
(`Sheet::reveal`).

Côté Swift, chaque fenêtre d'un domaine a sa `WriteDoor` (`Writes.swift`), posée par
`.writeDoor(door)` : feuille d'aperçu, annonce avec « Annuler », alertes, Cmd+Z. Une écriture
prévient les autres fenêtres du domaine par la notification `calindaObjectsWritten`, qui porte
aussi le rapport (`WrittenReport`, opaque) : les fenêtres DNS le donnent à
`DnsBrowser::after_write`, qui relit sur le DC des écritures les nœuds touchés. Le dialogue d'un
enregistrement DNS a sa propre porte, pour que l'aperçu vienne par-dessus lui.

Une feuille posée sur la fenêtre d'une porte passe par `.doorSheet(item:over:)` plutôt que par
`.sheet` : l'aperçu de cette porte attend qu'elle soit partie (événement de fin de la feuille,
sans délai fixe), et les alertes de la porte s'affichent sur elle tant qu'elle est là. Une
alerte posée sur une porte relayée dont la vue a disparu (formulaire fermé) passe à la porte
de la fenêtre ; une autre alerte de la fenêtre (`problem`) attend `door.uncovered`.

Cmd+Z va à la frappe quand le premier répondeur est un champ de texte qui a de quoi annuler
(`TextUndo`), sinon à la dernière écriture du domaine ; le titre de l'entrée vient alors de
`Domain::last_undo`.

## Actions sur les comptes

« Fichier > Nouveau » (⇧⌘N pour un utilisateur), le menu « Actions », le menu contextuel de la
table et de l'arbre et la touche Suppr ouvrent des feuilles. Un formulaire est tenu par le pont
(`AccountForm`) : chaque frappe y passe, qui rend les champs proposés (nom complet, identifiant,
UPN tant qu'ils ne sont pas saisis à la main) et ce qui refuse la saisie ; Swift les pose sans
repasser par la liaison du champ. Les mots de passe ne traversent qu'à « Continuer », en octets,
une fois le reste accepté, et les champs sont vidés quelle que soit la réponse. L'aperçu s'ouvre
par-dessus le formulaire, qui garde sa saisie jusqu'à l'écriture ; l'annonce qui suit va à la
fenêtre. Ce qui suit une création (protection d'une OU, droits du joigneur d'un ordinateur) est
un second aperçu, sur la fenêtre. La suppression demande de saisir le nom de l'objet ou le
nombre d'objets, dans une feuille plutôt qu'une alerte, pour que « Supprimer » s'active
sûrement pendant la frappe.

## Stratégies de groupe

La commande `gpo` pilote la fenêtre « Stratégies de groupe » comme elle le fait : lectures
de l'annuaire, du SYSVOL du PDC puis des autres DC, détail des nœuds ; ses étapes d'écriture
(`build`, `restore`, `orphan`, `clean`, en tête de `calinda-essai/Gpo.swift`) passent chaque
geste par l'aperçu, sur des GPO `eg-…` et sous l'OU `--ou` (par défaut `eg-essais`), qui doit
exister. Le retrait de tous les dossiers orphelins n'y est montré qu'en aperçu : d'autres
peuvent être là.

## Éditeur de contenu d'une GPO

« Modifier le contenu… » ouvre une fenêtre par GPO ; « Paramètres de sécurité… » ouvre la même,
sur ses paramètres de sécurité. C'est une fenêtre AppKit au contenu SwiftUI, pour que sa
fermeture avec un brouillon modifié pose la question (`windowShouldClose`) ; elle se ferme avec
la fenêtre « Stratégies de groupe » de son domaine. L'arbre de la GPMC est un `NSOutlineView` ;
à droite, la page du nœud choisi : liste des stratégies d'une catégorie (table native, recherche,
filtre « configurées seulement »), entrées brutes du `Registry.pol`, stratégies de comptes,
droits, groupes restreints, éléments d'une famille de préférences. Fiche d'une stratégie,
saisie brute, réglage de sécurité, comptes et groupes d'un réglage, élément de préférence et
filtre de ciblage s'ouvrent en feuilles. La barre du bas dit le brouillon ; Cmd+S prépare
l'écriture par le pont et la fait passer par l'aperçu, Cmd+R relit (après avoir demandé),
Cmd+F cherche.

Le pont (`GpoContentEditor`) tient l'`EditorModel` et les trois sections derrière un verrou et
suit la convention des machines pour ses lectures : fichiers de la GPO, puis magasin central,
paramètres de sécurité et nom NetBIOS, chacun sur un fil. Les champs d'un élément de préférence
traversent en liste (identifiant, libellé, genre, valeur, erreur) : une seule feuille sert aux
quatre familles. La commande `gpo-edit` de `calinda-essai` joue chaque geste sur une GPO `ee-…`
qu'elle crée, et la retire à l'étape `clean` (voir l'en-tête de `calinda-essai/GpoEdit.swift`).

## Partages

« Partages » (Opt-Cmd-S depuis un domaine) liste les partages d'un serveur de fichiers, les
crée, les modifie, les supprime et change leurs permissions (`bridge/src/shares.rs`). Les
dossiers d'un partage s'ouvrent dans une fenêtre à part (`bridge/src/ntfs.rs`) : la session
SMB y est tenue par le pont et fermée avec la fenêtre ; la sécurité NTFS d'un dossier ou d'un
fichier (entrées, héritage, propriétaire, audit) et l'accès effectif s'ouvrent en feuilles. Une
écriture qui se propage est comptée et confirmée avant l'aperçu, qui montre la progression,
« Arrêter » puis « Reprendre ». La recherche d'un compte ou d'un groupe est une seule, celle
du pont (`PrincipalSearch`). La commande `shares` de `calinda-essai` joue chaque geste sur un
partage `ep-…` (voir l'en-tête de `calinda-essai/Shares.swift`).

## Objets de l'annuaire

La fiche a ses onglets « Attributs » (tous les attributs décodés par syntaxe, valeurs d'un
attribut, classes auxiliaires ; ce qui est confirmé entre dans le brouillon de la fiche),
« Sécurité » (droits en clair, propriétaire et audit, entrées et SDDL ; retrait, entrée saisie
en SDDL, assistant de délégation) et, pour un compte, « Stratégie » (stratégie résultante).
« Objets supprimés » (Opt-Cmd-D) lit la corbeille sur l'émulateur PDC et restaure, un nom pris
proposant un nom libre. Le menu « Modifications en masse » ouvre l'export CSV, l'import CSV et la
modification d'une sélection dans une fenêtre à part ; import et modification aboutissent à une
série (`SeriesWindow`), vérifiée lot par lot, arrêtable et reprenable. Son annulation entière
(annonce, Cmd+Z, historique) est une série aussi : `Domain::propose` répond `NotYet`, et
`Domain::open_series` l'ouvre. Les mots de passe générés par un import sont écrits par le pont
dans un fichier de mode 600 choisi avant la série, jamais affichés. Les essais `attributes`,
`security`, `deleted` et `bulk` travaillent dans une OU `ea-essais` créée sans protection sous
`--base` et retirée à la fin.

Après chaque écriture appliquée (aperçu ou lot d'une série), le pont relit les objets touchés sur le DC des écritures et la source les y lit tant que son propre DC
ne les a pas (`bridge/src/written.rs`, `DirectSource::note_written`) : la fiche relue aussitôt
ne dépend pas de la réplication.

## Textes et traduction

Les textes propres à l'interface Swift reprennent les messages du catalogue ; un test du pont
(`swift_texts_are_in_the_catalogue`) échoue si l'un d'eux n'y est pas. Un texte neuf de
l'interface Mac se déclare une seconde fois par `tr` dans `bridge/src/swift_texts.rs` (listé
dans `po/POTFILES.in`, xgettext ne lisant pas Swift), puis se traduit dans `po/fr.po`.

## Ce que l'application ne fait pas encore

- Pas de copie locale d'un domaine : tout se lit directement sur les contrôleurs.
- Apple Silicon seulement (arm64, macOS 14 ou plus récent) : pas de version Intel ni
  universelle.
- Signature ad hoc, sans certificat Developer ID ni notarisation : l'image disque s'ouvre sans
  avertissement sur le Mac qui l'a construite, et Gatekeeper la refuse sur un autre. D'ici là,
  la voie recommandée est de construire l'application soi-même depuis l'archive des sources.
- Pas de filtre rapide de la table (la recherche du domaine, elle, est là), pas de mode avancé
  (objets `showInAdvancedViewOnly`), pas de choix des colonnes.
- Pas de glisser-déposer : ni vers l'arbre, ni pour l'ordre des liens d'une GPO (Monter et
  Descendre, Opt-Haut et Opt-Bas, dans la fenêtre « Stratégies de groupe »), ni pour l'ordre des
  éléments de préférences dans l'éditeur de contenu (boutons Monter et Descendre).
- Dans l'éditeur de contenu, un nombre d'option d'une stratégie au-delà d'un entier signé de
  64 bits ne se saisit pas (borne ramenée).
- Dans la fiche, l'ajout d'un compte à la délégation basée sur la ressource (RBCD) manque ; le
  retrait d'une ligne est là.
