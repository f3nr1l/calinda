# Calinda 1.4.0 — notes de version

29 octobre 2026. La 1.3 a ajouté les serveurs de fichiers. La 1.4 complète l'administration
courante des comptes, et les fonctions qui, jusque-là, renvoyaient encore à la console
« Utilisateurs et ordinateurs Active Directory » : objets supprimés et leur restauration,
ordinateurs et contacts, onglets « Délégation », horaires d'accès, mots de passe LAPS et clés de
récupération BitLocker, import et export CSV, modifications en masse. Tout a été essayé sur un
domaine Samba 4.22 et sur un domaine Windows Server 2025.

## Objets supprimés

- **Fenêtre « Objets supprimés »** (Maj+Ctrl+Suppr). Les objets supprimés du domaine, du plus
  récent au plus ancien, filtrés par nom, classe, dernier parent, genre et période, avec ce que
  chacun a gardé.
- **Restauration** sous le dernier parent ou ailleurs, sous le même nom ou un autre, avec les
  mêmes GUID et SID. Un parent supprimé revient d'abord ; une OU peut revenir avec ce qui était
  dessous ; un nom déjà pris est refusé avec un nom libre proposé. L'aperçu dit ce qui revient :
  tout avec la corbeille AD, seulement ce que la suppression a gardé sans elle.
- **Annuler une suppression** restaure désormais l'objet depuis les objets supprimés tant qu'il
  y est, au lieu d'en recréer un neuf. Sans corbeille, ce que la suppression a fait perdre est
  réécrit depuis le journal, sauf le mot de passe.

## Comptes, ordinateurs et contacts

- **Nouvel ordinateur** comme dans la console, avec le compte ou le groupe autorisé à le joindre
  au domaine ; « Réinitialiser le compte… » pour un ou plusieurs ordinateurs. Là où la stratégie
  du domaine refuserait le mot de passe par défaut (Windows Server 2025 avec la complexité),
  Calinda le dit avant l'écriture.
- **Nouveau contact**, et une fiche de contact avec identité, coordonnées et organisation.
- **Fiche d'un compte** : horaires d'accès, ordinateurs autorisés, onglet « Délégation » comme
  la console (aucune, tous les services, services choisis, Kerberos seul ou tout protocole),
  délégation basée sur la ressource, noms de principal du service vérifiés dans toute la forêt
  avant l'ajout. « Protéger l'objet des suppressions accidentelles » pour tout objet.
- **Dossier personnel** comme dans la console : `%username%` remplacé par le nom du compte, et le
  dossier créé sur le serveur avec le contrôle total pour le compte et les administrateurs, à la
  création du compte ou depuis la fiche.

## LAPS et BitLocker

- **Onglet « LAPS »** d'un ordinateur : le mot de passe de l'administrateur local gardé par
  Windows LAPS (en clair) ou par l'ancien LAPS de Microsoft, lu sur le contrôleur à l'ouverture
  de l'onglet, montré seulement sur demande, copié avec effacement du presse-papiers après
  30 secondes, jamais gardé dans la copie locale ni dans l'historique. « Expirer maintenant… »
  fait changer le mot de passe par l'ordinateur à son prochain passage.
- **Onglet « BitLocker »** : les mots de passe de récupération sauvegardés dans l'annuaire,
  montrés sur demande ; « Rechercher un mot de passe de récupération BitLocker… » les retrouve
  dans tout le domaine par les huit premiers caractères de l'identifiant.

## Import, export et modifications en masse

- **Import CSV** d'utilisateurs, de groupes, de contacts et d'ordinateurs, avec des colonnes
  nommées par attribut LDAP, par libellé de la fiche ou comme les paramètres de `New-ADUser`.
  Chaque ligne est vérifiée avant toute écriture ; les mots de passe générés vont dans un
  fichier lisible par vous seul, jamais affichés ni journalisés.
- **Modifications en masse** sur la sélection ou sur les membres d'un groupe : attributs,
  appartenance à un groupe, activation, déplacement, expiration, changement du mot de passe
  exigé.
- **Écriture par lots de 100**, chacun en entier ou pas du tout, qu'on arrête, reprend ou annule
  entre deux lots ; Ctrl+Z annule toute la série. Mille comptes s'importent en une minute environ
  sur Samba et en quarante secondes sur Windows, où `New-ADUser` met une minute pour le même
  fichier.
- **Export CSV** de la table ou de la sélection, en valeurs lisibles ou brutes.

## Correction

Sur un contrôleur Windows, ajouter à un groupe un compte créé par la même modification était
refusé, et l'annulation d'une suppression qui réinscrit l'objet dans ses groupes l'était aussi :
Windows et Samba n'évaluent pas de la même façon un filtre qui nomme un objet qui n'existe pas
encore. La vérification préalable ne teste plus ces valeurs.

## Installation

Le RPM `calinda-1.4.0-1.fc44.x86_64.rpm` vise Fedora 44 et suivantes, le paquet Debian
`calinda_1.4.0-1_amd64.deb` Ubuntu 26.04 et suivantes. L'un et l'autre ne dépendent que des
paquets de la distribution. Mode d'emploi : [utilisation.md](utilisation.md)
([English](utilisation.en.md)), section « Les fenêtres », paragraphes « Fiche », « Objets
supprimés » et « Import, export et modifications en masse ».

## Limites connues

- Le mot de passe LAPS chiffré (`msLAPS-EncryptedPassword`) est signalé mais pas lu ; il le sera
  dans une version suivante.
- Samba 4.22 accepte d'activer la corbeille AD, mais refuse ensuite de réanimer un objet :
  Calinda le dit et ne propose pas la restauration. Sans corbeille, Samba et Windows restaurent
  de la même façon.
- Un membre supprimé avant son groupe ne revient pas dans le groupe restauré. Seule la partition
  du domaine est listée dans les objets supprimés.
- La grille des horaires d'accès suit le décalage du jour : au changement d'heure, une plage
  posée avant se décale d'une heure.
- Sur un DC Samba, la délégation basée sur la ressource se lit mais ne s'écrit pas.
- Sur Windows, supprimer en une fois une OU de plus de 1 000 objets est refusé ; il faut d'abord
  la vider par parties.
- Après un plantage pendant un import, les lots jamais commencés ne reprennent qu'en relançant
  l'import ; les lignes déjà créées sont alors refusées comme existantes.
