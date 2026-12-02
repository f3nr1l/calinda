# Calinda 1.5.2 — notes de version

1ᵉʳ décembre 2026. Une version corrective pour Linux, et la première version pour macOS. Il n'y
a pas eu de 1.5.1.

## Corrections

- **« Nouvel utilisateur » et « Nouveau contact »** fermaient l'application dès la première
  lettre saisie dans le prénom, le nom ou le nom complet. Le nom complet et l'identifiant proposés
  suivent de nouveau la frappe, tant qu'on ne les a pas modifiés à la main. Le défaut datait de
  la 1.1.
- **Lecture après écriture.** Calinda écrit sur l'émulateur PDC et lit, selon le profil, sur un
  autre contrôleur. La fiche d'un objet tout juste écrit se lisait déjà sur le contrôleur qui
  venait de l'écrire ; l'onglet « Sécurité » et le contenu d'une unité d'organisation nouvelle,
  eux, répondaient « Cet objet n'existe plus » jusqu'à la réplication. Ils suivent maintenant la
  même règle. Reste connu : une recherche par nom ne trouve pas un objet créé à l'instant tant
  qu'il n'est pas répliqué sur le contrôleur des lectures.
- **Stratégies de groupe, bandeau des SYSVOL.** Un contrôleur qui ne répondait pas était annoncé
  comme ayant un SYSVOL différent de celui du PDC. Le bandeau distingue ce qui diffère de ce qui
  n'a pas pu être lu, et ne dit « identique » que de ce qui a été comparé.
- **Aperçu d'un changement d'audit.** Quand seules les entrées d'audit d'un dossier ou d'un objet
  changent, l'aperçu les montre sous « Audit (SACL) ».

## Calinda pour macOS

Une application native, écrite en SwiftUI sur le moteur de la version GNOME, pour Apple Silicon
et macOS 14 ou plus récent.

- Mêmes écrans : comptes, ordinateurs et contacts, fiche et ses onglets, objets supprimés,
  import CSV et modifications en masse, DNS et santé DNS, sécurité et délégation, stratégies de
  groupe et éditeur de leur contenu, partages et droits NTFS. La copie locale d'un domaine n'y
  est pas encore.
- Kerberos est celui du système : les tickets sont ceux de « Visualiseur de tickets » et de
  `kinit`, et l'application peut en demander un par mot de passe. La résolution de noms passe par
  le résolveur de macOS, VPN compris.
- Chaque écriture passe par le même aperçu que sous GNOME, avec annulation et historique.
- **Installer** : ouvrir `Calinda-1.5.2-arm64.dmg` et glisser Calinda dans Applications. La
  signature est ad hoc : sur un Mac autre que celui qui l'a construite, Gatekeeper refuse
  l'image tant qu'elle n'est pas signée par un certificat de développeur et notarisée.
- **Compiler** : l'archive `calinda-1.5.2-macos-source.tar.xz` contient les sources et les
  crates Rust dont elles dépendent ; elle se construit hors ligne avec Xcode et une chaîne Rust
  (`BUILDING-macOS.md` dans l'archive). Tant que l'image n'est pas signée par un certificat de
  développeur, c'est la voie recommandée pour installer Calinda sur un autre Mac.

## Sous le capot

- Ce que les écrans montrent et décident (textes, formulaires, contrôles des saisies, déroulé
  d'une écriture) vit dans une crate sans boîte à outils graphique, `annuaire-views`, partagée
  par les deux interfaces. L'application GNOME n'en garde que les widgets.
- Les essais d'interface (`tests/interface`) peuvent tourner à plusieurs en même temps.

## Installation sous Linux

Le RPM `calinda-1.5.2-1.fc44.x86_64.rpm` vise Fedora 44 et suivantes, le paquet Debian
`calinda_1.5.2-1_amd64.deb` Ubuntu 26.04. Sur Fedora, le dépôt COPR `f3nr1l/calinda` suit les
versions.
