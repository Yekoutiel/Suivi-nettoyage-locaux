# Suivi des locaux — première version

Application autonome (Flask + PostgreSQL) avec interface bleu marine `#12345A`.

## Fonctions incluses
- Connexion administrateur / agent et déconnexion.
- Création d'agents.
- Mot de passe oublié par e-mail (SMTP à configurer).
- Gestion des sites, secteurs, locaux et affectations.
- Vue agent limitée aux locaux qui lui sont affectés.
- Saisie quotidienne : fait / non fait / anomalie + commentaire.
- Historique administrateur.
- Import CSV de locaux et export CSV.

## Déploiement Render + Neon
1. Créer une base PostgreSQL sur Neon.
2. Copier son URL de connexion dans `DATABASE_URL` sur Render.
3. Créer un dépôt GitHub et y déposer `server.py`, `requirements.txt`, `render.yaml` et le dossier `static/`.
4. Sur Render, créer un Web Service depuis le dépôt.
5. Renseigner `SECRET_KEY` (longue valeur aléatoire), `ADMIN_USERNAME`, `ADMIN_PASSWORD` (10 caractères minimum), `ADMIN_EMAIL` et `APP_BASE_URL`.
6. Pour le mot de passe oublié, renseigner `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM`.
7. Déployer. La base et les tables sont initialisées automatiquement au démarrage.

## Import CSV
Fichier UTF-8 avec en-têtes obligatoires `site,code,nom`.
Colonnes facultatives : `secteur,type`.

Exemple :
```csv
site,secteur,code,nom,type
Saclay,2e étage,201,Chambre 201,Chambre
Saclay,2e étage,BX12,Box consultation,Box
```

## Important avant utilisation réelle
Cette version est un socle de démarrage à tester. Avant une mise en production avec des données réelles :
- configurer SMTP et HTTPS ;
- remplacer les identifiants provisoires ;
- ajouter une politique de sauvegarde PostgreSQL ;
- vérifier les droits et les parcours avec des comptes de test ;
- compléter les fonctions métier précises (demandes, planning, réaffectation avec historique, exports filtrés, import Excel XLSX).
