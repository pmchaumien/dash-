# Console d'arrêt à distance, version 3

Page statique (GitHub Pages) qui pilote l'arrêt de mes machines à travers le relais ntfy.sh.

Sécurité :

- **Aucune clé dans ce dépôt ni dans la page.** Chaque appareil garde un coffre chiffré par son mot de passe
  (PBKDF2-SHA256, 600 000 itérations ; AES-256-GCM), verrouillé après 5 minutes sans activité ou 30 secondes en arrière-plan.
- **Messages chiffrés et signés** : AES-256-CBC et HMAC-SHA256, avec une clé propre à chaque machine. La clé est tirée
  au sort par la console à l'appairage et envoyée chiffrée avec un secret d'appairage à usage unique, lui-même tiré au
  sort sur la machine et affiché en QR code par son installateur. Un message forgé, modifié, rejoué ou trop ancien est rejeté
  par la console comme par la machine.
- **Politique de sécurité du contenu stricte** : aucun script ni style en ligne, aucune ressource externe (polices et
  bibliothèques servies par ce site), connexions limitées à ntfy.sh, page non intégrable dans un autre site.
- Les trois implémentations du protocole (navigateur, Mac, Windows) vérifient les mêmes vecteurs fixes avant d'agir.

Bibliothèques servies par ce site : qrcode-generator (licence MIT, Kazuhiko Arase), jsQR (licence Apache 2.0, voir
LICENCE-jsqr.txt), polices Barlow Semi Condensed et Source Sans 3 (SIL Open Font License 1.1, voir fonts/).
