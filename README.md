# Console PC

Tableau de bord pour arrêter à distance un PC Windows équipé de l'agent « ArretDistance ».

- La page ne contient **aucune clé**. La clé du canal est saisie une fois sur chaque appareil (ou passée dans le lien `#k=…`) et reste dans ce navigateur.
- Elle dialogue directement avec le relais ntfy.sh : ordres `ARRET`, `ANNULER`, `ETAT`, et lecture des réponses du PC en direct.
- Interrupteur sous garde : un premier appui lève la garde, un second (dans les 6 s) envoie l'ordre. Le PC s'arrête 60 s après son accusé de réception.
