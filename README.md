# Console

Tableau de bord pour arrêter à distance les machines équipées de l'agent « ArretDistance » (PC Windows et Mac).

- La page ne contient **aucune clé**. Chaque machine a son propre canal ; ses clés sont données une fois par appareil (lien `#k=clé1,clé2` ou saisie) et restent dans ce navigateur.
- Elle dialogue directement avec le relais ntfy.sh : ordres `ARRET`, `ANNULER`, `ETAT`, et lecture des réponses de chaque machine en direct.
- Interrupteur sous garde : un premier appui lève la garde, un second (dans les 6 s) envoie l'ordre. La machine s'arrête 60 s après son accusé de réception.
