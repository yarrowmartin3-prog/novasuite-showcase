# NovaSuite Technologies — Grille de Qualification & POC (60 Secondes)

**Règle d'or :** zéro remédiation automatique (*human-in-the-loop*), sorties déterministes, preuves opposables (**Loi 25**, **NIST CSF 2.0**, **ISO 27001**, **NIS2**).

## 1. Tri rapide : PME vs MSP

| Critère | PME (cible directe) | MSP (partenaire / multi-clients) |
| :--- | :--- | :--- |
| **Parc typique** | 1 à 5 serveurs / postes critiques | Multi-tenant, dizaines/centaines d'hôtes |
| **Douleur principale** | Manque d'inventaire clair ou peur de casser la prod | Fatigue d'alertes, preuves d'audit répétitives |
| **Offre d'entrée** | **Audit Express** (499 $ CAD) | **Intégration Standard** (899 $ CAD) / **Formule Premium** (1 499 $ CAD) |
| **Récurrence visée** | **Protocole Aegis Monitoring** (599 $ CAD/mois lancement · 799 $ CAD/mois standard) | Déploiement standardisé + suivi des dérives (`added`, `removed`, `widened`) |

## 2. Score de qualification (0 à 6 pts)
- **+2 pts** : obligation ou audit proche (**Loi 25**, **ISO 27001**, **NIS2**, assurance cyber).
- **+2 pts** : refus explicite des agents à correction automatique en production.
- **+1 pt** : exposition réseau ou changements de ports non documentés.
- **+1 pt** : décideur technique ou direction disponible pour valider un POC.
- **Lecture :** **4–6 pts** = POC immédiat · **2–3 pts** = Audit Express · **0–1 pt** = nourrir avec le résumé exécutif.

## 3. Script d'appel (15 minutes)
1. **Contexte (3 min)** : « Quel est le dernier écart réseau ou contrôle de conformité qui vous a coûté du temps ? »
2. **Preuve (5 min)** : montrer la différence entre un scan bruyant et un diff déterministe (`added`, `removed`, `widened`) + `allowlist.json` v2.0 datée.
3. **Cadre (4 min)** : rappeler qu'aucune modification n'est poussée sans validation humaine.
4. **Décision (3 min)** : proposer le **Défi d'Audit de 60 Secondes** sur un périmètre isolé.

## 4. Défi d'Audit de 60 Secondes (POC Gratuit)
1. **0–15 s** : capturer un instantané de référence (`ss` / exposition locale) sur l'hôte de test.
2. **15–35 s** : calculer le diff contre la référence et filtrer via `allowlist.json` v2.0 (expiration + justification).
3. **35–60 s** : produire le résumé lisible des écarts (`added`, `removed`, `widened`) et l'empreinte de chaîne d'audit pour revue humaine.
