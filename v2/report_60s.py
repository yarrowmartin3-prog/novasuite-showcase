#!/usr/bin/env python3
import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

MAPPINGS = {
    "ssh_exposed": {
        "rule": "Loi 25 (Art. 3.5) / NIST CSF 2.0 (PR.AC) / ISO 27001 (A.8.20) / NIS2 (Art. 21)",
        "cmd_check": "ss -tlnp | grep ':22 ' && sudo sshd -T | grep -E 'permitrootlogin|passwordauthentication'",
    },
    "unknown_socket": {
        "rule": "NIST CSF 2.0 (ID.AM / DE.CM) / ISO 27001 (A.8.9) / NIS2",
        "cmd_check": "sudo ss -tulnp && journalctl -n 50 --no-pager",
    },
}

def compute_score(review: list, unknown: list) -> int:
    penalty = 0
    for item in review:
        bind = item.get("bind", "")
        penalty += 15 if bind in ("0.0.0.0", "[::]", "*") else 5
    for item in unknown:
        bind = item.get("bind", "")
        if bind in ("127.0.0.1", "::1"):
            penalty += 3
        elif item.get("process") == "kdeconnectd":
            penalty += 1
        else:
            penalty += 8
    return max(0, 100 - min(penalty, 100))

def build_report(summary: dict, lang: str = "fr") -> str:
    review = summary.get("review", [])
    unknown = summary.get("unknown", [])
    score = compute_score(review, unknown)
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    if lang == "en":
        lines = [
            f"# NovaSuite 60s Compliance Audit POC ({ts})",
            f"- **Exposure Score**: {score}/100",
            f"- **Review items**: {len(review)} | **Unknown items**: {len(unknown)}",
            "",
            "## Priority Findings & Verification Commands",
        ]
    else:
        lines = [
            f"# Défi d'Audit de Conformité de 60 Secondes — NovaSuite ({ts})",
            f"- **Score d'exposition** : {score}/100",
            f"- **Éléments à qualifier (`review`)** : {len(review)} | **Inconnus (`unknown`)** : {len(unknown)}",
            "",
            "## Constats prioritaires & commandes de vérification",
        ]

    if any(r.get("port") == 22 for r in review):
        m = MAPPINGS["ssh_exposed"]
        label = "Command" if lang == "en" else "Commande"
        lines += [f"1. **SSH (TCP/22)** — {m['rule']}", f"   - {label}: `{m['cmd_check']}`"]

    if unknown:
        m = MAPPINGS["unknown_socket"]
        ports = ", ".join(sorted({f"{u.get('proto')}/{u.get('port')}" for u in unknown}))
        title = f"Sockets outside allowlist ({ports})" if lang == "en" else f"Sockets hors allowlist ({ports})"
        label = "Command" if lang == "en" else "Commande"
        lines += [f"2. **{title}** — {m['rule']}", f"   - {label}: `{m['cmd_check']}`"]

    if lang == "en":
        lines += [
            "",
            "## Offers & Next Step (human approval required)",
            "- **Audit Express** ($499 CAD): full diagnostic, report, and readout.",
            "- **Standard Integration** ($899 CAD): guided hardening with verified rollback.",
            "- **Premium Tier** ($1,499 CAD): full deployment and documentation.",
            "- **Aegis Monitoring Protocol** ($599 CAD/mo launch, $799 CAD/mo standard): ongoing review.",
        ]
    else:
        lines += [
            "",
            "## Offres & prochain pas (validation humaine requise)",
            "- **Audit Express** (499 $ CAD) : diagnostic complet, rapport et restitution.",
            "- **Intégration Standard** (899 $ CAD) : durcissement guidé avec rollback vérifié.",
            "- **Formule Premium** (1 499 $ CAD) : déploiement complet et documentation.",
            "- **Protocole Aegis Monitoring** (599 $ CAD/mois lancement, 799 $ CAD/mois standard) : suivi & revue.",
        ]
    return "\n".join(lines)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("summary_json", type=Path)
    parser.add_argument("--lang", choices=("fr", "en"), default="fr")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()

    data = json.loads(args.summary_json.read_text(encoding="utf-8"))
    report = build_report(data, args.lang)
    if args.out:
        args.out.write_text(report + "\n", encoding="utf-8")
    print(report)

if __name__ == "__main__":
    main()
