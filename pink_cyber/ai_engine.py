
"""Explainable, local AI-assisted triage.

This is heuristic analysis, not a trained machine-learning model.
Unknown files are never labelled malicious solely because they are unknown.
"""
from __future__ import annotations

from pathlib import Path
from .scanner import analyze_file


def _assess(alerts):
    score = 0
    reasons = []

    for alert in alerts:
        kind = alert.get("type", "")
        severity = alert.get("severity", "info")
        message = alert.get("message", kind)

        if kind in {"local_hash_match", "yara_match"}:
            score += 90
            reasons.append(message)
        elif severity == "high":
            score += 45
            reasons.append(message)
        elif severity == "medium":
            score += 18
            reasons.append(message)
        elif severity == "low" and kind not in {
            "executable_or_script", "office_macro_present"
        }:
            score += 5
            reasons.append(message)

    score = min(score, 100)

    if any(a.get("type") in {"local_hash_match", "yara_match"} for a in alerts):
        verdict, confidence = "high_risk", "high"
    elif score >= 45:
        verdict, confidence = "suspicious", "medium"
    elif score:
        verdict, confidence = "review", "low"
    else:
        verdict, confidence = "no_indicators", "limited"

    return {
        "engine": "Pink Cyber Explainable Triage 1.0",
        "score": score,
        "verdict": verdict,
        "confidence": confidence,
        "reasons": reasons or [
            "Nenhum indicador relevante encontrado na análise local."
        ],
        "limitations": (
            "Triagem heurística explicável. Não é IA treinada nem prova "
            "de segurança. Arquivos desconhecidos não são considerados "
            "malware apenas por serem desconhecidos."
        )
    }


def analyze_with_intelligence(path: str | Path, compiled_rules=None) -> dict:
    result = analyze_file(Path(path), compiled_rules)
    result["ai_assessment"] = _assess(result.get("alerts", []))
    return result


def assess_existing_result(result: dict) -> dict:
    result["ai_assessment"] = _assess(result.get("alerts", []))
    return result
