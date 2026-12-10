# SentinelDesk Measured Accuracy Evaluation Report

- **Evaluated At (UTC):** `2026-12-10T17:59:02.921714+00:00`
- **Dataset Size:** `20000` events (seed `42`)
- **Ollama Runtime:** `Ollama ready with model 'qwen2.5:1.5b'` (`qwen2.5:1.5b`)

## 1. Per-Incident Evaluation (Planted Incidents)

| Incident ID | Expected Type | Expected Host | Detected | Triage Correct | AI Verdict | Confidence | Evidence Citation Valid | Status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| INC-001 | `brute_force_then_success` | `bastion-01` | Yes | Yes | `suspicious` | 0.85 | Yes | Det:TP / Triage:TP |
| INC-002 | `new_admin_account` | `WIN-DC-01` | Yes | Yes | `suspicious` | 0.85 | Yes | Det:TP / Triage:TP |
| INC-003 | `suspicious_powershell_execution` | `WS-FIN-014` | Yes | Yes | `suspicious` | 0.85 | Yes | Det:TP / Triage:TP |

## 2. Benign Lookalike Exclusion

| Scenario ID | Scenario Type | Expected Host | Lookalike Rule | Excluded Cleanly | Status |
| --- | --- | --- | --- | --- | --- |
| BENIGN-001 | `failed_logins_without_success` | `web-prod-01` | `SD-RULE-001` | Yes | TN |
| BENIGN-002 | `legitimate_non_admin_account_creation` | `WIN-DC-01` | `SD-RULE-002` | Yes | TN |
| BENIGN-003 | `ordinary_powershell_execution` | `WS-FIN-014` | `SD-RULE-003` | Yes | TN |

## 3. Separated Performance Metrics

| Layer | TP | FP | FN | Precision | Recall | F1 Score | Per-Incident / Accuracy |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **1. Detection Rules (Incident-Level)** | 3 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| **1b. Detection Rules (20,000-Event Level)** | 14 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 | TN=19986 / 20000 |
| **2. LLM Triage Agent (`qwen2.5:1.5b`)** | 3 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| **3. Evidence Citation Correctness** | 3 | 0 | 0 | — | — | — | 1.0000 |

## 4. Limitations

- Only 3 planted malicious incidents and 3 benign lookalike scenarios exist in the synthetic dataset; precision/recall/F1 on N=3 have wide statistical uncertainty.
- Synthetic logs generated with seed=42 follow fixed templates and do not capture adversarial evasion or noisy multi-host lateral movement.
- Small local 1.5B parameter LLM (qwen2.5:1.5b) performance may vary on ambiguous or novel real-world alerts outside deterministic rule patterns.
