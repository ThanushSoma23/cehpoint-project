# SentinelDesk — Measured Accuracy Evaluation Report

**Evaluated At (UTC):** `2026-12-10T17:59:02.921714+00:00`  
**Evaluator Script:** [`day1/scripts/evaluate_accuracy.py`](../day1/scripts/evaluate_accuracy.py)  
**Machine-Readable Evidence:** [`evidence/accuracy_evaluation.json`](evidence/accuracy_evaluation.json)  
**Dataset:** `20,000` synthetic telemetry events (`seed=42`, `ground_truth_version=0.1.0`)  
**Ollama Runtime Used:** Native Windows Ollama (`http://127.0.0.1:11434`, model `qwen2.5:1.5b`)

---

## 1. Evaluation Methodology & Ground-Truth Independence

- Ground truth (`day1/data/generated/ground_truth.json` and independent scenario host map `INDEPENDENT_EXPECTED_HOSTS` in `evaluate_accuracy.py`) is defined independently from deterministic detection results and LLM agent predictions.
- Detection code (`day1/backend/app/detection/`) and triage agent prompts never read `ground_truth.json`.
- **Three layers are measured separately** so strong deterministic rule performance does not mask LLM inference quality or evidence grounding accuracy:
  1. **Detection Rules Layer** (`SD-RULE-001`, `SD-RULE-002`, `SD-RULE-003`) — incident level & 20,000-event level.
  2. **LLM Triage Agent Layer** (`LangGraph + qwen2.5:1.5b`) — verdict classification correctness on the triggered incidents.
  3. **Evidence Citation Validation Layer** (`evidence_validator.py`) — verification that every `confirmed_evidence` UUID resolves to an existing database row and matches ground-truth source events.

---

## 2. Per-Incident Evaluation (Planted Incidents)

| Incident ID | Rule ID | Expected Type | Expected Host | Detected | Matched Alert ID | AI Status / Verdict | Confidence | Valid Citations (`event_id`) | Status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `INC-001` | `SD-RULE-001` | `brute_force_then_success` | `bastion-01` | Yes | `c82f540c-dcf6-536c-8c87-13b13c7d7f72` | `completed` / `suspicious` (`high`) | `0.85` | Yes (`072bada1-8292-543b-83b9-f5c74491c416`) | `Det:TP / Triage:TP` |
| `INC-002` | `SD-RULE-002` | `new_admin_account` | `WIN-DC-01` | Yes | `ab8482c9-2862-5a42-a89a-fce626df7f87` | `completed` / `suspicious` (`high`) | `0.85` | Yes (`68320dff-bf3b-5eb9-a8ff-dcae29d9b9c9`, `df3d9ba7-7e38-5694-80cb-b97ac0ca4c30`) | `Det:TP / Triage:TP` |
| `INC-003` | `SD-RULE-003` | `suspicious_powershell_execution` | `WS-FIN-014` | Yes | `abb9d96c-aad6-5759-952e-8776c2467f39` | `completed` / `suspicious` (`high`) | `0.85` | Yes (`4fbd2217-34b7-5446-b7f8-b0cacea187d7`, `894131ef-00b5-5973-9772-4471bd3e60b7`, `07e89eeb-5809-521e-9e37-3b84659a71e9`) | `Det:TP / Triage:TP` |

---

## 3. Benign Lookalike Exclusion (Regression Controls)

| Scenario ID | Scenario Type | Expected Host | Lookalike Rule | Excluded Cleanly | False Positive Alerts | Status |
| --- | --- | --- | --- | --- | --- | --- |
| `BENIGN-001` | `failed_logins_without_success` | `web-prod-01` | `SD-RULE-001` | Yes | `[]` | `TN` |
| `BENIGN-002` | `legitimate_non_admin_account_creation` | `WIN-DC-01` | `SD-RULE-002` | Yes | `[]` | `TN` |
| `BENIGN-003` | `ordinary_powershell_execution` | `WS-FIN-014` | `SD-RULE-003` | Yes | `[]` | `TN` |

Unexpected alerts across all `20,000` events: `0` (`unexpected_alerts: []`).

---

## 4. Separated Quantitative Summary

| Evaluation Layer | TP | FP | FN | Precision | Recall | F1 Score | Additional Metric / Accuracy |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **1. Detection Rules (Incident-Level, N=3 + 3 benign controls)** | `3` | `0` | `0` | `1.0000` | `1.0000` | `1.0000` | `1.0000` per-incident |
| **1b. Detection Rules (20,000-Event Level)** | `14` | `0` | `0` | `1.0000` | `1.0000` | `1.0000` | `TN = 19,986 / 20,000` |
| **2. Live LLM Triage Agent (`qwen2.5:1.5b`)** | `3` | `0` | `0` | `1.0000` | `1.0000` | `1.0000` | `1.0000` per-incident |
| **3. Evidence Citation Correctness** | `3` | `0` | `0` | — | — | — | `1.0000` (`3 / 3` verified DB + GT citations) |

---

## 5. Native vs. Containerized Ollama Observations

- During Day 4 Windows testing on a ~3.75 GiB Docker Desktop WSL2 VM shared across multiple containers, cold loading `qwen2.5:1.5b` inside the Docker `ollama` container exceeded 180s due to Docker VM RAM pressure (`UNTRIAGED` timeout fallback behaved safely).
- Switching `app` to native Windows Ollama (`http://host.docker.internal:11434` in Compose / `http://127.0.0.1:11434` on host) resolved CPU/memory contention cleanly, completing all 3 live `qwen2.5:1.5b` triage runs end-to-end inside `evaluate_accuracy.py` in `3m20s` total (`3 / 3` valid structured verdicts and citations).

---

## 6. Statistical & Operational Limitations

1. **Small Sample Size (`N = 3` malicious + `3` benign controls):** Achieving `1.0000` Precision/Recall/F1 on `N=3` synthetic incidents has wide confidence intervals and does **not** prove generalizable zero-error detection or triage across unseen real-world enterprise attacks.
2. **Templated Synthetic Data (`seed=42`):** Generated syslog and Windows JSONL records follow deterministic templates and do not cover evasion obfuscation, noisy multi-host lateral movement, or incomplete audit policies.
3. **1.5B Local Model Constraints:** `qwen2.5:1.5b` performs reliably when guided by bounded read-only tool outputs and `evidence_validator.py` schema constraints, but can still produce less nuanced narratives on ambiguous or out-of-distribution alerts compared to larger models.
4. **Acceptable Malicious Verdict Mapping:** `evaluate_accuracy.py` counts both `true_positive` and `suspicious` as acceptable AI triage verdicts for planted malicious alerts prior to analyst human sign-off.
