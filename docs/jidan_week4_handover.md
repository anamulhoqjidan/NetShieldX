# NetShieldX — Week 4 Handover

**Module / owner / week:** Final model evaluation and report sections / Jidan / Week 4
**Branch:** `jidan-week4`

## 1. What is finished

- Final evaluation of both models on the held-out test captures (never used for training or threshold selection).
- Report-ready results: data split, model comparison, confusion matrix, results per capture, error analysis, feature importance, limitations.
- Root-cause analysis of the missed attacks (dataset shift between captures).
- Report sections for dataset preparation, methodology, model development, evaluation and limitations.
- 30-second explanation of the ML pipeline.
- Malformed-message, unknown-category and error-path tests (completed in Week 3: 27 tests in `tests/test_inference_service.py`).

## 2. Files changed

| File | Purpose |
|---|---|
| `src/evaluate_model.py` | Evaluates both models on the test captures and generates the three result files below |
| `docs/results.md` | Report-ready tables, error analysis and limitations (generated) |
| `docs/confusion_matrix.png` | Confusion matrices of both models (generated) |
| `results/evaluation.json` | All evaluation numbers in machine-readable form (generated) |
| `docs/report_jidan_sections.md` | Report text for Jidan's sections + 30-second explanation |
| `docs/jidan_week4_handover.md` | This note |

## 3. How to run

```
python -m src.preprocess_flows
python -m src.train_model
python -m src.evaluate_model
```

The first two commands are only needed if `data/splits/` or the model file are missing (both are excluded from Git). `evaluate_model` overwrites the three generated files.

## 4. Results (held-out test captures: Malware-34-1 + Honeypot-4-1)

| Model | Threshold | Accuracy | Malicious precision | Malicious recall | Macro F1 | False positive rate |
|---|---:|---:|---:|---:|---:|---:|
| Decision Tree (baseline) | 0.05 | 0.980 | 0.990 | 0.986 | 0.961 | 0.055 |
| **Random Forest (deployed)** | 0.25 | 0.780 | 0.983 | 0.754 | 0.705 | 0.073 |

Random Forest confusion matrix: TN 1,138 · FP 90 · FN 1,732 · TP 5,313.

## 5. Key finding

- 1,635 of the 1,732 missed attacks are IRC command traffic (port 6667) from Malware-34-1. IRC appears in only one training flow, and connection state `S3` (1,581 of the misses) appears only in benign training flows.
- The Random Forest scores these flows 0.15–0.25, just below its threshold; the Decision Tree catches them.
- Validation could not show this difference (macro F1 0.9992 vs 0.9997), because validation flows come from the training captures.
- **Decision recorded:** the Random Forest stays deployed, because model and threshold were fixed on validation data before the test captures were used. The Decision Tree result is reported as a finding, not used to switch models.

## 6. Normal test / failure test

- **Normal:** the evaluation runs on the test split and produces identical numbers on two machines (Jidan's laptop and a fresh clone).
- **Failure paths** (Week 3 tests): broken JSON, missing fields, wrong types, impossible values, unknown categories and agent errors are logged without stopping the service.

Result: whole project 60 tests, all pass.

## 7. Known issues and limitations

- Validation scores (macro F1 0.9997) are much higher than test scores (0.705).
- 24.6% of malicious test flows are missed, mainly one attack type barely present in training.
- 7.3% of benign test flows raise false alarms, which is why isolation always needs administrator approval.
- Only four captures and flow-level features; no guarantee for other devices, networks or malware.
- If the team decides to switch to the Decision Tree, `train_model.py` must save it instead, and the report must state that the model was chosen after seeing test results.

## 8. For Tanim

- Use `docs/results.md` and `docs/confusion_matrix.png` for the evaluation slide.
- The 30-second explanation is in section 6 of `docs/report_jidan_sections.md`.
- Please confirm the model decision (keep Random Forest) and the final project name before the report and slides.

## 9. Partner verification

- Verified by Tanim: ☐   Date: __________
