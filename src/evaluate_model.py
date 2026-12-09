"""
NetShieldX / IoT Sentinel - Week 4
Final evaluation on the HELD-OUT TEST CAPTURES.

The test captures (CTU-IoT-Malware-Capture-34-1, CTU-Honeypot-Capture-4-1)
were never used for training or for choosing the threshold.

Evaluates:
- Random Forest  = the saved, deployed model (models/iot_botnet_model.joblib)
- Decision Tree  = the baseline, re-trained with the same settings as
                   train_model.py and its validation threshold

Outputs:
- docs/results.md                 report-ready tables and error analysis
- docs/confusion_matrix.png       confusion matrices of both models
- results/evaluation.json         all numbers in machine-readable form

Run from the project folder (after preprocess_flows.py and train_model.py):
    python -m src.evaluate_model
"""

import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score

from src.train_model import FEATURES, TARGET, build_models

SPLIT_DIR = Path("data/splits")
MODEL_FILE = Path("models/iot_botnet_model.joblib")
VALIDATION_SUMMARY = Path("results/validation_summary.json")

RESULTS_MD = Path("docs/results.md")
CONFUSION_PNG = Path("docs/confusion_matrix.png")
EVALUATION_JSON = Path("results/evaluation.json")


# ==========================================
# 1. METRICS
# ==========================================

def metrics(y_true, y_pred):
    """All numbers for one set of predictions (malicious = positive class)."""
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()

    def safe(a, b):
        return round(float(a / b), 4) if b else None

    return {
        "rows": int(len(y_true)),
        "benign": int((y_true == 0).sum()),
        "malicious": int((y_true == 1).sum()),
        "TN": int(tn), "FP": int(fp), "FN": int(fn), "TP": int(tp),
        "accuracy": safe(tp + tn, len(y_true)),
        "malicious_precision": safe(tp, tp + fp),
        "malicious_recall": safe(tp, tp + fn),
        "malicious_f1": round(float(f1_score(y_true, y_pred, pos_label=1, zero_division=0)), 4),
        "benign_precision": safe(tn, tn + fn),
        "benign_recall": safe(tn, tn + fp),
        "benign_f1": round(float(f1_score(y_true, y_pred, pos_label=0, zero_division=0)), 4),
        "macro_f1": round(float(f1_score(y_true, y_pred, average="macro", zero_division=0)), 4),
        "false_positive_rate": safe(fp, fp + tn),
        "false_negative_rate": safe(fn, fn + tp),
    }


# ==========================================
# 2. MODELS
# ==========================================

def load_models():
    """Saved Random Forest + re-trained Decision Tree baseline."""
    bundle = joblib.load(MODEL_FILE)
    summary = json.loads(VALIDATION_SUMMARY.read_text())

    train = pd.read_csv(SPLIT_DIR / "train.csv")
    tree = build_models()["Decision Tree"]
    tree.fit(train[FEATURES], train[TARGET])

    return {
        "Decision Tree": {
            "pipeline": tree,
            "threshold": summary["Decision Tree"]["threshold"],
        },
        "Random Forest": {
            "pipeline": bundle["pipeline"],
            "threshold": bundle["threshold"],
        },
    }


# ==========================================
# 3. ERROR ANALYSIS
# ==========================================

def describe_group(df, label):
    """Most common flow types inside one group of errors."""
    if df.empty:
        return {"count": 0}

    def top(column, n=3):
        counts = df[column].fillna("missing").astype(str).value_counts().head(n)
        return {name: int(count) for name, count in counts.items()}

    return {
        "count": int(len(df)),
        "label": label,
        "by_capture": top("scenario_id", 4),
        "conn_state": top("conn_state"),
        "proto": top("proto"),
        "service": top("service"),
        "destination_port": top("id.resp_p"),
        "duration_missing_share": round(float(df["duration"].isna().mean()), 3),
        "median_probability": round(float(df["probability"].median()), 3),
    }


def error_analysis(test, probabilities, predictions):
    df = test.copy()
    df["probability"] = probabilities
    df["predicted"] = predictions

    false_pos = df[(df[TARGET] == 0) & (df["predicted"] == 1)]
    false_neg = df[(df[TARGET] == 1) & (df["predicted"] == 0)]

    # How far below the threshold the missed attacks are
    missed_probabilities = false_neg["probability"]
    return {
        "false_positives": describe_group(false_pos, "benign predicted malicious"),
        "false_negatives": describe_group(false_neg, "malicious predicted benign"),
        "missed_probability_bands": {
            "below_0.05": int((missed_probabilities < 0.05).sum()),
            "0.05_to_0.15": int(((missed_probabilities >= 0.05) & (missed_probabilities < 0.15)).sum()),
            "0.15_to_threshold": int((missed_probabilities >= 0.15).sum()),
        },
    }


def training_coverage(train, test, false_negatives):
    """How often the most-missed flow types appear in the training data."""
    top_service = false_negatives["service"].fillna("missing").value_counts()
    top_state = false_negatives["conn_state"].fillna("missing").value_counts()
    service = top_service.index[0] if len(top_service) else None
    state = top_state.index[0] if len(top_state) else None

    def by_label(df, column, value):
        rows = df[df[column].fillna("missing") == value]
        return {"benign": int((rows[TARGET] == 0).sum()),
                "malicious": int((rows[TARGET] == 1).sum())}

    return {
        "service": service,
        "service_missed": int(top_service.iloc[0]) if service else 0,
        "service_in_train": by_label(train, "service", service) if service else {},
        "service_in_test": by_label(test, "service", service) if service else {},
        "conn_state": state,
        "conn_state_missed": int(top_state.iloc[0]) if state else 0,
        "conn_state_in_train": by_label(train, "conn_state", state) if state else {},
    }


def feature_importance(pipeline, top_n=10):
    """Random Forest importances, summed back to the 10 original features."""
    prep = pipeline.named_steps["prep"]
    model = pipeline.named_steps["model"]
    names = prep.get_feature_names_out()
    totals = {}
    for name, value in zip(names, model.feature_importances_):
        clean = name.split("__", 1)[1]
        clean = clean.replace("missingindicator_", "")
        for feature in FEATURES:
            if clean == feature or clean.startswith(feature + "_"):
                totals[feature] = totals.get(feature, 0.0) + float(value)
                break
    ranked = sorted(totals.items(), key=lambda item: item[1], reverse=True)
    return {name: round(value, 4) for name, value in ranked[:top_n]}


# ==========================================
# 4. CONFUSION MATRIX FIGURE
# ==========================================

def save_confusion_figure(results):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    fig, axes = plt.subplots(1, 2, figsize=(10, 4.2))
    for ax, name in zip(axes, ["Decision Tree", "Random Forest"]):
        m = results[name]["overall"]
        cm = np.array([[m["TN"], m["FP"]], [m["FN"], m["TP"]]])
        ax.imshow(cm, cmap="Blues")
        for i in range(2):
            for j in range(2):
                share = cm[i, j] / cm[i].sum()
                ax.text(j, i, f"{cm[i, j]:,}\n({share:.1%} of row)",
                        ha="center", va="center", fontsize=11,
                        color="white" if cm[i, j] > cm.max() / 2 else "black")
        ax.set_xticks([0, 1], ["benign", "malicious"])
        ax.set_yticks([0, 1], ["benign", "malicious"])
        ax.set_xlabel("Predicted")
        ax.set_ylabel("Actual")
        ax.set_title(f"{name} (threshold {results[name]['threshold']})\n"
                     f"macro F1 {m['macro_f1']:.3f}")
    fig.suptitle("Held-out test captures: Malware-34-1 + Honeypot-4-1", fontsize=12)
    fig.tight_layout()
    CONFUSION_PNG.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(CONFUSION_PNG, dpi=150)
    plt.close(fig)


# ==========================================
# 5. MARKDOWN REPORT
# ==========================================

def pct(value):
    return "–" if value is None else f"{value:.3f}"


def write_markdown(results, split_counts):
    rf = results["Random Forest"]
    dt = results["Decision Tree"]
    o = rf["overall"]
    lines = []
    add = lines.append

    add("# Evaluation results")
    add("")
    add("Generated by `python -m src.evaluate_model`. All numbers are on the "
        "**held-out test captures**, which were not used for training or for "
        "choosing the decision threshold. Malicious is the positive class.")
    add("")

    add("## 1. Data used")
    add("")
    add("| Set | Captures | Benign | Malicious |")
    add("| --- | --- | ---: | ---: |")
    for name, c in split_counts.items():
        add(f"| {name} | {c['captures']} | {c['benign']:,} | {c['malicious']:,} |")
    add("")
    add("Exact duplicate flows were removed within each capture. Only the training "
        "set is balanced; validation and test keep their real class ratio.")
    add("")

    add("## 2. Model comparison (test captures)")
    add("")
    add("| Model | Threshold | Accuracy | Malicious precision | Malicious recall | "
        "Malicious F1 | Benign F1 | Macro F1 | False positive rate |")
    add("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    for name in ["Decision Tree", "Random Forest"]:
        m = results[name]["overall"]
        add(f"| {name} | {results[name]['threshold']} | {pct(m['accuracy'])} | "
            f"{pct(m['malicious_precision'])} | {pct(m['malicious_recall'])} | "
            f"{pct(m['malicious_f1'])} | {pct(m['benign_f1'])} | {pct(m['macro_f1'])} | "
            f"{pct(m['false_positive_rate'])} |")
    d = rf["default_threshold"]
    add(f"| Random Forest (threshold 0.5, for comparison) | 0.5 | {pct(d['accuracy'])} | "
        f"{pct(d['malicious_precision'])} | {pct(d['malicious_recall'])} | "
        f"{pct(d['malicious_f1'])} | {pct(d['benign_f1'])} | {pct(d['macro_f1'])} | "
        f"{pct(d['false_positive_rate'])} |")
    add("")
    add(f"The deployed model is the **Random Forest** with threshold {rf['threshold']}. "
        f"A model that labels every flow malicious would already reach "
        f"{o['malicious'] / o['rows']:.1%} accuracy on this test set, so accuracy "
        "alone is not a useful measure here.")
    add("")

    add("## 3. Confusion matrix (Random Forest)")
    add("")
    add("| | Predicted benign | Predicted malicious |")
    add("| --- | ---: | ---: |")
    add(f"| **Actual benign** | {o['TN']:,} (TN) | {o['FP']:,} (FP) |")
    add(f"| **Actual malicious** | {o['FN']:,} (FN) | {o['TP']:,} (TP) |")
    add("")
    add("![Confusion matrices](confusion_matrix.png)")
    add("")

    add("## 4. Results by test capture (Random Forest)")
    add("")
    add("| Capture | Flows | Benign | Malicious | Correct | False positives | "
        "False negatives | Malicious recall | False positive rate |")
    add("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    for scenario, m in rf["by_capture"].items():
        add(f"| {scenario} | {m['rows']:,} | {m['benign']:,} | {m['malicious']:,} | "
            f"{m['TN'] + m['TP']:,} | {m['FP']:,} | {m['FN']:,} | "
            f"{pct(m['malicious_recall'])} | {pct(m['false_positive_rate'])} |")
    add("")

    e = rf["errors"]
    fp, fn = e["false_positives"], e["false_negatives"]
    add("## 5. Error analysis (Random Forest)")
    add("")
    add(f"### False positives: {fp['count']:,} benign flows flagged as malicious")
    add("")
    if fp["count"]:
        add(f"- By capture: {fp['by_capture']}")
        add(f"- Connection state: {fp['conn_state']}")
        add(f"- Protocol: {fp['proto']} · Service: {fp['service']}")
        add(f"- Destination port: {fp['destination_port']}")
        add(f"- Share with missing duration: {fp['duration_missing_share']:.1%}")
        add(f"- Median malicious probability: {fp['median_probability']}")
    add("")
    add(f"### False negatives: {fn['count']:,} malicious flows predicted benign")
    add("")
    if fn["count"]:
        add(f"- By capture: {fn['by_capture']}")
        add(f"- Connection state: {fn['conn_state']}")
        add(f"- Protocol: {fn['proto']} · Service: {fn['service']}")
        add(f"- Destination port: {fn['destination_port']}")
        add(f"- Share with missing duration: {fn['duration_missing_share']:.1%}")
        add(f"- Median malicious probability: {fn['median_probability']}")
        bands = e["missed_probability_bands"]
        add(f"- Probability of missed attacks: {bands['below_0.05']:,} below 0.05, "
            f"{bands['0.05_to_0.15']:,} between 0.05 and 0.15, "
            f"{bands['0.15_to_threshold']:,} between 0.15 and the threshold")
    add("")

    c = rf["training_coverage"]
    tree = dt["overall"]
    add("## 6. Why the Random Forest misses attacks")
    add("")
    if c.get("service"):
        add(f"- **{c['service_missed']:,} of the {fn['count']:,} missed attacks use service "
            f"`{c['service']}`.** In the test captures this service appears in "
            f"{c['service_in_test']['malicious']:,} malicious flows; in the training set "
            f"it appears in only {c['service_in_train']['malicious']:,} malicious and "
            f"{c['service_in_train']['benign']:,} benign flows.")
    if c.get("conn_state"):
        add(f"- **{c['conn_state_missed']:,} missed attacks have connection state "
            f"`{c['conn_state']}`.** In the training set this state appears in "
            f"{c['conn_state_in_train']['benign']:,} benign and "
            f"{c['conn_state_in_train']['malicious']:,} malicious flows, so the model "
            "learned it as a benign pattern.")
    add("- The test capture therefore contains attack traffic that the training captures "
        "barely show. This is a dataset shift between captures, not a coding error.")
    add(f"- The Decision Tree baseline catches most of these flows "
        f"(malicious recall {pct(tree['malicious_recall'])}, macro F1 {pct(tree['macro_f1'])}) "
        "because it splits on different features. On validation data the two models were "
        f"almost equal (macro F1 {dt['validation_macro_f1']} vs {rf['validation_macro_f1']}), "
        "so validation could not show this difference.")
    add("- The Random Forest stays the deployed model because the model and threshold were "
        "chosen on validation data before the test captures were used. Switching models "
        "because of these test results would turn the test set into a second validation "
        "set and make its scores unreliable.")
    add("")

    add("## 7. Most important features (Random Forest)")
    add("")
    add("| Feature | Importance |")
    add("| --- | ---: |")
    for feature, value in rf["feature_importance"].items():
        add(f"| `{feature}` | {value:.3f} |")
    add("")
    add("Importances of one-hot categories and missing-value indicators are summed "
        "back to their original feature.")
    add("")

    add("## 8. Limitations")
    add("")
    add(f"- **Validation scores are optimistic.** Validation macro F1 was "
        f"{rf['validation_macro_f1']} because validation flows come from the same captures "
        f"as training. On unseen captures macro F1 is {pct(o['macro_f1'])}.")
    bands = e["missed_probability_bands"]
    add(f"- **Missed attacks.** {pct(o['false_negative_rate'])} of malicious test flows are "
        f"predicted benign. {bands['0.15_to_threshold']:,} of the {fn['count']:,} misses score "
        f"between 0.15 and the {rf['threshold']} threshold, so a lower threshold would catch "
        "many of them, at the cost of more false alarms. The threshold was fixed on "
        "validation data and was not re-tuned on the test captures.")
    add(f"- **False alarms.** {pct(o['false_positive_rate'])} of benign test flows are "
        "flagged. The agent therefore never isolates a device automatically; "
        "isolation always needs administrator approval.")
    add("- **Few captures.** Only four IoT-23 captures are used (two for training, two "
        "for testing), so the model has seen few devices and malware families. "
        "Section 6 shows the direct effect: attack traffic almost absent from training "
        "is mostly missed.")
    add("- **Flow features only.** Ten Zeek connection features describe each flow on its "
        "own. There is no payload, no time-window or host-history information, so "
        "single flows that look normal cannot be recognised as part of an attack.")
    add("- **No guarantee for new devices.** Results describe these IoT-23 captures. "
        "They do not guarantee the same performance on other physical devices, "
        "networks or malware.")
    add("- **Replay, not live capture.** The MQTT stream replays recorded flows; it does "
        "not capture live packets.")
    add("")
    RESULTS_MD.parent.mkdir(parents=True, exist_ok=True)
    RESULTS_MD.write_text("\n".join(lines), encoding="utf-8")


# ==========================================
# 6. MAIN
# ==========================================

def class_counts(df):
    return {
        "captures": ", ".join(sorted(df["scenario_id"].unique())),
        "benign": int((df[TARGET] == 0).sum()),
        "malicious": int((df[TARGET] == 1).sum()),
    }


def main():
    train = pd.read_csv(SPLIT_DIR / "train.csv")
    validation = pd.read_csv(SPLIT_DIR / "validation.csv")
    test = pd.read_csv(SPLIT_DIR / "test.csv")
    split_counts = {
        "Train (balanced)": class_counts(train),
        "Validation": class_counts(validation),
        "Test (held out)": class_counts(test),
    }

    summary = json.loads(VALIDATION_SUMMARY.read_text())
    y = test[TARGET]
    results = {}

    for name, model in load_models().items():
        probabilities = model["pipeline"].predict_proba(test[FEATURES])[:, 1]
        predictions = (probabilities >= model["threshold"]).astype(int)

        by_capture = {}
        for scenario, rows in test.groupby("scenario_id"):
            mask = (test["scenario_id"] == scenario).to_numpy()
            by_capture[scenario] = metrics(y[mask], predictions[mask])

        results[name] = {
            "threshold": model["threshold"],
            "validation_macro_f1": summary[name]["validation_macro_f1"],
            "overall": metrics(y, predictions),
            "default_threshold": metrics(y, (probabilities >= 0.5).astype(int)),
            "by_capture": by_capture,
        }
        if name == "Random Forest":
            results[name]["errors"] = error_analysis(test, probabilities, predictions)
            results[name]["feature_importance"] = feature_importance(model["pipeline"])
            missed = test[(y == 1).to_numpy() & (predictions == 0)]
            results[name]["training_coverage"] = training_coverage(train, test, missed)

    EVALUATION_JSON.parent.mkdir(parents=True, exist_ok=True)
    EVALUATION_JSON.write_text(json.dumps(
        {"splits": split_counts, "models": results}, indent=2))
    save_confusion_figure(results)
    write_markdown(results, split_counts)

    print("========== TEST CAPTURES ==========")
    for name in ["Decision Tree", "Random Forest"]:
        m = results[name]["overall"]
        print(f"{name:<14} threshold {results[name]['threshold']:<5} "
              f"accuracy {m['accuracy']:.3f}  precision {m['malicious_precision']:.3f}  "
              f"recall {m['malicious_recall']:.3f}  F1 {m['malicious_f1']:.3f}  "
              f"macro F1 {m['macro_f1']:.3f}  FPR {m['false_positive_rate']:.3f}")
    print("\nSaved:", RESULTS_MD, "|", CONFUSION_PNG, "|", EVALUATION_JSON)


if __name__ == "__main__":
    main()
