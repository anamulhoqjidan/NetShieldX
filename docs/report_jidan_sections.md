# Report sections — Jidan (data, model and inference)

Sections for the final report: dataset preparation, methodology, model development, evaluation and limitations, plus a 30-second explanation of the ML pipeline. All numbers come from `docs/results.md`, `results/validation_summary.json` and the Week 3 runs, and can be reproduced with the commands in section 7.

---

## 1. Dataset preparation

The system uses IoT-23, a public dataset from the Stratosphere Laboratory (Czech Technical University). Each capture contains a Zeek `conn.log.labeled` file in which every row is one network connection (flow) with a benign or malicious label. Only four individual captures were downloaded instead of the full dataset, so no physical IoT hardware or large downloads were needed.

| Capture | Type | Benign flows | Malicious flows |
| --- | --- | ---: | ---: |
| CTU-Honeypot-Capture-4-1 | Honeypot | 452 | 0 |
| CTU-Honeypot-Capture-5-1 | Honeypot | 1,374 | 0 |
| CTU-IoT-Malware-Capture-3-1 | Malware | 4,536 | 151,567 |
| CTU-IoT-Malware-Capture-34-1 | Malware | 1,923 | 21,222 |
| **Total** | | **8,285** | **172,789** |

The data is heavily imbalanced: 95.4% of all flows are malicious.

Preparation steps:

1. Each log is read using its `#fields` header; comment lines are skipped.
2. Zeek's placeholder `-` is converted to a missing value.
3. Labels are lower-cased and mapped to a binary target (benign = 0, malicious = 1). Any unknown label stops the script with an error.
4. Numeric fields are converted to numbers, and the capture name is kept as `scenario_id` for splitting and tracing only.
5. Exact duplicate flows inside the same capture are removed (54,124 rows), so repeated identical flows cannot inflate the scores.

Ten flow features are used as model inputs: source port, destination port, protocol, service, duration, source bytes, destination bytes, connection state, source packets and destination packets. IP addresses, timestamps, `scenario_id` and the label are never used as inputs, because they identify the capture rather than describe the behaviour of the traffic.

## 2. Methodology

### 2.1 Scenario-based split

The data is split by capture, not by random rows. Flows from one capture are very similar to each other, so a random split would place near-identical flows in both the training and test sets and make the scores look better than they are. Each set therefore contains complete captures, and each side has both classes.

| Set | Captures | Benign | Malicious | Class ratio |
| --- | --- | ---: | ---: | --- |
| Training | Malware-3-1, Honeypot-5-1 (80%) | 3,774 | 3,774 | Balanced |
| Validation | Malware-3-1, Honeypot-5-1 (20%) | 944 | 22,792 | Real |
| Test | Malware-34-1, Honeypot-4-1 | 1,228 | 7,045 | Real |

The validation set is a stratified 20% sample of the training captures, taken before balancing. Only the training set is balanced, by random undersampling: all benign flows are kept and the same number of malicious flows is drawn at random (seed 42). Validation and test keep their real class ratio so that their scores reflect realistic traffic. The test captures were not used for training, for choosing the model or for choosing the threshold.

### 2.2 Feature preprocessing

All preprocessing is fitted on the training set only and saved together with the model, so exactly the same steps run during live inference.

- **Numeric features:** missing values are replaced with -1, and a "was missing" indicator is added. A missing duration or byte count usually means the connection never completed, so its absence is itself informative.
- **Categorical features** (protocol, service, connection state): missing values become the category `missing`, then one-hot encoding is applied. Categories never seen in training are ignored instead of causing an error.

### 2.3 Live inference

At runtime, recorded flows are published as JSON events over an MQTT broker. The inference service subscribes to `iot/+/traffic` and, for every message:

1. **Validates** the event: valid JSON, `event_id` and `device_id` present, all 10 features present, numbers where numbers are expected, no impossible values such as negative bytes or ports above 65535. Invalid events are logged with the reason and skipped, and never stop the service.
2. **Predicts** the event with the saved model, which is loaded once at startup.
3. **Forwards** the prediction, together with the device's last five predictions, to the security agent, which decides the response and stores the event and decision in SQLite for the dashboard.
4. **Logs** every event, prediction, decision and latency as one JSON line.

## 3. Model development

Two classifiers were trained with scikit-learn on the balanced training set:

- **Decision Tree** (maximum depth 10): a simple, interpretable baseline.
- **Random Forest** (100 trees, maximum depth 15): the main model.

Each model outputs a malicious probability. A flow is labelled malicious when the probability reaches a decision threshold. The threshold for each model was chosen on the validation set by testing values from 0.05 to 0.95 in steps of 0.05 and keeping the one with the highest macro F1-score (the average of the benign and malicious F1-scores, so neither class is ignored).

| Model | Chosen threshold | Validation macro F1 | Validation false positive rate |
| --- | ---: | ---: | ---: |
| Decision Tree | 0.05 | 0.9992 | 0.000 |
| Random Forest | 0.25 | 0.9997 | 0.000 |

The Random Forest had the highest validation score and was selected as the deployed model. The preprocessing pipeline, Random Forest, threshold and feature list are saved together in one joblib file. For live inference the model uses a single CPU thread, which made single-event prediction about three times faster with identical results.

## 4. Evaluation

### 4.1 Held-out test captures

Malicious is the positive class. Accuracy alone is not meaningful here: a model that labels every flow malicious would already reach 85.2% accuracy on the test set.

| Model | Accuracy | Malicious precision | Malicious recall | Malicious F1 | Benign F1 | Macro F1 | False positive rate |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Decision Tree (baseline) | 0.980 | 0.990 | 0.986 | 0.988 | 0.934 | 0.961 | 0.055 |
| **Random Forest (deployed)** | 0.780 | 0.983 | 0.754 | 0.854 | 0.555 | 0.705 | 0.073 |

Confusion matrix of the deployed Random Forest (see `docs/confusion_matrix.png`):

| | Predicted benign | Predicted malicious |
| --- | ---: | ---: |
| **Actual benign** | 1,138 | 90 |
| **Actual malicious** | 1,732 | 5,313 |

By capture: Honeypot-4-1 had 443 of 452 benign flows correct (9 false alarms). Malware-34-1 had 6,008 of 7,821 flows correct, with 81 false alarms and all 1,732 missed attacks.

### 4.2 Error analysis

**Missed attacks (1,732).** 1,635 of the missed attacks are IRC traffic on port 6667, the botnet's command channel in Malware-34-1, and 1,581 have connection state `S3`. In the training set, IRC appears in only one malicious flow, and `S3` appears only in benign flows (23). The Random Forest therefore never learned this attack pattern and scores these flows between 0.15 and 0.25, just below its threshold. This is a dataset shift between captures: the test capture contains attack traffic that the training captures barely show.

**False alarms (90).** All are TCP flows, mostly unanswered connection attempts (state `S0`, 68 flows) to web and DNS ports (80 and 53). Such flows look like the scanning behaviour that dominates the malicious training data.

**Model comparison.** The Decision Tree catches most of the IRC flows (recall 0.986) because it splits on different features. On validation data the two models were almost equal (0.9992 vs 0.9997), so validation could not reveal this difference. The Random Forest remains the deployed model because the model and threshold were fixed on validation data before the test captures were used; switching because of the test results would turn the test set into a second validation set and make its scores unreliable. The difference is reported as a finding.

**Most important features.** Connection state (0.36) and destination packets (0.23) carry the most weight in the Random Forest, followed by protocol (0.10) and duration (0.07). Ports and service matter little, which explains why the IRC port did not help the model.

### 4.3 Live pipeline

A test playlist of 40 unseen flows (20 benign, 20 malicious, from the test captures) was published over MQTT and processed by the inference service and security agent. All 40 events were received and predicted with no rejections: accuracy 0.80, malicious precision 0.875, recall 0.70 and false positive rate 0.10. These are consistent with the offline test results, so the MQTT pipeline does not change the model's behaviour. The agent monitored 24 events, logged 1 as uncertain, created 1 incident with 14 updates instead of duplicates, and raised 1 isolation approval request. All were stored in SQLite and shown on the dashboard.

On a Windows laptop the service processed 1,000 offline events at about 29 events per second (average latency 33 ms per event), and live MQTT events in about 41 ms on average. This is about 30 times faster than the replay rate of one event per second.

## 5. Limitations

- **Validation scores are optimistic.** Validation macro F1 was 0.9997 because validation flows come from the same captures as training; on unseen captures it is 0.705.
- **Missed attacks.** 24.6% of malicious test flows are missed, mostly one attack type that is nearly absent from training. Most misses score just below the threshold, so a lower threshold would catch more of them at the cost of more false alarms, but the threshold was not re-tuned on test data.
- **False alarms.** 7.3% of benign test flows are flagged. For this reason the agent never isolates a device automatically: isolation always needs administrator approval.
- **Few captures.** Only four IoT-23 captures are used, so the model has seen few devices and malware families.
- **Flow features only.** Each flow is judged on its own ten connection features. There is no payload, time-window or host history, so a single flow that looks normal cannot be recognised as part of an attack.
- **No guaranteed generalisation.** The results describe these IoT-23 captures only and do not guarantee the same performance on other devices, networks or malware.
- **Replay, not live capture.** The MQTT stream replays recorded flows; no live packets are captured.

## 6. 30-second explanation of the ML pipeline

> "We use labeled network flows from four IoT-23 captures, about 181,000 flows. We split them by capture, so the model is always tested on traffic it has never seen, and balance only the training data. A Random Forest learns from ten flow features, such as ports, protocol, bytes, packets and connection state, and its threshold is chosen on validation data. At runtime, our inference service receives each flow over MQTT, checks it, predicts it in about 40 milliseconds, and passes the result to the security agent. On unseen captures it detects 75% of attacks with 98% precision. The misses are mainly one botnet command channel that almost never appears in training, which shows the limit of generalising to new traffic."

## 7. Reproducing the results

```
python -m src.preprocess_flows
python -m src.train_model
python -m src.evaluate_model
python -m unittest discover -s tests
```

The first two commands rebuild the data splits and the model (the model file is not stored in Git). `evaluate_model` regenerates `docs/results.md`, `docs/confusion_matrix.png` and `results/evaluation.json`.
