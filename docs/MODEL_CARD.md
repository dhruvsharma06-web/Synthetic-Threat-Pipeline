# Model card

A fresh clone has no model bundle or generated model card. An earlier model card generated locally recorded an unsupervised IsolationForest trained without labels. Its anomaly score has no measured relationship to the probability of an attack. No attack-type model or real detection scores exist for that training run.

## Stages and features

1. The first stage flags a source-IP window. With sufficient labels, training compares logistic regression, random forest and LightGBM. A rule baseline and a three-feature random forest provide reference scores.
2. A separate balanced random forest can classify flagged windows by attack type. It only considers types that are possible on the services seen in the window, so an SSH window is never called an FTP attack. Training needs at least two types with at least ten training windows each. Its evaluation uses labelled attack windows and includes test types the model never learned in the macro average. That score evaluates the type stage on its own. The macro F1 target uses the end-to-end score instead, where a missed attack counts against its type and a false alarm counts against the type it was given.

Features are computed per source IP in fixed 1-, 5- and 15-minute windows. They describe event rate and count, distinct credentials, URLs and payloads, login outcomes, HTTP errors, timing and burstiness, and payload length and token counts. The number of services and ports is left out on purpose: attack bots hit one service and normal bots hit several, so a model would learn to trust anyone who attacks more. IP, timestamps and label fields do not enter the model as input features.

## Split and selection

Supervised training needs both classes, at least ten labelled windows and usable rows on both sides of the time split. The holdout aims for the newest 30% by window end. Windows crossing the cutoff are dropped from the holdout. The splitter prefers unseen source IPs when that retains at least half of the eligible later rows. Otherwise it allows recurring IPs and reports the split as non-disjoint. Optional public rows enter training only.

Models train on finished windows and on the same windows while they were filling. The threshold is chosen on both. The headline scores and targets count finished windows only. `partial_windows` in the card reports the trained model on unfinished ones, which is closer to what the first live alert is based on.

Up to five expanding time folds on the older period provide out-of-fold predictions. Candidates are selected by validation F1. Threshold selection seeks the best validation F1 with a false-positive rate of at most 2%. If no threshold qualifies, the model flags nothing. With no usable folds the code uses the first candidate and a threshold of 0.5. Holdout scores compare the selected settings and baselines without using holdout results to select the final classifier.

## Targets

| Metric | Target | Current value |
| --- | --- | --- |
| Attack recall | At least 95% | not measured yet |
| Attack precision | At least 90% | not measured yet |
| False-positive rate | At most 2% | not measured yet |
| Attack-type macro F1, end to end | At least 0.85 | not measured yet |
| Median local scoring latency | At most 50 ms | not measured yet |
| Log-to-alert latency | Under 2 seconds | partial test only, see below |

The local scoring benchmark is separate from ingestion-to-alert latency. The Docker range and overnight bot run have yet to be run, and the under-2-seconds target has only been met in a partial test without Promtail, on made-up traffic (0.8 to 1.4 seconds for six attack types). CI's end-to-end test uses made-up traffic and proves wiring only. The Wazuh profile has not been tested.

Lab detection scores, when available, will measure separation on the collected scenarios. They cannot establish effectiveness against outside attackers. The source-IP fallback and repeated scripted behaviour can make evaluation easier than deployment.

## Regenerate

Collect traffic first. From the repo root, run these commands after installing the Python dependencies in a virtual environment.

```sh
python -m pipeline.dataset
python -m pipeline.train
```

Use `python -m pipeline.train --with-public` to include prepared [public training rows](PUBLIC_DATASETS.md). The trainer writes the bundle and card under `models/`. Check the card's status, split, support and target values before reporting any metric.
