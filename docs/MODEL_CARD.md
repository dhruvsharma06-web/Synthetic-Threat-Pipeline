# Model card

A fresh clone has no model bundle or generated model card. Train one with the commands below. Without labelled traffic the trainer falls back to an unsupervised IsolationForest, whose anomaly score has no measured relationship to the probability of an attack and which cannot name an attack type.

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
| Attack recall | At least 95% | 100% |
| Attack precision | At least 90% | 100% |
| False-positive rate | At most 2% | 0% |
| Attack-type macro F1, end to end | At least 0.85 | 1.00 |
| Median local scoring latency | At most 50 ms | 11.7 ms |
| Log-to-alert latency | Under 2 seconds | 0.64 s median, 0.83 s worst to the API, plus up to 0.5 s of dashboard polling |

Values come from a [two-hour range run](https://github.com/dhruvsharma06-web/Synthetic-Threat-Pipeline/actions/runs/51329310658) on 2026-12-23 with LightGBM at threshold 0.86. The holdout is the newest 30%: 2,191 finished windows from 48 attack runs and 385 normal runs, none of which appear in training. Windows overlap within a run, so the number of runs is the better measure of evidence. The latency comes from 13 alert updates during one SSH brute force.

| Model | Precision | Recall | F1 | False-positive rate |
| --- | --- | --- | --- | --- |
| Rule baseline | 0.54 | 0.75 | 0.62 | 7.7% |
| Isolation forest | 0.31 | 0.98 | 0.47 | 26.0% |
| v1 baseline, three features | 0.89 | 0.90 | 0.89 | 1.4% |
| Logistic regression | 0.97 | 0.97 | 0.97 | 0.4% |
| Random forest | 0.98 | 0.99 | 0.99 | 0.3% |
| LightGBM (selected) | 1.00 | 1.00 | 1.00 | 0% |
| LightGBM, windows still filling | 0.99 | 0.88 | 0.93 | 0.1% |

A perfect score is a warning sign, and the generated card says so. A code review found no label or time leak. The likely reason is that scripted bots are easy to tell apart: the strongest feature is the average time between events, which is set by the bot scripts. Cross-validation on the training period gave F1 0.93. A shorter run on the same day, with other traffic and only 6 attack runs in its holdout, gave precision 0.97 and recall 1.00.

These scores measure separation on the collected scenarios. They cannot establish effectiveness against outside attackers. Repeated scripted behaviour makes evaluation easier than deployment. No bot attacks several services from one address, so that case is untested on the range.

## Regenerate

Collect traffic first. From the repo root, run these commands after installing the Python dependencies in a virtual environment.

```sh
python -m pipeline.dataset
python -m pipeline.train
```

Use `python -m pipeline.train --with-public` to include prepared [public training rows](PUBLIC_DATASETS.md). The trainer writes the bundle and card under `models/`. Check the card's status, split, support and target values before reporting any metric.
