# Architecture

```mermaid
flowchart LR
    Lab[Lab services] --> Logs[Raw log files]
    Logs --> Promtail --> Loki --> Worker
    Worker --> LiveParse[Shared parsers]
    LiveParse --> Buffer[Per-IP event buffer]
    Buffer --> API[Scoring API]
    API --> LiveFeatures[Shared window features]
    LiveFeatures --> Verdicts[Window verdicts]
    Verdicts --> Dashboard
    Logs --> Wazuh[Wazuh, optional] --> Promtail
    Loki --> Proxy[Loki read proxy] --> Dashboard
    Logs --> BatchParse[Shared parsers]
    BatchParse --> Join[Label join]
    Labels[Run label CSVs] --> Join
    Join --> BatchFeatures[Shared window features]
    BatchFeatures --> Trainer --> Bundle[Model bundle]
    Bundle --> API
```

- Each scheduled bot run gets one source IP, unique within that scheduler run. Both the label join and window calculation group by IP. Sharing an IP could mix overlapping runs and attach the wrong labels.
- The dataset builder and live worker use the same parser registry. Both training and scoring use the same feature builder for fixed 1-, 5- and 15-minute windows. This keeps the meaning of the model inputs consistent.
- The worker keeps the current and previous 15-minute blocks per IP. A late log line can update an older window without overwriting its verdict using only that line. Lines later than that are skipped with a warning. Each block is scored in batches of at most 20,000 events. An IP that sends more than that in one block is judged on its newest events, and while the worker catches up a short window at a batch edge can be judged on part of its events. If Loki or the API is down, the worker keeps up to two hours of unscored events and retries.
- Wazuh is a second, rule-based opinion. Its agent runs in the victim container and reads every honeypot log. The manager writes alerts to a volume, Promtail sends them to Loki as job `wazuh`, and the dashboard lists them. They never reach the model, the dataset or the scores.
- The honeynet bridge disables NAT masquerading to block its ordinary NAT-based egress while keeping the services reachable within the bridge. This setting does not prove that other routes or host networking cannot provide egress.

- The honeypots and bots use `honeynet`. The scorer, worker, Loki and Promtail use `backend`. The honeypots cannot reach the scorer over the Compose networks. Compose requires an API write key for event submissions. The Loki proxy forwards only `/loki/api/v1/query_range`.

The Range workflow starts the whole range, runs the bots, builds the dataset, trains the model, times a live alert and records a demo video. On pushes, `[skip range]` in the head commit message skips the Range job, and `[full range]` sets bot traffic to two hours. The SOC workflow starts Wazuh, runs every bot and checks the alerts.

See the [interface contract](CONTRACT.md) for schemas and endpoints.
