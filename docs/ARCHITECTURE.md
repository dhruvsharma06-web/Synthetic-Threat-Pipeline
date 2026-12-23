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
- The honeynet bridge disables NAT masquerading to block its ordinary NAT-based egress while keeping the services reachable within the bridge. This setting does not prove that other routes or host networking cannot provide egress.

- Compose requires an API write key, so a compromised honeypot cannot submit verdicts. Loki has no login, though, so a compromised honeypot could still write or read log lines there.

See the [interface contract](CONTRACT.md) for schemas and endpoints.
