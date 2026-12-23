"""Build training features from local public dataset files."""

import argparse
from collections import Counter
from pathlib import Path

import pandas as pd

from pipeline import features
from pipeline.adapters import cicids, unsw

ADAPTERS = {"cicids": cicids, "unsw": unsw}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dataset", choices=ADAPTERS)
    parser.add_argument("inputs", nargs="+", type=Path)
    parser.add_argument("--out", type=Path, default=Path("data/public"))
    args = parser.parse_args(argv)

    adapter = ADAPTERS[args.dataset]
    frames = []
    for path in args.inputs:
        skipped = Counter()
        try:
            events = list(adapter.parse(path, skipped=skipped))
        except ValueError as exc:
            parser.error(f"{path}: {exc}")

        labels = Counter(event["label"] for event in events)
        types = Counter(event["attack_type"] or "unmapped" for event in events if event["label"] == 1)
        print(f"{path}: labels={dict(sorted(labels.items()))}, attack_types={dict(sorted(types.items()))}")
        print(f"{path}: skipped_rows={dict(sorted(skipped.items()))}")
        frames.append(features.build(events))

    args.out.mkdir(parents=True, exist_ok=True)
    output = args.out / f"{args.dataset}.parquet"
    pd.concat(frames, ignore_index=True).to_parquet(output, index=False)
    print(f"Wrote {output}")


if __name__ == "__main__":
    main()
