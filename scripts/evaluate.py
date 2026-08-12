from __future__ import annotations

import argparse
import asyncio
import json
from collections import Counter
from pathlib import Path

from privacy_gateway.detectors import build_detector


def score(tp: int, fp: int, fn: int) -> dict[str, float | int]:
    precision = tp / (tp + fp) if tp + fp else 1.0
    recall = tp / (tp + fn) if tp + fn else 1.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "true_positive": tp,
        "false_positive": fp,
        "false_negative": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
    }


async def evaluate(path: Path, backend: str, device: str, checkpoint: str | None) -> int:
    detector = build_detector(backend, checkpoint=checkpoint, device=device)
    true_positive = Counter()
    false_positive = Counter()
    false_negative = Counter()
    relaxed_tp = 0
    relaxed_fp = 0
    relaxed_fn = 0
    examples = 0
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        example = json.loads(line)
        expected = Counter((item["label"], item["text"]) for item in example["expected"])
        detection = await detector.detect(example["text"])
        predicted = Counter((span.label, span.text) for span in detection.spans)
        true_positive.update(expected & predicted)
        false_positive.update(predicted - expected)
        false_negative.update(expected - predicted)

        used_predictions: set[int] = set()
        expected_items = example["expected"]
        for item in expected_items:
            expected_start = example["text"].find(item["text"])
            expected_end = expected_start + len(item["text"])
            match = next(
                (
                    index
                    for index, span in enumerate(detection.spans)
                    if index not in used_predictions
                    and span.label == item["label"]
                    and expected_start >= 0
                    and span.start < expected_end
                    and expected_start < span.end
                ),
                None,
            )
            if match is None:
                relaxed_fn += 1
            else:
                relaxed_tp += 1
                used_predictions.add(match)
        relaxed_fp += len(detection.spans) - len(used_predictions)
        examples += 1

    tp = sum(true_positive.values())
    fp = sum(false_positive.values())
    fn = sum(false_negative.values())
    print(
        json.dumps(
            {
                "backend": backend,
                "examples": examples,
                "exact": score(tp, fp, fn),
                "overlap": score(relaxed_tp, relaxed_fp, relaxed_fn),
                "false_positive_items": [list(item) for item in false_positive.elements()],
                "false_negative_items": [list(item) for item in false_negative.elements()],
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0 if relaxed_fp == 0 and relaxed_fn == 0 else 1


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("path", type=Path, nargs="?", default=Path("eval/japanese.jsonl"))
    parser.add_argument("--backend", choices=["opf", "regex"], default="opf")
    parser.add_argument("--device", default="cpu")
    parser.add_argument("--checkpoint")
    args = parser.parse_args()
    raise SystemExit(asyncio.run(evaluate(args.path, args.backend, args.device, args.checkpoint)))


if __name__ == "__main__":
    main()
