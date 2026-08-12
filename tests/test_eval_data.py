import json
from pathlib import Path


def test_japanese_eval_data_is_valid_and_synthetic():
    path = Path(__file__).parents[1] / "eval" / "japanese.jsonl"
    rows = [
        json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()
    ]
    assert len(rows) >= 10
    assert len({row["id"] for row in rows}) == len(rows)
    assert all("text" in row and "expected" in row for row in rows)
