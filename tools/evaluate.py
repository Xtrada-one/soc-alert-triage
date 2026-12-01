"""Evaluasi terukur (precision dan recall per rule) terhadap ground_truth.json.

Jalankan:  python tools/evaluate.py
"""
from __future__ import annotations

import json
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.engine.rules import analyze, load_rules  # noqa: E402
from app.parsers import parse_text  # noqa: E402


def _ratio(num: int, den: int) -> float | None:
    return (num / den) if den > 0 else None


def _fmt_pct(val: float | None) -> str:
    return "-" if val is None else f"{val * 100:.1f}%"


def evaluate(
    ground_truth_path: Path | str | None = None,
    rules_path: Path | str | None = None,
) -> dict:
    """Hitung TP, FP, FN, precision, dan recall per rule pada seluruh dataset."""
    gt_path = Path(ground_truth_path) if ground_truth_path else ROOT / "sample_logs" / "ground_truth.json"
    r_path = Path(rules_path) if rules_path else ROOT / "app" / "rules" / "rules.yaml"
    samples_dir = gt_path.parent

    gt = json.loads(gt_path.read_text(encoding="utf-8"))
    year = int(gt.get("year", 2026))
    rules = load_rules(str(r_path))
    rule_ids = [r["id"] for r in rules]

    counts: dict[str, dict[str, int]] = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0})
    normal_fp = 0
    benign_fp = 0
    datasets_report = []

    for ds in gt["datasets"]:
        events = []
        for fname in ds["files"]:
            text = (samples_dir / fname).read_text(encoding="utf-8", errors="replace")
            events.extend(parse_text(text, "auto", year).events)

        alerts = analyze(events, rules)
        predicted = {(a.src_ip, a.rule_id) for a in alerts}
        expected = {(item["ip"], rid) for item in ds.get("expected", []) for rid in item["rules"]}
        benign = set(ds.get("benign_ips", []))

        tp_pairs = expected & predicted
        fp_pairs = predicted - expected
        fn_pairs = expected - predicted

        for _ip, rid in tp_pairs:
            counts[rid]["tp"] += 1
        for ip, rid in fp_pairs:
            counts[rid]["fp"] += 1
            if ip in benign:
                benign_fp += 1
        for _ip, rid in fn_pairs:
            counts[rid]["fn"] += 1

        if ds.get("normal"):
            normal_fp += len(alerts)

        datasets_report.append({
            "name": ds["name"],
            "tp": len(tp_pairs),
            "fp": len(fp_pairs),
            "fn": len(fn_pairs),
        })

    per_rule = []
    for rid in rule_ids:
        c = counts[rid]
        per_rule.append({
            "rule_id": rid,
            "tp": c["tp"],
            "fp": c["fp"],
            "fn": c["fn"],
            "precision": _ratio(c["tp"], c["tp"] + c["fp"]),
            "recall": _ratio(c["tp"], c["tp"] + c["fn"]),
        })

    tot_tp = sum(r["tp"] for r in per_rule)
    tot_fp = sum(r["fp"] for r in per_rule)
    tot_fn = sum(r["fn"] for r in per_rule)

    return {
        "per_rule": per_rule,
        "datasets": datasets_report,
        "total": {
            "tp": tot_tp,
            "fp": tot_fp,
            "fn": tot_fn,
            "precision": _ratio(tot_tp, tot_tp + tot_fp),
            "recall": _ratio(tot_tp, tot_tp + tot_fn),
        },
        "normal_fp": normal_fp,
        "benign_fp": benign_fp,
    }


def format_markdown(result: dict) -> str:
    """Format hasil evaluasi menjadi tabel Markdown siap tempel ke README."""
    lines = [
        "| Rule | TP | FP | FN | Precision | Recall |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for r in result["per_rule"]:
        lines.append(
            f"| {r['rule_id']} | {r['tp']} | {r['fp']} | {r['fn']} "
            f"| {_fmt_pct(r['precision'])} | {_fmt_pct(r['recall'])} |"
        )
    t = result["total"]
    lines.append(
        f"| **Total** | **{t['tp']}** | **{t['fp']}** | **{t['fn']}** "
        f"| **{_fmt_pct(t['precision'])}** | **{_fmt_pct(t['recall'])}** |"
    )
    lines.append("")
    lines.append(f"- False positive pada `normal_*.log`: {result['normal_fp']}")
    lines.append(f"- False positive pada IP benign: {result['benign_fp']}")
    return "\n".join(lines)


if __name__ == "__main__":
    res = evaluate()
    print(format_markdown(res))
