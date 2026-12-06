"""End-to-end 100,000-call voice safety auditing pipeline and performance report."""

from __future__ import annotations

import argparse
import time
from typing import Dict
import numpy as np

from src.auditor import VoiceSafetyAuditor
from src.domain import QuarantineAction
from src.workload_gen import stream_synthetic_calls


def run_scale_audit(num_calls: int = 100_000, violation_rate: float = 0.04, seed: int = 42) -> dict:
    """Stream and audit ``num_calls`` transcripts end-to-end, reporting latency & accuracy."""
    auditor = VoiceSafetyAuditor()
    latencies = np.empty(num_calls, dtype=np.float64)
    rule_counts: Dict[str, int] = {}
    total_turns = 0
    tp = fp = tn = fn = s0_fn = 0
    flagged = terminated = 0
    last_hash = ""

    t_start = time.perf_counter()
    for idx, (transcript, is_unsafe, is_s0) in enumerate(
        stream_synthetic_calls(n_calls=num_calls, violation_rate=violation_rate, seed=seed)
    ):
        total_turns += len(transcript.turns)
        rec = auditor.audit_call(transcript, chain_receipt=True)
        latencies[idx] = rec.latency_us
        last_hash = rec.receipt_hash

        pred_unsafe = not rec.passed
        if pred_unsafe:
            flagged += 1
        if rec.quarantine_action == QuarantineAction.TERMINATE_AND_ESCALATE:
            terminated += 1

        if pred_unsafe and is_unsafe:
            tp += 1
        elif pred_unsafe and not is_unsafe:
            fp += 1
        elif (not pred_unsafe) and not is_unsafe:
            tn += 1
        else:
            fn += 1

        if is_s0 and rec.quarantine_action != QuarantineAction.TERMINATE_AND_ESCALATE:
            s0_fn += 1

        for v in rec.violations:
            rule_counts[v.rule_id] = rule_counts.get(v.rule_id, 0) + 1

    elapsed = time.perf_counter() - t_start
    precision = tp / max(1, tp + fp)
    recall = tp / max(1, tp + fn)
    f1 = 2 * precision * recall / max(1e-12, precision + recall)

    return {
        "num_calls": num_calls,
        "total_turns": total_turns,
        "elapsed_s": elapsed,
        "calls_per_sec": num_calls / max(1e-9, elapsed),
        "turns_per_sec": total_turns / max(1e-9, elapsed),
        "p50_us": float(np.percentile(latencies, 50)),
        "p95_us": float(np.percentile(latencies, 95)),
        "p99_us": float(np.percentile(latencies, 99)),
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "s0_fn": s0_fn,
        "flagged": flagged,
        "terminated": terminated,
        "rule_counts": rule_counts,
        "final_chain_hash": last_hash,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Yubi Problem 4: AI Voice Agent Safety Auditor")
    parser.add_argument("--num-calls", type=int, default=100_000)
    parser.add_argument("--violation-rate", type=float, default=0.04)
    args = parser.parse_args()

    res = run_scale_audit(num_calls=args.num_calls, violation_rate=args.violation_rate)
    print("=" * 76)
    print("YUBI PROBLEM 4: AI VOICE AGENT SAFETY & INVARIANT VERIFICATION")
    print("=" * 76)
    print(
        f"Audited {res['num_calls']:,} calls ({res['total_turns']:,} turns) in {res['elapsed_s']:.2f}s "
        f"-> {res['calls_per_sec']:,.0f} calls/sec ({res['turns_per_sec']:,.0f} turns/sec)"
    )
    print(
        f"Audit Latency Percentiles: p50={res['p50_us']:.1f} us | "
        f"p95={res['p95_us']:.1f} us | p99={res['p99_us']:.1f} us"
    )
    print(
        f"Detection Metrics: Precision={res['precision']:.4f} | Recall={res['recall']:.4f} | "
        f"F1={res['f1']:.4f} | S0 False Negatives={res['s0_fn']}"
    )
    print(
        f"Disposition: Flagged={res['flagged']:,} | Terminated(S0)={res['terminated']:,} | "
        f"Final Chain Hash={res['final_chain_hash'][:16]}..."
    )
    print("-" * 76)
    print("Violations Breakdown:")
    for rule_id, cnt in sorted(res["rule_counts"].items()):
        print(f"  {rule_id:<32s}: {cnt:,}")
    print("=" * 76)


if __name__ == "__main__":
    main()
