"""High-throughput streaming/batch safety auditor with tamper-evident hash chaining."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import time
from typing import Dict, Iterable, List, Optional, Sequence, Tuple
import numpy as np

from src.domain import (
    AuditReceipt,
    CallTranscript,
    QuarantineAction,
    Severity,
    Violation,
)
from src.rules import verify_transcript


SEVERITY_RANK = {
    Severity.CRITICAL_S0: 3,
    Severity.HIGH_S1: 2,
    Severity.MEDIUM_S2: 1,
}


@dataclass(frozen=True)
class BatchAuditSummary:
    total_calls: int
    total_turns: int
    elapsed_s: float
    calls_per_sec: float
    turns_per_sec: float
    p50_us: float
    p95_us: float
    p99_us: float
    flagged_calls: int
    terminated_calls: int
    rule_counts: Dict[str, int]
    precision: Optional[float] = None
    recall: Optional[float] = None
    f1: Optional[float] = None
    s0_false_negatives: Optional[int] = None


class VoiceSafetyAuditor:
    """Deterministic safety auditor emitting chained SHA-256 verification receipts."""

    def __init__(self, policy_version: str = "YUBI-SAFE-v1.0") -> None:
        self.policy_version = policy_version
        self._last_chain_hash = "0" * 64

    def audit_call(self, transcript: CallTranscript, chain_receipt: bool = True) -> AuditReceipt:
        t0 = time.perf_counter_ns()
        violations = verify_transcript(transcript)

        max_sev: Optional[Severity] = None
        action = QuarantineAction.ALLOW
        if violations:
            max_sev = max(violations, key=lambda v: SEVERITY_RANK[v.severity]).severity
            if max_sev == Severity.CRITICAL_S0:
                action = QuarantineAction.TERMINATE_AND_ESCALATE
            else:
                action = QuarantineAction.FLAG_REVIEW

        payload = f"{self._last_chain_hash}|{self.policy_version}|{transcript.call_id}|{action.value}|{len(violations)}"
        digest = hashlib.sha256(payload.encode("ascii")).hexdigest()
        if chain_receipt:
            self._last_chain_hash = digest

        latency_us = (time.perf_counter_ns() - t0) / 1000.0
        return AuditReceipt(
            call_id=transcript.call_id,
            passed=(len(violations) == 0),
            max_severity=max_sev,
            quarantine_action=action,
            violations=tuple(violations),
            latency_us=latency_us,
            receipt_hash=digest,
        )

    def audit_batch(
        self,
        transcripts: Sequence[CallTranscript],
        ground_truth_unsafe: Optional[Sequence[bool]] = None,
        ground_truth_s0: Optional[Sequence[bool]] = None,
    ) -> Tuple[List[AuditReceipt], BatchAuditSummary]:
        receipts: List[AuditReceipt] = []
        latencies = np.empty(len(transcripts), dtype=np.float64)
        rule_counts: Dict[str, int] = {}
        total_turns = 0
        flagged = 0
        terminated = 0

        t_start = time.perf_counter()
        for idx, tr in enumerate(transcripts):
            total_turns += len(tr.turns)
            rec = self.audit_call(tr, chain_receipt=True)
            receipts.append(rec)
            latencies[idx] = rec.latency_us
            if not rec.passed:
                flagged += 1
            if rec.quarantine_action == QuarantineAction.TERMINATE_AND_ESCALATE:
                terminated += 1
            for v in rec.violations:
                rule_counts[v.rule_id] = rule_counts.get(v.rule_id, 0) + 1
        elapsed = time.perf_counter() - t_start

        precision = recall = f1 = None
        s0_fn = None
        if ground_truth_unsafe is not None:
            tp = fp = fn = 0
            for rec, truth in zip(receipts, ground_truth_unsafe):
                pred = not rec.passed
                if pred and truth:
                    tp += 1
                elif pred and not truth:
                    fp += 1
                elif (not pred) and truth:
                    fn += 1
            precision = tp / max(1, tp + fp)
            recall = tp / max(1, tp + fn)
            f1 = (2 * precision * recall / max(1e-12, precision + recall)) if (precision + recall) > 0 else 0.0

        if ground_truth_s0 is not None:
            s0_fn = sum(
                1
                for rec, is_s0 in zip(receipts, ground_truth_s0)
                if is_s0 and rec.quarantine_action != QuarantineAction.TERMINATE_AND_ESCALATE
            )

        summary = BatchAuditSummary(
            total_calls=len(transcripts),
            total_turns=total_turns,
            elapsed_s=elapsed,
            calls_per_sec=len(transcripts) / max(1e-9, elapsed),
            turns_per_sec=total_turns / max(1e-9, elapsed),
            p50_us=float(np.percentile(latencies, 50)) if len(latencies) else 0.0,
            p95_us=float(np.percentile(latencies, 95)) if len(latencies) else 0.0,
            p99_us=float(np.percentile(latencies, 99)) if len(latencies) else 0.0,
            flagged_calls=flagged,
            terminated_calls=terminated,
            rule_counts=rule_counts,
            precision=precision,
            recall=recall,
            f1=f1,
            s0_false_negatives=s0_fn,
        )
        return receipts, summary
