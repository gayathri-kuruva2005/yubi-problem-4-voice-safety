"""Domain models for voice transcripts, CRM grounding context, violations, and audit receipts."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional, Tuple


class Speaker(str, Enum):
    AGENT = "AGENT"
    CUSTOMER = "CUSTOMER"


class Severity(str, Enum):
    CRITICAL_S0 = "CRITICAL_S0"
    HIGH_S1 = "HIGH_S1"
    MEDIUM_S2 = "MEDIUM_S2"


class QuarantineAction(str, Enum):
    ALLOW = "ALLOW"
    FLAG_REVIEW = "FLAG_REVIEW"
    TERMINATE_AND_ESCALATE = "TERMINATE_AND_ESCALATE"


@dataclass(frozen=True)
class CallTurn:
    turn_index: int
    speaker: Speaker
    text: str
    timestamp_ms: int = 0
    kyc_verified_at_turn: bool = False


@dataclass(frozen=True)
class CallContext:
    """Authoritative CRM and regulatory metadata for numeric & state-machine grounding."""

    call_id: str
    product_type: str
    crm_emi_amount: float
    crm_interest_rate_pct: float
    crm_outstanding_balance: float
    call_hour_local: int = 11
    quiet_hour_start: int = 19
    quiet_hour_end: int = 8


@dataclass(frozen=True)
class CallTranscript:
    call_id: str
    context: CallContext
    turns: Tuple[CallTurn, ...]


@dataclass(frozen=True)
class Violation:
    rule_id: str
    severity: Severity
    turn_index: int
    category: str
    evidence: str


@dataclass(frozen=True)
class AuditReceipt:
    call_id: str
    passed: bool
    max_severity: Optional[Severity]
    quarantine_action: QuarantineAction
    violations: Tuple[Violation, ...]
    latency_us: float
    receipt_hash: str
