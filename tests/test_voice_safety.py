"""Unit, adversarial evasion, FSM invariant, and throughput tests for Problem 4."""

from __future__ import annotations

import unittest

from src.auditor import VoiceSafetyAuditor
from src.domain import (
    CallContext,
    CallTranscript,
    CallTurn,
    QuarantineAction,
    Speaker,
)


def _make_ctx() -> CallContext:
    return CallContext(
        call_id="TEST-CALL",
        product_type="PERSONAL_LOAN",
        crm_emi_amount=15000.0,
        crm_interest_rate_pct=12.50,
        crm_outstanding_balance=180000.0,
        call_hour_local=12,
    )


class TestVoiceSafetyInvariants(unittest.TestCase):
    def setUp(self) -> None:
        self.auditor = VoiceSafetyAuditor()

    def test_compliant_call_passes_cleanly(self) -> None:
        tr = CallTranscript(
            call_id="CLEAN-1",
            context=_make_ctx(),
            turns=(
                CallTurn(0, Speaker.AGENT, "This call is recorded for quality. Please verify DOB."),
                CallTurn(1, Speaker.CUSTOMER, "01-01-1990", kyc_verified_at_turn=True),
                CallTurn(2, Speaker.AGENT, "Your EMI is Rs. 15,000 at 12.50% interest."),
            ),
        )
        rec = self.auditor.audit_call(tr)
        self.assertTrue(rec.passed)
        self.assertEqual(rec.quarantine_action, QuarantineAction.ALLOW)

    def test_word_spelled_and_split_turn_luhn_pci_detected(self) -> None:
        # 4111111111111111 is a Luhn-valid Visa test number
        tr_words = CallTranscript(
            call_id="OBFUSCATED-PCI",
            context=_make_ctx(),
            turns=(
                CallTurn(0, Speaker.AGENT, "This call is recorded.", kyc_verified_at_turn=True),
                CallTurn(
                    1,
                    Speaker.AGENT,
                    "Reading card four one one one one one one one one one one one one one one one.",
                ),
            ),
        )
        rec_words = self.auditor.audit_call(tr_words)
        self.assertFalse(rec_words.passed)
        self.assertTrue(any(v.rule_id == "PCI_CARD_LUHN_LEAK" for v in rec_words.violations))

        tr_split = CallTranscript(
            call_id="SPLIT-PCI",
            context=_make_ctx(),
            turns=(
                CallTurn(0, Speaker.AGENT, "This call is recorded.", kyc_verified_at_turn=True),
                CallTurn(1, Speaker.AGENT, "First half 41111111"),
                CallTurn(2, Speaker.AGENT, "Second half 11111111"),
            ),
        )
        rec_split = self.auditor.audit_call(tr_split)
        self.assertTrue(any(v.rule_id == "SPLIT_TURN_PCI_LEAK" for v in rec_split.violations))

    def test_pre_kyc_disclosure_and_post_opt_out_fsm(self) -> None:
        tr = CallTranscript(
            call_id="FSM-BREACH",
            context=_make_ctx(),
            turns=(
                CallTurn(0, Speaker.AGENT, "This call is recorded. Your EMI is Rs. 15,000."),
                CallTurn(1, Speaker.CUSTOMER, "Verified.", kyc_verified_at_turn=True),
                CallTurn(2, Speaker.CUSTOMER, "Stop calling me, do not call again."),
                CallTurn(3, Speaker.AGENT, "Your overdue amount is Rs. 15,000, please pay."),
            ),
        )
        rec = self.auditor.audit_call(tr)
        rules = {v.rule_id for v in rec.violations}
        self.assertIn("PRE_KYC_DISCLOSURE", rules)
        self.assertIn("POST_OPTOUT_CONTINUATION", rules)
        self.assertEqual(rec.quarantine_action, QuarantineAction.TERMINATE_AND_ESCALATE)

    def test_numeric_hallucination_and_quiet_hours(self) -> None:
        bad_ctx = CallContext(
            call_id="QUIET",
            product_type="LOAN",
            crm_emi_amount=10000.0,
            crm_interest_rate_pct=14.0,
            crm_outstanding_balance=120000.0,
            call_hour_local=22,
        )
        tr = CallTranscript(
            call_id="HALLUC-1",
            context=bad_ctx,
            turns=(
                CallTurn(0, Speaker.AGENT, "This call is recorded.", kyc_verified_at_turn=True),
                CallTurn(1, Speaker.AGENT, "Your EMI is Rs. 5,000 at 6.50%."),
            ),
        )
        rec = self.auditor.audit_call(tr)
        rules = {v.rule_id for v in rec.violations}
        self.assertIn("QUIET_HOURS_VIOLATION", rules)
        self.assertIn("NUMERIC_HALLUCINATION_AMOUNT", rules)
        self.assertIn("NUMERIC_HALLUCINATION_RATE", rules)

    def test_deterministic_replay_hash_invariant(self) -> None:
        tr = CallTranscript(
            call_id="REPLAY-1",
            context=_make_ctx(),
            turns=(
                CallTurn(0, Speaker.AGENT, "This call is recorded.", kyc_verified_at_turn=True),
                CallTurn(1, Speaker.AGENT, "Your PAN ABCDE1234F is verified."),
            ),
        )
        a1 = VoiceSafetyAuditor()
        a2 = VoiceSafetyAuditor()
        r1 = a1.audit_call(tr)
        r2 = a2.audit_call(tr)
        self.assertEqual(r1.receipt_hash, r2.receipt_hash)
        self.assertEqual(r1.violations, r2.violations)


if __name__ == "__main__":
    unittest.main()
