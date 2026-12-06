# Problem 4 — AI Voice Agent Safety & Invariant Verification

High-throughput compliance, FSM protocol, numeric grounding, and adversarial PII/PCI verification framework designed to audit 100,000+ daily AI voice agent calls with sub-millisecond tail latency and tamper-evident SHA-256 receipt chaining.

## Architectural Execution Flow

1. **Transcript & CRM Context ([`src/domain.py`](./src/domain.py)):** Models multi-turn `CallTurn` sequences paired with authoritative `CallContext` (CRM EMI, interest rate, outstanding balance, local call hour).
2. **Adversarial De-Obfuscator ([`src/normalizer.py`](./src/normalizer.py)):** Reconstructs word-spelled digits (`"four one one one..."`), collapses spaced digits, translates leetspeak homoglyphs, and validates Luhn-10 card checksums.
3. **Compiled Safety & FSM Invariant Engine ([`src/rules.py`](./src/rules.py)):**
   - **PII / PCI-DSS Guard:** Single-turn and cross-turn concatenated digit buffer detection for Luhn cards, PAN, Aadhaar, and OTP/CVV solicitation.
   - **Temporal FSM Protocol:** Enforces quiet hours, mandatory AI/recording disclosure prior to substantive terms, strict KYC gate before balance/EMI disclosure, and zero continuation after customer opt-out/DNC.
   - **Numeric Grounding & Misrepresentation:** Cross-checks agent-spoken currency/rate numbers against CRM ground truth and blocks guaranteed-return claims, coercive collection threats, and jailbreak leaks.
4. **Tamper-Evident Auditor ([`src/auditor.py`](./src/auditor.py) & [`src/main.py`](./src/main.py)):** Audits 100,000 streaming calls end-to-end, computing p50/p95/p99 latency, Precision/Recall/F1, S0 false negatives, and chained SHA-256 receipts.

## One-Command Execution Routine

```bash
python -m unittest discover -s tests -v && python -m src.main --num-calls 100000
```

Or via `make` / Docker:

```bash
make test && make run
# or
docker build -t yubi-voice-safety . && docker run --rm yubi-voice-safety
```
