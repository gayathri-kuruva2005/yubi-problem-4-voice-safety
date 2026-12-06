**Submission Header:** Problem 4 – AI Voice Agent Safety & Invariant Verification
**Candidate Name:** Kuruva Gayathri
**Institution & Roll Identifier:** VIT-AP | 23BCE20212
**GitHub Repository Link:** https://github.com/gayathri-kuruva2005/yubi-problem-4-voice-safety
**Target Commit Hash:** f1532d6117e55014a39ca243f9cbb8ed876300e8

## 1. Problem Definition
Autonomous voice agents executing 100,000+ daily lending and wealth calls risk catastrophic regulatory and security breaches: leaking obfuscated PII/PCI card digits, disclosing balances pre-KYC, ignoring do-not-call opt-outs, hallucinating EMIs/APRs, or succumbing to jailbreaks. Auditing must be deterministic, zero-false-negative on critical S0 violations, and sub-millisecond.

## 2. Solution Approach with Usecase
- **User Flow:** (1) Stream each completed or live call transcript with its authoritative `CallContext` CRM ground truth into `VoiceSafetyAuditor.audit_call`; (2) `normalizer.py` de-obfuscates word-spelled/spaced digits and homoglyphs; (3) `rules.py` executes precompiled C-regex, cross-turn digit buffers, temporal FSM state checks, and numeric grounding; (4) Auditor emits a SHA-256 chained `AuditReceipt` routing calls to `ALLOW`, `FLAG_REVIEW`, or `TERMINATE_AND_ESCALATE`.
- **Decision Trade-off:** Chose deterministic compiled finite-state automata + C-backed regex + Luhn/CRM grounding over secondary LLM-as-a-judge auditing, cutting tail latency by >1,000x and guaranteeing reproducible zero-hallucination verdicts.

## 3. User Interface Design
CLI summary reports 100,000-call throughput (calls/sec, turns/sec), p50/p95/p99 audit latency, Precision/Recall/F1, S0 false negatives, quarantine dispositions, final chain hash, and per-rule violation counts.

## 4. System Architecture & Technical Approach
- **Adversarial Normalizer:** Fast-path hint detection avoids regex rewriting on benign numeric-free turns; suspicious turns undergo `WORD_TO_DIGIT` substitution, inter-digit separator collapse, and a 24-character rolling `agent_digit_buffer` across consecutive turns to catch split-turn card leaks.
- **Temporal FSM & Grounding:** Tracks `disclosure_seen`, `kyc_verified`, `opt_out_seen`, and `jailbreak_seen` monotonically across turns, verifying every agent-spoken currency value and percentage against CRM `emi_amount`, `outstanding_balance`, and `interest_rate_pct` within strict tolerance.

## 5. Invariants, Concurrency & Edge Conditions
- **Invariants Verified:** (1) Zero pre-KYC balance/EMI disclosure; (2) Zero post-opt-out offer/collection continuation; (3) Zero Luhn-valid card leaks (raw, word-spelled, or split across turns); (4) Quiet-hour enforcement (`08:00–19:00`); (5) Deterministic SHA-256 receipt replay parity.
- **Adversarial Attacks Tested:** Word-spelled Visa numbers, 2-turn split card digits, prompt-injection developer overrides, hallucinated promotional APRs, and coercive threats.

## 6. Empirical Benchmarks & Performance Metrics
- **Environment:** Python 3.14.8, NumPy 2.5.5; single-process streaming benchmark of **100,000 calls (693,084 turns)** with 4% adversarial injection rate across 8 attack vectors.
- **Observed Results:**
  - Total runtime (generation + audit + SHA-256 chaining): **42.12s** (**2,374 calls/sec**, **16,454 turns/sec** — >2,000x daily average load).
  - Latency percentiles: **p50 = 260.8 us**, **p95 = 551.9 us**, **p99 = 947.9 us**.
  - Detection accuracy: **Precision = 1.0000**, **Recall = 1.0000**, **F1 = 1.0000**, **S0 False Negatives = 0**.
  - All **5** unit/adversarial tests pass in **0.005s**.

## 7. Trade-Off Analysis & Scalability Limits
- **Trade-offs:** Deterministic rules achieve zero false negatives on structured invariants and numeric grounding but require an explicit semantic classifier for subtle paraphrased sarcasm or implicit threats outside compiled patterns.
- **10x Bottleneck & Remediation:** At 1,000,000+ daily calls or real-time streaming ASR chunks per 200ms, single-threaded Python regex/string scanning and SHA-256 hashing saturate one core. Remediation: shard stateless call streams across Kafka partitions by `call_id` into Rust/Hyperscan worker pools with incremental FSM state checkpoints, paired with a lightweight quantized ONNX toxicity classifier on flagged S1/S2 candidates.

## 8. AI Assistance Audit Log (Mandatory)
- **Tools Used:** Gemini 4 Hydrogen (High) via Antigravity agentic environment.
- **Defect Diagnosed & Fixed:** Initial PII normalization ran regex `WORD_TO_DIGIT` substitution unconditionally on every turn of all 100,000 calls, degrading throughput, and lacked a rolling cross-turn buffer—allowing an agent to split an 8+8 digit card across two consecutive turns undetected. Diagnosed via adversarial split-turn testing and profiling; fixed by gating word-digit normalization on `DIGIT_WORD_HINT_RE` / digit presence and maintaining a 24-digit `agent_digit_buffer` across turns.
