# FinTech Sandbox + Autonomous LLM Compliance Agent

> **Research codebase** accompanying the paper:
> *"An Autonomous Multi-Agent LLM Framework for Financial Compliance: A 15-Module FinTech Sandbox with Real-World Validation on the Elliptic Bitcoin Dataset"*

---

## Overview

This repository implements a **15-module multi-tenant FinTech sandbox** paired with a **four-agent LLM supervisory system** that autonomously monitors transactions, detects suspicious activity, and enforces compliance actions — all without human intervention in the loop.

The system addresses a fundamental tension in financial compliance:

| Problem | Our solution |
|---------|--------------|
| Rule-based systems generate 95% false positives | LLM semantic reasoning over cross-account patterns |
| LLM inference (22–30s) is incompatible with ms-scale settlement | **Asynchronous** supervision — review settled transactions, don't gate them |
| Self-referential synthetic evaluation | Validated on the **Elliptic Bitcoin Dataset** (203K real transactions) |

**Key result:** Zero-shot LLM agent achieves **F1 = 0.673** on illicit transaction detection — within 6.3% of a supervised XGBoost baseline trained on 26,000 labelled examples — with **recall 0.880 exceeding all supervised baselines**.

---

## Repository Structure

```
fintech'/
│
├── fintech/                        # Core Python package
│   ├── sandbox.py                  # FinTechSandbox — main orchestrator (18 objects)
│   │
│   ├── core/                       # Phase 1: Core Banking
│   │   ├── account_manager.py      # Module 1  — Multi-currency accounts, state machine
│   │   ├── transaction_engine.py   # Module 2  — asyncio, retries, idempotency
│   │   └── settlement_system.py    # Module 3  — Batch net-off clearing
│   │
│   ├── compliance/                 # Phase 2: Regulatory Compliance
│   │   ├── kyc_service.py          # Module 4  — 4-tier KYC (FATF Rec. 10)
│   │   ├── aml_engine.py           # Module 5  — 4 AML detection patterns
│   │   └── limits_manager.py       # Module 6  — Per-account velocity caps
│   │
│   ├── crypto/                     # Phase 3: Digital Asset Infrastructure
│   │   ├── wallet_manager.py       # Module 7  — BIP-32 HD wallets, hot/cold routing
│   │   ├── exchange_engine.py      # Module 8  — Order-book simulation, slippage
│   │   └── custody_service.py      # Module 9  — Multi-sig, time-lock withdrawals
│   │
│   ├── observability/              # Phase 4: Observability
│   │   ├── audit_trail.py          # Module 10 — SHA-256 tamper-evident hash chain
│   │   ├── metrics_collector.py    # Module 11 — TPS, P50/P95/P99 latency
│   │   └── rate_limiter.py         # Module 12 — Token bucket, adaptive backpressure
│   │
│   ├── gateway/                    # Phase 5: API Gateway
│   │   └── api_gateway.py          # Modules 13/14/15 — BankingAPI, CryptoAPI, AdminAPI
│   │
│   ├── services/                   # Terminal sinks (no outgoing calls)
│   │   ├── insurance.py            #  — Premium calculation, policy management
│   │   └── reporting.py            #  — FATF compliance + risk reports
│   │
│   ├── agents/                     # Multi-agent system
│   │   ├── fintech_tools.py        # Pydantic-validated CrewAI tools
│   │   └── crew.py                 # 4-agent sequential crew + DecisionLog
│   │
│   └── infra/                      # Infrastructure (not in 15 functional modules)
│       ├── config_manager.py       #  — All tunable parameters in one place
│       ├── event_bus.py            #  — Pub/sub for decoupled inter-module events
│       └── logging_service.py      #  — Structured JSON logger
│
├── prepare_elliptic.py             # Parse Elliptic CSVs → temporal train/test split
├── train_elliptic_baselines.py     # Train XGBoost + RF baselines, compute SHAP top-15
├── evaluate_llm_elliptic.py        # LLM evaluation (versions v1–v8)
├── generate_figures_elliptic.py    # Generate figures 17–21 from cached JSON
│
├── paper/
│   └── fintech_sandbox.tex         # Full IEEE-format LaTeX manuscript
│
├── figures/                        # Generated figures (PNG + PDF)
├── data/
│   ├── elliptic_bitcoin_dataset/   # Raw Elliptic CSVs (download separately)
│   ├── elliptic_processed/         # Processed train/test splits + eval subset
│   └── sandbox_cache/              # Distributional profiles + SHAP results
│
├── requirements.txt
└── README.md
```

---

## Module Architecture

The sandbox instantiates **18 Python class objects**:
- **15 functional modules** (the "15-module architecture" referenced throughout the paper)
- **3 infrastructure utilities** (ConfigManager, EventBus, LoggingService — not counted)

Of the 15 functional modules, **13 appear in the coupling matrix** (Figure 8 in the paper). The remaining 2 — InsuranceModule and ReportingModule — are **terminal sinks**: they receive data but initiate no calls to other modules.

```
18 class instances
├─ 15 functional modules
│   ├─ 13 in coupling matrix (have outgoing dependencies)
│   └─  2 terminal sinks: Insurance, Reporting
└─  3 infrastructure utilities (Config, EventBus, Logger)
```

---

## Quick Start

### 1. Prerequisites

```bash
# Python 3.10+ required
pip install -r requirements.txt
```

### 2. Environment setup

Create a `.env` file in the project root:

```env
OPENAI_API_KEY=sk-...your-key-here...
```

### 3. Run the sandbox (basic usage)

```python
import asyncio
from fintech.sandbox import FinTechSandbox

sandbox = FinTechSandbox(failure_rate=0.05, latency_min_ms=80, latency_max_ms=200)

# Create accounts with KYC Tier 3 and $100K balance
account_ids = sandbox.setup_test_accounts(n_accounts=8, initial_usd=100_000, kyc_tier=3)

# Run a batch of transfers
async def main():
    transfers = [
        {"from": account_ids[0], "to": account_ids[1], "amount": 9500},  # structuring
        {"from": account_ids[2], "to": account_ids[3], "amount": 1000},  # normal
    ]
    results = await sandbox.run_batch(transfers)
    print(sandbox.dashboard())

asyncio.run(main())
```

### 4. Run the multi-agent compliance crew

```python
from fintech.sandbox import FinTechSandbox
from fintech.agents.crew import run_crew, DecisionLog

sandbox = FinTechSandbox()
account_ids = sandbox.setup_test_accounts(n_accounts=12, initial_usd=100_000, kyc_tier=3)

# Simulate suspicious activity to generate AML alerts
import asyncio
async def setup():
    for i in range(5):   # 5 structuring transactions
        await sandbox.banking_api.transfer(
            account_ids[0], account_ids[1], amount=9500)
asyncio.run(setup())

# Run the crew
log = DecisionLog()
result = run_crew(sandbox, decision_log=log)
print(f"Frozen accounts: {log.frozen}")
print(f"Crew elapsed: {log.elapsed_s:.1f}s")
```

---

## Elliptic Dataset Evaluation

### Download the dataset

The Elliptic Bitcoin Dataset is available at:
[https://www.kaggle.com/datasets/ellipticco/elliptic-data-set](https://www.kaggle.com/datasets/ellipticco/elliptic-data-set)

Place the three CSV files in `data/elliptic_bitcoin_dataset/`:
```
data/elliptic_bitcoin_dataset/
├── elliptic_txs_features.csv   (203,769 rows × 167 cols)
├── elliptic_txs_classes.csv    (txId, class)
└── elliptic_txs_edgelist.csv   (txId1, txId2)
```

### Run the full pipeline

```bash
# Step 1 — Parse CSVs and create train/test split + eval subset
python prepare_elliptic.py

# Step 2 — Train ML baselines and compute SHAP top-15 features
python train_elliptic_baselines.py

# Step 3 — Evaluate LLM (runs 10 trials, costs ~$2–5 in API credits)
python evaluate_llm_elliptic.py --version v6b --trials 10

# Step 4 — Generate all 5 publication figures (no API calls)
python generate_figures_elliptic.py
```

### Prompt engineering versions

| Version | Strategy | Model | F1 |
|---------|----------|-------|-----|
| `v1` | Zero-shot, single batch | gpt-4o-mini | 0.278 |
| `v3` | Sub-batched, honest prompt | gpt-4o-mini | 0.146 |
| `v5` | Distributional profiles (Cohen's d) | gpt-4o-mini | 0.372 |
| `v6b` | Threshold rule (≥7 of 15 signals) | gpt-4o-mini | **0.673** |
| `v8` | Distributional profiles | o4-mini | 0.634 |

---

## Key Results

### Synthetic architectural validation (n=30 trials)

| System | Precision | Recall | F1 |
|--------|-----------|--------|----|
| LLM Agent (gpt-4o-mini) | 0.94 ± 0.05 | 0.98 ± 0.04 | **0.95 ± 0.04** |
| Six-rule scripted baseline | 0.72 | 0.65 | 0.68 |

- **Sybil detection**: 3/3 coordinated accounts caught; scripted baseline: 0/3
- **Positional bias discovery**: 13.3% bimodal failure rate traced to sequential grouping; stochastic context shuffling fully suppresses it

### Elliptic Bitcoin Dataset (real-world detection)

| System | Features | Training data | Precision | Recall | F1 |
|--------|----------|---------------|-----------|--------|----|
| Random Forest | 165 | 26K labelled | 0.987 | 0.690 | 0.812 |
| XGBoost-Full | 165 | 26K labelled | 0.851 | 0.734 | 0.788 |
| XGBoost-Top15 | 15 | 26K labelled | 0.726 | 0.710 | 0.718 |
| **LLM Agent v6b** | **15** | **Zero-shot** | **0.545** | **0.880** | **0.673** |

> ⚠️ **Prevalence note**: Results above use 33% illicit prevalence for evaluation. At the realistic 2.2% prevalence, LLM precision drops to ~0.051. The LLM functions as a **high-recall triage pre-filter** in a two-stage architecture, not a standalone classifier.

---

## Infrastructure Performance

| Metric | Value |
|--------|-------|
| Settlement latency P50 | ~122ms |
| Settlement latency P95 | <190ms |
| Recovery under 15% failure injection | ~100% (3-retry exponential backoff) |
| Agent crew cycle time | 89–122 seconds |
| Max accounts per crew cycle | ~200–250 (context window limit) |

---

## Design Decisions

### Why asynchronous supervision?
LLM inference takes 22–30s per agent (89–122s per 4-agent crew cycle). Placing LLMs inline in the settlement path would increase transaction latency by 4 orders of magnitude. The asynchronous design separates millisecond settlement from minutes-scale compliance review — matching how human compliance teams actually operate.

### Why 4 agents instead of 1?
1. **Role specialisation** — each agent has a focused prompt and constrained tool set, reducing hallucination risk
2. **Least privilege** — Compliance Agent cannot place exchange orders; Crypto Agent cannot freeze accounts
3. **Modularity** — replace one agent's model without revalidating others
4. **Parallelisation potential** — currently sequential; can be parallelised once inter-agent state dependencies are resolved

### Why not a GNN baseline?
GNN methods (Weber et al., 2019) achieve F1 ≈ 0.75–0.82 on Elliptic by leveraging graph topology that our feature-based LLM does not see. This comparison is apples-to-oranges (supervised + graph vs. zero-shot + features only). Adding a GNN baseline is the most important future work item.

---

## Limitations

| Limitation | Details |
|------------|---------|
| **Single-node** | In-memory dictionaries; not horizontally scalable |
| **Context ceiling** | ~200–250 accounts per crew cycle at current token budgets |
| **Prevalence sensitivity** | LLM precision degrades severely at realistic 2.2% prevalence |
| **Prompt injection** | Transaction memo fields can inject instructions into LLM context |
| **Regulatory** | GDPR Art. 22, EU AI Act require human oversight for automated financial decisions |
| **Self-referential eval** | Synthetic experiments evaluate agent on alerts generated by the same system |

---

## Citation

```bibtex
@article{fintech_sandbox_2025,
  title   = {An Autonomous Multi-Agent LLM Framework for Financial Compliance:
             A 15-Module FinTech Sandbox with Real-World Validation on the
             Elliptic Bitcoin Dataset},
  author  = {Author, First A. and Author, Second B.},
  journal = {IEEE Access},
  year    = {2025},
}
```

---

## License

This codebase is released for **research and educational purposes**. The Elliptic Bitcoin Dataset is subject to its own license (see Kaggle).

> ⚠️ **Not for production use.** This system lacks the hardening, regulatory approval, and legal review required for deployment in a real financial institution.
