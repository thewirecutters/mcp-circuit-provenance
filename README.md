# `mcp-circuit-provenance`

Deterministic, `#![forbid(unsafe_code)]` Rust pre-emission runtime circuit breaker, causal latent-residual provenance engine (`FAISS IndexIVFPQ`), and hash-chained forensic audit ledger for stateless Model Context Protocol (MCP) tool servers and autonomous coding/cyber-capable AI agents.

## Capabilities
- **Covert Unicode TAG & BiDi Interlock (`src/lib.rs`):** Deterministically blocks invisible `U+E0000..=U+E007F` and BiDi override payloads before tool emission.
- **Cryptographic Schema Pinning (`SHA-256`):** Prevents mid-session stateless MCP tool-definition "rug-pull" mutations.
- **Stateful Capability-Graph Containment:** Halts *untrusted context ingestion -> sensitive local secret access -> external egress* ("lethal trifecta") chains outside the LLM runtime.
- **Shift-Invariant Logit-Entropy Scoring:** Numerically stable log-sum-exp anomaly gating in milli-nats.
- **Causal Residual Provenance & Hash-Chained Audit Ledger (`provenance/`):** Combines L2-normalized latent reconstruction residuals (`FAISS IndexIVFPQ`, compressing $10^8 \times 256$-D fingerprints into $3.2\text{ GB}$ PQ codes) with append-only `SHA-256` chaining aligned with EU PLD (2024/2853) Article 9, EU AI Act Article 50, ISO/IEC 42001, and SOC 2 logging.

## Quickstart Verification
```bash
cargo test --verbose
pip install -r requirements.txt
PYTHONPATH=. pytest -v
python3 scripts/quarantine_check.py
```
