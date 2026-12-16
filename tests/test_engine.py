import numpy as np
from provenance.engine import CausalFingerprintIndex, ImmutableComplianceLedger


def test_causal_residual_and_index_query():
    rng = np.random.default_rng(42)
    index = CausalFingerprintIndex(dim=256, nlist=16, m=32, nbits=8, nprobe=4)
    base_vectors = rng.standard_normal((32, 256)).astype(np.float32)
    model_ids = [f"frontier-model-{i:02d}" for i in range(32)]
    index.train_and_add(base_vectors, model_ids)

    x_hat = np.zeros(256, dtype=np.float32)
    residual = CausalFingerprintIndex.compute_causal_residual(base_vectors[7], x_hat)
    assert np.isclose(np.linalg.norm(residual), 1.0, atol=1e-5)

    matched_id, sim = index.query_residual(residual)
    assert matched_id == "frontier-model-07"
    assert sim > 0.99


def test_immutable_compliance_ledger_chaining():
    ledger = ImmutableComplianceLedger()
    rec1 = ledger.append_record(
        client_org_id="eval-sandbox-01",
        media_bytes=b"synthetic-tool-trace-01",
        media_modality="TEXT",
        c2pa_status="VALID",
        matched_model_id="frontier-model-07",
        cosine_similarity=0.94,
        audioseal_prob=0.0,
        is_synthetic=True,
    )
    rec2 = ledger.append_record(
        client_org_id="eval-sandbox-01",
        media_bytes=b"synthetic-audio-clip-02",
        media_modality="AUDIO",
        c2pa_status="MISSING",
        matched_model_id="frontier-model-07",
        cosine_similarity=0.41,
        audioseal_prob=0.91,
        is_synthetic=True,
    )
    assert rec1["verdict"]["confidence_tier"] == "HIGH"
    assert rec2["verdict"]["confidence_tier"] == "HIGH"
    assert len(rec1["verdict"]["audit_chain_sha256"]) == 64
    assert rec1["verdict"]["audit_chain_sha256"] != rec2["verdict"]["audit_chain_sha256"]
