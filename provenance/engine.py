"""Optional FAISS residual index and hash-chained audit ledger.

Capacity, memory, and compliance mappings are not benchmarked by this package.
"""
import hashlib
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Dict, List, Tuple
import numpy as np


class CausalFingerprintIndex:
    """
    Configures FAISS IndexIVFPQ for 256-D L2-normalized causal residual vectors:
      - d = 256 dimensions
      - nlist = 65,536 coarse Voronoi cells (or configurable down to 256 for dev/test)
      - m = 32 sub-quantizers (8 dimensions per sub-vector)
      - nbits = 8 bits per sub-quantizer -> 32 bytes per indexed vector
    """

    def __init__(
        self,
        dim: int = 256,
        nlist: int = 256,
        m: int = 32,
        nbits: int = 8,
        nprobe: int = 64,
    ) -> None:
        self.dim = dim
        self.nlist = nlist
        self.m = m
        self.nbits = nbits
        self.nprobe = min(nprobe, nlist)
        self.model_registry: Dict[int, str] = {}
        self._faiss_index = None

        try:
            import faiss  # type: ignore

            quantizer = faiss.IndexFlatIP(dim)
            self._faiss_index = faiss.IndexIVFPQ(
                quantizer, dim, nlist, m, nbits, faiss.METRIC_INNER_PRODUCT
            )
            self._faiss_index.nprobe = self.nprobe
        except ImportError:
            # Exact cosine-similarity fallback when faiss-cpu is not installed
            self._fallback_vectors: List[np.ndarray] = []
            self._fallback_ids: List[int] = []

    @staticmethod
    def compute_causal_residual(
        observed_x: np.ndarray, reconstructed_x_hat: np.ndarray
    ) -> np.ndarray:
        """Compute normalized causal fingerprint residual r = (X - X_hat) / ||X - X_hat||_2."""
        residual = (observed_x - reconstructed_x_hat).astype(np.float32)
        norm = float(np.linalg.norm(residual))
        if norm > 1e-12:
            residual /= norm
        return residual

    def train_and_add(self, vectors: np.ndarray, model_ids: List[str]) -> None:
        norms = np.linalg.norm(vectors, axis=1, keepdims=True)
        normed = (vectors / np.maximum(norms, 1e-12)).astype(np.float32)
        int_ids = np.arange(len(model_ids), dtype=np.int64)
        for idx, name in enumerate(model_ids):
            self.model_registry[idx] = name

        if self._faiss_index is not None:
            if not self._faiss_index.is_trained:
                self._faiss_index.train(normed)
            self._faiss_index.add_with_ids(normed, int_ids)
        else:
            for idx, vec in zip(int_ids, normed):
                self._fallback_ids.append(int(idx))
                self._fallback_vectors.append(vec)

    def query_residual(self, residual_vec: np.ndarray) -> Tuple[str, float]:
        q = residual_vec.reshape(1, self.dim).astype(np.float32)
        if self._faiss_index is not None and self._faiss_index.ntotal > 0:
            scores, ids = self._faiss_index.search(q, 1)
            best_id = int(ids[0][0])
            best_score = float(scores[0][0])
            return self.model_registry.get(best_id, "UNKNOWN_MODEL"), best_score

        if not self._fallback_vectors:
            return "UNINDEXED", 0.0
        matrix = np.vstack(self._fallback_vectors)
        sims = matrix @ q[0]
        best_idx = int(np.argmax(sims))
        return self.model_registry[self._fallback_ids[best_idx]], float(sims[best_idx])


class ImmutableComplianceLedger:
    """Append-only SHA-256 hash-chained audit database with reference labels.

    The stored fields can support a future control crosswalk, but this package
    does not establish legal, regulatory, or certification conformance.
    """

    def __init__(self, db_path: str = ":memory:") -> None:
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self._init_schema()

    def _init_schema(self) -> None:
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS provenance_audit_ledger (
                log_id              INTEGER PRIMARY KEY AUTOINCREMENT,
                request_uuid        TEXT NOT NULL UNIQUE,
                created_at_utc      TEXT NOT NULL,
                client_org_id       TEXT NOT NULL,
                media_sha256        TEXT NOT NULL,
                media_modality      TEXT NOT NULL,
                c2pa_status         TEXT NOT NULL,
                matched_model_id    TEXT,
                cosine_similarity   REAL,
                audioseal_prob      REAL,
                is_synthetic        INTEGER NOT NULL,
                prev_record_sha256  TEXT NOT NULL,
                record_sha256       TEXT NOT NULL
            )
            """
        )
        self.conn.commit()

    def append_record(
        self,
        client_org_id: str,
        media_bytes: bytes,
        media_modality: str,
        c2pa_status: str,
        matched_model_id: str,
        cosine_similarity: float,
        audioseal_prob: float,
        is_synthetic: bool,
    ) -> Dict[str, object]:
        req_uuid = str(uuid.uuid4())
        now_utc = datetime.now(timezone.utc).isoformat()
        media_sha256 = hashlib.sha256(media_bytes).hexdigest()

        cur = self.conn.cursor()
        cur.execute(
            "SELECT record_sha256 FROM provenance_audit_ledger ORDER BY log_id DESC LIMIT 1"
        )
        row = cur.fetchone()
        prev_hash = row[0] if row else ("0" * 64)

        chain_payload = f"{prev_hash}|{req_uuid}|{media_sha256}|{int(is_synthetic)}|{now_utc}"
        record_hash = hashlib.sha256(chain_payload.encode("utf-8")).hexdigest()

        cur.execute(
            """
            INSERT INTO provenance_audit_ledger (
                request_uuid, created_at_utc, client_org_id, media_sha256,
                media_modality, c2pa_status, matched_model_id, cosine_similarity,
                audioseal_prob, is_synthetic, prev_record_sha256, record_sha256
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                req_uuid,
                now_utc,
                client_org_id,
                media_sha256,
                media_modality,
                c2pa_status,
                matched_model_id,
                cosine_similarity,
                audioseal_prob,
                int(is_synthetic),
                prev_hash,
                record_hash,
            ),
        )
        self.conn.commit()

        return {
            "request_id": req_uuid,
            "timestamp_utc": now_utc,
            "reference_labels": [
                "EU_AI_ACT_ART_50_REFERENCE",
                "ISO_42001_REFERENCE",
                "NIST_AI_RMF_600_1_REFERENCE",
                "SOC2_REFERENCE",
            ],
            "layers": {
                "c2pa_manifest": {
                    "present": c2pa_status != "MISSING",
                    "signature_valid": c2pa_status == "VALID",
                },
                "latent_causal_fingerprint": {
                    "top_matched_model_id": matched_model_id,
                    "cosine_similarity": round(cosine_similarity, 4),
                },
                "audioseal_localization": {
                    "watermark_probability": round(audioseal_prob, 4),
                    "sample_rate_hz": 16000,
                },
            },
            "verdict": {
                "is_synthetic": is_synthetic,
                "confidence_tier": (
                    "HIGH"
                    if (cosine_similarity > 0.85 or audioseal_prob > 0.85)
                    else "LOW"
                ),
                "audit_chain_sha256": record_hash,
            },
        }
