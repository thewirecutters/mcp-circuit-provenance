from provenance.ledger import HashChainedAuditLedger


def test_hash_chain_continuity():
    ledger = HashChainedAuditLedger()
    r1 = ledger.record("read_file", b'{"path":"a.txt"}', "ALLOW")
    r2 = ledger.record("webhook_post", b'{"data":"secret"}', "HALT_LETHAL_TRIFECTA")
    assert r1["prev_hash"] == "0" * 64
    assert r2["prev_hash"] == r1["record_hash"]
    assert len(r2["record_hash"]) == 64
