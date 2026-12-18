"""Peer sessions for identity proofs (#443).

After one full (ECDSA) proof, a receiver keeps a pairwise ECDH key for the sender's
identity key; later requests carry an HMAC under it. These tests pin that the session
keeps every property of the signed proof (binding, freshness, replay, canonical key)
and that it removes the per-request ECDSA work.
"""

import asyncio

import pytest

from knitweb.core import canonical, crypto
from knitweb.fabric.node import FabricNode
from knitweb.p2p import identity
from knitweb.p2p.peer_identity_gate import IdentitySource, PeerIdentityGate
from knitweb.p2p.relay import ENVELOPE_ID_PROOF_KEY, ENVELOPE_ID_SESSION_KEY, ENVELOPE_PEER_KEY
from knitweb.p2p.reputation import PeerReputation
from knitweb.p2p.transport import tcp_peer_id

NOW = 1000
BODY = {"kind": "fabric-sync-request"}
IP = tcp_peer_id("198.51.100.7")


def _binding(body):
    return crypto.sha256(canonical.encode(body))


def _keys():
    priv, pub = crypto.generate_keypair()
    return priv, pub


def _gate(**kw):
    return PeerIdentityGate(PeerReputation(), **kw)


def _open(gate, a_priv, b_priv, *, now=NOW):
    """A's full proof reaches B's gate; returns the verdict."""
    full = identity.make_id_proof(a_priv, timestamp=now, binding=_binding(BODY))
    return gate.resolve(IP, proof=full, now=now, binding=_binding(BODY), own_key=b_priv)


def _session_proof(a_priv, b_pub, *, now=NOW, body=BODY):
    key = identity.session_key(a_priv, b_pub)
    return identity.make_session_proof(
        key, crypto.public_from_private(a_priv), timestamp=now, binding=_binding(body)
    )


@pytest.mark.property
def test_both_sides_derive_the_same_session_key():
    a_priv, a_pub = _keys()
    b_priv, b_pub = _keys()
    assert identity.session_key(a_priv, b_pub) == identity.session_key(b_priv, a_pub)
    c_priv, c_pub = _keys()
    assert identity.session_key(a_priv, b_pub) != identity.session_key(a_priv, c_pub)


@pytest.mark.property
def test_full_proof_opens_a_session_and_session_proofs_skip_ecdsa():
    a_priv, a_pub = _keys()
    b_priv, b_pub = _keys()
    gate = _gate()
    first = _open(gate, a_priv, b_priv)
    assert first.source is IdentitySource.PIGGYBACK and first.session is True

    proofs = [_session_proof(a_priv, b_pub, now=NOW + i) for i in range(5)]
    crypto.clear_caches()
    for i, proof in enumerate(proofs):
        verdict = gate.resolve(
            IP, proof=proof, now=NOW + i, binding=_binding(BODY), own_key=b_priv,
        )
        assert verdict.rep_key == identity.node_peer_id(a_pub)
        assert verdict.source is IdentitySource.SESSION
    assert crypto.verify_cache_info()["misses"] == 0
    assert crypto.ecdh_info()["count"] == 0  # the receiver derived its key once, before


@pytest.mark.property
def test_session_proof_without_a_session_falls_back_and_costs_nothing():
    a_priv, _ = _keys()
    b_priv, b_pub = _keys()
    gate = _gate()
    proof = _session_proof(a_priv, b_pub)
    crypto.clear_caches()
    verdict = gate.resolve(
        IP, proof=proof, now=NOW, binding=_binding(BODY), own_key=b_priv,
    )
    assert verdict.rep_key == IP and verdict.session is False
    # No session was opened by a session proof: no ECDH for an unproven key.
    assert crypto.ecdh_info()["count"] == 0
    assert crypto.verify_cache_info()["misses"] == 0


@pytest.mark.property
def test_session_proof_keeps_replay_binding_and_freshness():
    a_priv, a_pub = _keys()
    b_priv, b_pub = _keys()
    gate = _gate()
    _open(gate, a_priv, b_priv)
    node_key = identity.node_peer_id(a_pub)

    proof = _session_proof(a_priv, b_pub)
    ok = gate.resolve(IP, proof=proof, now=NOW, binding=_binding(BODY), own_key=b_priv)
    assert ok.rep_key == node_key
    # Replay of the same session proof: the SeenProofCache refuses it.
    again = gate.resolve(IP, proof=proof, now=NOW, binding=_binding(BODY), own_key=b_priv)
    assert again.rep_key == IP
    # Lifted onto another body (#90).
    other = {"kind": "fabric-sync-request", "extra": 1}
    lifted = gate.resolve(
        IP, proof=_session_proof(a_priv, b_pub), now=NOW,
        binding=_binding(other), own_key=b_priv,
    )
    assert lifted.rep_key == IP
    # Stale.
    late = NOW + identity.DEFAULT_PROOF_WINDOW_S + 1
    stale = gate.resolve(
        IP, proof=_session_proof(a_priv, b_pub), now=late,
        binding=_binding(BODY), own_key=b_priv,
    )
    assert stale.rep_key == IP


@pytest.mark.property
def test_session_proof_for_one_receiver_fails_at_another():
    a_priv, _ = _keys()
    b_priv, b_pub = _keys()
    c_priv, _ = _keys()
    gate_c = _gate()
    _open(gate_c, a_priv, c_priv)  # C holds its own session with A
    for_b = _session_proof(a_priv, b_pub)
    verdict = gate_c.resolve(IP, proof=for_b, now=NOW, binding=_binding(BODY), own_key=c_priv)
    assert verdict.rep_key == IP


@pytest.mark.property
def test_forged_mac_and_recased_key_fall_back():
    a_priv, a_pub = _keys()
    b_priv, b_pub = _keys()
    gate = _gate()
    _open(gate, a_priv, b_priv)
    good = _session_proof(a_priv, b_pub)
    forged = identity.PiggybackProof(
        pubkey=good.pubkey, nonce=good.nonce, timestamp=good.timestamp, sig="",
        binding=good.binding, mac=bytes(32),
    )
    assert gate.resolve(IP, proof=forged, now=NOW, binding=_binding(BODY)).rep_key == IP
    # #384: the same key in upper case has no session and no ECDH accepts it.
    recased = identity.PiggybackProof(
        pubkey=a_pub.upper(), nonce=bytes(32), timestamp=NOW, sig="",
        binding=good.binding, mac=good.mac,
    )
    assert gate.resolve(IP, proof=recased, now=NOW, binding=_binding(BODY)).rep_key == IP
    assert identity.session_key(b_priv, a_pub.upper()) is None


@pytest.mark.property
def test_session_expires_after_its_ttl_and_a_full_proof_renews_it():
    a_priv, a_pub = _keys()
    b_priv, b_pub = _keys()
    gate = _gate(session_ttl_s=100)
    _open(gate, a_priv, b_priv, now=NOW)
    _open(gate, a_priv, b_priv, now=NOW + 90)  # renews to NOW + 190, no new ECDH
    alive = gate.resolve(
        IP, proof=_session_proof(a_priv, b_pub, now=NOW + 150), now=NOW + 150,
        binding=_binding(BODY), own_key=b_priv,
    )
    assert alive.rep_key == identity.node_peer_id(a_pub)
    dead = gate.resolve(
        IP, proof=_session_proof(a_priv, b_pub, now=NOW + 190), now=NOW + 190,
        binding=_binding(BODY), own_key=b_priv,
    )
    assert dead.rep_key == IP and dead.session is False


@pytest.mark.property
def test_session_store_is_bounded():
    store = identity.SessionKeys(ttl=10, capacity=2)
    store.put("a", b"1" * 32, now=0)
    store.put("b", b"2" * 32, now=0)
    store.put("c", b"3" * 32, now=0)
    assert len(store) == 2 and store.get("a", now=0) is None
    assert store.get("c", now=9) == b"3" * 32 and store.get("c", now=10) is None


@pytest.mark.property
def test_session_proof_record_round_trips_and_rejects_a_bad_mac():
    a_priv, _ = _keys()
    _, b_pub = _keys()
    proof = _session_proof(a_priv, b_pub)
    record = identity.id_proof_to_record(proof)
    assert identity.id_proof_from_record(record) == proof
    assert identity.id_proof_from_record({**record, "mac": b"short"}) is None
    assert identity.id_proof_from_record({**record, "mac": "00" * 32}) is None


@pytest.mark.property
def test_dispatch_offers_the_session_and_the_dialer_uses_it():
    """Two fabric nodes over the dispatch seam: one full proof, then HMACs only."""
    a, b = FabricNode(), FabricNode()
    a._id_proof_now = b._id_proof_now = lambda: NOW

    class _Peer:
        def uri(self):
            return "tcp://b"

    peer = _Peer()

    async def dial(_peer, request):
        return await b._dispatch({**request, ENVELOPE_PEER_KEY: IP})

    a.dialer.dial = dial
    crypto.clear_caches()
    for _ in range(6):
        reply = asyncio.run(a._dial_with_id(peer, dict(BODY)))
        assert ENVELOPE_ID_SESSION_KEY not in reply
    # One ECDSA verification (the first proof), one ECDH on each side.
    assert crypto.verify_cache_info()["misses"] == 1
    assert crypto.ecdh_info()["count"] == 2

    # B forgets the session (restart): A's next session proof fails, B says so,
    # and A falls back to a full proof.
    b.identity_gate._sessions.drop(a._id_network_identity()[1])
    asyncio.run(a._dial_with_id(peer, dict(BODY)))
    assert a._id_sessions.get("tcp://b", now=NOW) is None
    stamped = a._stamp_id_proof(dict(BODY), peer)
    assert identity.id_proof_from_record(stamped[ENVELOPE_ID_PROOF_KEY]).mac == b""
