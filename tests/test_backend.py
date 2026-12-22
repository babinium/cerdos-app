"""Automated security and functional tests for Cerdos App backend."""

from __future__ import annotations

import base64
import json
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from solders.hash import Hash
from solders.keypair import Keypair
from solders.message import Message
from solders.pubkey import Pubkey
from solders.signature import Signature
from solders.transaction import Transaction

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import backend  # noqa: E402


class FakeSolanaClient:
    def __init__(self, confirm_outcome: str = "confirmed") -> None:
        self.blockhash = Hash.default()
        self.sent_transactions: list[bytes] = []
        self.sent_opts: list[object] = []
        self._tx_counter = 0
        self.confirm_outcome = confirm_outcome

    def get_latest_blockhash(self, commitment=None):
        return SimpleNamespace(value=SimpleNamespace(blockhash=self.blockhash))

    def send_raw_transaction(self, raw_tx: bytes, opts=None):
        self._tx_counter += 1
        self.sent_transactions.append(raw_tx)
        self.sent_opts.append(opts)
        sig_bytes = self._tx_counter.to_bytes(64, "big")
        return SimpleNamespace(value=Signature.from_bytes(sig_bytes))

    def get_signature_statuses(self, sigs, search_transaction_history=True):
        if self.confirm_outcome == "confirmed":
            return SimpleNamespace(
                value=[SimpleNamespace(err=None, confirmation_status="confirmed")]
            )
        if self.confirm_outcome == "failed":
            return SimpleNamespace(
                value=[SimpleNamespace(err={"InstructionError": [0, "InsufficientFunds"]}, confirmation_status="confirmed")]
            )
        return SimpleNamespace(value=[None])


class FakeRpcResponse:
    def __init__(self, payload: dict) -> None:
        self._payload = payload

    def raise_for_status(self) -> None:
        return None

    def json(self) -> dict:
        return self._payload


def make_test_app(tmp_path: Path, **overrides):
    house_kp = Keypair()
    fake_client = overrides.pop("solana_client", FakeSolanaClient())
    rpc_calls: list[dict] = []

    def fake_rpc_post(url: str, json: dict, timeout: int = 15):
        rpc_calls.append({"url": url, "json": json, "timeout": timeout})
        return FakeRpcResponse({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "value": [
                    {
                        "account": {
                            "data": {
                                "parsed": {
                                    "info": {"tokenAmount": {"amount": "250"}}
                                }
                            }
                        }
                    }
                ]
            },
        })

    app = backend.create_app(
        rpc_url="https://example.invalid/?api-key=test-only",
        house_kp=house_kp,
        frontend_dir=str(Path(__file__).resolve().parent.parent),
        spin_db_path=str(tmp_path / "spins.db"),
        confirm_timeout_seconds=1.0,
        solana_client=fake_client,
        rpc_post_fn=overrides.pop("rpc_post_fn", fake_rpc_post),
        confirm_tx_fn=overrides.pop(
            "confirm_tx_fn",
            lambda _client, _sig, _timeout: fake_client.confirm_outcome,
        ),
        **overrides,
    )
    app.config["TESTING"] = True
    return app, fake_client, rpc_calls


def sign_server_tx(tx_b64: str, kp: Keypair) -> str:
    unsigned = Transaction.from_bytes(base64.b64decode(tx_b64))
    unsigned.sign([kp], unsigned.message.recent_blockhash)
    return base64.b64encode(bytes(unsigned)).decode("ascii")


def test_open_rpc_proxy_removed(tmp_path: Path):
    app, _, _ = make_test_app(tmp_path)
    client = app.test_client()
    assert client.post("/rpc", json={"jsonrpc": "2.0", "id": 1, "method": "getHealth"}).status_code in (404, 405)
    assert client.get("/rpc").status_code == 404


def test_security_headers_and_static_allowlist(tmp_path: Path):
    app, _, _ = make_test_app(tmp_path)
    client = app.test_client()

    ok_resp = client.get("/")
    assert ok_resp.status_code == 200
    assert ok_resp.headers["X-Content-Type-Options"] == "nosniff"
    assert ok_resp.headers["X-Frame-Options"] == "DENY"
    assert ok_resp.headers["Referrer-Policy"] == "no-referrer"

    for asset in ("mojarra_x1.jpg", "tiburon_x5.jpg", "ballena_x15.jpg", "cerdo_x40.jpg"):
        assert client.get(f"/{asset}").status_code == 200

    for blocked in ("backend.py", ".env.example", "README.md", "requirements.txt", "cerdos_spins.db"):
        assert client.get(f"/{blocked}").status_code == 404


def test_no_cors_wildcard_by_default(tmp_path: Path):
    app, _, _ = make_test_app(tmp_path)
    resp = app.test_client().get("/health", headers={"Origin": "https://evil.example"})
    assert resp.status_code == 200
    assert "Access-Control-Allow-Origin" not in resp.headers


def test_pagar_disabled_without_admin_token(tmp_path: Path):
    app, fake_client, _ = make_test_app(tmp_path, admin_token="")
    player = Keypair()
    resp = app.test_client().post("/pagar", json={"player": str(player.pubkey()), "amount": 100})
    assert resp.status_code == 503
    assert len(fake_client.sent_transactions) == 0


def test_pagar_requires_valid_bearer_token_and_cap(tmp_path: Path):
    app, fake_client, _ = make_test_app(tmp_path, admin_token="super-secret-token")
    client = app.test_client()
    player = Keypair()

    assert client.post("/pagar", json={"player": str(player.pubkey()), "amount": 100}).status_code == 401
    assert (
        client.post(
            "/pagar",
            json={"player": str(player.pubkey()), "amount": 100},
            headers={"Authorization": "Bearer wrong-token"},
        ).status_code
        == 401
    )
    # Over max payout (BET_RAW * 40 = 4000)
    assert (
        client.post(
            "/pagar",
            json={"player": str(player.pubkey()), "amount": 4001},
            headers={"Authorization": "Bearer super-secret-token"},
        ).status_code
        == 400
    )
    # Valid admin payout
    ok = client.post(
        "/pagar",
        json={"player": str(player.pubkey()), "amount": 500},
        headers={"Authorization": "Bearer super-secret-token"},
    )
    assert ok.status_code == 200
    assert ok.get_json()["success"] is True
    assert len(fake_client.sent_transactions) == 1
    assert fake_client.sent_opts[0].skip_preflight is False


def test_jugar_does_not_leak_icons(tmp_path: Path):
    app, _, _ = make_test_app(tmp_path)
    player = Keypair()
    resp = app.test_client().post("/jugar", json={"player": str(player.pubkey())})
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["success"] is True
    assert "spinId" in body
    assert "tx" in body
    assert "icons" not in body


def test_confirmar_ignores_client_icons_and_pays_only_server_win(tmp_path: Path):
    app, fake_client, _ = make_test_app(tmp_path)
    client = app.test_client()
    store = app.extensions["spin_store"]
    player = Keypair()

    # Force a losing spin in DB, send [3, 3, 3] from client -> MUST NOT pay
    j1 = client.post("/jugar", json={"player": str(player.pubkey())}).get_json()
    with store._lock:
        store._conn.execute("UPDATE spins SET icons_json = ? WHERE spin_id = ?", (json.dumps([0, 1, 2]), j1["spinId"]))
        store._conn.commit()
    signed1 = sign_server_tx(j1["tx"], player)
    c1 = client.post(
        "/confirmar",
        json={"spinId": j1["spinId"], "player": str(player.pubkey()), "signedTx": signed1, "icons": [3, 3, 3]},
    )
    assert c1.status_code == 200
    d1 = c1.get_json()
    assert d1["win"] is False
    assert d1["icons"] == [0, 1, 2]
    assert d1["prizeRaw"] == 0
    assert d1["prizeSig"] is None
    assert len(fake_client.sent_transactions) == 1  # only bet tx
    assert fake_client.sent_opts[0].skip_preflight is False

    # Replay same spinId -> MUST reject
    replay = client.post(
        "/confirmar",
        json={"spinId": j1["spinId"], "player": str(player.pubkey()), "signedTx": signed1},
    )
    assert replay.status_code == 400
    assert len(fake_client.sent_transactions) == 1

    # Force a winning spin ([2, 2, 2] -> x15 = 1500 raw) -> MUST pay
    j2 = client.post("/jugar", json={"player": str(player.pubkey())}).get_json()
    with store._lock:
        store._conn.execute("UPDATE spins SET icons_json = ? WHERE spin_id = ?", (json.dumps([2, 2, 2]), j2["spinId"]))
        store._conn.commit()
    signed2 = sign_server_tx(j2["tx"], player)
    c2 = client.post(
        "/confirmar",
        json={"spinId": j2["spinId"], "player": str(player.pubkey()), "signedTx": signed2},
    )
    assert c2.status_code == 200
    d2 = c2.get_json()
    assert d2["win"] is True
    assert d2["icons"] == [2, 2, 2]
    assert d2["prizeRaw"] == 1500
    assert d2["prizeSig"] is not None
    assert len(fake_client.sent_transactions) == 3  # bet1 + bet2 + payout2


def test_confirmar_rejects_tampered_tx_and_wrong_signer(tmp_path: Path):
    app, fake_client, _ = make_test_app(tmp_path)
    client = app.test_client()
    player = Keypair()
    attacker = Keypair()

    j = client.post("/jugar", json={"player": str(player.pubkey())}).get_json()

    # Signed by wrong keypair (forged signature over player's message)
    unsigned = Transaction.from_bytes(base64.b64decode(j["tx"]))
    forged_sig = attacker.sign_message(bytes(unsigned.message))
    forged_tx = Transaction.populate(unsigned.message, [forged_sig])
    wrong_signed = base64.b64encode(bytes(forged_tx)).decode("ascii")
    r_wrong = client.post(
        "/confirmar",
        json={"spinId": j["spinId"], "player": str(player.pubkey()), "signedTx": wrong_signed},
    )
    assert r_wrong.status_code == 400

    # Completely different transaction message signed by real player
    other_ix = backend.create_transfer_checked_instruction(
        backend.derive_ata(player.pubkey(), Pubkey.from_string(backend.DEFAULT_CERDOS_MINT)),
        Pubkey.from_string(backend.DEFAULT_CERDOS_MINT),
        backend.derive_ata(attacker.pubkey(), Pubkey.from_string(backend.DEFAULT_CERDOS_MINT)),
        player.pubkey(),
        1,
        2,
    )
    other_msg = Message.new_with_blockhash([other_ix], player.pubkey(), Hash.default())
    other_tx = Transaction.new_unsigned(other_msg)
    other_tx.sign([player], Hash.default())
    r_tampered = client.post(
        "/confirmar",
        json={
            "spinId": j["spinId"],
            "player": str(player.pubkey()),
            "signedTx": base64.b64encode(bytes(other_tx)).decode("ascii"),
        },
    )
    assert r_tampered.status_code == 400
    assert len(fake_client.sent_transactions) == 0


def test_confirmar_does_not_pay_when_bet_fails_or_times_out(tmp_path: Path):
    for outcome, expected_status in (("failed", 400), ("timeout", 504)):
        fake_client = FakeSolanaClient(confirm_outcome=outcome)
        sub_dir = tmp_path / outcome
        sub_dir.mkdir()
        app, _, _ = make_test_app(sub_dir, solana_client=fake_client)
        client = app.test_client()
        store = app.extensions["spin_store"]
        player = Keypair()

        j = client.post("/jugar", json={"player": str(player.pubkey())}).get_json()
        with store._lock:
            store._conn.execute("UPDATE spins SET icons_json = ? WHERE spin_id = ?", (json.dumps([3, 3, 3]), j["spinId"]))
            store._conn.commit()

        signed = sign_server_tx(j["tx"], player)
        resp = client.post(
            "/confirmar",
            json={"spinId": j["spinId"], "player": str(player.pubkey()), "signedTx": signed},
        )
        assert resp.status_code == expected_status
        assert len(fake_client.sent_transactions) == 1  # NO payout tx sent


def test_confirmar_rejects_expired_spin(tmp_path: Path):
    app, fake_client, _ = make_test_app(tmp_path, spin_ttl_seconds=1.0)
    client = app.test_client()
    store = app.extensions["spin_store"]
    player = Keypair()

    j = client.post("/jugar", json={"player": str(player.pubkey())}).get_json()
    with store._lock:
        store._conn.execute(
            "UPDATE spins SET created_at = ? WHERE spin_id = ?",
            (time.time() - 10, j["spinId"]),
        )
        store._conn.commit()

    signed = sign_server_tx(j["tx"], player)
    resp = client.post(
        "/confirmar",
        json={"spinId": j["spinId"], "player": str(player.pubkey()), "signedTx": signed},
    )
    assert resp.status_code == 400
    assert len(fake_client.sent_transactions) == 0


def test_balance_validates_wallet_and_returns_total(tmp_path: Path):
    app, _, rpc_calls = make_test_app(tmp_path)
    client = app.test_client()
    assert client.get("/balance?wallet=not-a-pubkey").status_code == 400
    assert len(rpc_calls) == 0

    player = Keypair()
    ok = client.get(f"/balance?wallet={player.pubkey()}")
    assert ok.status_code == 200
    assert ok.get_json() == {"balance": 250, "decimals": 2}
    assert len(rpc_calls) == 1


def test_rate_limiting(tmp_path: Path):
    app, _, _ = make_test_app(tmp_path, rate_limit_per_min=2)
    client = app.test_client()
    player = Keypair()
    assert client.get(f"/balance?wallet={player.pubkey()}").status_code == 200
    assert client.get(f"/balance?wallet={player.pubkey()}").status_code == 200
    assert client.get(f"/balance?wallet={player.pubkey()}").status_code == 429


def test_requires_rpc_url_env_when_no_client_injected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("SOLANA_RPC_URL", raising=False)
    with pytest.raises(RuntimeError, match="SOLANA_RPC_URL"):
        backend.create_app(house_kp=Keypair(), spin_db_path=str(tmp_path / "x.db"))
