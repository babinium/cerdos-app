"""Cerdos App — Hardened Flask backend for the Solana CERDOS slot machine."""

from __future__ import annotations

import base64
import binascii
import hmac
import json
import logging
import os
import secrets
import sqlite3
import struct
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from types import SimpleNamespace
from typing import Any

import requests as http_requests
from flask import Flask, jsonify, request, send_from_directory
from flask_cors import CORS
from solders.hash import Hash
from solders.instruction import AccountMeta, Instruction
from solders.keypair import Keypair
from solders.message import Message
from solders.pubkey import Pubkey
from solders.signature import Signature
from solders.transaction import Transaction

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger(__name__)

Confirmed = "confirmed"


@dataclass(frozen=True)
class TxOpts:
    skip_preflight: bool = False
    preflight_commitment: str = Confirmed


class SolanaRpcClient:
    """Minimal synchronous Solana JSON-RPC client backed by requests."""

    def __init__(self, rpc_url: str, commitment: str = Confirmed, timeout: int = 15) -> None:
        self._rpc_url = rpc_url
        self._commitment = commitment
        self._timeout = timeout

    def _call(self, method: str, params: list[Any]) -> dict[str, Any]:
        resp = http_requests.post(
            self._rpc_url,
            json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
            timeout=self._timeout,
        )
        resp.raise_for_status()
        payload = resp.json()
        if "error" in payload:
            raise RuntimeError(f"RPC error in {method}: {payload['error']}")
        return payload.get("result", {})

    def get_latest_blockhash(self, commitment: str | None = None):
        result = self._call("getLatestBlockhash", [{"commitment": commitment or self._commitment}])
        return SimpleNamespace(value=SimpleNamespace(blockhash=result["value"]["blockhash"]))

    def send_raw_transaction(self, raw_tx: bytes, opts: TxOpts | None = None):
        options = opts or TxOpts(skip_preflight=False, preflight_commitment=self._commitment)
        tx_b64 = base64.b64encode(raw_tx).decode("ascii")
        result = self._call(
            "sendTransaction",
            [
                tx_b64,
                {
                    "encoding": "base64",
                    "skipPreflight": options.skip_preflight,
                    "preflightCommitment": options.preflight_commitment,
                },
            ],
        )
        return SimpleNamespace(value=Signature.from_string(result))

    def get_signature_statuses(self, sigs: list[Signature], search_transaction_history: bool = True):
        result = self._call(
            "getSignatureStatuses",
            [[str(s) for s in sigs], {"searchTransactionHistory": search_transaction_history}],
        )
        items = []
        for entry in result.get("value", []):
            if entry is None:
                items.append(None)
            else:
                items.append(
                    SimpleNamespace(
                        err=entry.get("err"),
                        confirmation_status=entry.get("confirmationStatus"),
                    )
                )
        return SimpleNamespace(value=items)

# ── Constants ───────────────────────────────────────────
TOKEN_PROGRAM = Pubkey.from_string("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA")
ASSOC_TOKEN_PROGRAM = Pubkey.from_string("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL")
COMPUTE_BUDGET_PROGRAM = Pubkey.from_string("ComputeBudget111111111111111111111111111111")
LIGHTHOUSE_PROGRAM = Pubkey.from_string("L2TExMFKdjpN9kozasaurPirfHy9P8sbXoAN1qA3S95")
# Benign instructions that Phantom / Solflare / Backpack may inject when signing.
WALLET_SAFE_PROGRAMS = frozenset({
    COMPUTE_BUDGET_PROGRAM,
    LIGHTHOUSE_PROGRAM,
})

DEFAULT_CERDOS_MINT = "CqJ5xawaraBqH5VPSQaCk7Dfei3aju3ry2UxfWkoGdKm"
MULTIPLIERS = (1, 5, 15, 40)  # Mojarra, Tiburón, Ballena, Cerdo
MAX_SIGNED_TX_BYTES = 2048
CONFIRM_POLL_INTERVAL_SECONDS = 1.5

ALLOWED_STATIC_FILES = frozenset({
    "index.html",
    "logo-cerdos.jpg",
    "mojarra_x1.jpg",
    "tiburon_x5.jpg",
    "ballena_x15.jpg",
    "cerdo_x40.jpg",
    "slot-machine.jpg",
    "giro.mp3",
    "pago.mp3",
})


# ── Helpers ─────────────────────────────────────────────
def derive_ata(owner: Pubkey, mint: Pubkey) -> Pubkey:
    ata, _ = Pubkey.find_program_address(
        [bytes(owner), bytes(TOKEN_PROGRAM), bytes(mint)],
        ASSOC_TOKEN_PROGRAM,
    )
    return ata


def create_transfer_checked_instruction(
    source: Pubkey,
    mint: Pubkey,
    dest: Pubkey,
    owner: Pubkey,
    amount: int,
    decimals: int,
) -> Instruction:
    data = struct.pack("<BQQ", 12, amount, decimals)
    keys = [
        AccountMeta(pubkey=source, is_signer=False, is_writable=True),
        AccountMeta(pubkey=mint, is_signer=False, is_writable=False),
        AccountMeta(pubkey=dest, is_signer=False, is_writable=True),
        AccountMeta(pubkey=owner, is_signer=True, is_writable=False),
    ]
    return Instruction(program_id=TOKEN_PROGRAM, accounts=keys, data=data)


def parse_pubkey(value: Any) -> Pubkey | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    if not cleaned or len(cleaned) > 64:
        return None
    try:
        return Pubkey.from_string(cleaned)
    except ValueError:
        return None


def verify_signed_bet_message(
    signed_msg: Message,
    expected_msg: Message,
    expected_signer: Pubkey,
) -> tuple[bool, str]:
    """Verify the signed transaction pays the exact bet issued by the server.

    Allows benign instructions injected by wallets during signing (such as
    ComputeBudget priority fees or Phantom Lighthouse assertions), while
    rejecting any extra or altered program instructions.
    """
    if bytes(signed_msg) == bytes(expected_msg):
        return True, "exact"

    if not signed_msg.account_keys or signed_msg.account_keys[0] != expected_signer:
        return False, "wrong_fee_payer"

    if len(expected_msg.instructions) != 1:
        return False, "invalid_expected_message"

    exp_ix = expected_msg.instructions[0]
    exp_pid = expected_msg.account_keys[exp_ix.program_id_index]
    exp_accts = [expected_msg.account_keys[i] for i in exp_ix.accounts]
    exp_data = bytes(exp_ix.data)

    bet_matches = 0
    for ix in signed_msg.instructions:
        try:
            pid = signed_msg.account_keys[ix.program_id_index]
            accts = [signed_msg.account_keys[i] for i in ix.accounts]
        except IndexError:
            return False, "invalid_account_index"

        if pid == exp_pid and accts == exp_accts and bytes(ix.data) == exp_data:
            bet_matches += 1
        elif pid in WALLET_SAFE_PROGRAMS:
            continue
        else:
            return False, f"unexpected_program:{pid}"

    if bet_matches != 1:
        return False, f"bet_matches:{bet_matches}"

    return True, "wallet_augmented"


def load_house_keypair(path: str) -> Keypair:
    with open(path, "r", encoding="utf-8") as fh:
        raw = json.load(fh)
    if not isinstance(raw, list) or len(raw) != 64:
        raise ValueError("HOUSE_KEYPAIR_PATH must contain a 64-byte Solana keypair JSON array.")
    return Keypair.from_bytes(bytes(raw))


class RateLimiter:
    """Thread-safe in-memory sliding-window rate limiter keyed by (bucket, ip)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._events: dict[tuple[str, str], deque[float]] = defaultdict(deque)

    def allow(self, bucket: str, client_ip: str, limit: int, window_seconds: float) -> bool:
        now = time.monotonic()
        cutoff = now - window_seconds
        key = (bucket, client_ip)
        with self._lock:
            dq = self._events[key]
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= limit:
                return False
            dq.append(now)
            return True


class SpinStore:
    """Thread-safe SQLite store for server-side pending/settled spins."""

    def __init__(self, db_path: str) -> None:
        self._db_path = db_path
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS spins (
                    spin_id TEXT PRIMARY KEY,
                    player TEXT NOT NULL,
                    icons_json TEXT NOT NULL,
                    tx_message_b64 TEXT NOT NULL,
                    status TEXT NOT NULL,
                    bet_sig TEXT UNIQUE,
                    prize_sig TEXT,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL
                )
                """
            )
            self._conn.commit()

    def create_spin(
        self,
        spin_id: str,
        player: str,
        icons: list[int],
        tx_message_b64: str,
        now: float | None = None,
    ) -> None:
        ts = time.time() if now is None else now
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO spins (spin_id, player, icons_json, tx_message_b64, status, created_at, updated_at)
                VALUES (?, ?, ?, ?, 'pending', ?, ?)
                """,
                (spin_id, player, json.dumps(icons), tx_message_b64, ts, ts),
            )
            self._conn.commit()

    def claim_pending_spin(
        self,
        spin_id: str,
        player: str,
        ttl_seconds: float,
        now: float | None = None,
    ) -> tuple[dict[str, Any] | None, str | None]:
        """Atomically transition a valid pending spin to 'processing'."""
        ts = time.time() if now is None else now
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            row = self._conn.execute(
                "SELECT * FROM spins WHERE spin_id = ?",
                (spin_id,),
            ).fetchone()
            if row is None or row["player"] != player:
                self._conn.execute("ROLLBACK")
                return None, "Jugada no encontrada"
            if row["status"] != "pending":
                self._conn.execute("ROLLBACK")
                return None, "Esta jugada ya fue utilizada"
            if ts - row["created_at"] > ttl_seconds:
                self._conn.execute(
                    "UPDATE spins SET status = 'expired', updated_at = ? WHERE spin_id = ?",
                    (ts, spin_id),
                )
                self._conn.commit()
                return None, "La jugada expiró; iniciá un nuevo giro"
            self._conn.execute(
                "UPDATE spins SET status = 'processing', updated_at = ? WHERE spin_id = ?",
                (ts, spin_id),
            )
            self._conn.commit()
            return dict(row), None

    def release_to_pending(self, spin_id: str) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE spins SET status = 'pending', updated_at = ? WHERE spin_id = ? AND status = 'processing'",
                (time.time(), spin_id),
            )
            self._conn.commit()

    def record_bet_sig(self, spin_id: str, bet_sig: str) -> bool:
        """Persist bet_sig uniquely; returns False if the tx signature was already used."""
        with self._lock:
            try:
                self._conn.execute(
                    "UPDATE spins SET bet_sig = ?, updated_at = ? WHERE spin_id = ?",
                    (bet_sig, time.time(), spin_id),
                )
                self._conn.commit()
                return True
            except sqlite3.IntegrityError:
                self._conn.rollback()
                return False

    def finalize_spin(self, spin_id: str, status: str, prize_sig: str | None = None) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE spins SET status = ?, prize_sig = COALESCE(?, prize_sig), updated_at = ? WHERE spin_id = ?",
                (status, prize_sig, time.time(), spin_id),
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()


def default_confirm_transaction(client: SolanaRpcClient, sig_str: str, timeout_seconds: float) -> str:
    """Wait until sig_str is confirmed/finalized on-chain.

    Returns 'confirmed', 'failed', or 'timeout'.
    """
    sig = Signature.from_string(sig_str)
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        resp = client.get_signature_statuses([sig], search_transaction_history=True)
        statuses = resp.value
        status = statuses[0] if statuses else None
        if status is not None:
            if status.err is not None:
                log.warning("Bet TX %s failed on-chain: %s", sig_str, status.err)
                return "failed"
            conf = str(status.confirmation_status or "").lower()
            if "confirmed" in conf or "finalized" in conf:
                return "confirmed"
        time.sleep(CONFIRM_POLL_INTERVAL_SECONDS)
    return "timeout"


def create_app(
    *,
    rpc_url: str | None = None,
    house_kp: Keypair | None = None,
    house_keypair_path: str | None = None,
    cerdos_mint: Pubkey | None = None,
    cerdos_decimals: int | None = None,
    bet_raw: int | None = None,
    frontend_dir: str | None = None,
    spin_db_path: str | None = None,
    spin_ttl_seconds: float | None = None,
    confirm_timeout_seconds: float | None = None,
    admin_token: str | None = None,
    allowed_origins: list[str] | None = None,
    rate_limit_per_min: int | None = None,
    solana_client: Any | None = None,
    rpc_post_fn: Any | None = None,
    confirm_tx_fn: Any | None = None,
) -> Flask:
    resolved_rpc_url = (rpc_url if rpc_url is not None else os.environ.get("SOLANA_RPC_URL", "")).strip()
    if not resolved_rpc_url and (solana_client is None or rpc_post_fn is None):
        raise RuntimeError(
            "SOLANA_RPC_URL no está configurada. Definí la variable de entorno SOLANA_RPC_URL antes de iniciar."
        )

    resolved_keypair_path = (
        house_keypair_path
        if house_keypair_path is not None
        else os.environ.get("HOUSE_KEYPAIR_PATH", "/root/.config/solana/house-wallet.json")
    )
    resolved_house_kp = house_kp if house_kp is not None else load_house_keypair(resolved_keypair_path)

    resolved_mint_str = os.environ.get("CERDOS_MINT", DEFAULT_CERDOS_MINT).strip()
    resolved_mint = cerdos_mint if cerdos_mint is not None else Pubkey.from_string(resolved_mint_str)
    resolved_decimals = (
        cerdos_decimals if cerdos_decimals is not None else int(os.environ.get("CERDOS_DECIMALS", "2"))
    )
    resolved_bet_raw = bet_raw if bet_raw is not None else int(os.environ.get("BET_RAW", "100"))
    max_payout_raw = resolved_bet_raw * max(MULTIPLIERS)

    resolved_frontend_dir = os.path.abspath(
        frontend_dir
        if frontend_dir is not None
        else os.environ.get("FRONTEND_DIR", os.path.dirname(os.path.abspath(__file__)))
    )
    resolved_db_path = (
        spin_db_path
        if spin_db_path is not None
        else os.environ.get("SPIN_DB_PATH", os.path.join(os.path.dirname(os.path.abspath(__file__)), "cerdos_spins.db"))
    )
    resolved_ttl = (
        spin_ttl_seconds if spin_ttl_seconds is not None else float(os.environ.get("SPIN_TTL_SECONDS", "180"))
    )
    resolved_confirm_timeout = (
        confirm_timeout_seconds
        if confirm_timeout_seconds is not None
        else float(os.environ.get("CONFIRM_TIMEOUT_SECONDS", "45"))
    )
    resolved_admin_token = (
        admin_token if admin_token is not None else os.environ.get("ADMIN_TOKEN", "")
    ).strip()

    if allowed_origins is None:
        env_origins = os.environ.get("ALLOWED_ORIGINS", "")
        resolved_origins = [o.strip() for o in env_origins.split(",") if o.strip()]
    else:
        resolved_origins = [o.strip() for o in allowed_origins if o.strip()]

    resolved_rate_limit = (
        rate_limit_per_min if rate_limit_per_min is not None else int(os.environ.get("RATE_LIMIT_PER_MIN", "30"))
    )

    house_ata = derive_ata(resolved_house_kp.pubkey(), resolved_mint)
    client = solana_client if solana_client is not None else SolanaRpcClient(resolved_rpc_url, commitment=Confirmed)
    post_rpc = rpc_post_fn if rpc_post_fn is not None else http_requests.post
    confirm_tx = confirm_tx_fn if confirm_tx_fn is not None else default_confirm_transaction
    store = SpinStore(resolved_db_path)
    limiter = RateLimiter()

    log.info("House wallet: %s", resolved_house_kp.pubkey())
    log.info("House ATA: %s", house_ata)

    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 16 * 1024  # 16 KiB max request body
    app.extensions["spin_store"] = store

    if resolved_origins:
        CORS(app, origins=resolved_origins, supports_credentials=False)

    def _client_ip() -> str:
        # Only trust X-Forwarded-For if explicitly enabled behind a trusted reverse proxy.
        if os.environ.get("TRUST_PROXY", "").lower() in ("1", "true", "yes"):
            forwarded = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
            if forwarded:
                return forwarded
        return request.remote_addr or "unknown"

    def _check_rate_limit(bucket: str, limit: int | None = None) -> bool:
        return limiter.allow(bucket, _client_ip(), limit or resolved_rate_limit, 60.0)

    def _send_token_transfer(dest_owner: Pubkey, raw_amount: int) -> dict[str, Any]:
        dest_ata = derive_ata(dest_owner, resolved_mint)
        log.info(
            "Transfer: %d raw (%.2f CERDOS) -> %s",
            raw_amount,
            raw_amount / (10 ** resolved_decimals),
            dest_owner,
        )
        ix = create_transfer_checked_instruction(
            house_ata,
            resolved_mint,
            dest_ata,
            resolved_house_kp.pubkey(),
            raw_amount,
            resolved_decimals,
        )
        last_err = None
        for attempt in range(3):
            try:
                resp = client.get_latest_blockhash(commitment=Confirmed)
                blockhash = Hash.from_string(str(resp.value.blockhash))
                msg = Message.new_with_blockhash(
                    instructions=[ix],
                    payer=resolved_house_kp.pubkey(),
                    blockhash=blockhash,
                )
                tx = Transaction.new_unsigned(msg)
                tx.sign([resolved_house_kp], blockhash)
                result = client.send_raw_transaction(
                    bytes(tx),
                    opts=TxOpts(skip_preflight=False, preflight_commitment=Confirmed),
                )
                sig = str(result.value)
                log.info("Payout TX sent: %s", sig)
                return {"success": True, "signature": sig}
            except Exception as exc:
                last_err = str(exc)
                log.warning("Payout attempt %d failed: %s", attempt + 1, last_err[:120])
        log.error("All payout attempts failed: %s", last_err)
        return {"success": False, "error": "Error al enviar el premio"}

    @app.after_request
    def add_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        return response

    @app.route("/jugar", methods=["POST"])
    def jugar():
        if not _check_rate_limit("jugar"):
            return jsonify({"success": False, "error": "Demasiadas solicitudes. Esperá un momento."}), 429

        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({"success": False, "error": "JSON inválido"}), 400

        player_owner = parse_pubkey(data.get("player"))
        if player_owner is None:
            return jsonify({"success": False, "error": "Wallet inválida"}), 400

        try:
            player_ata = derive_ata(player_owner, resolved_mint)
            icons = [secrets.randbelow(len(MULTIPLIERS)) for _ in range(3)]
            spin_id = secrets.token_urlsafe(24)

            ix = create_transfer_checked_instruction(
                player_ata,
                resolved_mint,
                house_ata,
                player_owner,
                resolved_bet_raw,
                resolved_decimals,
            )
            resp = client.get_latest_blockhash(commitment=Confirmed)
            blockhash = Hash.from_string(str(resp.value.blockhash))
            msg = Message.new_with_blockhash(
                instructions=[ix],
                payer=player_owner,
                blockhash=blockhash,
            )
            tx = Transaction.new_unsigned(msg)
            msg_b64 = base64.b64encode(bytes(tx.message)).decode("ascii")
            tx_b64 = base64.b64encode(bytes(tx)).decode("ascii")

            store.create_spin(spin_id, str(player_owner), icons, msg_b64)

            # Never return `icons` before the bet is signed and confirmed on-chain
            # (prevents selective abort / free-roll attacks).
            return jsonify({
                "success": True,
                "spinId": spin_id,
                "tx": tx_b64,
            })
        except Exception:
            log.exception("Error en /jugar")
            return jsonify({"success": False, "error": "No se pudo preparar la jugada"}), 500

    @app.route("/confirmar", methods=["POST"])
    def confirmar():
        if not _check_rate_limit("confirmar"):
            return jsonify({"success": False, "error": "Demasiadas solicitudes. Esperá un momento."}), 429

        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({"success": False, "error": "JSON inválido"}), 400

        spin_id = data.get("spinId")
        player_owner = parse_pubkey(data.get("player"))
        signed_tx_b64 = data.get("signedTx")

        if not isinstance(spin_id, str) or not spin_id or len(spin_id) > 64:
            return jsonify({"success": False, "error": "Falta spinId válido"}), 400
        if player_owner is None:
            return jsonify({"success": False, "error": "Wallet inválida"}), 400
        if not isinstance(signed_tx_b64, str) or not signed_tx_b64:
            return jsonify({"success": False, "error": "Falta signedTx"}), 400

        try:
            signed_bytes = base64.b64decode(signed_tx_b64, validate=True)
        except (binascii.Error, ValueError):
            return jsonify({"success": False, "error": "signedTx no es base64 válido"}), 400

        if len(signed_bytes) == 0 or len(signed_bytes) > MAX_SIGNED_TX_BYTES:
            return jsonify({"success": False, "error": "Tamaño de transacción inválido"}), 400

        spin, err = store.claim_pending_spin(spin_id, str(player_owner), resolved_ttl)
        if spin is None:
            return jsonify({"success": False, "error": err}), 400

        # Validate that the signed transaction contains the exact bet issued by the server.
        try:
            signed_tx = Transaction.from_bytes(signed_bytes)
            expected_msg_bytes = base64.b64decode(spin["tx_message_b64"], validate=True)
            expected_msg = Message.from_bytes(expected_msg_bytes)
            if len(signed_tx.signatures) != 1 or signed_tx.message.account_keys[0] != player_owner:
                store.release_to_pending(spin_id)
                return jsonify({"success": False, "error": "Firmante inválido"}), 400
            ok_msg, reason = verify_signed_bet_message(signed_tx.message, expected_msg, player_owner)
            if not ok_msg:
                pids = [
                    str(signed_tx.message.account_keys[ix.program_id_index])
                    for ix in signed_tx.message.instructions
                    if ix.program_id_index < len(signed_tx.message.account_keys)
                ]
                log.warning("TX mismatch for spin %s: reason=%s programs=%s", spin_id[:8], reason, pids)
                store.release_to_pending(spin_id)
                return jsonify({"success": False, "error": "La transacción firmada no coincide con la apuesta"}), 400
            if reason != "exact":
                log.info("Accepted wallet-augmented TX for spin %s (%d ixs)", spin_id[:8], len(signed_tx.message.instructions))
            signed_tx.verify()
        except Exception:
            store.release_to_pending(spin_id)
            return jsonify({"success": False, "error": "Firma o transacción inválida"}), 400

        try:
            result = client.send_raw_transaction(
                signed_bytes,
                opts=TxOpts(skip_preflight=False, preflight_commitment=Confirmed),
            )
            bet_sig = str(result.value)
        except Exception:
            log.exception("Error enviando apuesta en /confirmar")
            store.finalize_spin(spin_id, "failed")
            return jsonify({"success": False, "error": "No se pudo enviar la transacción de apuesta"}), 400

        if not store.record_bet_sig(spin_id, bet_sig):
            store.finalize_spin(spin_id, "duplicate")
            return jsonify({"success": False, "error": "Transacción duplicada"}), 409

        try:
            conf_status = confirm_tx(client, bet_sig, resolved_confirm_timeout)
        except Exception:
            log.exception("Error confirmando apuesta %s", bet_sig)
            conf_status = "timeout"

        if conf_status == "failed":
            store.finalize_spin(spin_id, "bet_failed")
            return jsonify({"success": False, "error": "La apuesta falló en la red Solana", "betSig": bet_sig}), 400
        if conf_status != "confirmed":
            store.finalize_spin(spin_id, "bet_unconfirmed")
            return (
                jsonify({
                    "success": False,
                    "error": "No se pudo confirmar la apuesta a tiempo. Conservá el hash de la transacción.",
                    "betSig": bet_sig,
                }),
                504,
            )

        # Outcome is read strictly from server storage — never from the client request.
        icons = json.loads(spin["icons_json"])
        all_same = icons[0] == icons[1] == icons[2]
        prize_raw = 0
        prize_sig = None

        if all_same:
            prize_raw = resolved_bet_raw * MULTIPLIERS[icons[0]]
            pay_result = _send_token_transfer(player_owner, prize_raw)
            if pay_result.get("success"):
                prize_sig = pay_result.get("signature")
                store.finalize_spin(spin_id, "paid", prize_sig)
            else:
                store.finalize_spin(spin_id, "payout_failed")
                return (
                    jsonify({
                        "success": True,
                        "win": True,
                        "icons": icons,
                        "prizeRaw": prize_raw,
                        "betSig": bet_sig,
                        "prizeSig": None,
                        "payoutError": "El pago falló temporalmente. Conservá el hash de tu apuesta.",
                    }),
                    200,
                )
        else:
            store.finalize_spin(spin_id, "confirmed")

        return jsonify({
            "success": True,
            "win": all_same,
            "icons": icons,
            "prizeRaw": prize_raw,
            "betSig": bet_sig,
            "prizeSig": prize_sig,
        })

    @app.route("/pagar", methods=["POST"])
    def pagar():
        if not resolved_admin_token:
            return jsonify({"success": False, "error": "Endpoint deshabilitado"}), 503

        if not _check_rate_limit("pagar", limit=10):
            return jsonify({"success": False, "error": "Demasiadas solicitudes"}), 429

        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return jsonify({"success": False, "error": "No autorizado"}), 401
        provided = auth_header[7:].strip()
        if not hmac.compare_digest(provided, resolved_admin_token):
            return jsonify({"success": False, "error": "No autorizado"}), 401

        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({"success": False, "error": "JSON inválido"}), 400

        player_owner = parse_pubkey(data.get("player"))
        raw_amount = data.get("amount")
        if player_owner is None:
            return jsonify({"success": False, "error": "Wallet inválida"}), 400
        if isinstance(raw_amount, bool) or not isinstance(raw_amount, int):
            return jsonify({"success": False, "error": "Amount debe ser un entero positivo"}), 400
        if raw_amount <= 0 or raw_amount > max_payout_raw:
            return jsonify({"success": False, "error": f"Amount fuera de rango (1..{max_payout_raw})"}), 400

        log.info("Pago admin solicitado: %d raw -> %s", raw_amount, player_owner)
        return jsonify(_send_token_transfer(player_owner, raw_amount))

    @app.route("/balance", methods=["GET"])
    def balance():
        if not _check_rate_limit("balance"):
            return jsonify({"error": "Demasiadas solicitudes"}), 429

        wallet_pk = parse_pubkey(request.args.get("wallet"))
        if wallet_pk is None:
            return jsonify({"error": "Wallet inválida"}), 400

        try:
            body = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "getTokenAccountsByOwner",
                "params": [
                    str(wallet_pk),
                    {"mint": str(resolved_mint)},
                    {"encoding": "jsonParsed"},
                ],
            }
            resp = post_rpc(resolved_rpc_url, json=body, timeout=15)
            resp.raise_for_status()
            data = resp.json()
            if "error" in data:
                return jsonify({"error": "Error consultando el nodo RPC"}), 502

            total = 0
            for acc in data.get("result", {}).get("value", []):
                total += int(acc["account"]["data"]["parsed"]["info"]["tokenAmount"]["amount"])

            return jsonify({"balance": total, "decimals": resolved_decimals})
        except Exception:
            log.exception("Error en /balance")
            return jsonify({"error": "No se pudo consultar el balance"}), 502

    @app.route("/health", methods=["GET"])
    def health():
        return jsonify({
            "status": "ok",
            "house": str(resolved_house_kp.pubkey()),
            "ata": str(house_ata),
        })

    @app.route("/", methods=["GET"])
    def index():
        return send_from_directory(resolved_frontend_dir, "index.html")

    @app.route("/<path:filename>", methods=["GET"])
    def static_files(filename: str):
        if filename not in ALLOWED_STATIC_FILES:
            return jsonify({"error": "Not found"}), 404
        return send_from_directory(resolved_frontend_dir, filename)

    return app


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8989"))
    host = os.environ.get("HOST", "127.0.0.1")
    application = create_app()
    log.info("Iniciando Cerdos App en %s:%d", host, port)
    application.run(host=host, port=port, debug=False)
