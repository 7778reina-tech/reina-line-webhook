"""
app.py
LINE Messaging API Webhook受信 + userId最小保存構成

目的:
- LINE message event から userId を取得・確認する
- userIdをログ出力・メモリ保持・ファイル1行保存する
- Render環境を壊さない
- 余計な機能は入れない

環境変数:
- LINE_CHANNEL_SECRET  : 署名検証用（必須・未設定時は全リクエスト拒否）
- LINE_CHANNEL_ACCESS_TOKEN : 返信送信用（今回は未使用、将来用）
- USER_ID_FILE : 保存先ファイルパス（省略時: user_id.txt）
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
from pathlib import Path

from flask import Flask, request, abort

# ── 設定 ──────────────────────────────────────────────────
LINE_CHANNEL_SECRET: str = os.environ.get("LINE_CHANNEL_SECRET", "")
USER_ID_FILE: Path = Path(os.environ.get("USER_ID_FILE", "user_id.txt"))

# ── ロガー ────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger(__name__)

# ── 起動時に SECRET 未設定を警告 ──────────────────────────
if not LINE_CHANNEL_SECRET:
    logger.warning(
        "LINE_CHANNEL_SECRET is not set. "
        "All webhook requests will be rejected."
    )

# ── メモリ保持（起動中のみ有効）──────────────────────────
_known_user_ids: set[str] = set()

app = Flask(__name__)


def _verify_signature(body: bytes, signature: str) -> bool:
    """
    LINE署名検証。
    LINE_CHANNEL_SECRET が未設定の場合は False を返し、全リクエストを拒否する。
    """
    if not LINE_CHANNEL_SECRET:
        logger.warning("signature verification failed: LINE_CHANNEL_SECRET not set")
        return False

    mac = hmac.new(
        LINE_CHANNEL_SECRET.encode("utf-8"),
        body,
        hashlib.sha256,
    ).digest()
    expected = base64.b64encode(mac).decode("utf-8")
    return hmac.compare_digest(expected, signature)


def _save_user_id(user_id: str) -> None:
    """
    userIdをファイルに1行保存する。
    既に同じ値があれば追記しない。
    """
    try:
        existing: set[str] = set()
        if USER_ID_FILE.exists():
            lines = USER_ID_FILE.read_text(encoding="utf-8").splitlines()
            existing = {line.strip() for line in lines if line.strip()}

        if user_id in existing:
            return

        with USER_ID_FILE.open("a", encoding="utf-8") as f:
            f.write(user_id + "\n")
        logger.info("userId saved to file: %s", USER_ID_FILE)
    except Exception as e:
        logger.error("userId file save failed: %s", e)


def _handle_user_id(user_id: str) -> None:
    """
    userIdの記録処理をまとめる。
    - ログ出力
    - メモリ保持
    - ファイル保存
    """
    is_new = user_id not in _known_user_ids
    _known_user_ids.add(user_id)

    if is_new:
        logger.info("NEW userId detected: %s", user_id)
        _save_user_id(user_id)
    else:
        logger.info("known userId: %s", user_id)


@app.route("/callback", methods=["POST"])
def callback():
    # ── 署名検証 ──────────────────────────────────────────
    signature = request.headers.get("X-Line-Signature", "")
    body = request.get_data()

    if not _verify_signature(body, signature):
        logger.warning("request rejected: invalid or unverifiable signature")
        abort(400)

    # ── ペイロード解析 ────────────────────────────────────
    try:
        payload = json.loads(body.decode("utf-8"))
    except Exception as e:
        logger.error("JSON parse failed: %s", e)
        abort(400)

    events = payload.get("events", [])
    logger.info("webhook received: %d event(s)", len(events))

    for event in events:
        event_type = event.get("type", "unknown")
        source = event.get("source", {})
        user_id = source.get("userId", "")

        logger.info("event_type=%s userId=%s", event_type, user_id if user_id else "(none)")

        if user_id:
            _handle_user_id(user_id)

    return "OK", 200


@app.route("/health", methods=["GET"])
def health():
    return {
        "status": "ok",
        "channel_secret_set": bool(LINE_CHANNEL_SECRET),
        "known_user_ids_count": len(_known_user_ids),
        "user_id_file": str(USER_ID_FILE),
        "user_id_file_exists": USER_ID_FILE.exists(),
    }, 200


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)
