from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
from typing import Any

import requests
from flask import Flask, jsonify, request

app = Flask(__name__)

LINE_PUSH_URL = "https://api.line.me/v2/bot/message/push"
MAX_MESSAGE_LENGTH = 4500
USER_ID_FILE = Path(os.environ.get("USER_ID_FILE", "user_id.txt"))


def _get_env(name: str) -> str:
    return os.environ.get(name, "").strip()


def _verify_line_signature(body: bytes, signature: str, channel_secret: str) -> bool:
    if not signature or not channel_secret:
        return False

    digest = hmac.new(
        channel_secret.encode("utf-8"),
        body,
        hashlib.sha256,
    ).digest()
    expected = base64.b64encode(digest).decode("utf-8")
    return hmac.compare_digest(expected, signature)


def _extract_user_id(payload: dict[str, Any]) -> str:
    events = payload.get("events")
    if not isinstance(events, list):
        return ""

    for event in events:
        if not isinstance(event, dict):
            continue
        source = event.get("source")
        if not isinstance(source, dict):
            continue
        user_id = source.get("userId")
        if isinstance(user_id, str) and user_id.strip():
            return user_id.strip()
    return ""


def _save_user_id(user_id: str) -> None:
    with USER_ID_FILE.open("w", encoding="utf-8") as f:
        f.write(user_id)


def _push_message_to_line(user_id: str, token: str, message: str) -> tuple[bool, str]:
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
    }
    payload = {
        "to": user_id,
        "messages": [{"type": "text", "text": message}],
    }

    try:
        res = requests.post(
            LINE_PUSH_URL,
            headers=headers,
            json=payload,
            timeout=20,
        )
    except requests.RequestException as exc:
        return False, f"request_error: {exc}"

    if not (200 <= res.status_code < 300):
        body = res.text[:300] if isinstance(res.text, str) else ""
        return False, f"line_api_error status={res.status_code} body={body}"

    return True, ""


@app.route("/callback", methods=["POST"])
def callback() -> tuple[str, int]:
    body = request.get_data() or b""
    signature = request.headers.get("X-Line-Signature", "")
    channel_secret = _get_env("LINE_CHANNEL_SECRET")

    if not _verify_line_signature(body, signature, channel_secret):
        return "Forbidden", 403

    try:
        payload = json.loads(body.decode("utf-8"))
    except Exception:
        return "Bad Request", 400

    user_id = _extract_user_id(payload)
    if user_id:
        try:
            _save_user_id(user_id)
        except Exception:
            pass

    return "OK", 200


@app.route("/notify", methods=["POST"])
def notify() -> tuple[Any, int]:
    expected_secret = _get_env("NOTIFY_SECRET")
    provided_secret = request.headers.get("X-Notify-Secret", "")

    if not expected_secret or not hmac.compare_digest(provided_secret, expected_secret):
        return jsonify({"ok": False, "error": "forbidden"}), 403

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"ok": False, "error": "invalid_json"}), 400

    message = str(data.get("message", "")).strip()
    if not message:
        return jsonify({"ok": False, "error": "message_required"}), 400

    if len(message) > MAX_MESSAGE_LENGTH:
        message = message[:MAX_MESSAGE_LENGTH]

    token = _get_env("LINE_CHANNEL_ACCESS_TOKEN")
    user_id = _get_env("LINE_USER_ID")
    if not token or not user_id:
        return jsonify({"ok": False, "error": "server_env_missing"}), 500

    ok, err = _push_message_to_line(user_id=user_id, token=token, message=message)
    if not ok:
        app.logger.error("notify_failed: %s", err)
        return jsonify({"ok": False, "error": "line_push_failed"}), 500

    return jsonify({"ok": True}), 200


@app.route("/health", methods=["GET"])
def health() -> tuple[dict[str, str], int]:
    return {"status": "ok"}, 200


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "10000"))
    app.run(host="0.0.0.0", port=port)
