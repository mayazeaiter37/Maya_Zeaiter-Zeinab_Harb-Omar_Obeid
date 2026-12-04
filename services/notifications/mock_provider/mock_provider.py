# Mock third-party email/SMS provider (Sprint II, Professional Enhancement 2)
# Omar Obeid
#
# Stands in for a real provider API (SendGrid, Twilio, ...) so delivery, failures and credentials can be
# demonstrated offline. It runs as its own container (notify-provider) on the secnet network.
#   POST /v1/messages   Authorization: Bearer <key>  {channel, from, to, subject, body, reference} -> 202 {message_id}
#   GET  /v1/messages   Authorization: Bearer <key>  -> the outbox (what was "delivered")
#   POST /v1/mode       Authorization: Bearer <key>  {"mode": "ok" | "down" | "slow" | "flaky"}
#   GET  /health
# Modes: ok = accept; down = 503 for every send; slow = wait MOCK_PROVIDER_SLOW_SECONDS (longer than the
# client's timeout); flaky = fail every first attempt of a reference with 503, accept the retry.
# The expected key comes from MOCK_PROVIDER_API_KEY or MOCK_PROVIDER_API_KEY_FILE (Docker secret).
import hmac
import itertools
import os
import threading
import time
from datetime import datetime, timezone

from flask import Flask, jsonify, request

MODES = ("ok", "down", "slow", "flaky")
REQUIRED = ("channel", "from", "to", "subject", "body")


def _expected_key():
    key = os.environ.get("MOCK_PROVIDER_API_KEY")
    path = os.environ.get("MOCK_PROVIDER_API_KEY_FILE")
    if not key and path:
        with open(path) as f:
            key = f.read().strip()
    return key or ""


def create_app():
    app = Flask("mock-notification-provider")
    app.json.sort_keys = False
    state = {"mode": os.environ.get("MOCK_PROVIDER_MODE", "ok"), "outbox": [], "seen": set()}
    ids = itertools.count(1001)
    lock = threading.Lock()

    def authorized():
        expected = _expected_key()
        given = request.headers.get("Authorization", "").removeprefix("Bearer ").strip()
        return bool(expected) and hmac.compare_digest(given, expected)

    def unauthorized():
        app.logger.warning("Rejected request with an invalid API key from %s", request.remote_addr)
        return jsonify({"error": "invalid_api_key", "message": "API key missing or not valid"}), 401

    @app.get("/health")
    def health():
        return jsonify({"status": "ok", "mode": state["mode"], "messages": len(state["outbox"])})

    @app.post("/v1/messages")
    def send():
        if not authorized():
            return unauthorized()
        data = request.get_json(silent=True) or {}
        missing = [f for f in REQUIRED if not data.get(f)]
        if missing:
            return jsonify({"error": "invalid_request", "missing": missing}), 400
        mode, reference = state["mode"], data.get("reference", "")
        if mode == "down":
            return jsonify({"error": "unavailable", "message": "Provider is temporarily unavailable"}), 503
        if mode == "slow":
            time.sleep(float(os.environ.get("MOCK_PROVIDER_SLOW_SECONDS", "5")))
        with lock:
            if mode == "flaky" and reference not in state["seen"]:
                state["seen"].add(reference)
                return jsonify({"error": "unavailable", "message": "Transient failure, please retry"}), 503
            message = {"message_id": f"msg-{next(ids)}", "status": "queued",
                       "accepted_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
                       "channel": data["channel"], "to": data["to"], "subject": data["subject"],
                       "reference": reference}
            state["outbox"].append(message)
        app.logger.info("Accepted %s for %s (%s)", message["message_id"], data["to"], reference)
        return jsonify(message), 202

    @app.get("/v1/messages")
    def outbox():
        if not authorized():
            return unauthorized()
        return jsonify({"count": len(state["outbox"]), "messages": state["outbox"]})

    @app.post("/v1/mode")
    def set_mode():
        if not authorized():
            return unauthorized()
        mode = (request.get_json(silent=True) or {}).get("mode")
        if mode not in MODES:
            return jsonify({"error": "invalid_mode", "allowed": list(MODES)}), 400
        state["mode"] = mode
        state["seen"].clear()
        app.logger.info("Mode changed to %s", mode)
        return jsonify({"mode": mode})

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("MOCK_PROVIDER_PORT", "5110")))
