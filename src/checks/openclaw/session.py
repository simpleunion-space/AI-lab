"""Verify generation through the signed-in OpenClaw Control UI Gateway."""
from __future__ import annotations

from contextlib import suppress
import json
import time
from urllib.parse import urlsplit
from uuid import uuid4

from playwright.sync_api import Error


# The worker uses Agentgateway's wire model ID. In the installation catalog
# the same local route is displayed as local/qwen/qwen3.8-27b.
MODEL_ID = "qwen/qwen3.8-27b"
MODEL_REF = "agentgateway/" + MODEL_ID
COMPLETED_STOP_REASONS = {"stop", "stop_sequence", "end_turn", "length"}
CHAT_TIMEOUT_SECONDS = 300


class GatewayProbe:
    def __init__(self, page, base):
        self.page = page
        self.host = urlsplit(base).netloc
        self.session_key = "agent:main:ai-stand-check-" + uuid4().hex
        self.server = None
        self.responses = {}
        self.terminal_events = {}

    def matches(self, url):
        url = urlsplit(url)
        return url.scheme == "wss" and url.netloc == self.host

    def attach(self, browser):
        """Pass the UI's real authentication handshake through unmodified."""
        server = browser.connect_to_server()
        connect_id = None

        def outgoing(message):
            nonlocal connect_id
            packet = self.packet(message)
            if packet.get("type") == "req" and packet.get("method") == "connect":
                connect_id = packet.get("id")
            server.send(message)

        def incoming(message):
            packet = self.packet(message)
            if packet.get("type") == "res" and isinstance(packet.get("id"), str):
                if packet["id"] in self.responses:
                    self.responses[packet["id"]] = packet
                    return
                payload = packet.get("payload")
                if (connect_id and packet["id"] == connect_id and packet.get("ok") is True
                        and isinstance(payload, dict) and payload.get("type") == "hello-ok"):
                    self.server = server
            if packet.get("type") == "event" and packet.get("event") == "chat":
                payload = packet.get("payload")
                if (isinstance(payload, dict) and payload.get("sessionKey") == self.session_key
                        and payload.get("state") in {"final", "error", "aborted"}
                        and isinstance(payload.get("runId"), str)):
                    self.terminal_events[payload["runId"]] = payload["state"]
            browser.send(message)

        browser.on_message(outgoing)
        server.on_message(incoming)

    @staticmethod
    def packet(raw):
        try:
            packet = json.loads(raw)
            return packet if isinstance(packet, dict) else {}
        except (ValueError, TypeError):
            return {}

    def wait(self, condition, timeout):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if condition():
                return True
            self.page.wait_for_timeout(250)
        return False

    def connect(self):
        self.page.route_web_socket(self.matches, self.attach)
        self.page.reload(wait_until="domcontentloaded", timeout=30_000)
        return self.wait(lambda: self.server is not None, 25)

    def call(self, method, params, timeout=15):
        request_id = uuid4().hex
        self.responses[request_id] = None
        try:
            self.server.send(json.dumps({"type": "req", "id": request_id, "method": method, "params": params}))
            if self.wait(lambda: self.responses.get(request_id) is not None, timeout):
                response = self.responses[request_id]
                if response.get("ok") is True:
                    return response.get("payload") or {}
            return None
        finally:
            self.responses.pop(request_id, None)

    def generate(self):
        settings = self.call("sessions.patch", {"key": self.session_key, "model": MODEL_REF,
                                               "thinkingLevel": "off"})
        if settings is None:
            return "gateway_model_selection_failed"
        source = settings.get("resolved") if isinstance(settings, dict) else None
        if isinstance(source, dict) and not expected_model(source):
            return "gateway_model_selection_mismatch"
        accepted = self.call("chat.send", {"sessionKey": self.session_key, "idempotencyKey": uuid4().hex,
                                         "message": "Reply exactly: OK. /no_think",
                                         "timeoutMs": CHAT_TIMEOUT_SECONDS * 1000})
        run_id = accepted.get("runId") if isinstance(accepted, dict) else None
        if not isinstance(run_id, str):
            return "gateway_generation_not_accepted"
        deadline = time.monotonic() + CHAT_TIMEOUT_SECONDS + 15
        saw_history = False
        while (remaining := deadline - time.monotonic()) > 0:
            state = self.terminal_events.get(run_id)
            if state in {"error", "aborted"}:
                return "gateway_generation_failed"
            history = self.call("chat.history", {"sessionKey": self.session_key, "limit": 4},
                                timeout=min(5, remaining))
            messages = history.get("messages") if isinstance(history, dict) else None
            state = self.terminal_events.get(run_id)
            if state in {"error", "aborted"}:
                return "gateway_generation_failed"
            if isinstance(messages, list):
                saw_history = True
                # A synthetic session need not be selected in the browser UI.
                # If the WebSocket does not deliver its final event, require a
                # completed reply in that exact session's persisted history.
                if any(has_answer(message)
                       and (state == "final" or message.get("stopReason") in COMPLETED_STOP_REASONS)
                       and (expected_model(message) if message.get("model") else isinstance(source, dict))
                       for message in messages):
                    return "authenticated_target_and_chat_generation"
            pause = min(5, deadline - time.monotonic())
            if pause > 0:
                self.page.wait_for_timeout(pause * 1000)
        if run_id not in self.terminal_events:
            self.call("chat.abort", {"sessionKey": self.session_key, "runId": run_id})
            return "gateway_generation_timeout"
        return "gateway_generation_reply_unverified" if saw_history else "gateway_generation_history_unverified"

    def cleanup(self):
        deleted = self.call("sessions.delete", {"key": self.session_key, "deleteTranscript": True})
        return isinstance(deleted, dict) and type(deleted.get("deleted")) is bool


def expected_model(record):
    model = record.get("model")
    return (model == MODEL_REF or
            model == MODEL_ID and (record.get("provider") or record.get("modelProvider")) == "agentgateway")


def has_answer(message):
    if (not isinstance(message, dict) or message.get("role") != "assistant"
            or message.get("stopReason") in {"error", "aborted"}):
        return False
    content = message.get("content")
    if isinstance(content, str):
        return bool(content.strip())
    return isinstance(content, list) and any(
        isinstance(block, dict) and block.get("type") == "text"
        and isinstance(block.get("text"), str) and block["text"].strip()
        for block in content
    )


def verify_gateway(page, context, base):
    response = context.request.get(base + "/", timeout=15_000, max_redirects=0)
    if response.status != 200 or "openclaw" not in response.text().lower():
        return {"status": "FAIL", "reason": "target_session_unverified"}
    gateway = GatewayProbe(page, base)
    if not gateway.connect():
        return {"status": "FAIL", "reason": "gateway_session_unverified"}
    reason = "gateway_generation_error"
    try:
        reason = gateway.generate()
    except (Error, OSError, ValueError, KeyError, TypeError):
        pass
    cleaned = False
    with suppress(Error, OSError, ValueError, KeyError, TypeError):
        cleaned = gateway.cleanup()
    if not cleaned:
        reason = "gateway_test_session_cleanup_failed"
    return {"status": "PASS" if reason == "authenticated_target_and_chat_generation" else "FAIL",
            "reason": reason}
