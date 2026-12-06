"""Lightweight HTTP sanitizer proxy middleware for LLM/RAG endpoints."""

from __future__ import annotations

import json
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .sanitizer import SanitizeAction, sanitize_rag_chunks, sanitize_text


class ProxyServer(ThreadingHTTPServer):
    """HTTP server holding optional upstream LLM endpoint URL."""

    def __init__(self, server_address: tuple[str, int], upstream_url: str | None = None) -> None:
        self.upstream_url = upstream_url
        super().__init__(server_address, SanitizerProxyHandler)


class SanitizerProxyHandler(BaseHTTPRequestHandler):
    """Handles /health, /v1/sanitize, and /v1/proxy/chat."""

    server: ProxyServer

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict[str, Any] | None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8")
            parsed = json.loads(raw)
            return parsed if isinstance(parsed, dict) else None
        except Exception:
            return None

    def do_GET(self) -> None:
        if self.path == "/health":
            self._send_json(200, {"status": "ok", "upstream_configured": bool(self.server.upstream_url)})
            return
        self._send_json(404, {"error": "Not found"})

    def do_POST(self) -> None:
        payload = self._read_json()
        if payload is None:
            self._send_json(400, {"error": "Invalid JSON body"})
            return

        if self.path == "/v1/sanitize":
            text = str(payload.get("text", ""))
            chunks = [str(c) for c in payload.get("context_chunks", [])]
            prompt_res = sanitize_text(text)
            rag_res = sanitize_rag_chunks(chunks)
            status = 403 if (prompt_res.action == SanitizeAction.BLOCK or rag_res["blocked_indices"]) else 200
            self._send_json(status, {"prompt": prompt_res.to_dict(), "rag": rag_res})
            return

        if self.path == "/v1/proxy/chat":
            messages = payload.get("messages", [])
            chunks = [str(c) for c in payload.get("context_chunks", [])]
            sanitized_messages = []
            for msg in messages:
                content = str(msg.get("content", "")) if isinstance(msg, dict) else str(msg)
                res = sanitize_text(content)
                if res.action == SanitizeAction.BLOCK:
                    self._send_json(
                        403,
                        {
                            "error": "Blocked by prompt-injection sanitizer proxy",
                            "matched_rules": res.matched_rules,
                            "risk_score": res.risk_score,
                        },
                    )
                    return
                sanitized_messages.append({"role": msg.get("role", "user"), "content": res.sanitized_text})

            rag_res = sanitize_rag_chunks(chunks)
            if rag_res["blocked_indices"]:
                self._send_json(
                    403,
                    {
                        "error": "Blocked poisoned RAG context chunk",
                        "blocked_indices": rag_res["blocked_indices"],
                    },
                )
                return

            forward_payload = {
                **payload,
                "messages": sanitized_messages,
                "context_chunks": rag_res["safe_chunks"],
            }
            if self.server.upstream_url:
                req = urllib.request.Request(
                    self.server.upstream_url,
                    data=json.dumps(forward_payload).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=15) as resp:  # noqa: S310
                    upstream_data = json.loads(resp.read().decode("utf-8"))
                self._send_json(200, upstream_data)
                return

            self._send_json(
                200,
                {
                    "mode": "dry-run",
                    "forwarded_payload": forward_payload,
                },
            )
            return

        self._send_json(404, {"error": "Not found"})


def create_proxy_server(host: str = "127.0.0.1", port: int = 8787, upstream_url: str | None = None) -> ProxyServer:
    """Create a configured sanitizer HTTP proxy server."""
    return ProxyServer((host, port), upstream_url=upstream_url)
