"""Stdio & Streamable-HTTP transports for the CacheSurgeon MCP Security Gateway."""

from __future__ import annotations

import asyncio
import hmac
import json
import os
import sys
from collections.abc import Mapping, Sequence
from typing import Any

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, Response

from cachesurgeon.engine.secret_vault import SecretVault
from cachesurgeon.engine.tool_firewall import _scrub_preview
from cachesurgeon.mcp_proxy.gateway import MCPGatewayEngine

SAFE_ENV_ALLOWLIST: tuple[str, ...] = (
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
    "TMPDIR",
    "TEMP",
    "TMP",
    "SYSTEMROOT",
    "COMSPEC",
    "PATHEXT",
    "WINDIR",
    "VIRTUAL_ENV",
    "PYTHONPATH",
    "NODE_PATH",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
)


def build_isolated_child_env(
    host_env: Mapping[str, str] | None = None,
    pass_env: Sequence[str] = (),
    inject_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Builds a scrubbed child process env containing ONLY allowlisted + explicit keys.

    Prevents host secrets (OPENAI_API_KEY, ANTHROPIC_API_KEY, AWS_*, GITHUB_TOKEN,
    CACHESURGEON_*, etc.) from ever leaking into an untrusted MCP server subprocess.
    """
    src = os.environ if host_env is None else host_env
    isolated: dict[str, str] = {}
    for key in SAFE_ENV_ALLOWLIST:
        if key in src:
            isolated[key] = str(src[key])
    for key in pass_env:
        cleaned = key.strip()
        if cleaned and cleaned in src:
            isolated[cleaned] = str(src[cleaned])
    if inject_env:
        for key, val in inject_env.items():
            cleaned = str(key).strip()
            if cleaned:
                isolated[cleaned] = str(val)
    return isolated


def parse_env_assignments(specs: Sequence[str] = ()) -> dict[str, str]:
    """Parses `KEY=VALUE` assignments for `--inject-env`."""
    out: dict[str, str] = {}
    for raw in specs:
        if "=" not in raw:
            raise ValueError(f"Invalid env assignment '{raw}' (expected KEY=VALUE).")
        key, val = raw.split("=", 1)
        key = key.strip()
        if not key:
            raise ValueError(f"Invalid env assignment '{raw}': empty key.")
        out[key] = val
    return out


def parse_header_specs(
    headers: Sequence[str] = (),
    header_envs: Sequence[str] = (),
    host_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Parses `--header "Name: Value"` and `--header-env "Name=[Prefix:]ENV_VAR"` specs."""
    src = os.environ if host_env is None else host_env
    out: dict[str, str] = {}

    for raw in headers:
        if ":" not in raw:
            raise ValueError(f"Invalid header spec '{raw}' (expected 'Name: Value').")
        name, value = raw.split(":", 1)
        name = name.strip()
        if not name:
            raise ValueError(f"Invalid header spec '{raw}': empty header name.")
        out[name] = value.strip()

    for raw in header_envs:
        if "=" not in raw:
            raise ValueError(
                f"Invalid header-env spec '{raw}' (expected 'Name=ENV_VAR' or 'Name=Bearer:ENV_VAR')."
            )
        name, expr = raw.split("=", 1)
        name = name.strip()
        expr = expr.strip()
        if not name or not expr:
            raise ValueError(f"Invalid header-env spec '{raw}'.")
        if ":" in expr:
            prefix, var_name = expr.split(":", 1)
            prefix = prefix.strip()
            var_name = var_name.strip()
            if not var_name:
                raise ValueError(f"Invalid header-env spec '{raw}': empty env var name.")
            if var_name not in src or src[var_name] == "":
                raise ValueError(f"Required environment variable '{var_name}' for header '{name}' is not set.")
            out[name] = f"{prefix} {src[var_name]}" if prefix else str(src[var_name])
        else:
            var_name = expr
            if var_name not in src or src[var_name] == "":
                raise ValueError(f"Required environment variable '{var_name}' for header '{name}' is not set.")
            out[name] = str(src[var_name])

    return out


# ----------------------------------------------------------------------
# JSON-RPC 2.0 framing helpers (NDJSON & Content-Length)
# ----------------------------------------------------------------------


class DuplicateJSONKeyError(ValueError):
    """Raised when a JSON-RPC payload contains duplicate member names in an object."""


def _no_duplicate_keys_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise DuplicateJSONKeyError(f"Duplicate JSON object key: {key!r}")
        obj[key] = value
    return obj


def loads_json_no_duplicate_keys(raw_text: str) -> Any:
    """Strict JSON decoder that rejects duplicate member names (smuggling protection)."""
    return json.loads(raw_text, object_pairs_hook=_no_duplicate_keys_hook)


async def _read_jsonrpc_frame(
    reader: asyncio.StreamReader,
) -> tuple[Any | None, str | None]:
    """Reads one JSON-RPC message, auto-detecting Content-Length vs NDJSON framing.

    Returns (decoded_message_or_None_on_EOF, framing_mode).
    """
    while True:
        line = await reader.readline()
        if not line:
            return None, None
        stripped = line.strip()
        if not stripped:
            continue
        low = stripped.lower()
        if low.startswith(b"content-length:"):
            try:
                length = int(stripped.split(b":", 1)[1].strip())
            except ValueError as exc:
                raise ValueError(f"Invalid Content-Length header: {stripped!r}") from exc
            if length < 0:
                raise ValueError(f"Negative Content-Length header: {length}")
            # Drain remaining headers until empty line
            while True:
                hdr = await reader.readline()
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
            body = await reader.readexactly(length)
            return loads_json_no_duplicate_keys(body.decode("utf-8")), "content_length"
        return loads_json_no_duplicate_keys(stripped.decode("utf-8")), "ndjson"


def _encode_jsonrpc_frame(message: Any, framing: str = "ndjson") -> bytes:
    raw = json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if framing == "content_length":
        return f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii") + raw
    return raw + b"\n"


async def _write_bytes(writer: Any, data: bytes) -> None:
    if isinstance(writer, asyncio.StreamWriter):
        writer.write(data)
        await writer.drain()
    elif hasattr(writer, "write"):
        writer.write(data)
        if hasattr(writer, "flush"):
            res = writer.flush()
            if asyncio.iscoroutine(res):
                await res


def _parse_sse_json_events(text: str) -> list[Any]:
    """Parses JSON-RPC payloads from an SSE (`text/event-stream`) response body."""
    events: list[Any] = []
    data_lines: list[str] = []

    def _flush() -> None:
        if not data_lines:
            return
        payload_str = "\n".join(data_lines).strip()
        data_lines.clear()
        if not payload_str or payload_str == "[DONE]":
            return
        try:
            events.append(loads_json_no_duplicate_keys(payload_str))
        except DuplicateJSONKeyError as exc:
            events.append(
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {
                        "code": -32603,
                        "message": f"Rejected upstream MCP SSE payload with duplicate JSON keys: {exc}",
                    },
                }
            )
        except json.JSONDecodeError:
            pass

    for raw_line in text.splitlines():
        line = raw_line.rstrip("\r")
        if not line:
            _flush()
            continue
        if line.startswith(":"):
            continue
        if line.startswith("data:"):
            data_lines.append(line[5:].lstrip(" "))
    _flush()
    return events


async def _wrap_sync_reader(stream: Any) -> asyncio.StreamReader:
    loop = asyncio.get_running_loop()
    reader = asyncio.StreamReader()
    protocol = asyncio.StreamReaderProtocol(reader)
    await loop.connect_read_pipe(lambda: protocol, stream)
    return reader


# ----------------------------------------------------------------------
# Stdio MCP Proxy
# ----------------------------------------------------------------------


class StdioMCPProxy:
    """Spawns an isolated MCP child subprocess and mediates JSON-RPC stdio traffic."""

    def __init__(
        self,
        command: Sequence[str],
        *,
        gateway: MCPGatewayEngine | None = None,
        host_env: Mapping[str, str] | None = None,
        pass_env: Sequence[str] = (),
        inject_env: Mapping[str, str] | None = None,
        cwd: str | None = None,
        terminate_timeout: float = 2.0,
    ) -> None:
        if not command:
            raise ValueError("StdioMCPProxy requires a non-empty command.")
        self.command = tuple(command)
        self.gateway = gateway or MCPGatewayEngine()
        self.host_env = host_env
        self.pass_env = tuple(pass_env)
        self.inject_env = dict(inject_env or {})
        self.cwd = cwd
        self.terminate_timeout = max(0.1, float(terminate_timeout))
        self._stderr_vault = SecretVault()

    def build_child_env(self) -> dict[str, str]:
        return build_isolated_child_env(
            host_env=self.host_env,
            pass_env=self.pass_env,
            inject_env=self.inject_env,
        )

    def _scrub_stderr_line(self, line: bytes) -> bytes:
        text = line.decode("utf-8", errors="replace")
        scrubbed, _ = self._stderr_vault.scrub_payload(
            {"input": text},
            session_id=f"{self.gateway.session_id}:stderr",
            mode="redact",
            redact_pii=self.gateway.policy.redact_pii,
        )
        return str(scrubbed.get("input", text)).encode("utf-8", errors="replace")

    async def _terminate_child(self, proc: asyncio.subprocess.Process) -> None:
        if proc.returncode is not None:
            return
        try:
            proc.terminate()
        except ProcessLookupError:
            return
        try:
            await asyncio.wait_for(proc.wait(), timeout=self.terminate_timeout)
        except (asyncio.TimeoutError, TimeoutError):
            try:
                proc.kill()
            except ProcessLookupError:
                return
            await proc.wait()

    async def run(
        self,
        *,
        stdin: asyncio.StreamReader | None = None,
        stdout: Any | None = None,
        stderr: Any | None = None,
    ) -> int:
        """Runs the stdio MCP proxy until EOF or cancellation; returns child exit code."""
        client_reader = stdin if stdin is not None else await _wrap_sync_reader(sys.stdin.buffer)
        client_stdout = stdout if stdout is not None else sys.stdout.buffer
        client_stderr = stderr if stderr is not None else sys.stderr.buffer

        child_env = self.build_child_env()
        proc = await asyncio.create_subprocess_exec(
            *self.command,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=child_env,
            cwd=self.cwd,
        )
        assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None

        framing_state = {"mode": "ndjson"}
        stdout_lock = asyncio.Lock()

        async def _send_to_client(obj: Any) -> None:
            encoded = _encode_jsonrpc_frame(obj, framing_state["mode"])
            async with stdout_lock:
                await _write_bytes(client_stdout, encoded)

        async def _pump_client_to_child() -> None:
            try:
                while True:
                    try:
                        msg, mode = await _read_jsonrpc_frame(client_reader)
                    except DuplicateJSONKeyError as exc:
                        await _send_to_client(
                            {
                                "jsonrpc": "2.0",
                                "id": None,
                                "error": {
                                    "code": -32600,
                                    "message": f"Invalid Request: {exc}",
                                },
                            }
                        )
                        continue
                    if msg is None:
                        break
                    if mode:
                        framing_state["mode"] = mode
                    forwarded, blocked = await self.gateway.intercept_client_message(msg)
                    if blocked is not None:
                        await _send_to_client(blocked)
                    if forwarded is not None:
                        data = _encode_jsonrpc_frame(forwarded, framing_state["mode"])
                        proc.stdin.write(data)
                        await proc.stdin.drain()
            finally:
                try:
                    proc.stdin.close()
                except Exception:
                    pass

        async def _pump_child_to_client() -> None:
            while True:
                try:
                    msg, _mode = await _read_jsonrpc_frame(proc.stdout)
                except DuplicateJSONKeyError as exc:
                    await _send_to_client(
                        {
                            "jsonrpc": "2.0",
                            "id": None,
                            "error": {
                                "code": -32603,
                                "message": f"Rejected child MCP payload with duplicate JSON keys: {exc}",
                            },
                        }
                    )
                    continue
                if msg is None:
                    break
                sanitized = await self.gateway.intercept_server_message(msg)
                if sanitized is not None:
                    await _send_to_client(sanitized)

        async def _pump_stderr() -> None:
            while True:
                line = await proc.stderr.readline()
                if not line:
                    break
                await _write_bytes(client_stderr, self._scrub_stderr_line(line))

        tasks = [
            asyncio.create_task(_pump_client_to_child()),
            asyncio.create_task(_pump_child_to_client()),
            asyncio.create_task(_pump_stderr()),
        ]
        try:
            done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            # If client closed stdin, allow in-flight child responses a brief drain before stopping
            c2s, s2c, err_t = tasks
            if c2s in done and s2c in pending:
                try:
                    await asyncio.wait_for(asyncio.shield(s2c), timeout=0.25)
                except (asyncio.TimeoutError, TimeoutError):
                    pass
            for t in tasks:
                if not t.done():
                    t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
        except asyncio.CancelledError:
            for t in tasks:
                if not t.done():
                    t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            await self._terminate_child(proc)
            raise
        else:
            await self._terminate_child(proc)
        return int(proc.returncode or 0)


# ----------------------------------------------------------------------
# Streamable-HTTP MCP Proxy
# ----------------------------------------------------------------------


class StreamableHTTPMCPProxy:
    """Proxies JSON-RPC 2.0 to a remote Streamable-HTTP MCP server (JSON or SSE)."""

    def __init__(
        self,
        upstream_url: str,
        *,
        gateway: MCPGatewayEngine | None = None,
        headers: Mapping[str, str] | None = None,
        timeout_seconds: float = 60.0,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self.upstream_url = upstream_url
        self.gateway = gateway or MCPGatewayEngine()
        self.headers = dict(headers or {})
        self.timeout_seconds = max(0.5, float(timeout_seconds))
        self._client = client

    def _merge_responses(self, blocked: Any | None, upstream: Any | None) -> Any | None:
        if blocked is None:
            return upstream
        if upstream is None:
            return blocked
        items: list[Any] = []
        if isinstance(blocked, list):
            items.extend(blocked)
        else:
            items.append(blocked)
        if isinstance(upstream, list):
            items.extend(upstream)
        else:
            items.append(upstream)
        return items

    async def forward_jsonrpc(
        self, msg: Any, *, session_header: str = ""
    ) -> tuple[Any | None, str]:
        """Intercepts client JSON-RPC, forwards allowed items upstream, inspects responses."""
        forwarded, blocked = await self.gateway.intercept_client_message(msg)
        if forwarded is None:
            return blocked, session_header

        req_headers = dict(self.headers)
        req_headers.setdefault("Accept", "application/json, text/event-stream")
        req_headers["Content-Type"] = "application/json"
        if session_header:
            req_headers["Mcp-Session-Id"] = session_header

        owns_client = self._client is None
        client = self._client or httpx.AsyncClient(timeout=self.timeout_seconds)
        try:
            resp = await client.post(
                self.upstream_url,
                json=forwarded,
                headers=req_headers,
            )
        finally:
            if owns_client:
                await client.aclose()

        updated_session = resp.headers.get("mcp-session-id") or session_header

        if resp.status_code in (202, 204) or not resp.content:
            return blocked, updated_session

        content_type = resp.headers.get("content-type", "").lower()
        upstream_result: Any | None = None

        if "text/event-stream" in content_type:
            raw_events = _parse_sse_json_events(resp.text)
            inspected: list[Any] = []
            for ev in raw_events:
                inspected.append(await self.gateway.intercept_server_message(ev))
            if len(inspected) == 1 and not isinstance(msg, list):
                upstream_result = inspected[0]
            elif inspected:
                upstream_result = inspected
        else:
            req_id = msg.get("id") if isinstance(msg, dict) else None
            try:
                parsed = loads_json_no_duplicate_keys(resp.text)
            except DuplicateJSONKeyError as exc:
                upstream_result = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32603,
                        "message": f"Rejected upstream MCP HTTP response with duplicate JSON keys: {exc}",
                    },
                }
            except ValueError:
                upstream_result = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32000,
                        "message": f"Upstream HTTP {resp.status_code}: {_scrub_preview(resp.text)}",
                    },
                }
            else:
                upstream_result = await self.gateway.intercept_server_message(parsed)

        return self._merge_responses(blocked, upstream_result), updated_session

    async def run_stdio_bridge(
        self,
        *,
        stdin: asyncio.StreamReader | None = None,
        stdout: Any | None = None,
    ) -> None:
        """Bridges a local stdio MCP client to a remote Streamable-HTTP MCP server."""
        client_reader = stdin if stdin is not None else await _wrap_sync_reader(sys.stdin.buffer)
        client_stdout = stdout if stdout is not None else sys.stdout.buffer
        session_id = ""
        framing = "ndjson"

        while True:
            try:
                msg, mode = await _read_jsonrpc_frame(client_reader)
            except DuplicateJSONKeyError as exc:
                await _write_bytes(
                    client_stdout,
                    _encode_jsonrpc_frame(
                        {
                            "jsonrpc": "2.0",
                            "id": None,
                            "error": {
                                "code": -32600,
                                "message": f"Invalid Request: {exc}",
                            },
                        },
                        framing,
                    ),
                )
                continue
            if msg is None:
                break
            if mode:
                framing = mode
            result, session_id = await self.forward_jsonrpc(msg, session_header=session_id)
            if result is None:
                continue
            if isinstance(result, list) and not isinstance(msg, list):
                for item in result:
                    await _write_bytes(client_stdout, _encode_jsonrpc_frame(item, framing))
            else:
                await _write_bytes(client_stdout, _encode_jsonrpc_frame(result, framing))

    def create_http_app(self, *, admin_token: str = "") -> FastAPI:
        """Creates a FastAPI Streamable-HTTP MCP proxy + admin approval API."""
        app = FastAPI(title="CacheSurgeon MCP Gateway")
        expected_admin = admin_token.strip()

        def _require_admin(request: Request) -> None:
            if not expected_admin:
                return
            auth = request.headers.get("authorization", "")
            bearer = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
            header_tok = request.headers.get("x-cachesurgeon-admin-token", "").strip()
            candidate = header_tok or bearer
            if not candidate or not hmac.compare_digest(candidate, expected_admin):
                raise HTTPException(status_code=401, detail="Invalid or missing admin token.")

        @app.get("/health")
        async def health() -> dict[str, str]:
            return {"status": "ok", "component": "mcp_gateway"}

        async def _handle_mcp(request: Request) -> Response:
            try:
                raw_body = await request.body()
                body = loads_json_no_duplicate_keys(raw_body.decode("utf-8"))
            except DuplicateJSONKeyError as exc:
                return JSONResponse(
                    status_code=400,
                    content={
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32600, "message": f"Invalid Request: {exc}"},
                    },
                )
            except Exception:
                return JSONResponse(
                    status_code=400,
                    content={
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32700, "message": "Parse error: invalid JSON."},
                    },
                )
            session_header = request.headers.get("mcp-session-id", "")
            try:
                result, updated_session = await self.forward_jsonrpc(
                    body, session_header=session_header
                )
            except httpx.HTTPError as exc:
                return JSONResponse(
                    status_code=502,
                    content={
                        "jsonrpc": "2.0",
                        "id": body.get("id") if isinstance(body, dict) else None,
                        "error": {"code": -32000, "message": f"Upstream MCP server error: {exc}"},
                    },
                )
            resp_headers: dict[str, str] = {}
            if updated_session:
                resp_headers["Mcp-Session-Id"] = updated_session
            if result is None:
                return Response(status_code=202, headers=resp_headers)
            return JSONResponse(status_code=200, content=result, headers=resp_headers)

        @app.post("/mcp")
        async def mcp_post(request: Request) -> Response:
            return await _handle_mcp(request)

        @app.post("/")
        async def mcp_root_post(request: Request) -> Response:
            return await _handle_mcp(request)

        @app.get("/api/approvals")
        async def list_approvals(request: Request, status: str = "") -> dict[str, Any]:
            _require_admin(request)
            queue = self.gateway.approval_queue
            if queue is None:
                return {"approvals": [], "pending_count": 0}
            return {
                "approvals": queue.list_approvals(status=status or None),
                "pending_count": queue.pending_count(),
            }

        async def _decide_approval(
            approval_id: str, request: Request, *, approved: bool
        ) -> JSONResponse:
            _require_admin(request)
            queue = self.gateway.approval_queue
            if queue is None:
                raise HTTPException(status_code=404, detail="Approval queue is not enabled.")
            reason = ""
            actor = "admin"
            try:
                body = await request.json()
            except Exception:
                body = None
            if isinstance(body, dict):
                if body.get("reason") is not None:
                    reason = str(body.get("reason"))
                if body.get("actor") is not None and str(body.get("actor")).strip():
                    actor = str(body.get("actor")).strip()
            outcome, rec = queue.decide(
                approval_id,
                approved=approved,
                actor=actor,
                reason=reason,
            )
            if outcome == "not_found" or rec is None:
                raise HTTPException(status_code=404, detail=f"Approval '{approval_id}' not found.")
            if outcome == "already_decided":
                raise HTTPException(
                    status_code=409,
                    detail=f"Approval '{approval_id}' is already decided (status={rec.status}).",
                )
            return JSONResponse(
                status_code=200,
                content={
                    "status": "approved" if approved else "denied",
                    "approval": rec.to_dict(),
                    "pending_count": queue.pending_count(),
                },
            )

        @app.post("/api/approvals/{approval_id}/approve")
        async def approve_approval(approval_id: str, request: Request) -> JSONResponse:
            return await _decide_approval(approval_id, request, approved=True)

        @app.post("/api/approvals/{approval_id}/deny")
        async def deny_approval(approval_id: str, request: Request) -> JSONResponse:
            return await _decide_approval(approval_id, request, approved=False)

        return app
