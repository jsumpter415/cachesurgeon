"""Cloud backend adapters (AWS Bedrock, Google Vertex AI, Native Gemini) and sticky region routing.

Zero third-party dependencies: uses only Python stdlib (`hmac`, `hashlib`, `struct`, `zlib`,
`base64`, `json`, `urllib.parse`, `datetime`, `collections`, `threading`).
"""

from __future__ import annotations

import base64
from collections import OrderedDict
from collections.abc import Sequence
from datetime import datetime, timezone
import hashlib
import hmac
import json
import re
import struct
import threading
import time
from typing import Any
from urllib.parse import parse_qsl, quote, urlsplit
import zlib

VALID_BACKENDS = ("openai", "anthropic", "ollama", "bedrock", "vertex", "gemini")

_EXPLICIT_PREFIXES = ("bedrock:", "vertex:", "gemini:")
_BEDROCK_MODEL_RE = re.compile(
    r"^(?:(?:us|eu|global|ap)\.)?anthropic\.claude-",
    re.IGNORECASE,
)
_FULL_BEDROCK_ID_RE = re.compile(
    r"^(?:(?:us|eu|global|ap)\.)?(?:anthropic|amazon|meta|mistral|cohere|ai21|deepseek)\.[a-z0-9._:-]+$",
    re.IGNORECASE,
)
_VERTEX_PUBLISHER_RE = re.compile(
    r"(?:^|/)publishers/(anthropic|google)/models/([^/:]+)",
    re.IGNORECASE,
)
_CLAUDE_SHORT_RE = re.compile(r"^claude-[a-z0-9._:-]+$", re.IGNORECASE)
_VERSION_SUFFIX_RE = re.compile(r"-v\d+:\d+$", re.IGNORECASE)

_EVENTSTREAM_MAX_FRAME_BYTES = 16 * 1024 * 1024  # 16 MiB defensive cap
_SAFE_HEADER_PASS = frozenset({"anthropic-beta", "user-agent"})


class StickyRegionRouter:
    """Thread-safe bounded LRU router pinning `(session_id, backend)` to one region.

    Preserving the same region across turns protects provider-side KV prompt-cache locality.
    """

    def __init__(self, max_sessions: int = 4096) -> None:
        if max_sessions < 1:
            raise ValueError("max_sessions must be >= 1")
        self.max_sessions = max_sessions
        self._pins: OrderedDict[tuple[str, str], str] = OrderedDict()
        self._lock = threading.Lock()

    @staticmethod
    def _clean_pool(regions: Sequence[str]) -> list[str]:
        seen: set[str] = set()
        pool: list[str] = []
        for raw in regions:
            r = (raw or "").strip()
            if r and r not in seen:
                seen.add(r)
                pool.append(r)
        return pool

    def _set_pin_locked(self, key: tuple[str, str], region: str) -> None:
        self._pins[key] = region
        self._pins.move_to_end(key)
        while len(self._pins) > self.max_sessions:
            self._pins.popitem(last=False)

    def resolve_region(
        self,
        session_id: str,
        backend: str,
        *,
        default_region: str,
        regions: Sequence[str] = (),
        preferred_region: str = "",
    ) -> str:
        """Return the sticky region for `(session_id, backend)`, pinning on first sight."""
        key = (session_id, (backend or "").strip().lower())
        with self._lock:
            existing = self._pins.get(key)
            if existing is not None:
                self._pins.move_to_end(key)
                return existing

            preferred = (preferred_region or "").strip()
            if preferred:
                chosen = preferred
            else:
                pool = self._clean_pool(regions)
                if pool:
                    digest = hashlib.sha256(f"{backend}:{session_id}".encode("utf-8")).digest()
                    idx = int.from_bytes(digest[:4], "big") % len(pool)
                    chosen = pool[idx]
                else:
                    chosen = (default_region or "").strip()

            self._set_pin_locked(key, chosen)
            return chosen

    def failover_region(
        self,
        session_id: str,
        backend: str,
        regions: Sequence[str],
    ) -> str | None:
        """Rotate the pinned region to the next distinct region in `regions`."""
        pool = self._clean_pool(regions)
        if len(pool) < 2:
            return None

        key = (session_id, (backend or "").strip().lower())
        with self._lock:
            current = self._pins.get(key)
            if current in pool:
                next_region = pool[(pool.index(current) + 1) % len(pool)]
            else:
                next_region = pool[0] if pool[0] != current else pool[1]
            self._set_pin_locked(key, next_region)
            return next_region


def detect_cloud_backend(
    model: str,
    incoming_provider: str = "openai",
    backend_header: str = "",
) -> tuple[str, str]:
    """Detect target cloud backend and normalized model identifier.

    Returns `(backend, clean_model)` with `backend` in `VALID_BACKENDS`.
    """
    raw_model = (model or "").strip()
    hdr = (backend_header or "").strip().lower()
    if hdr in VALID_BACKENDS:
        prefix = f"{hdr}:"
        if raw_model.lower().startswith(prefix):
            return hdr, raw_model[len(prefix) :].strip()
        return hdr, raw_model

    low = raw_model.lower()
    for prefix in _EXPLICIT_PREFIXES:
        if low.startswith(prefix):
            return prefix[:-1], raw_model[len(prefix) :].strip()

    if _BEDROCK_MODEL_RE.match(raw_model):
        return "bedrock", raw_model

    if _VERTEX_PUBLISHER_RE.search(raw_model):
        return "vertex", raw_model

    fallback = (incoming_provider or "openai").strip().lower() or "openai"
    return fallback, raw_model


def normalize_bedrock_model_id(model: str, region: str = "us-east-1") -> str:
    """Map short Claude model IDs to geo-prefixed AWS Bedrock inference profile IDs."""
    m = (model or "").strip()
    if m.lower().startswith("bedrock:"):
        m = m[len("bedrock:") :].strip()
    if not m:
        return m

    if _FULL_BEDROCK_ID_RE.match(m) or m.startswith("arn:"):
        return m

    if _CLAUDE_SHORT_RE.match(m):
        r = (region or "us-east-1").strip().lower()
        if r.startswith("eu-"):
            geo = "eu"
        elif r.startswith("ap-"):
            geo = "ap"
        else:
            geo = "us"
        if _VERSION_SUFFIX_RE.search(m):
            return f"{geo}.anthropic.{m}"
        return f"{geo}.anthropic.{m}-v1:0"

    return m


def _hmac_sha256(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _header_lookup_ci(headers: dict[str, str] | None, target: str) -> str:
    if not headers:
        return ""
    low = target.lower()
    for k, v in headers.items():
        if k.lower() == low:
            return (v or "").strip()
    return ""


def _extract_bearer_token(explicit_token: str, inbound_headers: dict[str, str] | None) -> str:
    tok = (explicit_token or "").strip()
    if tok:
        return tok
    auth = _header_lookup_ci(inbound_headers, "authorization")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return ""


def sign_aws_sigv4(
    *,
    method: str,
    url: str,
    body: bytes,
    headers: dict[str, str],
    region: str,
    access_key: str,
    secret_key: str,
    session_token: str = "",
    service: str = "bedrock",
    now: datetime | None = None,
) -> dict[str, str]:
    """Sign an HTTP request using AWS Signature Version 4 (`AWS4-HMAC-SHA256`)."""
    dt = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    amz_date = dt.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = dt.strftime("%Y%m%d")

    parsed = urlsplit(url)
    host = parsed.netloc
    raw_path = parsed.path or "/"
    canonical_uri = quote(raw_path, safe="/-_.~")

    query_items = parse_qsl(parsed.query, keep_blank_values=True)
    query_items.sort(key=lambda pair: (pair[0], pair[1]))
    canonical_querystring = "&".join(
        f"{quote(k, safe='-_.~')}={quote(v, safe='-_.~')}" for k, v in query_items
    )

    payload_hash = hashlib.sha256(body).hexdigest()

    signing_headers: dict[str, str] = {
        "host": host,
        "x-amz-content-sha256": payload_hash,
        "x-amz-date": amz_date,
    }
    if session_token:
        signing_headers["x-amz-security-token"] = session_token

    sorted_keys = sorted(signing_headers.keys())
    canonical_headers = "".join(f"{k}:{signing_headers[k].strip()}\n" for k in sorted_keys)
    signed_headers = ";".join(sorted_keys)

    canonical_request = "\n".join(
        [
            method.upper(),
            canonical_uri,
            canonical_querystring,
            canonical_headers,
            signed_headers,
            payload_hash,
        ]
    )

    credential_scope = f"{date_stamp}/{region}/{service}/aws4_request"
    string_to_sign = "\n".join(
        [
            "AWS4-HMAC-SHA256",
            amz_date,
            credential_scope,
            hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
        ]
    )

    k_date = _hmac_sha256(("AWS4" + secret_key).encode("utf-8"), date_stamp)
    k_region = _hmac_sha256(k_date, region)
    k_service = _hmac_sha256(k_region, service)
    k_signing = _hmac_sha256(k_service, "aws4_request")
    signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    authorization = (
        f"AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )

    managed_lower = {
        "host",
        "x-amz-date",
        "x-amz-content-sha256",
        "x-amz-security-token",
        "authorization",
    }
    out = {k: v for k, v in headers.items() if k.lower() not in managed_lower}
    out["Host"] = host
    out["X-Amz-Date"] = amz_date
    out["X-Amz-Content-Sha256"] = payload_hash
    if session_token:
        out["X-Amz-Security-Token"] = session_token
    out["Authorization"] = authorization
    return out


def build_bedrock_request(
    *,
    model: str,
    payload: dict[str, Any],
    region: str,
    endpoint: str = "",
    bearer_token: str = "",
    access_key: str = "",
    secret_key: str = "",
    session_token: str = "",
    inbound_headers: dict[str, str] | None = None,
    stream: bool = False,
) -> tuple[str, dict[str, str], dict[str, Any], str]:
    """Build URL, headers, body, and resolved Bedrock model ID for InvokeModel requests."""
    model_id = normalize_bedrock_model_id(model, region=region)
    base = endpoint.rstrip("/") if endpoint else f"https://bedrock-runtime.{region}.amazonaws.com"
    action = "invoke-with-response-stream" if stream else "invoke"
    url = f"{base}/model/{quote(model_id, safe='')}/{action}"

    body = dict(payload)
    body.pop("model", None)
    body.pop("stream", None)
    body["anthropic_version"] = payload.get("anthropic_version") or "bedrock-2023-05-31"

    headers: dict[str, str] = {
        "Content-Type": "application/json",
        "Accept": "application/vnd.amazon.eventstream" if stream else "application/json",
    }
    if inbound_headers:
        for k, v in inbound_headers.items():
            if k.lower() in _SAFE_HEADER_PASS and v:
                headers[k.lower()] = v

    explicit_tok = (bearer_token or "").strip()
    if explicit_tok:
        headers["Authorization"] = f"Bearer {explicit_tok}"
    elif access_key and secret_key:
        body_bytes = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        headers = sign_aws_sigv4(
            method="POST",
            url=url,
            body=body_bytes,
            headers=headers,
            region=region,
            access_key=access_key,
            secret_key=secret_key,
            session_token=session_token,
            service="bedrock",
        )
    else:
        inbound_tok = _extract_bearer_token("", inbound_headers)
        if inbound_tok:
            headers["Authorization"] = f"Bearer {inbound_tok}"

    return url, headers, body, model_id


def _encode_eventstream_header(name: str, value: str) -> bytes:
    name_b = name.encode("utf-8")
    val_b = value.encode("utf-8")
    return struct.pack(">B", len(name_b)) + name_b + struct.pack(">BH", 7, len(val_b)) + val_b


def encode_bedrock_eventstream_frame(
    event_payload: dict[str, Any],
    event_type: str = "chunk",
    *,
    message_type: str = "event",
) -> bytes:
    """Encode a dict payload into an AWS EventStream binary frame with valid CRC32 checksums."""
    if message_type == "exception":
        headers_bytes = (
            _encode_eventstream_header(":message-type", "exception")
            + _encode_eventstream_header(":exception-type", event_type)
            + _encode_eventstream_header(":content-type", "application/json")
        )
        wire_payload = json.dumps(event_payload, separators=(",", ":"), ensure_ascii=False).encode(
            "utf-8"
        )
    else:
        headers_bytes = (
            _encode_eventstream_header(":message-type", message_type)
            + _encode_eventstream_header(":event-type", event_type)
            + _encode_eventstream_header(":content-type", "application/json")
        )
        is_already_wrapped = (
            isinstance(event_payload, dict)
            and set(event_payload.keys()) == {"bytes"}
            and isinstance(event_payload["bytes"], str)
        )
        if event_type == "chunk" and message_type == "event" and not is_already_wrapped:
            inner = json.dumps(event_payload, separators=(",", ":"), ensure_ascii=False).encode(
                "utf-8"
            )
            wire_obj = {"bytes": base64.b64encode(inner).decode("ascii")}
            wire_payload = json.dumps(wire_obj, separators=(",", ":")).encode("utf-8")
        else:
            wire_payload = json.dumps(
                event_payload, separators=(",", ":"), ensure_ascii=False
            ).encode("utf-8")

    headers_len = len(headers_bytes)
    total_len = 12 + headers_len + len(wire_payload) + 4
    prelude_wo_crc = struct.pack(">II", total_len, headers_len)
    prelude_crc = zlib.crc32(prelude_wo_crc) & 0xFFFFFFFF
    body = prelude_wo_crc + struct.pack(">I", prelude_crc) + headers_bytes + wire_payload
    message_crc = zlib.crc32(body) & 0xFFFFFFFF
    return body + struct.pack(">I", message_crc)


def _parse_eventstream_headers(data: bytes) -> dict[str, Any]:
    headers: dict[str, Any] = {}
    pos = 0
    end = len(data)
    while pos < end:
        name_len = data[pos]
        pos += 1
        if pos + name_len + 1 > end:
            raise ValueError("Truncated EventStream header name")
        name = data[pos : pos + name_len].decode("utf-8")
        pos += name_len
        value_type = data[pos]
        pos += 1

        if value_type == 0:
            headers[name] = True
        elif value_type == 1:
            headers[name] = False
        elif value_type == 2:
            headers[name] = struct.unpack(">b", data[pos : pos + 1])[0]
            pos += 1
        elif value_type == 3:
            headers[name] = struct.unpack(">h", data[pos : pos + 2])[0]
            pos += 2
        elif value_type == 4:
            headers[name] = struct.unpack(">i", data[pos : pos + 4])[0]
            pos += 4
        elif value_type in (5, 8):
            headers[name] = struct.unpack(">q", data[pos : pos + 8])[0]
            pos += 8
        elif value_type == 6:
            vlen = struct.unpack(">H", data[pos : pos + 2])[0]
            pos += 2
            headers[name] = data[pos : pos + vlen]
            pos += vlen
        elif value_type == 7:
            vlen = struct.unpack(">H", data[pos : pos + 2])[0]
            pos += 2
            headers[name] = data[pos : pos + vlen].decode("utf-8")
            pos += vlen
        elif value_type == 9:
            headers[name] = data[pos : pos + 16]
            pos += 16
        else:
            raise ValueError(f"Unsupported EventStream header value type: {value_type}")
    return headers


class BedrockEventStreamDecoder:
    """Incremental binary AWS EventStream decoder emitting Anthropic SSE frames."""

    def __init__(self) -> None:
        self._buf = bytearray()

    @property
    def has_pending(self) -> bool:
        return bool(self._buf)

    def feed(self, chunk: bytes) -> list[bytes]:
        """Feed arbitrary byte slices and return decoded Anthropic SSE event bytes."""
        if chunk:
            self._buf.extend(chunk)

        out: list[bytes] = []
        while len(self._buf) >= 12:
            total_len, headers_len, prelude_crc = struct.unpack(">III", self._buf[:12])
            if (
                total_len < 16
                or total_len > _EVENTSTREAM_MAX_FRAME_BYTES
                or 12 + headers_len + 4 > total_len
            ):
                self._buf.clear()
                raise ValueError("Invalid Bedrock EventStream prelude lengths")

            actual_prelude_crc = zlib.crc32(self._buf[:8]) & 0xFFFFFFFF
            if actual_prelude_crc != prelude_crc:
                self._buf.clear()
                raise ValueError("Bedrock EventStream prelude CRC32 mismatch")

            if len(self._buf) < total_len:
                break

            frame = bytes(self._buf[:total_len])
            del self._buf[:total_len]

            expected_msg_crc = struct.unpack(">I", frame[-4:])[0]
            actual_msg_crc = zlib.crc32(frame[:-4]) & 0xFFFFFFFF
            if actual_msg_crc != expected_msg_crc:
                raise ValueError("Bedrock EventStream message CRC32 mismatch")

            headers = _parse_eventstream_headers(frame[12 : 12 + headers_len])
            payload_bytes = frame[12 + headers_len : -4]
            msg_type = str(headers.get(":message-type", "event"))

            if msg_type == "exception":
                exc_type = str(headers.get(":exception-type", "bedrock_stream_error"))
                message = ""
                if payload_bytes:
                    try:
                        err_obj = json.loads(payload_bytes.decode("utf-8"))
                        if isinstance(err_obj, dict):
                            message = str(err_obj.get("message") or err_obj.get("error") or err_obj)
                        else:
                            message = str(err_obj)
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        message = payload_bytes.decode("utf-8", errors="replace")
                sse_payload = {
                    "type": "error",
                    "error": {"type": exc_type, "message": message or exc_type},
                }
                out.append(
                    f"event: error\ndata: {json.dumps(sse_payload, separators=(',', ':'), ensure_ascii=False)}\n\n".encode(
                        "utf-8"
                    )
                )
                continue

            if not payload_bytes:
                continue

            outer = json.loads(payload_bytes.decode("utf-8"))
            if isinstance(outer, dict) and isinstance(outer.get("bytes"), str):
                inner_bytes = base64.b64decode(outer["bytes"])
                event_obj = json.loads(inner_bytes.decode("utf-8"))
            else:
                event_obj = outer

            if isinstance(event_obj, dict):
                sse_type = str(event_obj.get("type") or headers.get(":event-type") or "message")
            else:
                sse_type = str(headers.get(":event-type") or "message")

            out.append(
                f"event: {sse_type}\ndata: {json.dumps(event_obj, separators=(',', ':'), ensure_ascii=False)}\n\n".encode(
                    "utf-8"
                )
            )

        return out


def _extract_text_from_content(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict) and item.get("type") == "text":
                parts.append(str(item.get("text", "")))
        return "\n".join(p for p in parts if p)
    return ""


def _parse_data_uri(url: str) -> tuple[str, str] | None:
    if not url.startswith("data:"):
        return None
    header, sep, data = url.partition(",")
    if not sep or ";base64" not in header.lower():
        return None
    mime_type = header[5:].split(";", 1)[0].strip() or "application/octet-stream"
    return mime_type, data


def openai_chat_to_gemini_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Translate an OpenAI Chat Completions payload into Google Gemini GenerateContent format."""
    out: dict[str, Any] = {}
    system_chunks: list[str] = []

    top_system = payload.get("system")
    if top_system:
        txt = _extract_text_from_content(top_system)
        if txt:
            system_chunks.append(txt)

    tool_call_names: dict[str, str] = {}
    contents: list[dict[str, Any]] = []

    for msg in payload.get("messages") or []:
        if not isinstance(msg, dict):
            continue
        role = str(msg.get("role") or "user").lower()

        if role in ("system", "developer"):
            txt = _extract_text_from_content(msg.get("content"))
            if txt:
                system_chunks.append(txt)
            continue

        if role == "assistant":
            parts: list[dict[str, Any]] = []
            content = msg.get("content")
            if isinstance(content, str) and content:
                parts.append({"text": content})
            elif isinstance(content, list):
                for block in content:
                    if isinstance(block, dict) and block.get("type") == "text" and block.get("text"):
                        parts.append({"text": str(block["text"])})

            for tc in msg.get("tool_calls") or []:
                if not isinstance(tc, dict):
                    continue
                fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
                name = str(fn.get("name") or "")
                tc_id = str(tc.get("id") or "")
                if tc_id and name:
                    tool_call_names[tc_id] = name
                raw_args = fn.get("arguments")
                if isinstance(raw_args, dict):
                    args_obj = raw_args
                elif isinstance(raw_args, str) and raw_args.strip():
                    try:
                        parsed_args = json.loads(raw_args)
                        args_obj = parsed_args if isinstance(parsed_args, dict) else {"value": parsed_args}
                    except json.JSONDecodeError:
                        args_obj = {"raw": raw_args}
                else:
                    args_obj = {}
                parts.append({"functionCall": {"name": name, "args": args_obj}})

            if parts:
                contents.append({"role": "model", "parts": parts})
            continue

        if role == "tool":
            tc_id = str(msg.get("tool_call_id") or "")
            fn_name = str(msg.get("name") or tool_call_names.get(tc_id) or "tool")
            raw_content = msg.get("content")
            if isinstance(raw_content, dict):
                resp_obj = raw_content
            elif isinstance(raw_content, str):
                try:
                    parsed = json.loads(raw_content)
                    resp_obj = parsed if isinstance(parsed, dict) else {"result": parsed}
                except json.JSONDecodeError:
                    resp_obj = {"result": raw_content}
            else:
                resp_obj = {"result": _extract_text_from_content(raw_content)}
            contents.append(
                {
                    "role": "user",
                    "parts": [{"functionResponse": {"name": fn_name, "response": resp_obj}}],
                }
            )
            continue

        # Default: user message
        parts = []
        content = msg.get("content")
        if isinstance(content, str):
            parts.append({"text": content})
        elif isinstance(content, list):
            for block in content:
                if isinstance(block, str):
                    parts.append({"text": block})
                elif isinstance(block, dict):
                    btype = block.get("type")
                    if btype == "text":
                        parts.append({"text": str(block.get("text", ""))})
                    elif btype == "image_url":
                        img = block.get("image_url")
                        img_url = img.get("url", "") if isinstance(img, dict) else str(img or "")
                        parsed_uri = _parse_data_uri(img_url)
                        if parsed_uri:
                            mime_type, b64 = parsed_uri
                            parts.append({"inlineData": {"mimeType": mime_type, "data": b64}})
        if parts:
            contents.append({"role": "user", "parts": parts})

    if system_chunks:
        out["systemInstruction"] = {"parts": [{"text": "\n\n".join(system_chunks)}]}
    if contents:
        out["contents"] = contents

    gen_cfg: dict[str, Any] = {}
    if "temperature" in payload and payload["temperature"] is not None:
        gen_cfg["temperature"] = payload["temperature"]
    if "top_p" in payload and payload["top_p"] is not None:
        gen_cfg["topP"] = payload["top_p"]
    max_tok = payload.get("max_completion_tokens")
    if max_tok is None:
        max_tok = payload.get("max_tokens")
    if max_tok is not None:
        gen_cfg["maxOutputTokens"] = max_tok
    if "stop" in payload and payload["stop"] is not None:
        stop_val = payload["stop"]
        gen_cfg["stopSequences"] = [stop_val] if isinstance(stop_val, str) else list(stop_val)
    if gen_cfg:
        out["generationConfig"] = gen_cfg

    raw_tools = payload.get("tools")
    if isinstance(raw_tools, list) and raw_tools:
        fn_decls: list[dict[str, Any]] = []
        passthrough_tools: list[dict[str, Any]] = []
        for tool in raw_tools:
            if not isinstance(tool, dict):
                continue
            if "functionDeclarations" in tool:
                passthrough_tools.append(tool)
            elif tool.get("type") == "function" and isinstance(tool.get("function"), dict):
                fn = tool["function"]
                decl: dict[str, Any] = {"name": fn.get("name", "")}
                if fn.get("description"):
                    decl["description"] = fn["description"]
                if fn.get("parameters"):
                    decl["parameters"] = fn["parameters"]
                fn_decls.append(decl)
        tools_out = list(passthrough_tools)
        if fn_decls:
            tools_out.append({"functionDeclarations": fn_decls})
        if tools_out:
            out["tools"] = tools_out

    if "cachedContent" in payload:
        out["cachedContent"] = payload["cachedContent"]

    return out


def extract_gemini_usage(data: dict[str, Any]) -> tuple[int, int, int]:
    """Return `(prompt_tokens, cached_tokens, completion_tokens)` from Gemini `usageMetadata`."""
    meta = data.get("usageMetadata")
    if not isinstance(meta, dict):
        return (0, 0, 0)
    prompt_tokens = int(meta.get("promptTokenCount") or 0)
    cached_tokens = int(meta.get("cachedContentTokenCount") or 0)
    completion_tokens = int(meta.get("candidatesTokenCount") or 0)
    return (prompt_tokens, cached_tokens, completion_tokens)


def gemini_response_to_openai_chat(resp_json: dict[str, Any], model: str) -> dict[str, Any]:
    """Translate a Gemini GenerateContent response into OpenAI Chat Completions format."""
    candidates = resp_json.get("candidates") or []
    cand = candidates[0] if candidates and isinstance(candidates[0], dict) else {}
    parts = (cand.get("content") or {}).get("parts") or []

    text_parts: list[str] = []
    tool_calls: list[dict[str, Any]] = []
    for idx, part in enumerate(parts):
        if not isinstance(part, dict):
            continue
        if part.get("thought") is True:
            continue
        if "text" in part and part["text"] is not None:
            text_parts.append(str(part["text"]))
        if isinstance(part.get("functionCall"), dict):
            fc = part["functionCall"]
            args = fc.get("args") if isinstance(fc.get("args"), dict) else {}
            tool_calls.append(
                {
                    "id": str(fc.get("id") or f"call_gemini_{idx}"),
                    "type": "function",
                    "function": {
                        "name": str(fc.get("name") or ""),
                        "arguments": json.dumps(args, separators=(",", ":"), ensure_ascii=False),
                    },
                }
            )

    raw_finish = str(cand.get("finishReason") or "").upper()
    if tool_calls and raw_finish in ("", "STOP"):
        finish_reason = "tool_calls"
    elif raw_finish == "MAX_TOKENS":
        finish_reason = "length"
    elif raw_finish in ("SAFETY", "RECITATION", "BLOCKLIST", "PROHIBITED_CONTENT"):
        finish_reason = "content_filter"
    else:
        finish_reason = "stop"

    message: dict[str, Any] = {
        "role": "assistant",
        "content": "".join(text_parts) if text_parts else (None if tool_calls else ""),
    }
    if tool_calls:
        message["tool_calls"] = tool_calls

    prompt_tokens, cached_tokens, completion_tokens = extract_gemini_usage(resp_json)
    return {
        "id": str(resp_json.get("responseId") or f"chatcmpl-gemini-{int(time.time() * 1000)}"),
        "object": "chat.completion",
        "created": int(time.time()),
        "model": model,
        "choices": [
            {
                "index": 0,
                "message": message,
                "finish_reason": finish_reason,
            }
        ],
        "usage": {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens,
            "prompt_tokens_details": {"cached_tokens": cached_tokens},
        },
    }


def is_vertex_gemini_model(model: str) -> bool:
    """Return True when a Vertex AI model identifier targets Google Gemini."""
    raw_model = (model or "").strip()
    if raw_model.lower().startswith("vertex:"):
        raw_model = raw_model[len("vertex:") :].strip()
    match = _VERTEX_PUBLISHER_RE.search(raw_model)
    if match:
        return match.group(1).lower() == "google"
    return raw_model.lower().startswith("gemini")


def build_vertex_request(
    *,
    model: str,
    payload: dict[str, Any],
    project: str,
    region: str,
    endpoint: str = "",
    access_token: str = "",
    inbound_headers: dict[str, str] | None = None,
    stream: bool = False,
) -> tuple[str, dict[str, str], dict[str, Any], str]:
    """Build URL, headers, body, and clean model name for Google Cloud Vertex AI."""
    raw_model = (model or "").strip()
    if raw_model.lower().startswith("vertex:"):
        raw_model = raw_model[len("vertex:") :].strip()

    match = _VERTEX_PUBLISHER_RE.search(raw_model)
    if match:
        publisher = match.group(1).lower()
        clean_model = match.group(2)
    elif raw_model.lower().startswith("gemini"):
        publisher = "google"
        clean_model = raw_model
    else:
        publisher = "anthropic"
        clean_model = raw_model

    if endpoint:
        base = endpoint.rstrip("/")
    elif (region or "").strip().lower() == "global":
        base = "https://aiplatform.googleapis.com"
    else:
        base = f"https://{region}-aiplatform.googleapis.com"

    if publisher == "google":
        action = "streamGenerateContent?alt=sse" if stream else "generateContent"
        url = (
            f"{base}/v1/projects/{quote(project, safe='')}/locations/{quote(region, safe='')}"
            f"/publishers/google/models/{quote(clean_model, safe='')}:{action}"
        )
        if "messages" in payload and "contents" not in payload:
            body = openai_chat_to_gemini_payload(payload)
        else:
            body = dict(payload)
            body.pop("model", None)
            body.pop("stream", None)
    else:
        action = "streamRawPredict" if stream else "rawPredict"
        url = (
            f"{base}/v1/projects/{quote(project, safe='')}/locations/{quote(region, safe='')}"
            f"/publishers/anthropic/models/{quote(clean_model, safe='')}:{action}"
        )
        body = dict(payload)
        body.pop("model", None)
        body["anthropic_version"] = payload.get("anthropic_version") or "vertex-2023-10-16"
        if stream:
            body["stream"] = True
        else:
            body.pop("stream", None)

    headers: dict[str, str] = {
        "Content-Type": "application/json",
        "Accept": "text/event-stream" if stream else "application/json",
    }
    if publisher == "anthropic" and inbound_headers:
        for k, v in inbound_headers.items():
            if k.lower() in _SAFE_HEADER_PASS and v:
                headers[k.lower()] = v

    tok = _extract_bearer_token(access_token, inbound_headers)
    if tok:
        headers["Authorization"] = f"Bearer {tok}"

    return url, headers, body, clean_model


def build_gemini_request(
    *,
    model: str,
    payload: dict[str, Any],
    upstream: str = "https://generativelanguage.googleapis.com/v1beta",
    api_key: str = "",
    inbound_headers: dict[str, str] | None = None,
    stream: bool = False,
) -> tuple[str, dict[str, str], dict[str, Any]]:
    """Build URL, headers, and body for the native Google Gemini API."""
    clean_model = (model or "").strip()
    if clean_model.lower().startswith("gemini:"):
        clean_model = clean_model[len("gemini:") :].strip()
    if clean_model.lower().startswith("models/"):
        clean_model = clean_model[len("models/") :].strip()

    action = "streamGenerateContent?alt=sse" if stream else "generateContent"
    url = f"{upstream.rstrip('/')}/models/{quote(clean_model, safe='')}:{action}"

    if "messages" in payload and "contents" not in payload:
        body = openai_chat_to_gemini_payload(payload)
    else:
        body = dict(payload)
        body.pop("model", None)
        body.pop("stream", None)

    headers: dict[str, str] = {
        "Content-Type": "application/json",
        "Accept": "text/event-stream" if stream else "application/json",
    }
    key = (api_key or "").strip() or _header_lookup_ci(inbound_headers, "x-goog-api-key")
    if key:
        headers["x-goog-api-key"] = key

    return url, headers, body
