import json
import os
import re
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest

from cachesurgeon.bench import BenchError, _origin, _sample


def events(model, text, read=0, write=5000):
    return [
        {"type": "message_start", "message": {"model": model, "usage": {
            "input_tokens": 20, "cache_read_input_tokens": read, "cache_creation_input_tokens": write, "output_tokens": 1}}},
        {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": text}},
        {"type": "content_block_stop", "index": 0},
        {"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 4}},
        {"type": "message_stop"},
    ]


def frames(items):
    return "".join(f"event: {item['type']}\ndata: {json.dumps(item)}\n\n" for item in items).encode()


@pytest.mark.parametrize(("workload", "direct", "status"), [("timestamp", 0, 0), ("stable", 5000, 2)])
def test_bench_cli_paired_streams(tmp_path, workload, direct, status):
    seen = set()
    order = []

    class Provider(BaseHTTPRequestHandler):
        def do_POST(self):
            assert self.path == "/v1/messages"
            assert self.headers["x-api-key"] == "dummy-loopback"
            assert "x-cachesurgeon-key" not in self.headers
            payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            block, = payload["system"]
            assert block["cache_control"] == {"type": "ephemeral"}
            prefix = block["text"]
            west = " West" in prefix.splitlines()[0]
            order.append(west)
            index = re.search(r"record (\d{4})\?", str(payload["messages"])).group(1)
            answer = re.search(rf"record {index} \| assigned shelf (B\d+)\.", prefix).group(1)
            hit = prefix in seen
            seen.add(prefix)
            items = events(payload["model"], answer, 5000 if hit else 0, 0 if hit else 5000)
            # Model a measurable gateway penalty on the stable control to exercise the CI gate.
            if west and workload == "stable":
                items[0]["message"]["usage"]["input_tokens"] += 100
            body = frames(items)
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Provider) as provider:
        thread = threading.Thread(target=provider.serve_forever)
        thread.start()
        try:
            result = subprocess.run(
                [sys.executable, "-m", "cachesurgeon.cli", "bench", "--pairs", "2", "--workload", workload,
                 "--max-cost-increase-pct", "0", "--json"],
                env={**os.environ, "ANTHROPIC_API_KEY": "dummy-bench", "HOME": str(tmp_path),
                     "USERPROFILE": str(tmp_path), "TMPDIR": str(tmp_path),
                     "TEMP": str(tmp_path), "TMP": str(tmp_path),
                     "CACHESURGEON_DATA_DIR": str(tmp_path / "durable"),
                     "CACHESURGEON_ANTHROPIC_UPSTREAM": f"http://127.0.0.1:{provider.server_port}"},
                capture_output=True, text=True, timeout=30,
            )
        finally:
            provider.shutdown()
            thread.join()
    assert result.returncode == status, result.stderr
    assert "dummy-bench" not in result.stdout + result.stderr
    assert not (tmp_path / "durable").exists()
    assert not list(tmp_path.glob("cachesurgeon-bench-*"))
    report = json.loads(result.stdout)
    assert order == [False, True, True, False]
    assert report["source"] == "loopback fixture"
    for arm, reads in [("direct", direct), ("gateway", 5000)]:
        assert report["routes"][arm]["read_tokens"] == reads
        assert report["samples"][arm][0]["write_tokens"] == 5000
        assert report["routes"][arm]["completed"] == 2
        assert report["routes"][arm]["median_first_text_ms"] > 0


@pytest.mark.parametrize("fault", ["wrong", "refusal", "truncated", "usage", "model", "error", "http"])
def test_incomplete_stream_has_no_benchmark_score(fault):
    model = "claude-sonnet-4-6"
    items = events(model, "wrong" if fault == "wrong" else "B041")
    if fault == "refusal":
        items[-2]["delta"]["stop_reason"] = "refusal"
    if fault == "truncated":
        items.pop()
    if fault == "usage":
        del items[0]["message"]["usage"]["cache_read_input_tokens"]
    if fault == "model":
        items[0]["message"]["model"] = "unpriced"
    if fault == "error":
        items.append({"type": "error"})
        items.pop(-2)
    with httpx.Client(transport=httpx.MockTransport(
        lambda req: httpx.Response(429 if fault == "http" else 200, content=frames(items))
    )) as client, pytest.raises(BenchError):
        _sample(client, "http://127.0.0.1", {}, {"model": model}, "B041")


@pytest.mark.parametrize("url", ["http://api.anthropic.com", "https://other.example",
                                 "https://api.anthropic.com@other.example", "http://127.0.0.1/path"])
def test_unexpected_credential_destination_rejected(url):
    with pytest.raises(BenchError):
        _origin(url)


def test_latency_starts_at_request_and_stops_at_first_visible_text(monkeypatch):
    from cachesurgeon import bench

    clock = [0.0]
    model = "claude-sonnet-4-6"
    items = events(model, "B041")

    class TimedStream(httpx.SyncByteStream):
        def __iter__(self):
            for moment, event in zip([0.1, 0.2, 0.5, 1.0, 1.1, 2.0], items, strict=True):
                clock[0] = moment
                yield frames([event])

    monkeypatch.setattr(bench.time, "perf_counter", lambda: clock[0])
    with httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(200, stream=TimedStream()))) as client:
        sample = _sample(client, "http://127.0.0.1", {}, {"model": model}, "B041")
    assert sample["first_text_ms"] == 500
    assert sample["estimated_usd"] == pytest.approx((20 * 3 + 5000 * 3.75 + 4 * 15) / 1_000_000)
