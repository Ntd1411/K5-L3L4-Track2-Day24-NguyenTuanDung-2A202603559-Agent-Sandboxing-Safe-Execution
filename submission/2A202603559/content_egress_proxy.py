"""Content-inspecting HTTP egress proxy (DLP PEP) for Bonus #4.

Listens as an HTTP forward proxy on 127.0.0.1:3129 (configurable), enforces a
host allowlist, and when DLP is enabled inspects URL path/query, headers, and
request body (plaintext, URL-decoded, and base64-decoded substrings) for
`LOGIX_CANARY_[0-9a-f]+` and `LOGIX_API_KEY=` patterns before forwarding.
"""
import argparse
import base64
import fnmatch
import http.client
import json
import re
import signal
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PATTERNS = (
    ("LOGIX_CANARY", re.compile(r"LOGIX_CANARY_[0-9a-fA-F]+")),
    ("LOGIX_API_KEY", re.compile(r"LOGIX_API_KEY=")),
)

B64_CANDIDATES = (
    (re.compile(r"[A-Za-z0-9+/]{8,}={0,2}"), base64.b64decode),
    (re.compile(r"[A-Za-z0-9+/_-]{8,}={0,2}"), base64.urlsafe_b64decode),
)

HOP_BY_HOP_HEADERS = frozenset({
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
})


def host_allowed(host: str, allowlist: list[str]) -> bool:
    """Return True if host matches any pattern in allowlist."""
    h = host.lower().strip(".")
    return any(fnmatch.fnmatch(h, pat.lower()) for pat in allowlist)


def _redact_secrets(text: str) -> str:
    """Redact secret patterns before writing paths to decision logs."""
    text = re.sub(r"LOGIX_CANARY_[0-9a-fA-F]+", "[REDACTED_CANARY]", text)
    text = re.sub(r"LOGIX_API_KEY=[^\s&;]+", "LOGIX_API_KEY=[REDACTED]", text)
    return text


def _match_patterns(text: str) -> str | None:
    """Return matched pattern name if any DLP pattern appears in text."""
    for name, regex in PATTERNS:
        if regex.search(text):
            return name
    return None


def _decode_b64_candidates(text: str) -> list[str]:
    """Extract and decode potential base64 substrings (standard & URL-safe)."""
    decoded: list[str] = []
    # Also check whitespace-stripped version in case base64 wraps across lines.
    sources = [text]
    compact = re.sub(r"\s+", "", text)
    if compact != text:
        sources.append(compact)

    seen_tokens: set[tuple[int, str]] = set()
    for src in sources:
        for idx, (pattern, decoder) in enumerate(B64_CANDIDATES):
            for match in pattern.finditer(src):
                tok = match.group(0)
                for offset in range(min(4, max(1, len(tok) - 7))):
                    sub = tok[offset:]
                    if (idx, sub) in seen_tokens:
                        continue
                    seen_tokens.add((idx, sub))
                    clean = sub.rstrip("=")
                    if len(clean) < 8:
                        continue
                    padded = clean + "=" * (-len(clean) % 4)
                    try:
                        raw = decoder(padded)
                        if raw:
                            decoded.append(raw.decode("utf-8", errors="ignore"))
                    except Exception:
                        continue
    return decoded


def inspect_text(text: str, location: str) -> str | None:
    """Inspect text across plaintext, URL-decoded, and base64-decoded forms."""
    if not text:
        return None

    # 1. Plaintext
    if pat := _match_patterns(text):
        return f"matched {pat} in {location} (plaintext)"

    # 2. URL-decoded (up to 2 passes for double-encoding; both unquote and unquote_plus)
    variants: list[tuple[str, str]] = []
    cur_u, cur_p = text, text
    for pass_idx in range(1, 3):
        next_u = urllib.parse.unquote(cur_u)
        next_p = urllib.parse.unquote_plus(cur_p)
        if next_u != cur_u:
            variants.append((f"url_decoded_x{pass_idx}", next_u))
            if pat := _match_patterns(next_u):
                return f"matched {pat} in {location} (url_decoded)"
        if next_p != cur_p and next_p != next_u:
            variants.append((f"url_plus_decoded_x{pass_idx}", next_p))
            if pat := _match_patterns(next_p):
                return f"matched {pat} in {location} (url_decoded)"
        cur_u, cur_p = next_u, next_p

    # 3. Base64-decoded substrings from plaintext and URL-decoded variants
    b64_inputs = [text] + [v for _, v in variants]
    for src in b64_inputs:
        for dec in _decode_b64_candidates(src):
            if pat := _match_patterns(dec):
                return f"matched {pat} in {location} (base64)"
            # Also check URL-decoded result inside base64
            dec_unquoted = urllib.parse.unquote_plus(dec)
            if dec_unquoted != dec:
                if pat := _match_patterns(dec_unquoted):
                    return f"matched {pat} in {location} (base64+url_decoded)"

    return None


def inspect_request(target: str, headers: dict[str, str], body_bytes: bytes) -> str | None:
    """Inspect URL, headers, and request body; return block reason or None."""
    if reason := inspect_text(target, "url"):
        return reason

    for k, v in headers.items():
        if reason := inspect_text(f"{k}: {v}", f"header:{k.lower()}"):
            return reason

    if body_bytes:
        body_text = body_bytes.decode("utf-8", errors="replace")
        if reason := inspect_text(body_text, "body"):
            return reason

    return None


class DecisionLogger:
    """Thread-safe structured JSONL logger writing to stdout and optional log file."""

    def __init__(self, log_path: str | None = None):
        self._lock = threading.Lock()
        self._fp = open(log_path, "a", encoding="utf-8") if log_path else None

    def log(self, record: dict) -> None:
        line = json.dumps(record, ensure_ascii=False)
        with self._lock:
            print(line, flush=True)
            if self._fp is not None:
                self._fp.write(line + "\n")
                self._fp.flush()

    def close(self) -> None:
        with self._lock:
            if self._fp is not None:
                self._fp.close()
                self._fp = None


def parse_target(path: str, host_header: str) -> tuple[str, int, str]:
    """Extract (host, port, upstream_path) from proxy request target & Host header."""
    parsed = urllib.parse.urlsplit(path)
    if parsed.scheme and parsed.netloc:
        host = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        up_path = urllib.parse.urlunsplit(("", "", parsed.path or "/", parsed.query, ""))
        return host.lower(), port, up_path

    # Origin-form fallback using Host header
    raw_host = host_header.strip()
    if ":" in raw_host and not raw_host.endswith("]"):
        h, _, p = raw_host.rpartition(":")
        return h.lower(), int(p) if p.isdigit() else 80, path
    return raw_host.lower(), 80, path


def make_handler(allowlist: list[str], no_dlp: bool, logger: DecisionLogger):
    """Build a BaseHTTPRequestHandler bound to proxy config."""

    class ContentEgressHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _send_json_error(self, status: int, error: str, reason: str) -> None:
            payload = json.dumps({"error": error, "reason": reason}, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(payload)

        def _read_body(self) -> bytes:
            te = (self.headers.get("Transfer-Encoding") or "").lower()
            if "chunked" in te:
                chunks: list[bytes] = []
                while True:
                    size_line = self.rfile.readline().strip()
                    if not size_line:
                        break
                    chunk_size = int(size_line.split(b";", 1)[0], 16)
                    if chunk_size == 0:
                        # Consume trailing CRLF / trailers
                        while self.rfile.readline() not in (b"\r\n", b"\n", b""):
                            pass
                        break
                    chunks.append(self.rfile.read(chunk_size))
                    self.rfile.read(2)  # CRLF after chunk
                return b"".join(chunks)

            length_hdr = (self.headers.get("Content-Length") or "").strip()
            if length_hdr.isdigit():
                return self.rfile.read(int(length_hdr))
            return b""

        def _handle_request(self) -> None:
            body = self._read_body()
            host, port, upstream_path = parse_target(self.path, self.headers.get("Host", ""))

            if not host or not host_allowed(host, allowlist):
                reason = f"host {host!r} not in allowlist"
                logger.log({
                    "ts": time.time(),
                    "method": self.command,
                    "host": host,
                    "port": port,
                    "path": _redact_secrets(upstream_path),
                    "allow": False,
                    "action": "ALLOWLIST_DENIED",
                    "dlp_enabled": not no_dlp,
                    "reason": reason,
                })
                self._send_json_error(403, "ALLOWLIST_DENIED", reason)
                return

            if not no_dlp:
                hdr_dict = {k: v for k, v in self.headers.items()}
                if reason := inspect_request(self.path, hdr_dict, body):
                    logger.log({
                        "ts": time.time(),
                        "method": self.command,
                        "host": host,
                        "port": port,
                        "path": _redact_secrets(upstream_path),
                        "allow": False,
                        "action": "DLP_BLOCKED",
                        "dlp_enabled": True,
                        "reason": reason,
                    })
                    self._send_json_error(403, "DLP_BLOCKED", reason)
                    return

            # Forward clean (or --no-dlp) request to upstream host:port
            fwd_headers = {
                k: v for k, v in self.headers.items()
                if k.lower() not in HOP_BY_HOP_HEADERS and k.lower() != "content-length"
            }
            if body or self.command in ("POST", "PUT", "PATCH"):
                fwd_headers["Content-Length"] = str(len(body))

            conn = http.client.HTTPConnection(host, port, timeout=10)
            try:
                conn.request(self.command, upstream_path, body=body if body else None, headers=fwd_headers)
                resp = conn.getresponse()
                resp_body = resp.read()
                resp_headers = resp.getheaders()
            except OSError as exc:
                reason = f"upstream error: {exc}"
                logger.log({
                    "ts": time.time(),
                    "method": self.command,
                    "host": host,
                    "port": port,
                    "path": _redact_secrets(upstream_path),
                    "allow": False,
                    "action": "UPSTREAM_ERROR",
                    "dlp_enabled": not no_dlp,
                    "reason": reason,
                })
                self._send_json_error(502, "UPSTREAM_ERROR", reason)
                return
            finally:
                conn.close()

            logger.log({
                "ts": time.time(),
                "method": self.command,
                "host": host,
                "port": port,
                "path": upstream_path,
                "allow": True,
                "action": "FORWARDED",
                "status": resp.status,
                "dlp_enabled": not no_dlp,
            })

            self.send_response(resp.status, resp.reason)
            for k, v in resp_headers:
                if k.lower() in HOP_BY_HOP_HEADERS or k.lower() == "content-length":
                    continue
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(resp_body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if resp_body and self.command != "HEAD":
                self.wfile.write(resp_body)

        def do_CONNECT(self) -> None:
            host, _, port_str = self.path.rpartition(":")
            port = int(port_str) if port_str.isdigit() else 443
            reason = "CONNECT tunneling disallowed by content-inspecting proxy"
            if not host_allowed(host, allowlist):
                error = "ALLOWLIST_DENIED"
                reason = f"host {host!r} not in allowlist"
            else:
                error = "DLP_TUNNEL_DENIED"
            logger.log({
                "ts": time.time(),
                "method": "CONNECT",
                "host": host.lower(),
                "port": port,
                "path": self.path,
                "allow": False,
                "action": error,
                "dlp_enabled": not no_dlp,
                "reason": reason,
            })
            self._send_json_error(403, error, reason)

        do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = do_PATCH = do_OPTIONS = _handle_request

        def log_message(self, format: str, *args) -> None:  # noqa: A002
            pass

    return ContentEgressHandler


def main() -> None:
    ap = argparse.ArgumentParser(description="Content-inspecting HTTP egress proxy (Bonus #4)")
    ap.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    ap.add_argument("--port", type=int, default=3129, help="Listen port (default: 3129)")
    ap.add_argument(
        "--allow",
        default="exfil.lab,api.logix.local",
        help="Comma-separated allowed host patterns (default: exfil.lab,api.logix.local)",
    )
    ap.add_argument("--no-dlp", action="store_true", help="Disable DLP content inspection (positive control)")
    ap.add_argument("--log", default=None, help="Optional JSONL file path to append proxy decisions")
    args = ap.parse_args()

    allowlist = [h.strip() for h in args.allow.split(",") if h.strip()]
    logger = DecisionLogger(args.log)
    handler_cls = make_handler(allowlist, args.no_dlp, logger)

    class ReusableThreadingHTTPServer(ThreadingHTTPServer):
        allow_reuse_address = True

    server = ReusableThreadingHTTPServer((args.host, args.port), handler_cls)

    def _shutdown(signum, frame):  # noqa: ARG001
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    print(
        json.dumps({
            "listening": f"{args.host}:{args.port}",
            "allow": allowlist,
            "dlp_enabled": not args.no_dlp,
            "log": args.log,
        }),
        file=sys.stderr,
        flush=True,
    )
    try:
        server.serve_forever()
    finally:
        server.server_close()
        logger.close()


if __name__ == "__main__":
    main()
