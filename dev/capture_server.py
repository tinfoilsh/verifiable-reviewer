#!/usr/bin/env python3
"""Local raw-body capture for /rekor and /registry. No real log proof is made."""

import argparse
import datetime
import http.server
import json
import os
from pathlib import Path
import secrets
import shutil
import tempfile
import urllib.parse
import urllib.request

MAX_BODY = 192 << 20
ENDPOINTS = {"/rekor", "/registry"}


def load_env(path):
    path = Path(path)
    if not path.exists():
        defaults = {
            "CAPTURE_HOST": "127.0.0.1", "CAPTURE_PORT": "9010",
            "CAPTURE_DATA_DIR": "data", "CAPTURE_TOKEN": secrets.token_hex(32),
        }
        save_env(path, defaults)
    values = {}
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        if not sep or not key.strip().replace("_", "").isalnum():
            raise ValueError("expected KEY=value in capture env file")
        values[key.strip()] = value.strip().strip("\"'")
    if len(values.get("CAPTURE_TOKEN", "")) < 32 or not values["CAPTURE_TOKEN"].isascii():
        raise ValueError("CAPTURE_TOKEN must contain at least 32 characters")
    os.chmod(path, 0o600)
    return values


def save_env(path, values):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".env.", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as output:
            for key, value in values.items():
                if "\n" in value or "\r" in value:
                    raise ValueError("env values must use one line")
                output.write(f"{key}={value}\n")
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def save_tunnel(path, values):
    with urllib.request.urlopen("http://127.0.0.1:4040/api/tunnels", timeout=5) as reply:
        tunnels = json.load(reply)["tunnels"]
    port = str(int(values.get("CAPTURE_PORT", "9010")))
    matches = [t["public_url"] for t in tunnels
               if t["public_url"].startswith("https://")
               and urllib.parse.urlsplit(t["config"]["addr"] if "://" in t["config"]["addr"]
                                         else "http://" + t["config"]["addr"]).port == int(port)]
    if len(matches) != 1:
        raise ValueError("expected one HTTPS ngrok tunnel to the capture port")
    base = matches[0].rstrip("/")
    query = urllib.parse.urlencode({"key": values["CAPTURE_TOKEN"]})
    values.update({"NGROK_PUBLIC_URL": base,
                   "MOCK_TRANSPARENCY_LOG_URL": f"{base}/rekor?{query}",
                   "MOCK_REGISTRY_URL": f"{base}/registry?{query}"})
    save_env(path, values)
    print(f"Saved both private endpoint URLs in {path}; values not printed.")


def capture_handler(data_dir, token):
    data_dir = Path(data_dir)
    data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    data_dir.chmod(0o700)
    for endpoint in ENDPOINTS:
        directory = data_dir / endpoint[1:]
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        directory.chmod(0o700)

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, _format, *_args):
            pass  # The default logger would expose the private query string.

        def send(self, status, value=None):
            body = b"" if value is None else json.dumps(value).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def allowed_path(self):
            parsed = urllib.parse.urlsplit(self.path)
            if parsed.path not in ENDPOINTS:
                self.close_connection = True
                self.send(404)
                return None
            keys = urllib.parse.parse_qs(parsed.query).get("key", [])
            if len(keys) != 1 or not keys[0].isascii() or not secrets.compare_digest(keys[0], token):
                self.close_connection = True
                self.send(401)
                return None
            return parsed.path

        def do_HEAD(self):
            if self.allowed_path():
                self.send(200)

        def do_GET(self):
            if self.allowed_path():
                self.send(200, {"ready": True})

        def chunks(self):
            self.connection.settimeout(30)
            transfer = self.headers.get("Transfer-Encoding", "").lower()
            length = self.headers.get("Content-Length")
            if transfer:
                if transfer != "chunked" or length is not None:
                    raise ValueError("unsupported body framing")
                total = 0
                while True:
                    line = self.rfile.readline(129)
                    if len(line) > 128 or not line.endswith(b"\r\n"):
                        raise ValueError("invalid chunk header")
                    size = int(line.split(b";", 1)[0].strip(), 16)
                    if size < 0 or total + size > MAX_BODY:
                        raise ValueError("body too large")
                    if size == 0:
                        # No trailers are used by the reviewer. Reject rather than
                        # reading an unbounded trailer list from a public tunnel.
                        if self.rfile.readline(3) != b"\r\n":
                            raise ValueError("trailers are unsupported")
                        return
                    total += size
                    yield from self.read_bytes(size)
                    if self.rfile.read(2) != b"\r\n":
                        raise ValueError("invalid chunk ending")
            else:
                if length is None:
                    raise ValueError("Content-Length is required")
                count = int(length)
                if count < 0 or count > MAX_BODY:
                    raise ValueError("body too large")
                yield from self.read_bytes(count)

        def read_bytes(self, count):
            while count:
                chunk = self.rfile.read(min(count, 64 << 10))
                if not chunk:
                    raise ValueError("incomplete body")
                count -= len(chunk)
                yield chunk

        def do_POST(self):
            endpoint = self.allowed_path()
            if endpoint is None:
                return
            parent = data_dir / endpoint[1:]
            temporary = Path(tempfile.mkdtemp(prefix=".incoming-", dir=parent))
            now = datetime.datetime.now(datetime.timezone.utc)
            capture_id = now.strftime("%Y%m%dT%H%M%S") + "-" + secrets.token_hex(8)
            try:
                size = 0
                body_path = temporary / "body.bin"
                with body_path.open("xb") as output:
                    os.chmod(body_path, 0o600)
                    for chunk in self.chunks():
                        output.write(chunk)
                        size += len(chunk)
                    output.flush()
                    os.fsync(output.fileno())
                metadata = {"received_at": now.isoformat(), "path": endpoint,
                            "bytes": size, "content_type": self.headers.get("Content-Type", "")}
                metadata_path = temporary / "meta.json"
                with metadata_path.open("x") as output:
                    os.chmod(metadata_path, 0o600)
                    json.dump(metadata, output, indent=2)
                temporary.rename(parent / capture_id)
                print(f"Saved {endpoint}: {size} bytes as {capture_id}", flush=True)
                self.send(204 if endpoint == "/rekor" else 201)
            except (ValueError, OSError, TimeoutError):
                shutil.rmtree(temporary, ignore_errors=True)
                self.close_connection = True
                self.send(400, {"error": "body not saved"})

    return Handler


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env-file", type=Path, default=Path(__file__).with_name(".env"))
    parser.add_argument("--save-tunnel", action="store_true", help="save ngrok URLs in the ignored env file")
    args = parser.parse_args()
    values = load_env(args.env_file)
    if args.save_tunnel:
        save_tunnel(args.env_file, values)
        return
    host, port = values.get("CAPTURE_HOST", "127.0.0.1"), int(values.get("CAPTURE_PORT", "9010"))
    directory = Path(values.get("CAPTURE_DATA_DIR", "data"))
    if not directory.is_absolute():
        directory = args.env_file.resolve().parent / directory
    handler = capture_handler(directory, values["CAPTURE_TOKEN"])
    server = http.server.ThreadingHTTPServer((host, port), handler)
    server.daemon_threads = True
    print(f"Capture server on {host}:{port}; raw bodies in {directory}", flush=True)
    print("Private access key is in the ignored env file, not in these logs.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
