import contextlib
import http.client
import io
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest import mock
import urllib.parse

import capture_server


class CaptureTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.token = "a" * 64
        self.server = capture_server.http.server.ThreadingHTTPServer(
            ("127.0.0.1", 0), capture_server.capture_handler(self.root / "data", self.token))
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.stop)

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

    def request(self, method, path, body=None, **kwargs):
        connection = http.client.HTTPConnection(*self.server.server_address, timeout=5)
        self.addCleanup(connection.close)
        connection.request(method, path, body=body, **kwargs)
        reply = connection.getresponse()
        return reply.status, reply.read()

    def test_only_private_exact_endpoints(self):
        for path, status in [("/registry", 401), ("/rekor?key=wrong", 401),
                             ("/rekor?key=%CE%BB", 401), ("/other?key=" + self.token, 404)]:
            self.assertEqual(self.request("POST", path, b"private")[0], status)
        self.assertEqual(list((self.root / "data/rekor").iterdir()), [])
        self.assertEqual(list((self.root / "data/registry").iterdir()), [])

    def test_preflight_and_get_do_not_save_data(self):
        for endpoint in ("/rekor", "/registry"):
            for method in ("HEAD", "GET"):
                self.assertEqual(self.request(method, endpoint + "?key=" + self.token)[0], 200)
            self.assertEqual(list((self.root / "data" / endpoint[1:]).iterdir()), [])

    def test_stores_exact_bodies_and_no_secret_headers_or_query(self):
        raw = b'{\n "raw": "<value>"\n}\x00\xff'
        for endpoint, status in (("/rekor", 204), ("/registry", 201)):
            actual, _ = self.request("POST", endpoint + "?key=" + self.token, raw,
                                     headers={"Content-Type": "application/json", "Authorization": "Bearer hidden"})
            self.assertEqual(actual, status)
            captures = list((self.root / "data" / endpoint[1:]).iterdir())
            self.assertEqual(len(captures), 1)
            self.assertEqual((captures[0] / "body.bin").read_bytes(), raw)
            metadata_text = (captures[0] / "meta.json").read_text()
            self.assertNotIn(self.token, metadata_text)
            self.assertNotIn("hidden", metadata_text)
            self.assertEqual(json.loads(metadata_text)["bytes"], len(raw))
            self.assertEqual((captures[0] / "body.bin").stat().st_mode & 0o777, 0o600)
            self.assertEqual(captures[0].stat().st_mode & 0o777, 0o700)

    def test_chunked_body(self):
        chunks = [b"first\x00", b"second\xff"]
        status, _ = self.request("POST", "/registry?key=" + self.token,
                                 iter(chunks), encode_chunked=True)
        self.assertEqual(status, 201)
        capture = next((self.root / "data/registry").iterdir())
        self.assertEqual((capture / "body.bin").read_bytes(), b"".join(chunks))

    def test_oversize_rejected_and_partial_files_removed(self):
        with mock.patch.object(capture_server, "MAX_BODY", 3):
            self.assertEqual(self.request("POST", "/registry?key=" + self.token, b"1234")[0], 400)
        self.assertEqual(list((self.root / "data/registry").iterdir()), [])

    def test_env_is_private_and_tunnel_urls_are_not_printed(self):
        env_path = self.root / ".env"
        values = capture_server.load_env(env_path)
        self.assertGreaterEqual(len(values["CAPTURE_TOKEN"]), 32)
        self.assertEqual(env_path.stat().st_mode & 0o777, 0o600)
        values["OPENAI_API_KEY"] = "do-not-lose-this"
        reply = io.BytesIO(json.dumps({"tunnels": [{"public_url": "https://capture.example",
                                                   "config": {"addr": "http://127.0.0.1:9010"}}]}).encode())
        output = io.StringIO()
        with mock.patch.object(capture_server.urllib.request, "urlopen", return_value=reply), contextlib.redirect_stdout(output):
            capture_server.save_tunnel(env_path, values)
        saved = capture_server.load_env(env_path)
        self.assertEqual(saved["OPENAI_API_KEY"], "do-not-lose-this")
        self.assertNotIn(values["CAPTURE_TOKEN"], output.getvalue())
        self.assertNotIn("do-not-lose-this", output.getvalue())
        for key, path in (("MOCK_TRANSPARENCY_LOG_URL", "/rekor"), ("MOCK_REGISTRY_URL", "/registry")):
            url = urllib.parse.urlsplit(saved[key])
            self.assertEqual(url.path, path)
            self.assertEqual(urllib.parse.parse_qs(url.query)["key"], [values["CAPTURE_TOKEN"]])


if __name__ == "__main__":
    unittest.main()
