import json
import sys
import unittest
from pathlib import Path

from mitmproxy import http

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from provider_adapter import LocalChatAdapter


class LocalChatAdapterTests(unittest.TestCase):
    def setUp(self) -> None:
        self.adapter = LocalChatAdapter()

    def test_matches_only_local_post_chat(self) -> None:
        request = http.Request.make("POST", self.adapter.destination + "?source=demo")
        self.assertTrue(self.adapter.matches(request))
        for method, url in (
            ("GET", self.adapter.destination),
            ("POST", "https://127.0.0.1:18000/chat"),
            ("POST", "http://localhost:18000/chat"),
            ("POST", "http://127.0.0.1:18001/chat"),
            ("POST", "http://127.0.0.1:18000/other"),
        ):
            with self.subTest(method=method, url=url):
                self.assertFalse(self.adapter.matches(http.Request.make(method, url)))

    def test_replaces_only_the_top_level_prompt(self) -> None:
        original = {
            "prompt": "demo-mask",
            "conversation_id": "demo-1",
            "context": {"prompt": "demo-mask", "tags": ["예시", None, False, 7]},
            "items": [{"prompt": "demo-mask"}],
        }
        url = self.adapter.destination + "?source=demo"
        request = http.Request.make(
            "POST", url, json.dumps(original),
            {"Content-Type": "application/json", "X-Demo-Tag": "keep"},
        )
        chat, payload = self.adapter.extract(request)
        self.assertEqual(chat.prompt, "demo-mask")
        self.assertEqual(chat.conversation_id, "demo-1")

        self.adapter.replace_prompt(request, payload, "[마스킹됨]")

        self.assertEqual(request.json(), {**original, "prompt": "[마스킹됨]"})
        self.assertEqual(payload, original)
        self.assertEqual((request.method, request.url), ("POST", url))
        self.assertEqual(request.headers["X-Demo-Tag"], "keep")
        self.assertEqual(request.headers["Content-Length"], str(len(request.raw_content)))

    def test_rejects_invalid_chat_bodies(self) -> None:
        for body in (b"{", b"[]", b"{}", b'{"prompt": ""}', b'{"prompt": 123}'):
            with self.subTest(body=body):
                request = http.Request.make("POST", self.adapter.destination, body)
                with self.assertRaises(ValueError):
                    self.adapter.extract(request)

    def test_failed_rewrite_preserves_original_body(self) -> None:
        original = b'{"prompt": "demo-mask", "extra": NaN}'
        request = http.Request.make("POST", self.adapter.destination, original)
        _, payload = self.adapter.extract(request)

        with self.assertRaises(ValueError):
            self.adapter.replace_prompt(request, payload, "[마스킹됨]")

        self.assertEqual(request.content, original)


if __name__ == "__main__":
    unittest.main()
