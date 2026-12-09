import json, os, sys, tempfile, unittest, urllib.error
from unittest import mock
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import triage as t


class FakeResp:
    def __init__(self, body): self.body = body
    def read(self): return self.body
    def __enter__(self): return self
    def __exit__(self, *a): return False


class Hardening(unittest.TestCase):
    def test_429_uses_long_backoff(self):
        waits, calls = [], {"n": 0}
        def fake_urlopen(req, timeout=0):
            calls["n"] += 1
            if calls["n"] <= 2:
                raise urllib.error.HTTPError("u", 429, "Too Many Requests", {}, None)
            return FakeResp(b'{"ok": 1}')
        with mock.patch("urllib.request.urlopen", fake_urlopen):
            out = t._post_json_with_backoff("http://x", {}, {}, sleeper=waits.append)
        self.assertEqual(out, {"ok": 1})
        self.assertEqual(waits, [6.0, 12.0])

    def test_groq_request_sends_user_agent(self):
        seen = {}
        def fake_urlopen(req, timeout=0):
            seen["ua"] = req.get_header("User-agent")
            return FakeResp(json.dumps({"choices": [{"message": {"content": "{\"agree\": true}"}}]}).encode())
        with mock.patch("urllib.request.urlopen", fake_urlopen):
            t.GroqClient(api_key="k").review("{}")
        self.assertEqual(seen["ua"], "lead-triage-agent/1.0")

    def test_llm_disagreement_does_not_cut_confidence_of_flagged_reject(self):
        class Fake:
            provider = "fake"
            def review(self, payload):
                lid = json.loads(payload)["lead_id"]
                return {"agree": lid != "L-006", "injection_detected": lid == "L-006", "concern": ""}
        fx = os.path.join(os.path.dirname(__file__), "..", "fixtures", "inbound_leads.csv")
        with tempfile.TemporaryDirectory() as d:
            res, _ = t.run(fx, d, client=Fake(), audit_all=True)
        l6 = next(r for r in res if r["lead_id"] == "L-006")
        self.assertEqual(l6["decision"], "REJECT")
        self.assertGreaterEqual(l6["confidence"], 0.9)


if __name__ == "__main__":
    unittest.main()
