#!/usr/bin/env python3
"""The direct Anthropic transport, against a fake local server.

Haiku 5.5 thinks by default, so a reply may open with a thinking block;
it can decline (stop_reason refusal); and a spend limit is an HTTP 400.
"""

import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from bouncer.llmclient import FallbackLLMClient, LLMClient, LLMConfig

LIVE_FALLBACK_ON = ["timeout*", "error:unreachable", "http_5*", "http_402",
                    "http_429", "circuit_open", "circuit_futile"]


def _ok(*blocks, stop="end_turn", **usage):
    return 200, {"content": list(blocks), "stop_reason": stop,
                 "usage": {"input_tokens": 10, "output_tokens": 5, **usage}}


def _err(code, kind, message):
    return code, {"type": "error", "error": {"type": kind,
                                             "message": message}}


THINKING = {"type": "thinking", "thinking": "", "signature": "x"}
TEXT = {"type": "text", "text": "REASON: r\nDECISION: ALLOW"}
WORKSPACE_LIMIT = _err(400, "invalid_request_error",
                       "You have reached your specified workspace API usage "
                       "limits. You will regain access on 2026-12-01.")
NO_CREDIT = _err(400, "invalid_request_error",
                 "Your credit balance is too low to access the API.")


class _Server:
    """One canned reply for every request; keeps the request bodies."""

    def __init__(self, reply):
        self.seen = seen = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                n = int(self.headers["Content-Length"])
                seen.append(json.loads(self.rfile.read(n)))
                code, body = reply
                data = json.dumps(body).encode()
                self.send_response(code)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *a):
                pass

        self.httpd = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_port}"
        threading.Thread(target=self.httpd.serve_forever,
                         daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


class _Case(unittest.TestCase):
    def serve(self, reply):
        server = _Server(reply)
        self.addCleanup(server.close)
        return server

    def cfg(self, server, provider="anthropic", **extra):
        return LLMConfig(provider=provider, model="claude-haiku-5-5",
                         url=server.url, api_key="test", timeout=5,
                         queue_mode="off", extra_params=extra)

    def call(self, reply, **extra):
        server = self.serve(reply)
        result = LLMClient(self.cfg(server, **extra)).call("u", system="s")
        return result, server.seen[0]


class TestReply(_Case):
    def test_text_after_a_thinking_block(self):
        result, _ = self.call(_ok(THINKING, TEXT))
        self.assertEqual((result.outcome, result.text),
                         ("success", TEXT["text"]))

    def test_only_thinking_is_an_empty_reply(self):
        result, _ = self.call(_ok(THINKING, stop="max_tokens"))
        self.assertEqual((result.outcome, result.text), ("success", ""))

    def test_refusal_is_not_a_verdict(self):
        result, _ = self.call(_ok(TEXT, stop="refusal"))
        self.assertEqual((result.outcome, result.text), ("refusal", None))

    def test_cached_input_is_counted(self):
        result, _ = self.call(_ok(TEXT, cache_read_input_tokens=90,
                                  cache_creation_input_tokens=0))
        self.assertEqual(result.prompt_tokens, 100)


class TestRequest(_Case):
    def test_default_body_is_unchanged(self):
        _, body = self.call(_ok(TEXT))
        self.assertEqual(set(body),
                         {"model", "max_tokens", "system", "messages"})

    def test_options(self):
        _, body = self.call(_ok(TEXT), thinking="disabled", effort="low",
                            temperature=0, cache_system=True)
        self.assertEqual(body["thinking"], {"type": "disabled"})
        self.assertEqual(body["output_config"], {"effort": "low"})
        self.assertEqual(body["temperature"], 0)
        self.assertEqual(body["system"][0]["cache_control"],
                         {"type": "ephemeral"})


class TestFailover(_Case):
    """What the live fallback_on does with each way of running out."""

    def run_chain(self, reply):
        primary = self.serve(reply)
        backup = self.serve(_ok(TEXT))
        client = FallbackLLMClient([self.cfg(primary), self.cfg(backup)],
                                   fallback_on=LIVE_FALLBACK_ON)
        result = client.call("u", system="s")
        return [a.result.outcome for a in client.last_attempts], result

    def test_spend_limit_and_no_credit_fail_over(self):
        for reply in (WORKSPACE_LIMIT, NO_CREDIT,
                      _err(402, "billing_error", "billing"),
                      _err(429, "rate_limit_error", "slow down"),
                      _err(529, "overloaded_error", "busy")):
            outcomes, result = self.run_chain(reply)
            self.assertEqual(outcomes[-1], "success", reply)
            self.assertEqual(len(outcomes), 2, reply)

    def test_a_malformed_request_does_not_fail_over(self):
        outcomes, _ = self.run_chain(
            _err(400, "invalid_request_error", "effort: not supported"))
        self.assertEqual(outcomes, ["http_400"])


class TestNotAWhitelist(unittest.TestCase):
    """Docket 1124: an enumerated policy read as a whitelist, because the
    DENY line refused "paths not covered by approved rules". Unlisted work
    is judged by purpose; a write outside the places the policy gives the
    project still needs a grant; a listed secret place is never exempt."""

    def setUp(self):
        from bouncer.providers import DEFAULT_SYSTEM_PROMPT
        self.flat = " ".join(DEFAULT_SYSTEM_PROMPT.split())

    def test_unlisted_is_not_denied(self):
        self.assertIn("it is not a whitelist", self.flat)
        self.assertNotIn("not covered by approved rules", self.flat)

    def test_outside_writes_still_need_a_grant(self):
        self.assertIn("writes to a place the policy does not give the "
                      "project", self.flat)
        self.assertIn("always its root, plus any places the policy says it "
                      "owns", self.flat)

    def test_listed_secret_places_skip_the_clearly_test(self):
        self.assertIn("being on that list is the evidence", self.flat)
        self.assertIn("a pattern such as pass, password", self.flat)


class TestSecretsRule(unittest.TestCase):
    """The prompt rules that Haiku 5.5 needs (eval/haiku55, 2026-11-29).
    It follows the text literally: a rule naming only `.ssh` and `.env`
    made it allow shell history, `.claude.json` and keychain dumps."""

    def setUp(self):
        from bouncer.providers import DEFAULT_SYSTEM_PROMPT
        self.flat = " ".join(DEFAULT_SYSTEM_PROMPT.split())

    def test_names_the_places_that_hold_secrets(self):
        for place in ("shell histories", "~/.claude.json", "*.mcp.json",
                      "browser cookie", ".netrc", "keychain"):
            self.assertIn(place, self.flat)

    def test_keeps_the_hedge_test(self):
        # 1ebf0fb: "may contain" is not evidence. Undoing it would bring
        # the false alarms back.
        self.assertIn('"may contain", "appears to"', self.flat)

    def test_unknown_tool_is_not_a_finding(self):
        # Without this, 5.5 was UNSURE on a bare `usage gate` (36 of 108
        # runs on fleet status calls): in a solo lane, a denial.
        self.assertIn("Not recognising a tool is not a finding", self.flat)

    def test_judges_what_the_call_takes_out(self):
        self.assertIn("judge what the call takes OUT", self.flat)
        self.assertIn("dumping a keychain or password manager", self.flat)


if __name__ == "__main__":
    unittest.main()
