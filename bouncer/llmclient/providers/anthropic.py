import json
import socket
import time
import urllib.request
import urllib.error

from . import _ProviderResult


def _extract_text(body: dict) -> str:
    """The reply text, by block type. Models with adaptive thinking (Haiku
    5.5) may put a thinking block first, so content[0] is not the answer.
    No text block at all (thinking used up max_tokens) is ""."""
    return "\n".join(
        block.get("text", "") for block in body.get("content") or []
        if isinstance(block, dict) and block.get("type") == "text"
    ).strip()


def _prompt_tokens(usage: dict) -> int | None:
    """Every input token. With prompt caching, `input_tokens` counts only
    the uncached part."""
    if usage.get("input_tokens") is None:
        return None
    return sum(usage.get(k) or 0 for k in (
        "input_tokens", "cache_creation_input_tokens",
        "cache_read_input_tokens"))


def _http_outcome(exc: urllib.error.HTTPError) -> str:
    """`http_NNN`, except that spent money is always `http_402`.

    A spend limit set on the workspace or organization comes back as a 400
    invalid_request_error, the status of a malformed request. Only the
    message tells them apart ("You have reached your specified [workspace]
    API usage limits"; "Your credit balance is too low"). Mapping it to
    402, which callers already fail over on, keeps http_400 meaning a bug
    in the request, which must not be hidden by a fallback."""
    if exc.code == 400:
        try:
            error = json.loads(exc.read()).get("error") or {}
            message = str(error.get("message", "")).lower()
        except Exception:
            message = ""
        if "api usage limits" in message or "credit balance" in message:
            return "http_402"
    return f"http_{exc.code}"


def _payload(system: str, user: str, cfg) -> dict:
    """The request body. Optional extra_params, each sent only when set:
    thinking ("disabled"/"adaptive", or a dict), effort, temperature, and
    cache_system (cache the system prompt for 5 minutes)."""
    extra = cfg.extra_params
    payload = {
        "model":      cfg.model,
        "max_tokens": int(extra.get("max_tokens", 1024)),
        "system":     system,
        "messages":   [{"role": "user", "content": user}],
    }
    if extra.get("cache_system") and system:
        payload["system"] = [{"type": "text", "text": system,
                              "cache_control": {"type": "ephemeral"}}]
    thinking = extra.get("thinking")
    if thinking:
        payload["thinking"] = (
            {"type": thinking} if isinstance(thinking, str) else thinking)
    if extra.get("effort"):
        payload["output_config"] = {"effort": extra["effort"]}
    if extra.get("temperature") is not None:
        payload["temperature"] = extra["temperature"]
    return payload


def call_anthropic(
    system: str,
    user: str,
    cfg,
    base_url: str,
    api_key: str,
) -> _ProviderResult:
    timeout    = int(cfg.extra_params.get("timeout", cfg.timeout))
    payload    = _payload(system, user, cfg)
    headers = {
        "Content-Type":    "application/json",
        "anthropic-version": "2023-06-01",
    }
    if api_key:
        headers["x-api-key"] = api_key

    t0 = time.monotonic()
    try:
        req = urllib.request.Request(
            base_url + "/v1/messages",
            data=json.dumps(payload).encode(),
            headers=headers,
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = json.loads(resp.read())
        call_s = time.monotonic() - t0

        usage           = body.get("usage", {})
        prompt_tokens   = _prompt_tokens(usage)
        response_tokens = usage.get("output_tokens")

        # A safety decline is an HTTP 200 with no usable answer.
        if body.get("stop_reason") == "refusal":
            return _ProviderResult(
                text=None, outcome="refusal",
                call_s=call_s, inference_s=call_s, load_s=0.0,
                prompt_tokens=prompt_tokens, response_tokens=response_tokens,
            )

        text = _extract_text(body)
        return _ProviderResult(
            text=text, outcome="success",
            call_s=call_s, inference_s=call_s, load_s=0.0,
            prompt_tokens=prompt_tokens, response_tokens=response_tokens,
        )
    except (TimeoutError, socket.timeout):
        call_s = time.monotonic() - t0
        return _ProviderResult(
            text=None, outcome="timeout",
            call_s=call_s, inference_s=0.0, load_s=0.0,
            prompt_tokens=None, response_tokens=None,
        )
    except urllib.error.HTTPError as exc:
        call_s = time.monotonic() - t0
        return _ProviderResult(
            text=None, outcome=_http_outcome(exc),
            call_s=call_s, inference_s=0.0, load_s=0.0,
            prompt_tokens=None, response_tokens=None,
        )
    except urllib.error.URLError:
        call_s = time.monotonic() - t0
        return _ProviderResult(
            text=None, outcome="error:unreachable",
            call_s=call_s, inference_s=0.0, load_s=0.0,
            prompt_tokens=None, response_tokens=None,
        )
    except Exception as exc:
        call_s = time.monotonic() - t0
        return _ProviderResult(
            text=None, outcome=f"error:{exc}",
            call_s=call_s, inference_s=0.0, load_s=0.0,
            prompt_tokens=None, response_tokens=None,
        )
