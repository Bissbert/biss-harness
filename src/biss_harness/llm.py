"""Streaming client for an OpenAI-compatible chat endpoint (oMLX, llama.cpp, vLLM...)."""

from __future__ import annotations

import json
import re
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Iterator

import httpx

from .config import Config


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any]
    raw_arguments: str = ""
    parse_error: str | None = None


@dataclass
class Completion:
    content: str = ""
    reasoning: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)
    finish_reason: str | None = None
    prompt_tokens: int = 0
    cached_tokens: int = 0
    completion_tokens: int = 0
    seconds: float = 0.0

    @property
    def tok_per_s(self) -> float:
        return self.completion_tokens / self.seconds if self.seconds else 0.0


@dataclass
class StreamEvent:
    kind: str  # "reasoning" | "content" | "tool" | "done"
    text: str = ""


class LLMError(RuntimeError):
    pass


def _repair_json(raw: str) -> dict[str, Any]:
    """Best-effort parse for slightly malformed tool arguments from small models."""
    raw = raw.strip()
    if not raw:
        return {}
    try:
        value = json.loads(raw)
    except json.JSONDecodeError:
        candidate = raw
        # strip markdown fences
        candidate = re.sub(r"^```(?:json)?\s*|\s*```$", "", candidate)
        # trailing commas
        candidate = re.sub(r",\s*([}\]])", r"\1", candidate)
        # unbalanced braces at the end
        opens, closes = candidate.count("{"), candidate.count("}")
        if opens > closes:
            candidate += "}" * (opens - closes)
        value = json.loads(candidate)
    if isinstance(value, str):  # double-encoded
        value = json.loads(value)
    if not isinstance(value, dict):
        raise ValueError("arguments must be a JSON object")
    return value


# Some templates leak the call as text instead of a structured tool_call.
_TEXT_CALL = re.compile(r"<tool_call>\s*(\{.*?\})\s*</tool_call>", re.S)


def _salvage_text_calls(content: str) -> tuple[str, list[ToolCall]]:
    calls = []
    for match in _TEXT_CALL.finditer(content):
        try:
            obj = json.loads(match.group(1))
            args = obj.get("arguments", {})
            if isinstance(args, str):
                args = _repair_json(args)
            calls.append(ToolCall(id=f"call_{uuid.uuid4().hex[:8]}", name=obj["name"], arguments=args))
        except (ValueError, KeyError, TypeError):
            continue
    if calls:
        content = _TEXT_CALL.sub("", content).strip()
    return content, calls


class LLM:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        headers = {"Content-Type": "application/json"}
        if cfg.api_key:
            headers["Authorization"] = f"Bearer {cfg.api_key}"
        self.http = httpx.Client(
            base_url=cfg.base_url,
            headers=headers,
            timeout=httpx.Timeout(cfg.request_timeout, connect=10.0),
        )

    def ping(self) -> list[str]:
        resp = self.http.get("/models")
        resp.raise_for_status()
        return [m["id"] for m in resp.json().get("data", [])]

    def stream(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        *,
        effort: str | None = None,
        max_tokens: int | None = None,
        temperature: float | None = None,
        on_event: Callable[[StreamEvent], None] | None = None,
        should_stop: Callable[[], bool] | None = None,
    ) -> Completion:
        body: dict[str, Any] = {
            "model": self.cfg.model,
            "messages": messages,
            "stream": True,
            "stream_options": {"include_usage": True},
            "max_tokens": max_tokens or self.cfg.max_output_tokens,
            "temperature": self.cfg.temperature if temperature is None else temperature,
            "top_p": self.cfg.top_p,
            "top_k": self.cfg.top_k,
            "chat_template_kwargs": {"reasoning_effort": effort or self.cfg.effort},
        }
        if tools:
            body["tools"] = tools
            body["tool_choice"] = "auto"

        out = Completion()
        partial: dict[int, dict[str, str]] = {}
        started = time.monotonic()
        attempts = 0
        while True:
            try:
                with self.http.stream("POST", "/chat/completions", json=body) as resp:
                    if resp.status_code >= 400:
                        resp.read()
                        text = resp.text
                        # transient server-side refusals (oMLX memory guard while other requests hold
                        # KV cache, rate limits, overload): wait and retry instead of ending the run
                        transient = resp.status_code in (429, 502, 503) or "memory guard" in text.lower()
                        if transient and attempts < 4:
                            attempts += 1
                            time.sleep(10 * attempts)
                            continue
                        raise LLMError(f"HTTP {resp.status_code}: {text[:500]}")
                    for chunk in self._iter_sse(resp):
                        if should_stop and should_stop():
                            out.finish_reason = "interrupted"
                            break
                        self._apply(chunk, out, partial, on_event)
                break
            except (httpx.ConnectError, httpx.RemoteProtocolError, httpx.ReadError) as exc:
                attempts += 1
                if attempts > 3 or out.content or out.reasoning or partial:
                    raise LLMError(f"connection to {self.cfg.base_url} failed: {exc}") from exc
                time.sleep(2 * attempts)
        out.seconds = time.monotonic() - started

        for idx in sorted(partial):
            item = partial[idx]
            call = ToolCall(id=item.get("id") or f"call_{uuid.uuid4().hex[:8]}", name=item.get("name", ""),
                            arguments={}, raw_arguments=item.get("arguments", ""))
            try:
                call.arguments = _repair_json(call.raw_arguments)
            except (ValueError, json.JSONDecodeError) as exc:
                call.parse_error = f"could not parse arguments as JSON object: {exc}"
            out.tool_calls.append(call)
        if not out.tool_calls and "<tool_call>" in out.content:
            out.content, out.tool_calls = _salvage_text_calls(out.content)
        if on_event:
            on_event(StreamEvent("done"))
        return out

    @staticmethod
    def _iter_sse(resp: httpx.Response) -> Iterator[dict[str, Any]]:
        for line in resp.iter_lines():
            if not line.startswith("data:"):
                continue
            data = line[5:].strip()
            if data == "[DONE]":
                return
            try:
                yield json.loads(data)
            except json.JSONDecodeError:
                continue

    @staticmethod
    def _apply(chunk: dict[str, Any], out: Completion, partial: dict[int, dict[str, str]],
               on_event: Callable[[StreamEvent], None] | None) -> None:
        usage = chunk.get("usage")
        if usage:
            out.prompt_tokens = usage.get("prompt_tokens", 0)
            out.completion_tokens = usage.get("completion_tokens", 0)
            out.cached_tokens = (usage.get("prompt_tokens_details") or {}).get("cached_tokens", 0) or 0
        for choice in chunk.get("choices") or []:
            delta = choice.get("delta") or {}
            if choice.get("finish_reason"):
                out.finish_reason = choice["finish_reason"]
            reasoning = delta.get("reasoning_content") or delta.get("reasoning")
            if reasoning:
                out.reasoning += reasoning
                if on_event:
                    on_event(StreamEvent("reasoning", reasoning))
            if delta.get("content"):
                out.content += delta["content"]
                if on_event:
                    on_event(StreamEvent("content", delta["content"]))
            for tc in delta.get("tool_calls") or []:
                slot = partial.setdefault(tc.get("index", len(partial)), {})
                if tc.get("id"):
                    slot["id"] = tc["id"]
                fn = tc.get("function") or {}
                if fn.get("name"):
                    slot["name"] = slot.get("name", "") + fn["name"]
                    if on_event:
                        on_event(StreamEvent("tool", fn["name"]))
                if fn.get("arguments"):
                    args = fn["arguments"]
                    slot["arguments"] = slot.get("arguments", "") + (
                        args if isinstance(args, str) else json.dumps(args)
                    )
