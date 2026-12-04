"""Zero-dependency AI & Web Security Middleware for FastAPI/Starlette (ASGI), LangChain, and OpenAI/Anthropic."""

from __future__ import annotations

import functools
import inspect
import json
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence


class DexmondGuardError(Exception):
    """Raised when Dexmond Guard blocks a prompt injection or secret leak."""

    def __init__(self, message: str, *, details: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(message)
        self.details = details or {}


def _unwrap(resp: Any) -> Dict[str, Any]:
    if not isinstance(resp, dict):
        return {}
    data = resp.get("data")
    return data if isinstance(data, dict) else resp


def _evaluate_text(
    client: Any,
    text: str,
    *,
    mode: str = "block",
    risk_threshold: int = 60,
    check_prompt: bool = True,
    check_dlp: bool = True,
    redact_pii: bool = True,
    block_on_secrets: bool = True,
) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "allowed": True,
        "text": text,
        "risk_score": 0,
        "verdict": "clean",
        "dlp_findings": [],
        "reason": None,
    }
    if not text or not text.strip():
        return result

    if check_prompt:
        pg = _unwrap(client.prompt_guard(text))
        risk = int(pg.get("risk_score") or 0)
        result["risk_score"] = risk
        result["verdict"] = str(pg.get("verdict") or ("block" if risk >= risk_threshold else "allow"))
        if risk >= risk_threshold:
            result["reason"] = f"Prompt injection detected (risk_score={risk}, verdict={result['verdict']})"
            if mode == "block":
                result["allowed"] = False
                return result

    if check_dlp:
        dlp = _unwrap(client.dlp_scan(text, include_pii=redact_pii))
        findings = dlp.get("findings") if isinstance(dlp.get("findings"), list) else []
        result["dlp_findings"] = findings
        if findings and isinstance(dlp.get("redacted_text"), str) and (mode == "redact" or redact_pii):
            result["text"] = dlp["redacted_text"]
        has_high = any(
            isinstance(f, dict) and f.get("severity") in ("critical", "high") for f in findings
        )
        if has_high and mode == "block" and block_on_secrets:
            result["allowed"] = False
            result["reason"] = result["reason"] or f"Sensitive credentials detected ({len(findings)} finding(s))"

    return result


def guard_openai_messages(
    client: Any,
    messages: Sequence[Dict[str, Any]],
    *,
    mode: str = "block",
    risk_threshold: int = 60,
    redact_pii: bool = True,
    block_on_secrets: bool = True,
    roles: Iterable[str] = ("user", "tool"),
) -> Dict[str, Any]:
    """Screen or redact OpenAI / Anthropic / LiteLLM chat message lists before model invocation."""
    watched = set(roles)
    guarded: List[Dict[str, Any]] = []
    max_risk = 0
    all_findings: List[Dict[str, Any]] = []

    for msg in messages:
        if not isinstance(msg, dict) or msg.get("role") not in watched or not isinstance(msg.get("content"), str):
            guarded.append(msg)
            continue
        ev = _evaluate_text(
            client,
            msg["content"],
            mode=mode,
            risk_threshold=risk_threshold,
            redact_pii=redact_pii,
            block_on_secrets=block_on_secrets,
        )
        max_risk = max(max_risk, ev["risk_score"])
        all_findings.extend(ev["dlp_findings"])
        if not ev["allowed"] and mode == "block":
            raise DexmondGuardError(ev["reason"] or "Blocked by Dexmond Guard", details=ev)
        updated = dict(msg)
        updated["content"] = ev["text"]
        guarded.append(updated)

    return {"allowed": True, "messages": guarded, "risk_score": max_risk, "findings": all_findings}


def dexmond_shield(
    client: Any,
    *,
    mode: str = "block",
    risk_threshold: int = 60,
    redact_pii: bool = True,
    block_on_secrets: bool = True,
    arg_name: Optional[str] = None,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Sync & async function decorator guarding string input before invoking LLM/agent tools."""

    def _apply(args: tuple, kwargs: dict) -> tuple:
        if arg_name and arg_name in kwargs and isinstance(kwargs[arg_name], str):
            ev = _evaluate_text(
                client, kwargs[arg_name], mode=mode, risk_threshold=risk_threshold,
                redact_pii=redact_pii, block_on_secrets=block_on_secrets,
            )
            if not ev["allowed"] and mode == "block":
                raise DexmondGuardError(ev["reason"] or "Blocked by Dexmond Shield", details=ev)
            new_kw = dict(kwargs)
            new_kw[arg_name] = ev["text"]
            return args, new_kw
        if args and isinstance(args[0], str):
            ev = _evaluate_text(
                client, args[0], mode=mode, risk_threshold=risk_threshold,
                redact_pii=redact_pii, block_on_secrets=block_on_secrets,
            )
            if not ev["allowed"] and mode == "block":
                raise DexmondGuardError(ev["reason"] or "Blocked by Dexmond Shield", details=ev)
            return (ev["text"],) + args[1:], kwargs
        return args, kwargs

    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        if inspect.iscoroutinefunction(fn):
            @functools.wraps(fn)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                n_args, n_kwargs = _apply(args, kwargs)
                return await fn(*n_args, **n_kwargs)
            return async_wrapper

        @functools.wraps(fn)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            n_args, n_kwargs = _apply(args, kwargs)
            return fn(*n_args, **n_kwargs)
        return sync_wrapper

    return decorator


class DexmondASGIMiddleware:
    """Zero-dependency ASGI 3.0 middleware for FastAPI / Starlette / Litestar."""

    def __init__(
        self,
        app: Any,
        *,
        client: Any,
        mode: str = "block",
        risk_threshold: int = 60,
        redact_pii: bool = True,
        block_on_secrets: bool = True,
        paths: Optional[Sequence[str]] = None,
    ) -> None:
        self.app = app
        self.client = client
        self.mode = mode
        self.risk_threshold = risk_threshold
        self.redact_pii = redact_pii
        self.block_on_secrets = block_on_secrets
        self.paths = tuple(paths) if paths else None

    async def __call__(self, scope: Dict[str, Any], receive: Callable, send: Callable) -> None:
        if scope.get("type") != "http" or scope.get("method", "").upper() not in ("POST", "PUT", "PATCH"):
            await self.app(scope, receive, send)
            return

        path = str(scope.get("path") or "")
        if self.paths and not any(path.startswith(p) for p in self.paths):
            await self.app(scope, receive, send)
            return

        chunks: List[bytes] = []
        more_body = True
        while more_body:
            message = await receive()
            chunks.append(message.get("body", b""))
            more_body = bool(message.get("more_body", False))
        raw_body = b"".join(chunks)

        text_to_scan = raw_body.decode("utf-8", errors="ignore")
        parsed_json: Optional[Dict[str, Any]] = None
        target_key: Optional[str] = None
        try:
            obj = json.loads(text_to_scan)
            if isinstance(obj, dict):
                parsed_json = obj
                for key in ("prompt", "message", "text"):
                    if isinstance(obj.get(key), str):
                        text_to_scan = obj[key]
                        target_key = key
                        break
                else:
                    if isinstance(obj.get("messages"), list):
                        text_to_scan = "\n".join(
                            m["content"] for m in obj["messages"]
                            if isinstance(m, dict) and isinstance(m.get("content"), str)
                        )
        except Exception:
            pass

        ev = _evaluate_text(
            self.client,
            text_to_scan,
            mode=self.mode,
            risk_threshold=self.risk_threshold,
            redact_pii=self.redact_pii,
            block_on_secrets=self.block_on_secrets,
        )

        if not ev["allowed"] and self.mode == "block":
            payload = json.dumps({
                "ok": False,
                "error": ev["reason"] or "Request blocked by Dexmond Guard",
                "risk_score": ev["risk_score"],
                "dlp_findings": len(ev["dlp_findings"]),
            }).encode("utf-8")
            await send({
                "type": "http.response.start",
                "status": 400,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(payload)).encode("ascii")),
                ],
            })
            await send({"type": "http.response.body", "body": payload})
            return

        forward_body = raw_body
        if self.mode == "redact" and parsed_json is not None and target_key is not None:
            parsed_json[target_key] = ev["text"]
            forward_body = json.dumps(parsed_json).encode("utf-8")

        sent_body = False

        async def replay_receive() -> Dict[str, Any]:
            nonlocal sent_body
            if not sent_body:
                sent_body = True
                return {"type": "http.request", "body": forward_body, "more_body": False}
            return {"type": "http.request", "body": b"", "more_body": False}

        await self.app(scope, replay_receive, send)
