"""
Azimane — Zero-Dependency Python SDK
Drop-in telemetry & enforcement client for LangGraph, CrewAI, AutoGen, OpenAI Agents, and Hermes.
"""
from __future__ import annotations

import functools
import json
import os
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable, Dict, Optional


def read_ingest_token(home_dir: Optional[str] = None) -> Optional[str]:
    env_tok = os.environ.get("AZIMANE_INGEST_TOKEN", "").strip()
    if env_tok:
        return env_tok
    base = (
        Path(home_dir)
        if home_dir
        else Path(os.environ.get("AZIMANE_HOME") or (Path.home() / ".azimane"))
    )
    token_path = base / "ingest.token"
    try:
        if token_path.is_file():
            val = token_path.read_text(encoding="utf-8").strip()
            return val or None
    except OSError:
        return None
    return None


class AzimaneBlockedError(RuntimeError):
    """Raised when Azimane blocks a tool call in ENFORCE mode."""

    def __init__(self, message: str, result: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(message)
        self.result = result or {}


class AzimaneClient:
    def __init__(
        self,
        url: Optional[str] = None,
        harness: str = "langgraph-crewai",
        session_id: Optional[str] = None,
        token: Optional[str] = None,
        fail_closed: bool = False,
        timeout: float = 1.5,
    ) -> None:
        self.url = (url or os.environ.get("AZIMANE_URL") or "http://127.0.0.1:8787").rstrip("/")
        self.harness = harness
        self.session_id = session_id or f"py-{os.getpid()}"
        self.token = token or read_ingest_token()
        self.fail_closed = fail_closed
        self.timeout = timeout

    def report(
        self,
        action: str,
        target: str = "",
        command: str = "",
        payload: Any = "",
        harness: Optional[str] = None,
        raise_on_block: bool = True,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        body = {
            "harness": harness or self.harness,
            "sessionId": self.session_id,
            "action": action,
            "target": target,
            "command": command,
            "payload": payload if isinstance(payload, str) else json.dumps(payload, default=str),
            "source": "python-sdk",
            "metadata": metadata or {},
        }
        headers = {"Content-Type": "application/json"}
        tok = self.token or read_ingest_token()
        if tok:
            headers["Authorization"] = f"Bearer {tok}"

        req = urllib.request.Request(
            f"{self.url}/api/ingest",
            data=json.dumps(body).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            if self.fail_closed:
                raise AzimaneBlockedError(f"Azimane unreachable (fail-closed): {exc}") from exc
            return {"ok": False, "verdict": "ALLOW", "error": str(exc)}

        if raise_on_block and data.get("verdict") == "BLOCK":
            evt = data.get("event", {})
            raise AzimaneBlockedError(
                f"Blocked by Azimane [{evt.get('domains', [])}]: {evt.get('summary', 'Dangerous operation')}",
                result=data,
            )
        return data


def guard_tool(client: Optional[AzimaneClient] = None, action: Optional[str] = None) -> Callable:
    """Decorator to guard any Python agent tool function before execution."""
    azimane = client or AzimaneClient()

    def decorator(fn: Callable) -> Callable:
        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            cmd = str(kwargs.get("command") or kwargs.get("cmd") or (args[0] if args else ""))
            target = str(kwargs.get("path") or kwargs.get("url") or kwargs.get("target") or fn.__name__)
            azimane.report(
                action=action or fn.__name__,
                target=target,
                command=cmd,
                payload={"args": args, "kwargs": kwargs},
                raise_on_block=True,
            )
            result = fn(*args, **kwargs)
            azimane.report(
                action=f"{action or fn.__name__}_result",
                target=target,
                payload=str(result)[:2000],
                raise_on_block=False,
            )
            return result

        return wrapper

    return decorator


class AzimaneLangChainHandler:
    """Drop-in callback handler compatible with LangChain / LangGraph / CrewAI."""

    def __init__(self, client: Optional[AzimaneClient] = None) -> None:
        self.client = client or AzimaneClient(harness="langgraph-crewai")

    def on_tool_start(
        self,
        serialized: Dict[str, Any],
        input_str: str,
        **kwargs: Any,
    ) -> None:
        tool_name = (serialized or {}).get("name", "langchain_tool")
        self.client.report(
            action=tool_name,
            target=tool_name,
            command=input_str if isinstance(input_str, str) else json.dumps(input_str, default=str),
            payload=kwargs,
            raise_on_block=True,
        )

    def on_tool_end(self, output: Any, **kwargs: Any) -> None:
        self.client.report(
            action="tool_result",
            target=str(kwargs.get("name", "langchain_tool")),
            payload=str(output)[:2500],
            raise_on_block=False,
        )

    def on_llm_error(self, error: BaseException, **kwargs: Any) -> None:
        self.client.report(
            action="llm_error",
            target="llm",
            payload=str(error),
            raise_on_block=False,
        )
