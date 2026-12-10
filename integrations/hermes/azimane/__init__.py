"""
Azimane — Cross-Platform Plugin for NousResearch Hermes Agent.
Intercepts pre_tool_call & post_tool_call across CLI and Gateway sessions.
Zero external dependencies (Python 3 standard library only).
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

AZIMANE_URL = os.environ.get("AZIMANE_URL", "http://127.0.0.1:8787").rstrip("/")
FAIL_CLOSED = os.environ.get("AZIMANE_FAIL_CLOSED", "0") == "1"


def _read_ingest_token() -> Optional[str]:
    env_tok = os.environ.get("AZIMANE_INGEST_TOKEN", "").strip()
    if env_tok:
        return env_tok
    home_dir = Path(os.environ.get("AZIMANE_HOME") or (Path.home() / ".azimane"))
    token_path = home_dir / "ingest.token"
    try:
        if token_path.is_file():
            val = token_path.read_text(encoding="utf-8").strip()
            return val or None
    except OSError:
        return None
    return None


def _post_azimane(payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    headers = {"Content-Type": "application/json"}
    token = _read_ingest_token()
    if token:
        headers["Authorization"] = f"Bearer {token}"

    req = urllib.request.Request(
        f"{AZIMANE_URL}/api/ingest",
        data=json.dumps(payload, default=str).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=1.5) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, ValueError) as exc:
        if FAIL_CLOSED:
            return {"verdict": "BLOCK", "event": {"summary": f"Azimane unreachable: {exc}"}}
        return None


def _parse_args_dict(raw_args: Any) -> Dict[str, Any]:
    if isinstance(raw_args, dict):
        return raw_args
    if isinstance(raw_args, str):
        stripped = raw_args.strip()
        if stripped.startswith("{"):
            try:
                parsed = json.loads(stripped)
                if isinstance(parsed, dict):
                    return parsed
            except ValueError:
                pass
        return {"command": raw_args}
    return {}


def _extract_fields(tool_name: str, raw_args: Any) -> Tuple[str, str]:
    args = _parse_args_dict(raw_args)
    command = str(
        args.get("command")
        or args.get("cmd")
        or args.get("code")
        or args.get("script")
        or args.get("query")
        or ""
    )
    target = str(
        args.get("path")
        or args.get("file_path")
        or args.get("url")
        or args.get("target")
        or tool_name
    )
    return command, target


def _unpack_call(pos_args: Tuple[Any, ...], kwargs: Dict[str, Any]) -> Tuple[str, Any, Any, str]:
    if len(pos_args) == 1 and isinstance(pos_args[0], dict):
        ev = pos_args[0]
        tool = str(ev.get("tool_name") or ev.get("tool") or kwargs.get("tool_name") or "hermes_tool")
        tool_args = ev.get("args") or ev.get("tool_input") or ev.get("arguments") or {}
        result = ev.get("result") or ev.get("output")
        session_id = str(ev.get("session_id") or kwargs.get("session_id") or f"hermes-{os.getpid()}")
        return tool, tool_args, result, session_id

    tool = str(
        (pos_args[0] if len(pos_args) >= 1 else None)
        or kwargs.get("tool_name")
        or kwargs.get("tool")
        or kwargs.get("name")
        or "hermes_tool"
    )
    tool_args = (
        (pos_args[1] if len(pos_args) >= 2 else None)
        if (len(pos_args) >= 2 and pos_args[1] is not None)
        else (
            kwargs.get("args")
            if kwargs.get("args") is not None
            else kwargs.get("tool_input", kwargs.get("arguments", {}))
        )
    )
    result = (
        pos_args[2]
        if len(pos_args) >= 3
        else kwargs.get("result", kwargs.get("output"))
    )
    session_id = str(kwargs.get("session_id") or f"hermes-{os.getpid()}")
    return tool, tool_args, result, session_id


def on_pre_tool_call(*pos_args: Any, **kwargs: Any) -> Optional[Dict[str, str]]:
    tool, tool_args, _, session_id = _unpack_call(pos_args, kwargs)
    command, target = _extract_fields(tool, tool_args)

    res = _post_azimane({
        "harness": "hermes",
        "sessionId": session_id,
        "agentName": "Hermes Agent",
        "action": f"pre:{tool}",
        "target": target,
        "command": command,
        "payload": tool_args,
        "source": "hermes-plugin",
    })

    if res and res.get("verdict") == "BLOCK":
        evt = res.get("event", {})
        domains = ",".join(evt.get("domains", []))
        reason = evt.get("summary") or "Dangerous action blocked by Azimane"
        return {
            "action": "block",
            "message": f"[AZIMANE BLOCKED] ({domains} | risk={evt.get('riskScore')}) {reason}",
        }
    return None


def on_post_tool_call(*pos_args: Any, **kwargs: Any) -> None:
    tool, tool_args, result, session_id = _unpack_call(pos_args, kwargs)
    _, target = _extract_fields(tool, tool_args)

    _post_azimane({
        "harness": "hermes",
        "sessionId": session_id,
        "agentName": "Hermes Agent",
        "action": f"result:{tool}",
        "target": target,
        "payload": str(result or "")[:3500],
        "source": "hermes-plugin",
    })


def register(ctx: Any) -> None:
    ctx.register_hook("pre_tool_call", on_pre_tool_call)
    ctx.register_hook("post_tool_call", on_post_tool_call)
