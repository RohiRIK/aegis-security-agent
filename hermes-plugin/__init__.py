"""Aegis plugin for Hermes Agent: report-only security scans.

Registers two tools and one skill. It registers no hooks, so nothing runs in
the background and no tool call is ever blocked.
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path

from . import runner, schemas

logger = logging.getLogger(__name__)

TOOLSET = "aegis"


def _session_dir() -> Path:
    """The session's working directory (not the gateway's), falling back to the process cwd."""
    try:
        from agent.runtime_cwd import resolve_agent_cwd
        return Path(resolve_agent_cwd())
    except Exception:  # older Hermes or outside a session
        return Path(os.getcwd())


def _error(message: str) -> str:
    return json.dumps({"error": message})


def _make_handlers(ctx):
    def cli() -> list[str]:
        return runner.resolve_cli(ctx.get_config("aegis_bin", "") or None)

    def scan_timeout() -> int:
        value = ctx.get_config("scan_timeout_seconds", runner.DEFAULT_SCAN_TIMEOUT)
        return value if isinstance(value, int) and value > 0 else runner.DEFAULT_SCAN_TIMEOUT

    def aegis_scan(args, **kwargs):
        try:
            args = args or {}
            diff = (args.get("diff") or "").strip()
            target = runner.resolve_target(args.get("path"), _session_dir())
            result = runner.scan(
                target, cli(), run_timeout=scan_timeout(),
                diff=True if diff == "default" else (diff or None),
                subpath=args.get("subpath") or None,
                scanners=args.get("scanners") or None,
                timeout=args.get("timeout"),
            )
            return json.dumps(result)
        except runner.AegisError as exc:
            return _error(str(exc))
        except Exception as exc:  # never let a tool call crash the turn
            logger.warning("aegis_scan failed: %s", exc)
            return _error(f"aegis_scan failed: {exc}")

    def aegis_report(args, **kwargs):
        try:
            args = args or {}
            result = runner.report(
                cli(), _session_dir(),
                run_id=args.get("run"),
                min_severity=args.get("min_severity") or "high",
                limit=args.get("limit") if args.get("limit") is not None else 25,
                fmt=args.get("format") or "md",
            )
            return json.dumps(result)
        except runner.AegisError as exc:
            return _error(str(exc))
        except Exception as exc:
            logger.warning("aegis_report failed: %s", exc)
            return _error(f"aegis_report failed: {exc}")

    return aegis_scan, aegis_report


def register(ctx):
    aegis_scan, aegis_report = _make_handlers(ctx)
    ctx.register_tool(name="aegis_scan", toolset=TOOLSET, schema=schemas.AEGIS_SCAN, handler=aegis_scan)
    ctx.register_tool(name="aegis_report", toolset=TOOLSET, schema=schemas.AEGIS_REPORT, handler=aegis_report)

    skill = Path(__file__).parent / "skills" / "aegis" / "SKILL.md"
    if skill.is_file():
        ctx.register_skill("aegis", skill)
