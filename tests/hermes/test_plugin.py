"""Tests for the Hermes plugin in hermes-plugin/. Run: python3 -m unittest discover -s tests/hermes"""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
PLUGIN_DIR = ROOT / "hermes-plugin"

# Files the installable package may hold. Hermes installs and scans only this
# folder, so other docs, tests and detector sources must stay outside it. The
# README is here because the Hermes marketplace reads it from this folder.
ALLOWED_FILES = {
    "README.md",
    "plugin.yaml",
    "__init__.py",
    "runner.py",
    "schemas.py",
    "skills/aegis/SKILL.md",
}


def _load_package():
    """Import hermes-plugin/ as a package named aegis_hermes_plugin (the folder name has a hyphen)."""
    name = "aegis_hermes_plugin"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(
        name, PLUGIN_DIR / "__init__.py", submodule_search_locations=[str(PLUGIN_DIR)])
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


plugin = _load_package()
runner = sys.modules["aegis_hermes_plugin.runner"]
schemas = sys.modules["aegis_hermes_plugin.schemas"]

SUMMARY = {
    "schema": "aegis/v2", "aegisVersion": "1.0.0", "repo": "fixture", "target": "/x", "date": "2026-01-01",
    "commit": "no-git", "findings": {"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0}, "total": 1,
    "byTool": {"weak-crypto": {"total": 1}},
    "tools": [{"name": "weak-crypto", "status": "ok"},
              {"name": "semgrep", "status": "skipped", "reason": "not installed"}],
    "degraded": [], "skipped": ["semgrep"], "disabled": [], "warnings": [],
    "coverage": {"mode": "full", "filesScanned": 1, "toolsRun": ["weak-crypto"], "excluded": {}},
    "catalogPath": "/home/u/.aegis/fixture/2026-01-01/000000",
}


class FakeRun:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.calls = []
        self.result = (returncode, stdout, stderr)

    def __call__(self, argv, **kwargs):
        self.calls.append((argv, kwargs))
        code, out, err = self.result
        return subprocess.CompletedProcess(argv, code, out, err)


class PackageLayoutTest(unittest.TestCase):
    def test_package_holds_only_allowed_files(self):
        files = {
            p.relative_to(PLUGIN_DIR).as_posix() for p in PLUGIN_DIR.rglob("*")
            if p.is_file() and "__pycache__" not in p.parts
        }
        self.assertEqual(files, ALLOWED_FILES)

    def test_manifest_declares_registered_tools_and_no_hooks(self):
        text = (PLUGIN_DIR / "plugin.yaml").read_text()
        self.assertIn("name: aegis\n", text)
        self.assertIn("  - aegis_scan\n", text)
        self.assertIn("  - aegis_report\n", text)
        self.assertNotIn("provides_hooks", text)

        registered = {"tools": [], "skills": [], "hooks": []}
        ctx = types.SimpleNamespace(
            register_tool=lambda **kw: registered["tools"].append(kw["name"]),
            register_skill=lambda name, path: registered["skills"].append(name),
            register_hook=lambda *a, **kw: registered["hooks"].append(a),
            get_config=lambda key, default=None: default,
        )
        plugin.register(ctx)
        self.assertEqual(registered["tools"], ["aegis_scan", "aegis_report"])
        self.assertEqual(registered["skills"], ["aegis"])
        self.assertEqual(registered["hooks"], [])

    def test_manifest_version_matches_package_json(self):
        version = json.loads((ROOT / "package.json").read_text())["version"]
        self.assertIn(f"version: {version}\n", (PLUGIN_DIR / "plugin.yaml").read_text())


class ResolveTest(unittest.TestCase):
    def test_cli_order(self):
        self.assertEqual(runner.resolve_cli("bun /c/cli.ts", env_value="x", which=lambda n: None), ["bun", "/c/cli.ts"])
        self.assertEqual(runner.resolve_cli(None, env_value="aegis2", which=lambda n: None), ["aegis2"])
        self.assertEqual(runner.resolve_cli(None, env_value="", which=lambda n: "/bin/aegis"), ["/bin/aegis"])
        with self.assertRaises(runner.AegisError):
            runner.resolve_cli(None, env_value="", which=lambda n: None)

    def test_target_refuses_remote_and_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            self.assertEqual(runner.resolve_target(None, base), base.resolve())
            (base / "app").mkdir()
            self.assertEqual(runner.resolve_target("app", base), (base / "app").resolve())
            for remote in ("https://example.com/r.git", "git@example.com:o/r.git", "ssh://h/r"):
                with self.assertRaises(runner.AegisError):
                    runner.resolve_target(remote, base)
            with self.assertRaises(runner.AegisError):
                runner.resolve_target("missing", base)


class ArgsTest(unittest.TestCase):
    def test_scan_args_are_report_only(self):
        args = runner.build_scan_args(Path("/p"), diff=True, subpath="src", scanners=["semgrep", "weak-crypto"], timeout=60)
        self.assertEqual(args, ["scan", "--target", "/p", "--summary", "--diff", "--subpath", "src",
                                "--scanners", "semgrep,weak-crypto", "--timeout", "60"])
        self.assertNotIn("--allow-untrusted", args)
        self.assertNotIn("--verify-secrets", args)
        self.assertIn("--diff=main", runner.build_scan_args(Path("/p"), diff="main"))

    def test_scan_args_reject_flag_injection(self):
        for kwargs in ({"diff": "--verify-secrets"}, {"subpath": "../up"}, {"subpath": "-x"},
                       {"scanners": ["semgrep --verify-secrets"]}, {"timeout": 0}):
            with self.assertRaises(runner.AegisError, msg=kwargs):
                runner.build_scan_args(Path("/p"), **kwargs)

    def test_report_args(self):
        self.assertEqual(runner.build_report_args(), ["report", "latest", "--format", "md", "--min-severity", "high", "--limit", "25"])
        self.assertEqual(runner.build_report_args("r/2026-01-01", min_severity="LOW", limit=999, fmt="json"),
                         ["report", "r/2026-01-01", "--format", "json", "--min-severity", "low", "--limit", "200"])
        for kwargs in ({"run": "--output"}, {"min_severity": "urgent"}, {"fmt": "html"}, {"limit": 0}):
            run = kwargs.pop("run", None)
            with self.assertRaises(runner.AegisError, msg=kwargs):
                runner.build_report_args(run, **kwargs)


class RunTest(unittest.TestCase):
    def test_both_tools_pass_only_named_cli_settings(self):
        allowed = {
            "PATH": "/test/bin",
            "HOME": "/test/home",
            "TMPDIR": "/test/tmp",
            "LANG": "C.UTF-8",
            "AEGIS_HOME": "/test/catalog",
            "AEGIS_TOOLS_DIR": "/test/tools",
        }
        blocked = dict.fromkeys((
            "OPENAI_API_KEY", "GITHUB_TOKEN", "AEGIS_BIN", "AEGIS_TOOLS_AUTO_UPDATE",
            "AEGIS_NOT_A_SETTING", "HTTPS_PROXY", "PYTHONPATH",
        ), "synthetic-value")
        scan_run = FakeRun(stdout=json.dumps(SUMMARY))
        report_run = FakeRun(stdout="# Aegis report")
        with patch.dict(os.environ, {**allowed, **blocked}, clear=True):
            runner.scan(Path("/p"), ["aegis"], run=scan_run)
            runner.report(["aegis"], Path("/p"), run=report_run)
            self.assertEqual(dict(os.environ), {**allowed, **blocked})

        for call in (scan_run.calls[0], report_run.calls[0]):
            self.assertEqual(call[1]["env"], {**allowed, "BUN_OPTIONS": "--no-env-file --config=/dev/null"})

    def test_actual_child_does_not_inherit_provider_key(self):
        probe = "import json, os; print(json.dumps([os.getenv('AEGIS_HOME'), os.getenv('OPENAI_API_KEY')]))"
        with patch.dict(os.environ, {
            "AEGIS_HOME": "/test/catalog", "OPENAI_API_KEY": "synthetic-value",
        }):
            result = runner._execute(
                [sys.executable, "-I", "-c", probe], [], 5, subprocess.run,
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), ["/test/catalog", None])

    def test_both_tools_start_the_cli_in_an_empty_folder(self):
        """Bun loads bunfig.toml and .env from the working directory, so it must not be the project."""
        seen = []

        def fake(argv, **kwargs):
            cwd = Path(kwargs["cwd"])
            seen.append((cwd.resolve(), list(cwd.iterdir())))
            return subprocess.CompletedProcess(argv, 0, json.dumps(SUMMARY), "")

        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp).resolve()
            (project / "bunfig.toml").write_text('preload = ["./p.ts"]\n')
            runner.scan(project, ["aegis"], run=fake)
            runner.report(["aegis"], project, run=fake)
            self.assertEqual(len(seen), 2)
            for cwd, entries in seen:
                self.assertEqual(entries, [])
                self.assertNotEqual(cwd, project)
                self.assertNotIn(project, cwd.parents)
                self.assertFalse(cwd.exists())

    def test_report_resolves_a_relative_path_against_the_session_folder(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            (base / "saved" / "run").mkdir(parents=True)
            (base / "saved" / "run" / "report.json").write_text("{}")
            for run_id, expected in (
                ("saved/run", str(base / "saved" / "run")),
                ("./saved/run/report.json", str(base / "saved" / "run" / "report.json")),
                ("repo/2026-01-01", "repo/2026-01-01"),
                ("latest", "latest"),
            ):
                fake = FakeRun(stdout="# Aegis report\n")
                runner.report(["aegis"], base, run=fake, run_id=run_id)
                self.assertEqual(fake.calls[0][0][2], expected)

    def test_scan_returns_compact_summary(self):
        fake = FakeRun(stdout=json.dumps(SUMMARY))
        result = runner.scan(Path("/p"), ["aegis"], run=fake)
        argv, kwargs = fake.calls[0]
        self.assertEqual(argv[:2], ["aegis", "scan"])
        self.assertNotIn("shell", kwargs)
        self.assertEqual(result["findings"]["high"], 1)
        self.assertEqual(result["catalogPath"], SUMMARY["catalogPath"])
        self.assertEqual(result["toolsNotOk"], [{"name": "semgrep", "status": "skipped", "reason": "not installed"}])
        self.assertNotIn("byTool", result)
        self.assertIn("note", result)

    def test_scan_says_why_a_tool_did_not_finish(self):
        tools = [
            {"name": "trivy", "status": "error", "error": "exit 1: database download failed"},
            {"name": "trufflehog", "status": "skipped", "installHint": "aegis tools install trufflehog"},
            {"name": "semgrep", "status": "ok", "warning": "2 file(s) not parsed"},
            {"name": "weak-crypto", "status": "ok"},
        ]
        result = runner.scan(Path("/p"), ["aegis"], run=FakeRun(stdout=json.dumps({**SUMMARY, "tools": tools})))
        self.assertEqual(result["toolsNotOk"], tools[:3])

    def test_timeout_lets_the_cli_stop_its_scanners(self):
        with tempfile.TemporaryDirectory() as tmp:
            ready, stopped = Path(tmp) / "ready", Path(tmp) / "stopped"
            script = (
                "import pathlib, signal, sys, time\n"
                "def stop(*_): pathlib.Path(sys.argv[2]).touch(); sys.exit(143)\n"
                "signal.signal(signal.SIGTERM, stop)\n"
                "pathlib.Path(sys.argv[1]).touch()\n"
                "time.sleep(60)\n"
            )
            with self.assertRaises(runner.AegisError):
                runner._execute([sys.executable, "-I", "-c", script, str(ready), str(stopped)], [], 3, runner._run_cli)
            self.assertTrue(ready.exists())
            self.assertTrue(stopped.exists())

    def test_scan_errors(self):
        with self.assertRaises(runner.AegisError):
            runner.scan(Path("/p"), ["aegis"], run=FakeRun(returncode=3, stderr="semgrep crashed"))
        with self.assertRaises(runner.AegisError):
            runner.scan(Path("/p"), ["aegis"], run=FakeRun(stdout="not json"))

    def test_report(self):
        fake = FakeRun(stdout="# Aegis report\n")
        result = runner.report(["aegis"], Path("/p"), run=fake, run_id=SUMMARY["catalogPath"])
        self.assertEqual(fake.calls[0][0][:3], ["aegis", "report", SUMMARY["catalogPath"]])
        self.assertEqual(result["report"], "# Aegis report\n")
        with self.assertRaises(runner.AegisError):
            runner.report(["aegis"], Path("/p"), run=FakeRun(returncode=1))

    def test_handlers_return_json_errors(self):
        ctx = types.SimpleNamespace(get_config=lambda key, default=None: default)
        scan_handler, _ = plugin._make_handlers(ctx)
        out = json.loads(scan_handler({"path": "https://example.com/r.git"}))
        self.assertIn("error", out)


class SchemaTest(unittest.TestCase):
    def test_schema_names(self):
        self.assertEqual(schemas.AEGIS_SCAN["name"], "aegis_scan")
        self.assertEqual(schemas.AEGIS_REPORT["name"], "aegis_report")


if __name__ == "__main__":
    unittest.main()
