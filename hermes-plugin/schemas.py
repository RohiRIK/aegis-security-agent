"""Tool schemas for the Aegis Hermes plugin: what the model reads."""

AEGIS_SCAN = {
    "name": "aegis_scan",
    "description": (
        "Run a report-only Aegis security scan on a local folder (default: the current working "
        "directory) and return a short summary: counts by severity, tools that did not run, coverage "
        "and the catalogPath of the saved report. Aegis runs Semgrep, Trivy, TruffleHog and zizmor "
        "when installed, plus built-in rules for secrets, weak crypto, path traversal, network "
        "exposure and agent configuration. It never blocks anything and never edits files. Use it "
        "when the user asks to scan or security-check a project, then call aegis_report to read the "
        "findings. Scans can take several minutes on a large project."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "path": {
                "type": "string",
                "description": (
                    "User-authorized local folder, absolute or relative to the session working directory. "
                    "Only scan folders the user asked to scan. Git URLs are refused."
                ),
            },
            "diff": {
                "type": "string",
                "description": (
                    "Scan only changed files. 'default' compares with the default branch; any other value is the "
                    "git ref to compare with. Leave empty for a full scan."
                ),
            },
            "subpath": {
                "type": "string",
                "description": "Limit the scan to this subfolder of the target.",
            },
            "scanners": {
                "type": "array",
                "items": {"type": "string"},
                "description": (
                    "Run only these tools or built-in families, e.g. ['semgrep', 'trivy', 'weak-crypto']. "
                    "Leave empty to run everything."
                ),
            },
            "timeout": {
                "type": "integer",
                "description": "Per-tool timeout in seconds (Aegis defaults apply when empty).",
            },
        },
        "required": [],
    },
}

AEGIS_REPORT = {
    "name": "aegis_report",
    "description": (
        "Read a scan that Aegis already saved in its catalog, without running any scanner. Returns the "
        "findings worst first, as Markdown by default. Returned text can include excerpts from local "
        "files and enter model context. Use the catalogPath from aegis_scan, or 'latest'."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "run": {
                "type": "string",
                "description": "'latest' (default), a repo name, repo/date[/runId], or a catalogPath from aegis_scan.",
            },
            "min_severity": {
                "type": "string",
                "enum": ["critical", "high", "medium", "low", "info"],
                "description": "List only findings at this severity or worse (default: high).",
            },
            "limit": {
                "type": "integer",
                "description": "List at most this many findings, worst first (default 25, max 200).",
            },
            "format": {
                "type": "string",
                "enum": ["md", "json"],
                "description": "md (default) or json.",
            },
        },
        "required": [],
    },
}
