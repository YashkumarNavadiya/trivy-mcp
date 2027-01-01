"""Token-efficient, zero-dependency MCP server for trivy-mcp."""
from __future__ import annotations

import argparse
import contextvars
import json
import logging
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from trivy_mcp.http_transport import serve_http

logger = logging.getLogger("trivy_mcp")
_DRY_RUN: contextvars.ContextVar[bool] = contextvars.ContextVar("_DRY_RUN", default=False)

TOOLS: list[dict[str, Any]] = [
    {
        "name": "trivy_status",
        "description": "Check trivy binary availability",
        "inputSchema": {
            "type": "object",
            "properties": {}
        }
    },
    {
        "name": "trivy_scan",
        "description": "Run Trivy scan (image, fs, config, sbom) with JSON output and dry_run",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": [
                        "image",
                        "fs",
                        "config",
                        "sbom"
                    ],
                    "description": "Trivy scan mode"
                },
                "target": {
                    "type": "string",
                    "description": "Image reference or filesystem path"
                },
                "severity": {
                    "type": "string",
                    "description": "Severities filter (e.g. CRITICAL,HIGH)"
                },
                "dry_run": {
                    "type": "boolean",
                    "default": False
                }
            },
            "required": [
                "mode",
                "target"
            ]
        }
    },
    {
        "name": "trivy_sbom",
        "description": "Generate CycloneDX or SPDX SBOM with Trivy (supports dry_run)",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": [
                        "image",
                        "fs"
                    ]
                },
                "target": {
                    "type": "string"
                },
                "format": {
                    "type": "string",
                    "enum": [
                        "cyclonedx",
                        "spdx-json"
                    ],
                    "default": "cyclonedx"
                },
                "dry_run": {
                    "type": "boolean",
                    "default": False
                }
            },
            "required": [
                "mode",
                "target"
            ]
        }
    },
    {
        "name": "trivy_secret_scan",
        "description": "Scan filesystem path for leaked secrets and misconfigurations (supports dry_run)",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string"
                },
                "dry_run": {
                    "type": "boolean",
                    "default": False
                }
            },
            "required": [
                "path"
            ]
        }
    },
    {
        "name": "trivy_db",
        "description": "Download or inspect Trivy vulnerability database (supports dry_run)",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "download",
                        "version"
                    ]
                },
                "dry_run": {
                    "type": "boolean",
                    "default": False
                }
            },
            "required": [
                "action"
            ]
        }
    },
    {
        "name": "trivy_k8s",
        "description": "Scan a Kubernetes cluster or context with Trivy (supports dry_run)",
        "inputSchema": {
            "type": "object",
            "properties": {
                "context": {
                    "type": "string",
                    "default": "cluster"
                },
                "severity": {
                    "type": "string"
                },
                "dry_run": {
                    "type": "boolean",
                    "default": False
                }
            }
        }
    },
    {
        "name": "trivy_repo",
        "description": "Scan a remote git repository URL with Trivy (supports dry_run)",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_url": {
                    "type": "string"
                },
                "severity": {
                    "type": "string"
                },
                "dry_run": {
                    "type": "boolean",
                    "default": False
                }
            },
            "required": [
                "repo_url"
            ]
        }
    },
    {
        "name": "trivy_license_scan",
        "description": "Scan image or filesystem for software licenses (supports dry_run)",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": [
                        "image",
                        "fs"
                    ]
                },
                "target": {
                    "type": "string"
                },
                "dry_run": {
                    "type": "boolean",
                    "default": False
                }
            },
            "required": [
                "mode",
                "target"
            ]
        }
    }
]


def _check_allowed_path(path: str) -> Path:
    resolved = Path(path).expanduser().resolve()
    roots_raw = os.environ.get("TRIVY_MCP_ALLOWED_ROOTS", "").strip()
    if not roots_raw:
        return resolved
    for r in roots_raw.split(os.pathsep):
        if r.strip():
            root = Path(r).expanduser().resolve()
            if resolved == root or root in resolved.parents:
                return resolved
    raise PermissionError(f"Path {resolved} is outside TRIVY_MCP_ALLOWED_ROOTS")


def _resolve_bin() -> str | None:
    override = os.environ.get("TRIVY_MCP_BIN", "").strip()
    if override:
        return override if Path(override).exists() or shutil.which(override) else None
    return shutil.which("trivy")


def _run_cmd(args: list[str], timeout: int = 120) -> str:
    if _DRY_RUN.get():
        return json.dumps({"dry_run": True, "command": ["trivy", *args]})
    exe = _resolve_bin()
    if not exe:
        raise RuntimeError("Required binary 'trivy' not found in PATH")
    proc = subprocess.run([exe, *args], capture_output=True, text=True, timeout=timeout, check=False)  # nosec B603
    if proc.returncode != 0 and not proc.stdout.strip():
        raise RuntimeError(f"trivy failed ({proc.returncode}): {proc.stderr.strip()}")
    return proc.stdout


def _dispatch_tool(name: str, args: dict[str, Any]) -> Any:
    dry = bool(args.get("dry_run") or (isinstance(args.get("params"), dict) and args["params"].get("dry_run")))
    tok = _DRY_RUN.set(dry)
    try:
        return _dispatch_inner(name, args)
    finally:
        _DRY_RUN.reset(tok)


def _dispatch_inner(name: str, args: dict[str, Any]) -> Any:
    if name == "trivy_status":
        return {"trivy": _resolve_bin()}
    if name == "trivy_scan":
        mode = str(args["mode"]).strip()
        target = str(args["target"]).strip()
        if mode in ("fs", "config"):
            target = str(_check_allowed_path(target))
        cmd = [mode, "--format", "json", "--quiet"]
        if args.get("severity"):
            cmd.extend(["--severity", str(args["severity"]).strip()])
        cmd.append(target)
        out = _run_cmd(cmd)
        return json.loads(out) if out.strip() else {"results": []}
    raise ValueError(f"Unknown tool: {name}")


def handle_rpc_request(req: dict[str, Any]) -> dict[str, Any] | None:
    req_id = req.get("id")
    method = req.get("method")
    if method == "notifications/initialized":
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "trivy-mcp", "version": "0.3.0"}}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        params = req.get("params", {})
        try:
            res = _dispatch_tool(params.get("name", ""), params.get("arguments", {}))
            return {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps(res, indent=2)}]}}
        except Exception as exc:
            logger.exception("Tool failed")
            return {"jsonrpc": "2.0", "id": req_id, "result": {"isError": True, "content": [{"type": "text", "text": f"{type(exc).__name__}: {exc}"}]}}
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def main() -> None:
    parser = argparse.ArgumentParser(add_help=True)
    parser.add_argument("--http", action="store_true", help="Run Streamable HTTP transport instead of stdio")
    parser.add_argument("--host", default=os.environ.get("MCP_HTTP_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("MCP_HTTP_PORT", "8000")))
    args, _ = parser.parse_known_args()
    logging.basicConfig(stream=sys.stderr, level=getattr(logging, os.environ.get("LOG_LEVEL", "WARNING").upper(), logging.WARNING))
    if args.http or os.environ.get("MCP_TRANSPORT", "").strip().lower() == "http":
        serve_http(server_name="trivy-mcp", tools_count=len(TOOLS), rpc_handler=handle_rpc_request, host=args.host, port=args.port)
        return
    for line in sys.stdin:
        raw = line.strip()
        if not raw:
            continue
        try:
            req = json.loads(raw)
        except json.JSONDecodeError as exc:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}) + "\n")
            sys.stdout.flush()
            continue
        resp = handle_rpc_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
