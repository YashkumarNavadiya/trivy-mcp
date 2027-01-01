# trivy-mcp

[![PyPI](https://img.shields.io/pypi/v/trivy-mcp.svg)](https://pypi.org/project/trivy-mcp/) [![CI](https://github.com/YashkumarNavadiya/trivy-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/YashkumarNavadiya/trivy-mcp/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE) [![MCP Registry](https://img.shields.io/badge/MCP_Registry-Published-38bdf8.svg)](https://registry.modelcontextprotocol.io/)

Token-efficient, zero-dependency MCP server for Trivy container, filesystem, IaC, and SBOM vulnerability scanning.

## Highlights

- **Zero runtime dependencies** — pure Python standard library (`urllib`, `json`, `subprocess`, `ssl`), minimal supply-chain footprint.
- **Token-efficient output** — compact structured JSON responses designed to conserve LLM context.
- **Dual transport** — `stdio` (default for desktop clients) and `--http` (Streamable HTTP on `127.0.0.1:8000/mcp`).

## Quickstart & Client Configuration

### Claude Desktop / Cursor / VS Code (`uvx`)

```json
{
  "mcpServers": {
    "trivy": {
      "command": "uvx",
      "args": [
        "trivy-mcp"
      ],
      "env": {
        "TRIVY_MCP_ALLOWED_ROOTS": "your-trivy-mcp-allowed-roots",
        "TRIVY_MCP_BIN": "your-trivy-mcp-bin"
      }
    }
  }
}
```

### CLI Usage (`pip` / `pipx`)

```bash
pip install trivy-mcp
trivy-mcp           # stdio (default)
trivy-mcp --http    # Streamable HTTP on 127.0.0.1:8000/mcp
```

## Tools (8)

| Tool | Description | Parameters |
|---|---|---|
| `trivy_status` | Check trivy binary availability | — |
| `trivy_scan` | Run Trivy scan (image, fs, config, sbom) with JSON output and dry_run | `mode`*, `target`*, `severity`, `dry_run` |
| `trivy_sbom` | Generate CycloneDX or SPDX SBOM with Trivy (supports dry_run) | `mode`*, `target`*, `format`, `dry_run` |
| `trivy_secret_scan` | Scan filesystem path for leaked secrets and misconfigurations (supports dry_run) | `path`*, `dry_run` |
| `trivy_db` | Download or inspect Trivy vulnerability database (supports dry_run) | `action`*, `dry_run` |
| `trivy_k8s` | Scan a Kubernetes cluster or context with Trivy (supports dry_run) | `context`, `severity`, `dry_run` |
| `trivy_repo` | Scan a remote git repository URL with Trivy (supports dry_run) | `repo_url`*, `severity`, `dry_run` |
| `trivy_license_scan` | Scan image or filesystem for software licenses (supports dry_run) | `mode`*, `target`*, `dry_run` |

*Parameters marked with `*` are required.*

## Environment Variables

| Variable | Required | Secret | Description |
|---|---|---|---|
| `TRIVY_MCP_ALLOWED_ROOTS` | No | No | Optional path-separated allowed root directories |
| `TRIVY_MCP_BIN` | No | No | Optional path override for trivy binary |

## Security & License

- Scanned with `bandit` and tested with `pytest` on every commit via GitHub Actions CI.
- Dependabot vulnerability alerts and automated security updates enabled.
- **License:** MIT — see [LICENSE](LICENSE).

<!-- mcp-name: io.github.YashkumarNavadiya/trivy-mcp -->
