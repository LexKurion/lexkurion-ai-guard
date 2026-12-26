# LexKurion AI Guard

[![VS Code Marketplace](https://img.shields.io/visual-studio-marketplace/v/lexkurion.lexkurion-ai-guard?label=VS%20Code%20Marketplace&color=0284c7)](https://marketplace.visualstudio.com/items?itemName=lexkurion.lexkurion-ai-guard)
[![License: MIT](https://img.shields.io/badge/License-MIT-0284c7.svg)](LICENSE)
[![Zero Runtime Dependencies](https://img.shields.io/badge/dependencies-0-10b981.svg)](package.json)

Zero-dependency **VS Code**, **Cursor**, and **Open VSX** extension for live redacted prompt/secret leak diagnostics and MCP token-tax audits.

- **Install from VS Code Marketplace:** [marketplace.visualstudio.com/items?itemName=lexkurion.lexkurion-ai-guard](https://marketplace.visualstudio.com/items?itemName=lexkurion.lexkurion-ai-guard) (`code --install-extension lexkurion.lexkurion-ai-guard`)

<p align="center">
  <img src="./assets/demo.svg" width="820" alt="LexKurion AI Guard VS Code and Cursor demo" />
</p>

Part of the **[LexKurion Technology](https://lexkurion.com)** open-source suite (`contact@lexkurion.com`).

## Features

- **Live redacted diagnostics:** Flags private keys, AWS access keys, GitHub tokens, API keys, US SSNs, hardcoded environment secrets, and optional email PII across `.env*`, `*mcp*.json`, Markdown, YAML, TOML, and JSON files — **never echoes raw secret values**.
- **MCP token-tax audit:** Scans workspace (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`) and local client configs (`~/.claude.json`, `~/.cursor/mcp.json`, `~/.codex/config.toml`), rendering a relative token-cost bar chart and plaintext `env` key alerts.
- **Status bar quick menu:** Live alert counter in the bottom status bar.
- **PrivLab shortcut:** One-click launch to the zero-server browser workbench at [lexkurion.com/lab.html](https://www.lexkurion.com/lab.html).

## Commands

- `LexKurion AI Guard: Scan Workspace for Leaks`
- `LexKurion AI Guard: Audit MCP Token Tax & Secrets`
- `LexKurion AI Guard: Open PrivLab (Zero-Server Workbench)`

## Settings

| Setting | Default | Description |
|---|---|---|
| `lexkurionAiGuard.enableLiveDiagnostics` | `true` | Enable live diagnostics on open, edit, and save |
| `lexkurionAiGuard.includePii` | `false` | Flag email addresses as medium-severity PII findings |
| `lexkurionAiGuard.maxFileSizeKb` | `512` | Skip files larger than this size (KB) |

## Install from Release `.vsix`

Download `lexkurion-ai-guard-0.1.0.vsix` from [GitHub Releases](https://github.com/LexKurion/lexkurion-ai-guard/releases), then run:

```bash
# VS Code
code --install-extension lexkurion-ai-guard-0.1.0.vsix

# Cursor
cursor --install-extension lexkurion-ai-guard-0.1.0.vsix
```

## Publish to Marketplaces

```bash
# VS Code Marketplace (requires publisher PAT)
npx @vscode/vsce publish --no-dependencies

# Open VSX (Cursor / VSCodium / Windsurf)
npx ovsx publish lexkurion-ai-guard-0.1.0.vsix
```

## Develop

```bash
npm install
npm run typecheck
npm test
npm run package
```

## License

MIT © 2026 [LexKurion Technology](https://lexkurion.com)
