export interface McpServerAudit {
  source: string;
  name: string;
  command: string;
  estimatedTokens: number;
  plaintextEnvSecrets: string[]; // key names only, NEVER values
}

export interface McpAuditReport {
  configsScanned: number;
  servers: McpServerAudit[];
  totalEstimatedTokens: number;
  secretKeyCount: number;
  parseErrors: string[]; // sources that could not be parsed
}

const SECRET_KEY_RE = /(?:API[_-]?KEY|SECRET|TOKEN|PASSWORD|PRIVATE[_-]?KEY|AUTH|CREDENTIAL|DATABASE_URL)/i;
const SECRET_VALUE_RE = /\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{24,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{24,}|xox[baprs]-[A-Za-z0-9-]{20,})\b/;

const SERVER_TOKEN_HINTS: Array<[RegExp, number]> = [
  [/github/i, 4200],
  [/playwright|puppeteer|browser/i, 3200],
  [/postgres|mysql|sqlite|sql|supabase/i, 2400],
  [/slack|linear|jira|notion/i, 2800],
  [/filesystem|fs/i, 1600],
  [/fetch|http|web/i, 1100],
  [/safeproxy|lexkurionai|memory/i, 950],
];

function estimateTokens(name: string, argsCount: number, envCount: number): number {
  for (const [re, base] of SERVER_TOKEN_HINTS) {
    if (re.test(name)) return base + argsCount * 15 + envCount * 10;
  }
  return 1200 + argsCount * 20 + envCount * 12;
}

function isPlaceholder(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed) return true;
  if (trimmed.startsWith("$") || trimmed.startsWith("${") || trimmed.startsWith("<")) return true;
  return /^(?:your_|changeme|example|placeholder|redacted|xxx+)/i.test(trimmed);
}

function findPlaintextEnvKeys(env: Record<string, unknown> | undefined): string[] {
  if (!env || typeof env !== "object") return [];
  const flagged: string[] = [];
  for (const [key, raw] of Object.entries(env)) {
    if (typeof raw !== "string" || isPlaceholder(raw)) continue;
    if (SECRET_KEY_RE.test(key) || SECRET_VALUE_RE.test(raw)) {
      flagged.push(key);
    }
  }
  return flagged.sort();
}

function serversFromMap(source: string, map: unknown): McpServerAudit[] {
  if (!map || typeof map !== "object") return [];

  const servers: McpServerAudit[] = [];
  for (const [name, entry] of Object.entries(map)) {
    if (!entry || typeof entry !== "object") continue;
    const cfg = entry as Record<string, unknown>;
    const cmd = typeof cfg.command === "string" ? cfg.command : typeof cfg.url === "string" ? cfg.url : "(unknown)";
    const args = Array.isArray(cfg.args) ? cfg.args : [];
    const env = cfg.env && typeof cfg.env === "object" ? (cfg.env as Record<string, unknown>) : undefined;
    servers.push({
      source,
      name,
      command: cmd,
      estimatedTokens: estimateTokens(`${name} ${cmd}`, args.length, env ? Object.keys(env).length : 0),
      plaintextEnvSecrets: findPlaintextEnvKeys(env),
    });
  }
  return servers;
}

function parseJsonServers(source: string, content: string, activeProjects: string[]): McpServerAudit[] {
  const parsed: unknown = JSON.parse(content);
  if (!parsed || typeof parsed !== "object") return [];
  const obj = parsed as Record<string, unknown>;
  const servers = serversFromMap(source, obj.mcpServers ?? obj.servers);
  // Claude Code keeps local-scope servers under projects.<dir>.mcpServers.
  const projects = (obj.projects ?? {}) as Record<string, { mcpServers?: unknown } | null>;
  for (const [dir, project] of Object.entries(projects)) {
    const found = serversFromMap(`${source} (${dir})`, project?.mcpServers);
    if (activeProjects.includes(dir)) servers.push(...found);
    // Other projects do not load here: list them only for plaintext secrets, at no token cost.
    else servers.push(...found.filter((s) => s.plaintextEnvSecrets.length).map((s) => ({ ...s, estimatedTokens: 0 })));
  }
  return servers;
}

/**
 * Minimal TOML parser covering `[mcp_servers.<name>]` and `[mcp_servers.<name>.env]`.
 */
function parseTomlServers(source: string, content: string): McpServerAudit[] {
  const servers = new Map<string, { command: string; argsCount: number; env: Record<string, unknown> }>();
  let current: string | null = null;
  let inEnv = false;

  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;

    const sectionMatch = line.match(/^\[mcp_servers\.([A-Za-z0-9_-]+?)(\.env)?\]$/);
    if (sectionMatch) {
      current = sectionMatch[1];
      inEnv = Boolean(sectionMatch[2]);
      if (!servers.has(current)) {
        servers.set(current, { command: "(unknown)", argsCount: 0, env: {} });
      }
      continue;
    }
    if (line.startsWith("[")) {
      current = null;
      inEnv = false;
      continue;
    }
    if (!current) continue;
    const kv = line.match(/^([A-Za-z0-9_-]+)\s*=\s*(.+)$/);
    if (!kv) continue;
    const rec = servers.get(current)!;
    const [, key, rawVal] = kv;
    const val = rawVal.trim().replace(/^["']|["']$/g, "");
    if (inEnv) {
      rec.env[key] = val;
    } else if (key === "command" || key === "url") {
      rec.command = val;
    } else if (key === "args" && rawVal.startsWith("[")) {
      rec.argsCount = rawVal === "[]" ? 0 : rawVal.split(",").length;
    }
  }

  return [...servers.entries()].map(([name, rec]) => ({
    source,
    name,
    command: rec.command,
    estimatedTokens: estimateTokens(`${name} ${rec.command}`, rec.argsCount, Object.keys(rec.env).length),
    plaintextEnvSecrets: findPlaintextEnvKeys(rec.env),
  }));
}

export function auditMcpConfigs(
  inputs: Array<{ source: string; content: string }>,
  activeProjects: string[] = [],
): McpAuditReport {
  const servers: McpServerAudit[] = [];
  const parseErrors: string[] = [];
  for (const { source, content } of inputs) {
    if (source.toLowerCase().endsWith(".toml")) {
      servers.push(...parseTomlServers(source, content));
    } else {
      try {
        servers.push(...parseJsonServers(source, content, activeProjects));
      } catch {
        parseErrors.push(source);
      }
    }
  }
  servers.sort((a, b) => b.estimatedTokens - a.estimatedTokens || a.name.localeCompare(b.name));
  return {
    configsScanned: inputs.length,
    servers,
    totalEstimatedTokens: servers.reduce((sum, s) => sum + s.estimatedTokens, 0),
    secretKeyCount: servers.reduce((sum, s) => sum + s.plaintextEnvSecrets.length, 0),
    parseErrors,
  };
}

function parseErrorNote(report: McpAuditReport): string {
  return report.parseErrors.length ? `Could not parse (not audited): ${report.parseErrors.join(", ")}` : "";
}

export function formatAsciiReport(report: McpAuditReport): string {
  if (!report.servers.length) {
    return [`LexKurion AI Guard — MCP Audit`, `Configs scanned: ${report.configsScanned}`, "No MCP servers found.", parseErrorNote(report)]
      .filter(Boolean)
      .join("\n");
  }
  const maxTok = Math.max(...report.servers.map((s) => s.estimatedTokens), 1);
  const lines = [
    "LexKurion AI Guard — MCP Token-Tax Audit (Zero-Dep, Redacted)",
    `Configs scanned: ${report.configsScanned} | Servers: ${report.servers.length} | Est. startup tokens: ~${report.totalEstimatedTokens.toLocaleString()} | Env secret alerts: ${report.secretKeyCount}`,
    "",
  ];
  for (const s of report.servers) {
    const barLen = Math.max(1, Math.round((s.estimatedTokens / maxTok) * 20));
    const bar = "#".repeat(barLen).padEnd(20, ".");
    const alert = s.plaintextEnvSecrets.length
      ? `  [ALERT env keys: ${s.plaintextEnvSecrets.join(", ")}]`
      : "";
    lines.push(`${s.name.padEnd(20)} [${bar}] ~${String(s.estimatedTokens).padStart(5)} tok  (${s.source})${alert}`);
  }
  if (report.parseErrors.length) lines.push(parseErrorNote(report));
  return lines.join("\n");
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

export function renderWebviewHtml(report: McpAuditReport): string {
  const maxTok = Math.max(...report.servers.map((s) => s.estimatedTokens), 1);
  const rows = report.servers.length
    ? report.servers
        .map((s) => {
          const pct = Math.max(4, Math.round((s.estimatedTokens / maxTok) * 100));
          const badge = s.plaintextEnvSecrets.length
            ? `<span class="alert">Plaintext env: ${escapeHtml(s.plaintextEnvSecrets.join(", "))}</span>`
            : `<span class="ok">Clean</span>`;
          return `<tr>
            <td><strong>${escapeHtml(s.name)}</strong><br/><span class="muted">${escapeHtml(s.source)}</span></td>
            <td><div class="bar-wrap"><div class="bar" style="width:${pct}%"></div></div></td>
            <td class="num">~${s.estimatedTokens.toLocaleString()} tok</td>
            <td>${badge}</td>
          </tr>`;
        })
        .join("\n")
    : `<tr><td colspan="4" class="muted">No MCP servers found in workspace or local client configs.</td></tr>`;

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; padding: 20px; color: #0f172a; background: #f8fafc; }
  h1 { margin: 0 0 6px; font-size: 20px; }
  .summary { display: flex; gap: 12px; flex-wrap: wrap; margin: 14px 0 20px; }
  .card { background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 10px 14px; }
  .card strong { display: block; font-size: 18px; }
  .card span { font-size: 12px; color: #64748b; }
  table { width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; overflow: hidden; }
  th, td { padding: 10px 12px; border-bottom: 1px solid #f1f5f9; text-align: left; font-size: 13px; }
  th { background: #f1f5f9; color: #334155; }
  .bar-wrap { width: 160px; height: 10px; background: #e2e8f0; border-radius: 99px; overflow: hidden; }
  .bar { height: 100%; background: linear-gradient(90deg, #0284c7, #6366f1); }
  .num { text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
  .muted { color: #64748b; font-size: 11px; }
  .ok { color: #047857; background: #d1fae5; padding: 2px 8px; border-radius: 99px; font-size: 11px; font-weight: 600; }
  .alert { color: #b91c1c; background: #fee2e2; padding: 2px 8px; border-radius: 99px; font-size: 11px; font-weight: 600; }
  .footer { margin-top: 16px; font-size: 12px; color: #64748b; }
  a { color: #0284c7; }
</style>
</head>
<body>
  <h1>LexKurion AI Guard — MCP Token-Tax Audit</h1>
  <div class="muted">Zero-dependency local scan. Secret values are never echoed.</div>
  ${report.parseErrors.length ? `<p class="alert">${escapeHtml(parseErrorNote(report))}</p>` : ""}
  <div class="summary">
    <div class="card"><strong>${report.configsScanned}</strong><span>Configs scanned</span></div>
    <div class="card"><strong>${report.servers.length}</strong><span>MCP servers</span></div>
    <div class="card"><strong>~${report.totalEstimatedTokens.toLocaleString()}</strong><span>Est. startup tokens</span></div>
    <div class="card"><strong>${report.secretKeyCount}</strong><span>Plaintext env alerts</span></div>
  </div>
  <table>
    <thead><tr><th>Server</th><th>Relative Cost</th><th>Est. Tokens</th><th>Secret Check</th></tr></thead>
    <tbody>${rows}</tbody>
  </table>
  <div class="footer">
    Want exact CLI auditing &amp; sync? Run <code>npx @lexkurion/mcptrim audit</code> · Zero-server inspector: <a href="https://www.lexkurion.com/mcp-token-inspector.html">lexkurion.com/mcp-token-inspector.html</a>
  </div>
</body>
</html>`;
}
