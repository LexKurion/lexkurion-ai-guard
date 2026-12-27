import assert from "node:assert/strict";
import { test } from "node:test";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const { scanText, isHighSignalPath } = require("../dist/scanner.js");
const { auditMcpConfigs, formatAsciiReport, renderWebviewHtml } = require("../dist/mcpAudit.js");

test("detects API keys, AWS keys, GitHub tokens, PEM headers, and env secrets without echoing values", () => {
  const sample = [
    "OPENAI_API_KEY=sk-proj-1234567890abcdefghijklmnop",
    "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
    "GH=ghp_1234567890abcdefghij123456",
    "-----BEGIN RSA PRIVATE KEY-----",
    "DATABASE_URL=postgres://admin:supersecretpass@db.internal/app",
  ].join("\n");

  const findings = scanText(sample);
  const categories = new Set(findings.map((f) => f.category));
  assert.ok(categories.has("api-key"));
  assert.ok(categories.has("aws-access-key"));
  assert.ok(categories.has("github-token"));
  assert.ok(categories.has("private-key"));
  assert.ok(categories.has("environment-secret"));
  for (const f of findings) {
    assert.equal(f.redacted, true);
    assert.ok(!f.message.includes("1234567890"));
    assert.ok(!f.message.includes("supersecretpass"));
  }
});

test("leaves clean markdown and placeholders free of findings", () => {
  const clean = [
    "# Notes",
    "OPENAI_API_KEY=your_api_key_here",
    "DB_PASSWORD=${DB_PASSWORD}",
    "Contact info is omitted.",
  ].join("\n");
  assert.deepEqual(scanText(clean), []);
});

test("flags email PII only when includePii is enabled", () => {
  const text = "Reach out to alice@example.com for details.";
  assert.equal(scanText(text, { includePii: false }).length, 0);
  const hits = scanText(text, { includePii: true });
  assert.equal(hits.length, 1);
  assert.equal(hits[0].category, "email");
  assert.ok(!hits[0].message.includes("alice@example.com"));
});

test("respects ignoreCategories option", () => {
  const text = "Key: AKIAIOSFODNN7EXAMPLE";
  assert.equal(scanText(text, { ignoreCategories: ["aws-access-key"] }).length, 0);
});

test("isHighSignalPath includes env/md/mcp JSON and skips node_modules and lockfiles", () => {
  assert.equal(isHighSignalPath("/repo/.env"), true);
  assert.equal(isHighSignalPath("/repo/.cursor/mcp.json"), true);
  assert.equal(isHighSignalPath("/repo/PROMPT.md"), true);
  assert.equal(isHighSignalPath("/repo/node_modules/pkg/README.md"), false);
  assert.equal(isHighSignalPath("/repo/package-lock.json"), false);
});

test("audits JSON MCP config and flags plaintext env secret key names without values", () => {
  const json = JSON.stringify({
    mcpServers: {
      github: {
        command: "npx",
        args: ["-y", "@modelcontextprotocol/server-github"],
        env: { GITHUB_TOKEN: "ghp_secretvalue123456789012345", SAFE_FLAG: "true" },
      },
      safeproxy: {
        command: "node",
        args: ["proxy.js"],
        env: { API_KEY: "${API_KEY}" },
      },
    },
  });

  const report = auditMcpConfigs([{ source: ".mcp.json", content: json }]);
  assert.equal(report.configsScanned, 1);
  assert.equal(report.servers.length, 2);
  assert.equal(report.servers[0].name, "github");
  assert.deepEqual(report.servers[0].plaintextEnvSecrets, ["GITHUB_TOKEN"]);
  assert.equal(report.secretKeyCount, 1);
  assert.ok(report.totalEstimatedTokens > 4000);

  const ascii = formatAsciiReport(report);
  assert.ok(ascii.includes("github"));
  assert.ok(!ascii.includes("ghp_secretvalue"));
});

test("audits TOML MCP config blocks including env tables", () => {
  const toml = [
    "[mcp_servers.postgres]",
    'command = "npx"',
    'args = ["-y", "pg-mcp"]',
    "",
    "[mcp_servers.postgres.env]",
    'DATABASE_URL = "postgres://user:myrealpass@localhost/db"',
  ].join("\n");

  const report = auditMcpConfigs([{ source: "~/.codex/config.toml", content: toml }]);
  assert.equal(report.servers.length, 1);
  assert.equal(report.servers[0].name, "postgres");
  assert.deepEqual(report.servers[0].plaintextEnvSecrets, ["DATABASE_URL"]);
  assert.ok(!JSON.stringify(report).includes("myrealpass"));
});

test("renderWebviewHtml escapes server names and omits raw secrets", () => {
  const report = auditMcpConfigs([
    {
      source: "<bad>.json",
      content: JSON.stringify({
        mcpServers: { "demo<script>": { command: "node", env: { TOKEN: "sk-1234567890abcdef123456" } } },
      }),
    },
  ]);
  const html = renderWebviewHtml(report);
  assert.ok(html.includes("demo&lt;script&gt;"));
  assert.ok(!html.includes("demo<script>"));
  assert.ok(!html.includes("sk-1234567890abcdef123456"));
});

test("detects quoted JSON secret keys and encrypted or PGP key headers", () => {
  const categories = (text) => scanText(text).map((f) => f.category);
  assert.deepEqual(categories('  "OPENAI_API_KEY": "abcdefgh12345678",'), ["environment-secret"]);
  assert.deepEqual(categories('{"env":{"API_KEY":"abcdefgh12345678"}}'), ["environment-secret"]);
  assert.deepEqual(categories("-----BEGIN ENCRYPTED PRIVATE KEY-----"), ["private-key"]);
  assert.deepEqual(categories("-----BEGIN PGP PRIVATE KEY BLOCK-----"), ["private-key"]);
});

test("ordinary text and placeholders stay clean", () => {
  const text = ['token count = 1200', "API_KEY=${API_KEY}", '"API_KEY": "${API_KEY}"', '"max_token": 100000'].join("\n");
  assert.deepEqual(scanText(text, { includePii: true }), []);
});

test("stays fast on large blank and dotted input", () => {
  for (const text of ["\n".repeat(200_000), "a.".repeat(100_000)]) {
    const start = performance.now();
    scanText(text, { includePii: true });
    assert.ok(performance.now() - start < 1500);
  }
});

test("MCP audit reports unparseable configs instead of dropping them", () => {
  const report = auditMcpConfigs([{ source: ".vscode/mcp.json", content: '// c\n{"servers":{}}' }]);
  assert.deepEqual(report.parseErrors, [".vscode/mcp.json"]);
  assert.match(formatAsciiReport(report), /Could not parse.*\.vscode\/mcp\.json/);
  assert.match(renderWebviewHtml(report), /Could not parse/);
});

test("MCP audit reads per-project servers in ~/.claude.json", () => {
  const content = JSON.stringify({ projects: {
    "/here": { mcpServers: { local: { command: "x" } } },
    "/other": { mcpServers: { leaky: { command: "x", env: { API_KEY: "literal-value-123" } }, quiet: { command: "x" } } },
  } });
  const report = auditMcpConfigs([{ source: "~/.claude.json", content }], ["/here"]);
  assert.deepEqual(report.servers.map((s) => s.name).sort(), ["leaky", "local"]);
  assert.equal(report.secretKeyCount, 1);
  assert.equal(report.servers.find((s) => s.name === "leaky").estimatedTokens, 0);
});
