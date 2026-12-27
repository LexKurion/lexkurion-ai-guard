import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import * as vscode from "vscode";
import { auditMcpConfigs, formatAsciiReport, renderWebviewHtml } from "./mcpAudit";
import { isHighSignalPath, scanText, type Severity } from "./scanner";

const PRIVLAB_URL = "https://www.lexkurion.com/lab.html";

function toVsSeverity(severity: Severity): vscode.DiagnosticSeverity {
  if (severity === "high") return vscode.DiagnosticSeverity.Error;
  if (severity === "medium") return vscode.DiagnosticSeverity.Warning;
  return vscode.DiagnosticSeverity.Information;
}

function getConfig() {
  const cfg = vscode.workspace.getConfiguration("lexkurionAiGuard");
  return {
    enableLive: cfg.get<boolean>("enableLiveDiagnostics", true),
    includePii: cfg.get<boolean>("includePii", false),
    maxFileSizeBytes: cfg.get<number>("maxFileSizeKb", 512) * 1024,
  };
}

function collectLocalMcpConfigs(): Array<{ source: string; content: string }> {
  const home = os.homedir();
  const candidates: Array<{ source: string; file: string }> = [
    { source: "~/.claude.json", file: path.join(home, ".claude.json") },
    { source: "~/.cursor/mcp.json", file: path.join(home, ".cursor", "mcp.json") },
    { source: "~/.codex/config.toml", file: path.join(home, ".codex", "config.toml") },
  ];

  for (const folder of vscode.workspace.workspaceFolders ?? []) {
    candidates.push(
      { source: `${folder.name}/.mcp.json`, file: path.join(folder.uri.fsPath, ".mcp.json") },
      { source: `${folder.name}/.cursor/mcp.json`, file: path.join(folder.uri.fsPath, ".cursor", "mcp.json") },
      { source: `${folder.name}/.vscode/mcp.json`, file: path.join(folder.uri.fsPath, ".vscode", "mcp.json") },
    );
  }

  const found: Array<{ source: string; content: string }> = [];
  for (const item of candidates) {
    try {
      if (fs.existsSync(item.file) && fs.statSync(item.file).isFile()) {
        found.push({ source: item.source, content: fs.readFileSync(item.file, "utf8") });
      }
    } catch {
      // Skip unreadable files safely
    }
  }
  return found;
}

export function activate(context: vscode.ExtensionContext): void {
  const diagnostics = vscode.languages.createDiagnosticCollection("LexKurion AI Guard");
  const output = vscode.window.createOutputChannel("LexKurion AI Guard");
  const statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 50);
  statusBar.command = "lexkurionAiGuard.quickMenu";
  context.subscriptions.push(diagnostics, output, statusBar);

  let totalAlerts = 0;
  let debounceTimer: NodeJS.Timeout | undefined;

  function updateStatusBar(): void {
    if (totalAlerts > 0) {
      statusBar.text = `$(warning) LexKurion Guard: ${totalAlerts}`;
      statusBar.tooltip = `${totalAlerts} redacted leak finding(s). Click for LexKurion AI Guard actions.`;
    } else {
      statusBar.text = "$(shield) LexKurion Guard";
      statusBar.tooltip = "No leaks detected in scanned files. Click for LexKurion AI Guard actions.";
    }
    statusBar.show();
  }

  function recountAlerts(): void {
    let count = 0;
    diagnostics.forEach((_uri, list) => {
      count += list.length;
    });
    totalAlerts = count;
    updateStatusBar();
  }

  function scanDocument(doc: vscode.TextDocument): void {
    const cfg = getConfig();
    if (!cfg.enableLive) return;
    if (doc.uri.scheme !== "file") return;
    if (!isHighSignalPath(doc.uri.fsPath)) return;

    const text = doc.getText();
    if (Buffer.byteLength(text, "utf8") > cfg.maxFileSizeBytes) return;

    const findings = scanText(text, { includePii: cfg.includePii });
    const items = findings.map((f) => {
      const range = new vscode.Range(f.line, f.column, f.line, f.endColumn);
      const diag = new vscode.Diagnostic(range, f.message, toVsSeverity(f.severity));
      diag.source = "LexKurion AI Guard";
      diag.code = f.category;
      return diag;
    });
    diagnostics.set(doc.uri, items);
    recountAlerts();
  }

  async function scanWorkspace(): Promise<void> {
    const cfg = getConfig();
    diagnostics.clear();
    const files = await vscode.workspace.findFiles(
      "**/{.env,.env.*,*mcp*.json,*.md,*.txt,*.yaml,*.yml,*.toml,*.json}",
      "**/{node_modules,.git,dist,out,build,package-lock.json}/**",
      500,
    );

    let scanned = 0;
    let totalFindings = 0;
    output.clear();
    output.appendLine("LexKurion AI Guard — Workspace Leak Scan (values redacted)");

    for (const uri of files) {
      if (!isHighSignalPath(uri.fsPath)) continue;
      try {
        const stat = await vscode.workspace.fs.stat(uri);
        if (stat.size > cfg.maxFileSizeBytes) continue;
        const raw = await vscode.workspace.fs.readFile(uri);
        const text = Buffer.from(raw).toString("utf8");
        const findings = scanText(text, { includePii: cfg.includePii });
        scanned++;
        if (findings.length) {
          totalFindings += findings.length;
          const items = findings.map((f) => {
            const range = new vscode.Range(f.line, f.column, f.line, f.endColumn);
            const diag = new vscode.Diagnostic(range, f.message, toVsSeverity(f.severity));
            diag.source = "LexKurion AI Guard";
            diag.code = f.category;
            output.appendLine(`${uri.fsPath}:${f.line + 1}:${f.column + 1} ${f.message}`);
            return diag;
          });
          diagnostics.set(uri, items);
        }
      } catch {
        // Ignore binary or unreadable files
      }
    }

    recountAlerts();
    output.appendLine(`\nScanned ${scanned} file(s). Found ${totalFindings} redacted finding(s).`);
    output.show(true);
    vscode.window.showInformationMessage(
      `LexKurion AI Guard scanned ${scanned} file(s): ${totalFindings} finding(s) found.`,
    );
  }

  function auditMcp(): void {
    const configs = collectLocalMcpConfigs();
    const report = auditMcpConfigs(configs, (vscode.workspace.workspaceFolders ?? []).map((f) => f.uri.fsPath));
    output.clear();
    output.appendLine(formatAsciiReport(report));
    output.show(true);

    const panel = vscode.window.createWebviewPanel(
      "lexkurionMcpAudit",
      "LexKurion AI Guard — MCP Token Audit",
      vscode.ViewColumn.One,
      { enableScripts: false },
    );
    panel.webview.html = renderWebviewHtml(report);
  }

  context.subscriptions.push(
    vscode.commands.registerCommand("lexkurionAiGuard.scanWorkspace", scanWorkspace),
    vscode.commands.registerCommand("lexkurionAiGuard.auditMcp", auditMcp),
    vscode.commands.registerCommand("lexkurionAiGuard.openPrivLab", () => {
      void vscode.env.openExternal(vscode.Uri.parse(PRIVLAB_URL));
    }),
    vscode.commands.registerCommand("lexkurionAiGuard.quickMenu", async () => {
      const picked = await vscode.window.showQuickPick([
        { label: "$(search) Scan Workspace for Leaks", id: "scan" },
        { label: "$(graph) Audit MCP Token Tax & Secrets", id: "mcp" },
        { label: "$(globe) Open PrivLab (Zero-Server Workbench)", id: "lab" },
      ]);
      if (!picked) return;
      if (picked.id === "scan") await scanWorkspace();
      if (picked.id === "mcp") auditMcp();
      if (picked.id === "lab") await vscode.env.openExternal(vscode.Uri.parse(PRIVLAB_URL));
    }),
    vscode.workspace.onDidOpenTextDocument(scanDocument),
    vscode.workspace.onDidSaveTextDocument(scanDocument),
    vscode.workspace.onDidChangeTextDocument((event) => {
      if (debounceTimer) clearTimeout(debounceTimer);
      debounceTimer = setTimeout(() => scanDocument(event.document), 300);
    }),
  );

  for (const doc of vscode.workspace.textDocuments) {
    scanDocument(doc);
  }
  updateStatusBar();
}

export function deactivate(): void {
  // Subscriptions are disposed automatically by VS Code
}
