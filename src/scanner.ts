export type Severity = "low" | "medium" | "high";

export interface LeakFinding {
  line: number; // 0-indexed for VS Code diagnostics
  column: number; // 0-indexed
  endColumn: number;
  category: string;
  severity: Severity;
  message: string;
  redacted: true;
}

export interface ScanOptions {
  includePii?: boolean;
  ignoreCategories?: string[];
}

interface RuleDef {
  category: string;
  pattern: RegExp;
  severity: Severity;
  label: string;
  pii?: boolean;
}

const RULES: RuleDef[] = [
  {
    category: "private-key",
    pattern: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----/g,
    severity: "high",
    label: "Private key block detected (value redacted)",
  },
  {
    category: "aws-access-key",
    pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    severity: "high",
    label: "AWS access key ID detected (value redacted)",
  },
  {
    category: "github-token",
    pattern: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{30,})\b/g,
    severity: "high",
    label: "GitHub token detected (value redacted)",
  },
  {
    category: "api-key",
    pattern: /\b(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{30,}|xox[baprs]-[A-Za-z0-9-]{20,})\b/g,
    severity: "high",
    label: "API key or bearer token detected (value redacted)",
  },
  {
    category: "us-ssn",
    pattern: /\b\d{3}-\d{2}-\d{4}\b/g,
    severity: "high",
    label: "Potential US SSN pattern detected (value redacted)",
  },
  {
    category: "environment-secret",
    pattern:
      /^[ \t]*(?:export[ \t]+)?[A-Z0-9_]*(?:API[_-]?KEY|SECRET(?:[_-]?(?:ACCESS[_-]?)?KEY)?|TOKEN|PASSWORD|PRIVATE[_-]?KEY|DATABASE_URL)\s*[:=]\s*(?:"(?!your_|changeme|example|<|\$)[^"\n]{6,}"|'(?!your_|changeme|example|<|\$)[^'\n]{6,}'|(?!your_|changeme|example|<|\$)[^\s"'#`]{6,})/gim,
    severity: "high",
    label: "Hardcoded environment secret detected (value redacted)",
  },
  {
    // Quoted keys (JSON and similar); only quoted values, so numeric settings stay clean.
    category: "environment-secret",
    pattern:
      /["'][A-Z0-9_]*(?:API[_-]?KEY|SECRET(?:[_-]?(?:ACCESS[_-]?)?KEY)?|TOKEN|PASSWORD|PRIVATE[_-]?KEY|DATABASE_URL)["'][ \t]*:[ \t]*(?:"(?!your_|changeme|example|<|\$)[^"\n]{6,}"|'(?!your_|changeme|example|<|\$)[^'\n]{6,}')/gi,
    severity: "high",
    label: "Hardcoded environment secret detected (value redacted)",
  },
  {
    category: "email",
    pattern: /\b[A-Z0-9._%+-]{1,64}@[A-Z0-9.-]{1,253}\.[A-Z]{2,}\b/gi,
    severity: "medium",
    label: "Email address detected (PII redacted)",
    pii: true,
  },
];

const HIGH_SIGNAL_FILE = /(?:^|\/)(?:\.env(?:\.[^/]+)?|.*mcp.*\.json|settings\.json|config\.toml|.*\.(?:md|txt|yaml|yml|toml|json))$/i;

export function isHighSignalPath(filePath: string): boolean {
  const normalized = filePath.replace(/\\/g, "/");
  if (/(?:^|\/)(?:node_modules|\.git|dist|out|build)\//.test(normalized)) return false;
  if (/(?:^|\/)package-lock\.json$/i.test(normalized)) return false;
  return HIGH_SIGNAL_FILE.test(normalized);
}

function offsetToLineCol(text: string, offset: number): { line: number; column: number } {
  let line = 0;
  let lastNl = -1;
  for (let i = 0; i < offset; i++) {
    if (text.charCodeAt(i) === 10) {
      line++;
      lastNl = i;
    }
  }
  return { line, column: offset - lastNl - 1 };
}

/**
 * Scan text for secret/prompt leaks without ever echoing matched secret values.
 */
export function scanText(text: string, options: ScanOptions = {}): LeakFinding[] {
  const ignored = new Set(options.ignoreCategories ?? []);
  const findings: LeakFinding[] = [];

  for (const rule of RULES) {
    if (ignored.has(rule.category)) continue;
    if (rule.pii && !options.includePii) continue;

    const regex = new RegExp(rule.pattern.source, rule.pattern.flags);
    for (const match of text.matchAll(regex)) {
      const start = match.index ?? 0;
      const raw = match[0];
      // Skip obvious placeholders in key=value assignments
      if (rule.category === "environment-secret" && /example|placeholder|redacted|\$\{/i.test(raw)) {
        continue;
      }
      const pos = offsetToLineCol(text, start);
      const firstLineLen = raw.split("\n")[0].length;
      findings.push({
        line: pos.line,
        column: pos.column,
        endColumn: pos.column + Math.max(1, firstLineLen),
        category: rule.category,
        severity: rule.severity,
        message: `[${rule.category}] ${rule.label}`,
        redacted: true,
      });
    }
  }

  return findings.sort((a, b) => a.line - b.line || a.column - b.column || a.category.localeCompare(b.category));
}
