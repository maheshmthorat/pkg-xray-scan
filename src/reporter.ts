import type { Finding, Severity, XrayReport } from './types.ts';

const SEVERITY_ORDER: Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
const ANSI: Record<string, string> = {
  CRITICAL: '\x1b[1;31m',
  HIGH: '\x1b[31m',
  MEDIUM: '\x1b[33m',
  LOW: '\x1b[32m',
  INFO: '\x1b[36m',
  SAFE: '\x1b[32m',
  REVIEW: '\x1b[33m',
  SUSPICIOUS: '\x1b[31m',
};
const RESET = '\x1b[0m';

/** Human-readable byte size (B/KB/MB/GB, one decimal). */
export function humanBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  const units = ['KB', 'MB', 'GB'];
  let value = n / 1024;
  let i = 0;
  while (value >= 1024 && i < units.length - 1) {
    value /= 1024;
    i += 1;
  }
  return `${value.toFixed(1)} ${units[i]}`;
}

function ageLabel(iso: string | undefined): string {
  if (!iso) return 'unknown age';
  const ms = Date.now() - Date.parse(iso);
  if (!Number.isFinite(ms) || ms < 0) return iso;
  const mins = Math.floor(ms / 60_000);
  if (mins < 1) return 'just now';
  if (mins < 60) return `${mins}m ago`;
  const hours = Math.floor(mins / 60);
  if (hours < 48) return `${hours}h ago`;
  return `${Math.floor(hours / 24)}d ago`;
}

function truncate(s: string, n: number): string {
  const oneLine = s.replace(/\s*\n\s*/g, ' ');
  return oneLine.length > n ? `${oneLine.slice(0, n)}…` : oneLine;
}

function locationOf(f: Finding): string {
  if (!f.file) return '(package)';
  return f.line > 0 ? `${f.file}:${f.line}${f.column > 0 ? `:${f.column}` : ''}` : f.file;
}

/**
 * Render one report as terminal text: header, hooks verbatim, findings
 * grouped by severity (file:line:column, rule, entropy, truncated preview),
 * then the weighted score + verdict. ANSI colors only when `color` is set.
 */
export function formatReport(report: XrayReport, opts: { color?: boolean } = {}): string {
  const color = (code: string, text: string): string => (opts.color ? `${code}${text}${RESET}` : text);
  const lines: string[] = [];

  lines.push(color('\x1b[1m', `${report.name}@${report.version}`));
  if (report.description) lines.push(`  ${truncate(report.description, 140)}`);
  lines.push(
    `  Tarball ${humanBytes(report.downloadBytes)} packed · ${humanBytes(report.unpackedBytes)} unpacked · ${report.fileCount} files`,
  );
  const published = report.publishedAt ?? report.createdAt;
  lines.push(
    `  Published ${published ?? 'unknown'} (${ageLabel(published)}) · Maintainers (${report.maintainers.length}): ${report.maintainers.join(', ') || '—'}`,
  );
  lines.push(`  Scanned ${report.scannedFiles.length} file(s) · ${report.tarballUrl}`);

  const hookNames = Object.keys(report.hooks);
  if (hookNames.length) {
    lines.push('', '  Lifecycle hooks:');
    for (const name of hookNames) lines.push(`    ${name}: ${truncate(report.hooks[name], 200)}`);
  }

  if (!report.findings.length) {
    lines.push('', '  No findings.');
  } else {
    for (const sev of SEVERITY_ORDER) {
      const group = report.findings.filter((f) => f.severity === sev);
      if (!group.length) continue;
      lines.push('', color(ANSI[sev], `  ${sev} (${group.length})`));
      for (const f of group) {
        const entropy = f.entropy !== undefined ? ` entropy=${f.entropy.toFixed(2)}` : '';
        lines.push(`    ${locationOf(f)}  ${f.rule} — ${f.message}${entropy}`);
        if (f.snippet) lines.push(`      ${truncate(f.snippet, 120)}`);
      }
    }
  }

  lines.push('', `  Risk score: ${color(ANSI[report.verdict] ?? '', `${report.score}/100 — ${report.verdict}`)}`);
  if (report.tempDir) lines.push(`  Temp dir kept: ${report.tempDir}`);
  return lines.join('\n');
}

/** Render multiple package reports separated by blank lines. */
export function formatReports(reports: readonly XrayReport[], opts: { color?: boolean } = {}): string {
  return reports.map((r) => formatReport(r, opts)).join('\n\n');
}
