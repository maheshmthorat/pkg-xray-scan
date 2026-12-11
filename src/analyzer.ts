import { readFileSync, statSync } from 'node:fs';
import * as path from 'node:path';
import { extractStringLiterals, looksEncoded, shannonEntropy } from './entropy.ts';
import type { Finding, PkgManifest, Severity, Verdict } from './types.ts';

export interface AnalyzeMeta {
  createdAt?: string;
  maintainers: string[];
  hasRepository: boolean;
}

export interface AnalyzeResult {
  findings: Finding[];
  hooks: Record<string, string>;
  scannedFiles: string[];
}

const LIFECYCLE = ['preinstall', 'install', 'postinstall', 'prepare', 'prepublishOnly'] as const;
const SCANNABLE_RE = /\.(?:js|mjs|cjs|ts|tsx|jsx|sh|ps1|bat|cmd)$/i;
const MAX_SCAN_BYTES = 5_000_000;

const BINARY_EXTS: Record<string, Severity> = {
  '.node': 'HIGH', '.exe': 'HIGH', '.dll': 'HIGH', '.so': 'HIGH', '.dylib': 'HIGH',
  '.com': 'HIGH', '.msi': 'HIGH', '.ps1': 'MEDIUM', '.bat': 'MEDIUM', '.cmd': 'MEDIUM', '.sh': 'MEDIUM',
};

const LEVELS: Severity[] = ['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
export const SEVERITY_WEIGHTS: Record<Severity, number> = { INFO: 0, LOW: 3, MEDIUM: 8, HIGH: 18, CRITICAL: 35 };

/** Weighted 0–100 score: sum of per-finding weights, capped. */
export function scoreFindings(findings: readonly Finding[]): { score: number; verdict: Verdict } {
  const score = Math.min(100, findings.reduce((sum, f) => sum + SEVERITY_WEIGHTS[f.severity], 0));
  const has = (s: Severity): boolean => findings.some((f) => f.severity === s);
  const verdict: Verdict =
    has('CRITICAL') || score >= 80 ? 'CRITICAL'
    : has('HIGH') || score >= 50 ? 'SUSPICIOUS'
    : has('MEDIUM') || score >= 10 ? 'REVIEW'
    : 'SAFE';
  return { score, verdict };
}

interface LineRule {
  rule: string;
  severity: Severity;
  message: string;
  re: RegExp;
}

const LINE_RULES: LineRule[] = [
  { rule: 'eval', severity: 'CRITICAL', message: 'eval() executes arbitrary strings as code', re: /\beval\s*\(/ },
  { rule: 'new-function', severity: 'HIGH', message: 'new Function() compiles strings as code', re: /\bnew\s+Function\s*\(/ },
  { rule: 'vm-exec', severity: 'HIGH', message: 'node:vm code execution', re: /\b(?:runInNewContext|runInThisContext|runInContext|compileFunction)\s*\(/ },
  { rule: 'shell-exec', severity: 'HIGH', message: 'shell command execution (child_process)', re: /(?:^|[^\w$.])(?:execSync|execFileSync|spawnSync|execFile|exec|spawn)\s*\(/ },
  { rule: 'env-exfil', severity: 'HIGH', message: 'bulk serialization of process.env (exfiltration-shaped)', re: /JSON\s*\.\s*stringify\s*\(\s*process\s*\.\s*env\s*\)/ },
  { rule: 'credential-access', severity: 'HIGH', message: 'access to credential stores (.ssh/.aws/.npmrc/id_rsa)', re: /(?:id_rsa|\.ssh\b|\.aws\b|\.npmrc\b|\.gitconfig\b|\.gnupg\b)/ },
  { rule: 'dynamic-require', severity: 'MEDIUM', message: 'computed require() loads a non-literal module', re: /\brequire\s*\(\s*(?!['"`])[\w$]/ },
  { rule: 'dynamic-import', severity: 'MEDIUM', message: 'computed import() loads a non-literal module', re: /(?:^|[^\w$.])import\s*\(\s*(?!['"`])/ },
  { rule: 'child-process-import', severity: 'MEDIUM', message: 'imports node:child_process', re: /\bchild_process\b/ },
  { rule: 'shell-option', severity: 'MEDIUM', message: 'shell execution option enabled', re: /\bshell\s*:\s*(?:true|['"`][^'"`\n]*['"`])/ },
  { rule: 'base64-decode', severity: 'MEDIUM', message: 'base64 decoding (Buffer.from/atob) — inspect the payload source', re: /(?:Buffer\s*\.\s*from\s*\([^)]*['"]base64['"]|atob\s*\()/ },
  { rule: 'charcode-assembly', severity: 'MEDIUM', message: 'String.fromCharCode builds strings from char codes', re: /String\s*\.\s*fromCharCode\s*\(/ },
  { rule: 'env-enumeration', severity: 'MEDIUM', message: 'bulk enumeration of process.env', re: /(?:\{\s*\.\.\.\s*process\s*\.\s*env\b|Object\s*\.\s*(?:keys|assign|entries)\s*\([^)]*process\s*\.\s*env)/ },
  { rule: 'network-request', severity: 'MEDIUM', message: 'raw outbound network API (http/net/dgram)', re: /\b(?:https?|net|dgram)\s*\.\s*(?:request|connect|createConnection|createSocket)\s*\(/ },
  { rule: 'dns-lookup', severity: 'MEDIUM', message: 'DNS resolution call', re: /\bdns\s*\.\s*(?:resolve|lookup|promises)\b/ },
  { rule: 'env-file-access', severity: 'LOW', message: 'reads a .env file', re: /(?<!process)\.env\b/ },
  { rule: 'network-fetch', severity: 'LOW', message: 'fetch() call', re: /\bfetch\s*\(/ },
];

const URL_RE = /(?:https?|wss?):\/\/[^\s'"`)\]}<>]+/g;
const IPV4_RE = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
const ENTRY_RE = /['"]?([\w@./-]+\.(?:js|mjs|cjs|ts|tsx|jsx|sh|ps1|bat|cmd))['"]?/g;

const isIpv4 = (host: string): boolean => {
  const parts = host.split('.');
  return parts.length === 4 && parts.every((p) => /^\d+$/.test(p) && Number(p) <= 255);
};

function normalizeRel(p: string): string {
  return p.replace(/^\.\//, '').replace(/\/+$/, '');
}

/** Files referenced by a shell command string (existing tarball paths, with/without `./`). */
function referencedFiles(command: string, fileSet: Set<string>): Set<string> {
  const out = new Set<string>();
  for (const m of command.matchAll(ENTRY_RE)) {
    const rel = normalizeRel(m[1]);
    if (fileSet.has(rel)) out.add(rel);
    else if (fileSet.has(`${rel}.js`)) out.add(`${rel}.js`);
  }
  return out;
}

/** Entrypoint files from main/module/bin/exports, normalized against the tarball listing. */
function entrypointFiles(manifest: PkgManifest, fileSet: Set<string>): Set<string> {
  const out = new Set<string>();
  const consider = (v: unknown): void => {
    if (typeof v === 'string') {
      const rel = normalizeRel(v);
      if (fileSet.has(rel)) out.add(rel);
    } else if (Array.isArray(v)) {
      for (const item of v) consider(item);
    } else if (v && typeof v === 'object') {
      for (const item of Object.values(v as Record<string, unknown>)) consider(item);
    }
  };
  consider(manifest.main);
  consider(manifest.module);
  consider(manifest.bin);
  consider(manifest.exports);
  return out;
}

const truncate = (s: string, n = 120): string => {
  const oneLine = s.replace(/\s*\n\s*/g, ' ').trim();
  return oneLine.length > n ? `${oneLine.slice(0, n)}…` : oneLine;
};

/**
 * Statically analyze an extracted package directory.
 * Scans `package.json` lifecycle hooks (always), hook-referenced and entrypoint
 * files (by default), or every scannable file (`allFiles`). Findings in
 * hook-reachable files are escalated one severity level. Files without a
 * scannable extension only contribute binary/metadata findings — README and
 * `package.json` URLs are never treated as code endpoints.
 */
export function analyzePackage(
  rootDir: string,
  files: readonly string[],
  manifest: PkgManifest,
  meta: AnalyzeMeta,
  options: { allFiles?: boolean } = {},
): AnalyzeResult {
  const findings: Finding[] = [];
  const counts = new Map<string, number>();
  const fileSet = new Set(files.map(normalizeRel));

  const hooks: Record<string, string> = {};
  for (const name of LIFECYCLE) {
    const cmd = manifest.scripts?.[name];
    if (typeof cmd === 'string' && cmd.trim()) hooks[name] = cmd;
  }

  const hookFiles = new Set<string>();
  for (const cmd of Object.values(hooks)) {
    for (const f of referencedFiles(cmd, fileSet)) hookFiles.add(f);
  }
  // Selection set = hook-reachable + entrypoints; only hook-reachable files escalate.
  const reachable = new Set<string>([...hookFiles, ...entrypointFiles(manifest, fileSet)]);

  const bump = (file: string, sev: Severity): Severity => {
    if (!hookFiles.has(file)) return sev;
    return LEVELS[Math.min(LEVELS.length - 1, LEVELS.indexOf(sev) + 1)];
  };

  const add = (
    rule: string, severity: Severity, message: string, file: string,
    line: number, column: number, snippet: string, entropy?: number, cap = 3,
  ): void => {
    const key = `${file}:${rule}`;
    const count = counts.get(key) ?? 0;
    if (count >= cap) return;
    counts.set(key, count + 1);
    findings.push({
      rule, severity: bump(file, severity), message, file, line, column,
      snippet: truncate(snippet), ...(entropy !== undefined ? { entropy: Math.round(entropy * 100) / 100 } : {}),
    });
  };

  // --- Lifecycle hooks (verbatim in report; danger upgrades severity) ---
  let pkgJsonText = '';
  try {
    pkgJsonText = readFileSync(path.join(rootDir, 'package.json'), 'utf8');
  } catch {
    /* manifest was supplied programmatically; line numbers fall back to 1 */
  }
  const pkgLines = pkgJsonText.split('\n');
  for (const [name, cmd] of Object.entries(hooks)) {
    let severity: Severity = name === 'prepare' ? 'MEDIUM' : name === 'prepublishOnly' ? 'LOW' : 'HIGH';
    let note = 'runs automatically during install with user privileges';
    if (/(?:curl|wget)\b[^|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|powershell|pwsh)\b/.test(cmd)) {
      severity = 'CRITICAL';
      note = 'downloads and executes remote code (curl | shell)';
    } else if (/(?:^|\s)(?:node|nodejs|deno|bun)\s+(?:-e|--eval)\b/.test(cmd) || /\beval\b/.test(cmd)) {
      severity = 'CRITICAL';
      note = 'inline code execution in lifecycle hook';
    }
    const lineIdx = pkgLines.findIndex((l) => l.includes(`"${name}"`));
    const lineText = lineIdx >= 0 ? pkgLines[lineIdx] : '';
    add(
      'lifecycle-hook', severity, `${name} hook: ${note}`, 'package.json',
      lineIdx >= 0 ? lineIdx + 1 : 1, lineIdx >= 0 ? lineText.indexOf(`"${name}"`) + 1 : 1, cmd, undefined, Infinity,
    );
  }

  // --- Registry metadata signals ---
  if (meta.createdAt) {
    const created = Date.parse(meta.createdAt);
    if (Number.isFinite(created)) {
      const ageDays = (Date.now() - created) / 86_400_000;
      if (ageDays < 7) {
        add('new-package', 'MEDIUM', `package created ${Math.max(0, Math.floor(ageDays))} day(s) ago`, '', 0, 0, meta.createdAt, undefined, Infinity);
      }
    }
  }
  if (!meta.hasRepository) {
    add('missing-repository', 'LOW', 'no repository metadata in packument or package.json', '', 0, 0, '', undefined, Infinity);
  }
  if (meta.maintainers.length === 0) {
    add('no-maintainers', 'LOW', 'no maintainers listed in registry metadata', '', 0, 0, '', undefined, Infinity);
  }

  // --- Bundled binaries / scripts by extension ---
  for (const rel of [...fileSet].sort()) {
    const ext = path.extname(rel).toLowerCase();
    const sev = BINARY_EXTS[ext];
    if (sev) {
      add('bundled-binary', sev, `bundled executable/script file (${ext})`, rel, 0, 0, rel, undefined, Infinity);
    }
  }

  // --- Content rules over selected files ---
  const scannable = [...fileSet].sort().filter((f) => SCANNABLE_RE.test(f));
  const selected = options.allFiles ? scannable : scannable.filter((f) => reachable.has(f));

  for (const rel of selected) {
    let content: string;
    try {
      if (statSync(path.join(rootDir, rel)).size > MAX_SCAN_BYTES) continue;
      content = readFileSync(path.join(rootDir, rel), 'utf8');
    } catch {
      continue;
    }
    const lines = content.split('\n');
    lines.forEach((lineText, idx) => {
      const line = idx + 1;
      for (const rule of LINE_RULES) {
        const m = rule.re.exec(lineText);
        if (m) add(rule.rule, rule.severity, rule.message, rel, line, m.index + 1, lineText);
      }
      // Escape-sequence obfuscation volume on this line.
      const hexEscapes = lineText.match(/\\x[0-9a-fA-F]{2}/g)?.length ?? 0;
      const uniEscapes = lineText.match(/\\u[0-9a-fA-F]{4}/g)?.length ?? 0;
      const escCount = Math.max(hexEscapes, uniEscapes);
      if (escCount >= 8) {
        add('escape-obfuscation', 'MEDIUM', `${escCount} hex/unicode escapes on one line (obfuscated strings)`, rel, line, 1, lineText);
      }
      // Long single-line (minified) payloads.
      if (lineText.length > 500) {
        const h = shannonEntropy(lineText);
        if (h > 5.2) {
          add('minified-high-entropy', 'MEDIUM', 'long single line with high Shannon entropy (minified/obfuscated)', rel, line, 1, lineText, h);
        }
      }
      // URLs embedded in executable code.
      let lineHasIpUrl = false;
      for (const um of lineText.matchAll(URL_RE)) {
        const url = um[0];
        let host = '';
        try {
          host = new URL(url).hostname;
        } catch {
          continue;
        }
        const column = (um.index ?? 0) + 1;
        if (isIpv4(host) || host.startsWith('[')) {
          lineHasIpUrl = true;
          add('ip-url', 'MEDIUM', 'hardcoded IP-literal endpoint in code', rel, line, column, url);
        } else {
          add('outbound-url', 'LOW', 'hardcoded URL in executable code', rel, line, column, url);
        }
      }
      if (!lineHasIpUrl) {
        for (const im of lineText.matchAll(IPV4_RE)) {
          if (isIpv4(im[0])) {
            add('raw-ip', 'MEDIUM', 'raw IPv4 literal in code', rel, line, (im.index ?? 0) + 1, im[0]);
          }
        }
      }
      const ipv6 = lineText.match(/\[[0-9a-fA-F:]+\]/);
      if (ipv6) {
        add('raw-ip', 'MEDIUM', 'raw IPv6 literal in code', rel, line, (ipv6.index ?? 0) + 1, ipv6[0]);
      }
    });

    // High-entropy string literals (base64/hex blobs), position-accurate.
    for (const lit of extractStringLiterals(content)) {
      if (!looksEncoded(lit.value)) continue;
      const h = shannonEntropy(lit.value);
      if (h <= 5.0) continue;
      const prefix = content.slice(0, lit.index);
      const line = prefix.split('\n').length;
      const column = lit.index - prefix.lastIndexOf('\n');
      const lineStart = prefix.lastIndexOf('\n') + 1;
      add('high-entropy-string', 'HIGH', 'high-entropy encoded string literal (possible packed payload)', rel, line, column, content.slice(lineStart, content.indexOf('\n', lineStart) || undefined), h);
    }
  }

  findings.sort((a, b) => LEVELS.indexOf(b.severity) - LEVELS.indexOf(a.severity));
  return { findings, hooks, scannedFiles: selected };
}
