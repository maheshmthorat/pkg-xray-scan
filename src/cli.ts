import { spawn } from 'node:child_process';
import { realpathSync } from 'node:fs';
import { createInterface } from 'node:readline/promises';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import pkg from '../package.json' with { type: 'json' };
import { xrayPackage } from './index.ts';
import { formatReport } from './reporter.ts';
import type { XrayReport } from './types.ts';

/** Injectable IO seams (tests). Defaults talk to the real terminal. */
export interface CliIO {
  stdout?: (text: string) => void;
  stderr?: (text: string) => void;
  confirm?: (question: string) => Promise<boolean>;
  install?: (spec: string) => Promise<void>;
}

const HELP = `pkg-xray-scan — inspect npm tarballs for supply-chain risk before installing

Usage: pkg-xray-scan <pkg[@version]> [more pkgs...] [options]

Options:
  -i, --install        Prompt and run "npm install <pkg>" when the risk score
                       is below --threshold (never on CRITICAL verdicts)
      --threshold <n>  Install gate score 0-100 (default 50)
      --all-files      Scan every .js/.mjs/.cjs/.ts/.sh file, not just
                       lifecycle-reachable + entrypoint files
      --json           Machine-readable JSON report (CI gates)
      --strict         Exit 1 on any MEDIUM+ finding (default: HIGH+ exit 1)
  --registry <url>     npm registry base URL (default: registry.npmjs.org)
  --keep-temp          Keep the extracted temp directory for manual inspection
  --timeout <ms>       Per-request timeout (default 30000)
  -h, --help           Show this help
  -V, --version        Show version

Exit codes: 0 = no HIGH+ findings · 1 = HIGH/CRITICAL (or MEDIUM+ with
--strict, or install blocked by policy) · 2 = usage/scan error`;

function useColor(io: CliIO): boolean {
  if (io.stdout) return false; // captured/programmatic output stays plain, even under FORCE_COLOR
  if (process.env.NO_COLOR !== undefined) return false;
  if (process.env.FORCE_COLOR && process.env.FORCE_COLOR !== '0') return true;
  return process.stdout.isTTY === true;
}

async function defaultConfirm(question: string): Promise<boolean> {
  if (!process.stdin.isTTY) return false; // non-interactive: never hang waiting for input
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  try {
    const answer = await rl.question(question);
    return /^y(es)?$/i.test(answer.trim());
  } catch {
    return false;
  } finally {
    rl.close();
  }
}

function defaultInstall(spec: string): Promise<void> {
  return new Promise((resolve, reject) => {
    const child = spawn('npm', ['install', spec], { stdio: 'inherit', shell: false });
    child.on('error', reject);
    child.on('close', (code) => {
      if (code === 0) resolve();
      else reject(new Error(`npm install exited with code ${code}`));
    });
  });
}

/** Default exit policy: HIGH/CRITICAL fail; --strict also fails on MEDIUM. */
export function exitCodeForReport(report: XrayReport, strict: boolean): number {
  if (report.findings.some((f) => f.severity === 'CRITICAL' || f.severity === 'HIGH')) return 1;
  if (strict && report.findings.some((f) => f.severity === 'MEDIUM')) return 1;
  return 0;
}

/**
 * CLI entry point. Returns the process exit code.
 * `--json` prints a single report object when one package scanned cleanly,
 * otherwise `{ reports, errors }`.
 */
export async function main(argv: string[] = process.argv.slice(2), io: CliIO = {}): Promise<number> {
  const out = (s = ''): void => {
    if (io.stdout) io.stdout(s.endsWith('\n') ? s : `${s}\n`);
    else process.stdout.write(s.endsWith('\n') ? s : `${s}\n`);
  };
  const errOut = (s = ''): void => {
    if (io.stderr) io.stderr(s.endsWith('\n') ? s : `${s}\n`);
    else process.stderr.write(s.endsWith('\n') ? s : `${s}\n`);
  };

  let values: Record<string, string | boolean | undefined>;
  let positionals: string[];
  try {
    const parsed = parseArgs({
      args: argv,
      options: {
        install: { type: 'boolean', short: 'i' },
        json: { type: 'boolean' },
        strict: { type: 'boolean' },
        'all-files': { type: 'boolean' },
        'keep-temp': { type: 'boolean' },
        registry: { type: 'string' },
        threshold: { type: 'string' },
        timeout: { type: 'string' },
        help: { type: 'boolean', short: 'h' },
        version: { type: 'boolean', short: 'V' },
      },
      allowPositionals: true,
    });
    values = parsed.values;
    positionals = parsed.positionals;
  } catch (err) {
    errOut(`pkg-xray-scan: ${err instanceof Error ? err.message : String(err)}\n\n${HELP}`);
    return 2;
  }

  if (values.help) {
    out(HELP);
    return 0;
  }
  if (values.version) {
    out(`pkg-xray-scan ${pkg.version}`);
    return 0;
  }
  const specs = positionals.filter(Boolean);
  if (!specs.length) {
    errOut(HELP);
    return 2;
  }

  const threshold = values.threshold !== undefined ? Number(values.threshold) : 50;
  if (!Number.isFinite(threshold) || threshold < 0 || threshold > 100) {
    errOut('pkg-xray-scan: --threshold must be a number between 0 and 100');
    return 2;
  }
  const timeoutMs = values.timeout !== undefined ? Number(values.timeout) : undefined;
  if (timeoutMs !== undefined && (!Number.isFinite(timeoutMs) || timeoutMs <= 0)) {
    errOut('pkg-xray-scan: --timeout must be a positive number of milliseconds');
    return 2;
  }

  const json = values.json === true;
  const reports: XrayReport[] = [];
  const errors: Array<{ spec: string; error: string }> = [];
  let exit = 0;

  for (const spec of specs) {
    try {
      const report = await xrayPackage(spec, {
        registry: typeof values.registry === 'string' ? values.registry : undefined,
        timeoutMs,
        allFiles: values['all-files'] === true,
        keepTemp: values['keep-temp'] === true,
      });
      reports.push(report);
      if (!json) out(formatReport(report, { color: useColor(io) }));
      exit = Math.max(exit, exitCodeForReport(report, values.strict === true));

      if (values.install === true) {
        if (report.verdict === 'CRITICAL' || report.score >= threshold) {
          if (!json) out(`Blocked: ${spec} scored ${report.score}/100 (${report.verdict}) — not installing.`);
          exit = Math.max(exit, 1);
        } else {
          const question = `[y/N] Run npm install ${spec}? `;
          const confirmed = io.confirm ? await io.confirm(question) : await defaultConfirm(question);
          if (confirmed) {
            await (io.install ?? defaultInstall)(spec);
            if (!json) out(`Installed ${spec}.`);
          } else if (!json) {
            out(`Skipped ${spec}.`);
          }
        }
      }
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      errors.push({ spec, error: message });
      if (!json) errOut(`pkg-xray-scan: failed to scan ${spec}: ${message}`);
      exit = 2;
    }
  }

  if (json) {
    const payload = errors.length === 0 && reports.length === 1 ? reports[0] : { reports, errors };
    out(JSON.stringify(payload, null, 2));
  }
  return exit;
}

// Run only when invoked as the bin executable (not when imported by tests).
const entryPath = process.argv[1];
let isMain = false;
try {
  isMain = Boolean(entryPath) && realpathSync(entryPath) === realpathSync(fileURLToPath(import.meta.url));
} catch {
  isMain = Boolean(entryPath) && import.meta.url === pathToFileURL(entryPath).href;
}
if (isMain) {
  main().then(
    (code) => {
      process.exitCode = code;
    },
    (err: unknown) => {
      console.error(err);
      process.exitCode = 2;
    },
  );
}
