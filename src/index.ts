import { mkdtemp, rm } from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';
import { analyzePackage, scoreFindings } from './analyzer.ts';
import { downloadTarball, resolvePackage, verifyIntegrity } from './fetcher.ts';
import { untarBuffer } from './untar.ts';
import type { XrayOptions, XrayReport } from './types.ts';

export { fetchPackument, parseSpec, resolveVersion } from './fetcher.ts';
export { shannonEntropy } from './entropy.ts';
export { parseTar, untarBuffer } from './untar.ts';
export { formatReport, formatReports } from './reporter.ts';
export { analyzePackage, scoreFindings } from './analyzer.ts';
export type {
  Finding,
  Packument,
  PkgManifest,
  Severity,
  Verdict,
  XrayOptions,
  XrayReport,
} from './types.ts';

/**
 * Fetch a package tarball into an isolated temp directory (integrity-verified,
 * never executing any package code), statically analyze it, and return a
 * structured risk report. The temp directory is removed afterwards unless
 * `keepTemp` is set (then `report.tempDir` tells you where it is).
 *
 * @example
 * const report = await xrayPackage('some-pkg@1.2.3', { allFiles: true });
 * console.log(report.verdict, report.score); // 'SUSPICIOUS', 62
 * console.log(report.findings);
 */
export async function xrayPackage(spec: string, options: XrayOptions = {}): Promise<XrayReport> {
  const started = Date.now();
  const resolved = await resolvePackage(spec, options);
  const buf = await downloadTarball(resolved.tarballUrl, options);
  verifyIntegrity(buf, resolved.manifest.dist);

  const tempDir = await mkdtemp(path.join(os.tmpdir(), 'pkg-xray-scan-'));
  try {
    const { files, totalBytes } = await untarBuffer(buf, tempDir, {
      maxTotalBytes: options.maxExtractedBytes,
    });
    const { packument, manifest } = resolved;
    const result = analyzePackage(tempDir, files, manifest, {
      createdAt: packument.time?.created,
      maintainers: (packument.maintainers ?? []).map((m) => m.name),
      hasRepository: Boolean(packument.repository || manifest.repository),
    }, { allFiles: options.allFiles });
    const { score, verdict } = scoreFindings(result.findings);

    return {
      spec,
      name: resolved.name,
      version: resolved.version,
      description: manifest.description ?? packument.description,
      tarballUrl: resolved.tarballUrl,
      downloadBytes: buf.byteLength,
      unpackedBytes: totalBytes,
      fileCount: files.length,
      createdAt: packument.time?.created,
      publishedAt: packument.time?.[resolved.version],
      maintainers: (packument.maintainers ?? []).map((m) => m.name),
      hooks: result.hooks,
      scannedFiles: result.scannedFiles,
      findings: result.findings,
      score,
      verdict,
      ...(options.keepTemp ? { tempDir } : {}),
      durationMs: Date.now() - started,
    };
  } finally {
    if (!options.keepTemp) {
      await rm(tempDir, { recursive: true, force: true }).catch(() => undefined);
    }
  }
}
