/** Finding severities, weakest to strongest. */
export type Severity = 'INFO' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

/** Overall verdict derived from the weighted score and worst finding. */
export type Verdict = 'SAFE' | 'REVIEW' | 'SUSPICIOUS' | 'CRITICAL';

/** One matched rule inside one file (or at package level when `file` is `''`). */
export interface Finding {
  /** Stable rule id, e.g. `eval`, `high-entropy-string`, `lifecycle-hook`. */
  rule: string;
  severity: Severity;
  /** Human-readable explanation of the rule. */
  message: string;
  /** POSIX-style path relative to the unpacked package root (`''` = package-level). */
  file: string;
  /** 1-based line, or 0 for package/binary-level findings. */
  line: number;
  /** 1-based column, or 0 when not applicable. */
  column: number;
  /** Truncated single-line code preview (never contains a full payload). */
  snippet: string;
  /** Shannon entropy of the matched literal, when the rule is entropy-based. */
  entropy?: number;
}

/** Subset of a registry packument we rely on. */
export interface Packument {
  name: string;
  'dist-tags': Record<string, string>;
  versions: Record<string, PkgManifest>;
  /** ISO timestamps per version, plus `created`/`modified`. */
  time?: Record<string, string>;
  maintainers?: Array<{ name: string; email?: string }>;
  description?: string;
  repository?: { type?: string; url?: string } | string;
}

/** Subset of a version manifest (`package.json` inside the tarball). */
export interface PkgManifest {
  name: string;
  version: string;
  description?: string;
  scripts?: Record<string, string>;
  main?: string;
  module?: string;
  bin?: string | Record<string, string>;
  exports?: unknown;
  repository?: { type?: string; url?: string } | string;
  dist?: {
    tarball: string;
    integrity?: string;
    shasum?: string;
  };
  [key: string]: unknown;
}

export interface XrayOptions {
  /** Registry base URL. @default 'https://registry.npmjs.org' (or `NPM_CONFIG_REGISTRY`) */
  registry?: string;
  /** Bearer token for private registries. @default `process.env.NPM_TOKEN` */
  token?: string;
  /** Per-request timeout in ms. @default 30000 */
  timeoutMs?: number;
  /** Scan every scannable file, not just lifecycle-reachable + entrypoints. @default false */
  allFiles?: boolean;
  /** Keep the temp extraction directory (report includes `tempDir`). @default false */
  keepTemp?: boolean;
  /** Hard cap on downloaded .tgz size in bytes. @default 200_000_000 */
  maxTarballBytes?: number;
  /** Hard cap on total extracted bytes. @default 500_000_000 */
  maxExtractedBytes?: number;
}

export interface XrayReport {
  /** Spec as passed in, e.g. `express@4.18.0`. */
  spec: string;
  name: string;
  version: string;
  description?: string;
  tarballUrl: string;
  /** Compressed .tgz size in bytes. */
  downloadBytes: number;
  /** Summed size of extracted regular files. */
  unpackedBytes: number;
  /** Number of extracted regular files. */
  fileCount: number;
  /** Registry `time.created` ISO string, if present. */
  createdAt?: string;
  /** ISO timestamp this version was published, if present. */
  publishedAt?: string;
  maintainers: string[];
  /** Lifecycle scripts verbatim from the manifest (may be empty). */
  hooks: Record<string, string>;
  /** Files that were content-scanned (relative paths). */
  scannedFiles: string[];
  findings: Finding[];
  /** Weighted 0–100 risk score. */
  score: number;
  verdict: Verdict;
  /** Present only with `keepTemp: true` — the caller owns cleanup. */
  tempDir?: string;
  /** Wall-clock duration of the scan in ms. */
  durationMs: number;
}
