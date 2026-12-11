import { createHash } from 'node:crypto';
import type { Packument, PkgManifest, XrayOptions } from './types.ts';

export interface ParsedSpec {
  name: string;
  /** Version, dist-tag, or range; undefined means latest. */
  spec?: string;
}

/** Parse `name`, `name@spec`, `@scope/name`, `@scope/name@spec`. */
export function parseSpec(input: string): ParsedSpec {
  const s = input.trim();
  if (!s) throw new Error('empty package spec');
  if (s.startsWith('@')) {
    const at = s.indexOf('@', 1);
    if (at < 0) return { name: s, spec: undefined };
    return { name: s.slice(0, at), spec: s.slice(at + 1) || undefined };
  }
  const at = s.indexOf('@');
  if (at < 0) return { name: s, spec: undefined };
  return { name: s.slice(0, at), spec: s.slice(at + 1) || undefined };
}

interface Semver {
  nums: [number, number, number];
  pre: string | null;
}

/** Parse `1.2.3-beta.1+build`; returns null for non-semver strings. */
export function parseVersion(v: string): Semver | null {
  const m = v.trim().replace(/^v/, '').match(/^(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+.*)?$/);
  if (!m) return null;
  return { nums: [Number(m[1]), Number(m[2] ?? 0), Number(m[3] ?? 0)], pre: m[4] ?? null };
}

function cmpNums(a: Semver['nums'], b: Semver['nums']): number {
  for (let i = 0; i < 3; i++) if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1;
  return 0;
}

/** Compare two parsed versions (prerelease < release; numeric segments numerically). */
export function compareVersions(a: Semver, b: Semver): number {
  const c = cmpNums(a.nums, b.nums);
  if (c !== 0) return c;
  if (a.pre === b.pre) return 0;
  if (!a.pre) return 1;
  if (!b.pre) return -1;
  const ap = a.pre.split('.');
  const bp = b.pre.split('.');
  for (let i = 0; i < Math.max(ap.length, bp.length); i++) {
    if (ap[i] === undefined) return -1;
    if (bp[i] === undefined) return 1;
    const an = /^\d+$/.test(ap[i]) ? Number(ap[i]) : NaN;
    const bn = /^\d+$/.test(bp[i]) ? Number(bp[i]) : NaN;
    if (!Number.isNaN(an) && !Number.isNaN(bn)) {
      if (an !== bn) return an < bn ? -1 : 1;
    } else if (ap[i] !== bp[i]) {
      return ap[i] < bp[i] ? -1 : 1;
    }
  }
  return 0;
}

function termSatisfies(v: Semver, term: string): boolean {
  const m = term.match(/^(>=|<=|>|<|=|\^|~)?\s*v?(.*)$/);
  if (!m) return false;
  const op = m[1] ?? '';
  const body = m[2];
  if (body === '' || body === '*' || body === 'x' || body === 'X') return true;
  const rawParts = body.split('-')[0].split('.');
  const level = rawParts.findIndex((p) => p === 'x' || p === 'X' || p === '*');
  const given = level === -1 ? rawParts.length : level;
  const nums: Semver['nums'] = [
    parseInt(rawParts[0], 10) || 0,
    parseInt(rawParts[1], 10) || 0,
    parseInt(rawParts[2], 10) || 0,
  ];
  const base: Semver = { nums, pre: body.includes('-') ? (body.split('-')[1] ?? null) : null };
  const ge = (s: Semver): boolean => compareVersions(v, s) >= 0;
  const lt = (s: Semver): boolean => compareVersions(v, s) < 0;
  const bumped = (s: Semver): Semver => {
    const n: Semver['nums'] = [...s.nums] as Semver['nums'];
    if (given <= 1) { n[0] += 1; n[1] = 0; n[2] = 0; }
    else if (given === 2) { n[1] += 1; n[2] = 0; }
    else { n[2] += 1; }
    return { nums: n, pre: null };
  };

  switch (op) {
    case '':
    case '=':
      if (given === 0) return true;
      if (given === 1) return v.nums[0] === nums[0];
      if (given === 2) return v.nums[0] === nums[0] && v.nums[1] === nums[1];
      return compareVersions(v, base) === 0;
    case '^': {
      if (!ge(base)) return false;
      let upper: Semver['nums'];
      if (nums[0] > 0 || given <= 1) upper = [nums[0] + 1, 0, 0];
      else if (nums[1] > 0 || given === 2) upper = [0, nums[1] + 1, 0];
      else upper = [0, 0, nums[2] + 1];
      return cmpNums(v.nums, upper) < 0;
    }
    case '~':
      if (!ge(base)) return false;
      return given <= 1 ? v.nums[0] === nums[0] : v.nums[0] === nums[0] && v.nums[1] === nums[1];
    case '>=':
      return ge(base);
    case '>':
      return given >= 3 && !body.includes('x') ? compareVersions(v, base) > 0 : ge(bumped(base));
    case '<':
      return lt(base);
    case '<=':
      return given >= 3 && !body.includes('x') ? compareVersions(v, base) <= 0 : lt(bumped(base));
    default:
      return false;
  }
}

/** True when `version` satisfies every space-separated term of `range`. */
export function satisfiesRange(version: string, range: string): boolean {
  const v = parseVersion(version);
  if (!v) return false;
  return range.trim().split(/\s+/).filter(Boolean).every((t) => termSatisfies(v, t));
}

/**
 * Resolve a spec against a packument: dist-tag first, then exact version,
 * then the highest satisfying range (prereleases excluded unless the spec
 * itself names one).
 */
export function resolveVersion(packument: Packument, spec?: string): string {
  const versions = Object.keys(packument.versions ?? {});
  const tags = packument['dist-tags'] ?? {};
  const wanted = spec?.trim() || undefined;
  if (!wanted || wanted === 'latest') {
    if (tags.latest && versions.includes(tags.latest)) return tags.latest;
    const stable = versions.filter((v) => parseVersion(v) && !parseVersion(v)?.pre);
    if (stable.length) return stable.sort((a, b) => compareVersions(parseVersion(a)!, parseVersion(b)!)).pop()!;
    throw new Error(`no stable version found for ${packument.name}`);
  }
  if (tags[wanted]) return tags[wanted];
  if (versions.includes(wanted)) return wanted;
  const candidates = versions.filter((ver) => {
    const p = parseVersion(ver);
    if (!p) return false;
    if (p.pre && !wanted.includes('-')) return false;
    return satisfiesRange(ver, wanted);
  });
  if (!candidates.length) {
    throw new Error(`no version of ${packument.name} matches "${wanted}" (tags: ${Object.keys(tags).join(', ') || 'none'})`);
  }
  return candidates.sort((a, b) => compareVersions(parseVersion(a)!, parseVersion(b)!)).pop()!;
}

const DEFAULT_REGISTRY = 'https://registry.npmjs.org';

function registryBase(opts: XrayOptions): string {
  return (opts.registry ?? process.env.NPM_CONFIG_REGISTRY ?? DEFAULT_REGISTRY).replace(/\/+$/, '');
}

function authHeaders(opts: XrayOptions, url: string): Record<string, string> {
  const token = opts.token ?? process.env.NPM_TOKEN;
  return token && url.startsWith(registryBase(opts)) ? { authorization: `Bearer ${token}` } : {};
}

function timeoutSignal(opts: XrayOptions): AbortSignal {
  return AbortSignal.timeout(opts.timeoutMs ?? 30_000);
}

/** Fetch and minimally validate a packument from the registry. */
export async function fetchPackument(name: string, opts: XrayOptions = {}): Promise<Packument> {
  const reg = registryBase(opts);
  const encoded = name.startsWith('@') ? name.replace('/', '%2f') : encodeURIComponent(name);
  const url = `${reg}/${encoded}`;
  const res = await fetch(url, { headers: { accept: 'application/json', ...authHeaders(opts, url) }, signal: timeoutSignal(opts) });
  if (!res.ok) throw new Error(`registry request failed (${res.status}) for ${name}`);
  const data = (await res.json()) as Packument;
  if (!data || typeof data !== 'object' || !data.versions) throw new Error(`invalid packument for ${name}`);
  return data;
}

/** Download a tarball URL to a Buffer, enforcing the size cap while streaming. */
export async function downloadTarball(url: string, opts: XrayOptions = {}): Promise<Buffer> {
  const max = opts.maxTarballBytes ?? 200_000_000;
  const res = await fetch(url, { headers: authHeaders(opts, url), signal: timeoutSignal(opts) });
  if (!res.ok) throw new Error(`tarball download failed (${res.status}) for ${url}`);
  const declared = Number(res.headers.get('content-length') ?? 0);
  if (declared > max) throw new Error(`tarball exceeds maximum size (${declared} bytes)`);
  const buf = Buffer.from(await res.arrayBuffer());
  if (buf.byteLength > max) throw new Error(`tarball exceeds maximum size (${buf.byteLength} bytes)`);
  return buf;
}

/**
 * Verify a downloaded tarball against the manifest: sha512 `integrity`
 * (preferred) or sha1 `shasum`. Throws on mismatch; no-ops when neither is present.
 */
export function verifyIntegrity(buf: Buffer, dist: PkgManifest['dist']): void {
  if (!dist) return;
  if (dist.integrity) {
    const expected = dist.integrity.split(/\s+/).find((s) => s.startsWith('sha512-'))?.slice('sha512-'.length);
    if (expected) {
      const actual = createHash('sha512').update(buf).digest('base64');
      if (actual !== expected) throw new Error('tarball integrity mismatch (sha512)');
      return;
    }
  }
  if (dist.shasum) {
    const actual = createHash('sha1').update(buf).digest('hex');
    if (actual !== dist.shasum.toLowerCase()) throw new Error('tarball integrity mismatch (sha1)');
  }
}

export interface ResolvedPackage {
  name: string;
  version: string;
  manifest: PkgManifest;
  packument: Packument;
  tarballUrl: string;
}

/** Parse a spec, fetch its packument, and resolve the concrete manifest + tarball URL. */
export async function resolvePackage(input: string, opts: XrayOptions = {}): Promise<ResolvedPackage> {
  const { name, spec } = parseSpec(input);
  const packument = await fetchPackument(name, opts);
  const version = resolveVersion(packument, spec);
  const manifest = packument.versions[version];
  if (!manifest?.dist?.tarball) throw new Error(`no tarball available for ${name}@${version}`);
  const tarballUrl = /^https?:\/\//.test(manifest.dist.tarball)
    ? manifest.dist.tarball
    : new URL(manifest.dist.tarball, `${registryBase(opts)}/`).toString();
  return { name, version, manifest, packument, tarballUrl };
}
