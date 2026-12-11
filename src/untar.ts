import { mkdir, writeFile } from 'node:fs/promises';
import * as path from 'node:path';
import { gunzipSync } from 'node:zlib';

/** One parsed tar entry. `data` aliases the decompressed buffer (avoid retaining long-term). */
export interface TarEntry {
  /** Entry name after pax/GNU-longname/prefix resolution (still includes any `package/` prefix). */
  name: string;
  size: number;
  /** Raw typeflag byte as a character: '0' file, '5' directory, '2' symlink, 'x' pax (already consumed). */
  typeflag: string;
  data: Buffer;
}

export interface UntarResult {
  /** Extracted regular files, POSIX paths relative to the destination (npm `package/` prefix stripped). */
  files: string[];
  /** Sum of extracted regular-file sizes. */
  totalBytes: number;
}

const readStr = (buf: Buffer, start: number, len: number): string =>
  buf.toString('utf8', start, start + len).split('\0')[0];

/** Octal size field, with base-256 (binary) support for oversized entries. */
function readSize(buf: Buffer, start: number, len: number): number {
  const first = buf[start];
  if (first & 0x80) {
    let n = first & 0x7f;
    for (let i = 1; i < len; i++) n = n * 256 + buf[start + i];
    return n;
  }
  const text = buf.toString('utf8', start, start + len).trim();
  const n = parseInt(text || '0', 8);
  return Number.isFinite(n) && n >= 0 ? n : 0;
}

/** Parse pax extended-header records (`<len> <key>=<value>\n`), returning path overrides. */
function parsePaxPath(data: Buffer): string | undefined {
  const text = data.toString('latin1');
  let pos = 0;
  let result: string | undefined;
  while (pos < text.length) {
    const space = text.indexOf(' ', pos);
    if (space < 0) break;
    const len = parseInt(text.slice(pos, space), 10);
    if (!Number.isFinite(len) || len <= 0) break;
    const record = text.slice(space + 1, pos + len - 1); // strip trailing \n
    const eq = record.indexOf('=');
    if (eq > 0 && record.slice(0, eq) === 'path') {
      result = Buffer.from(record.slice(eq + 1), 'latin1').toString('utf8');
    }
    pos += len;
  }
  return result;
}

/**
 * Parse a decompressed tar buffer into entries. Handles USTAR prefix fields,
 * GNU longname (`L`) and pax extended headers (`x`, path overrides).
 * This is a pure parser — path safety is enforced by `untarBuffer`.
 */
export function parseTar(tar: Buffer): TarEntry[] {
  const entries: TarEntry[] = [];
  let offset = 0;
  let longName: string | undefined;
  let paxPath: string | undefined;

  while (offset + 512 <= tar.length) {
    if (tar[offset] === 0) break; // zero block: end of archive
    const name = readStr(tar, offset, 100);
    const size = readSize(tar, offset + 124, 12);
    const typeflag = String.fromCharCode(tar[offset + 156] || 0x30);
    const magic = readStr(tar, offset + 257, 5);
    const prefix = magic.startsWith('ustar') ? readStr(tar, offset + 345, 155) : '';
    const dataStart = offset + 512;
    if (dataStart + size > tar.length) {
      throw new Error(`truncated tar entry: ${name}`);
    }
    const data = tar.subarray(dataStart, dataStart + size);
    offset = dataStart + Math.ceil(size / 512) * 512;

    if (typeflag === 'L') {
      longName = data.toString('utf8').split('\0')[0];
      continue;
    }
    if (typeflag === 'x') {
      paxPath = parsePaxPath(data) ?? paxPath;
      continue;
    }
    if (typeflag === 'g') continue; // global pax header: nothing we need
    const resolved = paxPath ?? longName ?? (prefix ? `${prefix}/${name}` : name);
    longName = undefined;
    paxPath = undefined;
    if (resolved) entries.push({ name: resolved, size, typeflag, data });
  }
  return entries;
}

/** Strip tarball conventions (`./`, npm's `package/` prefix) and resolve safely inside `destRoot`. */
function safeDest(destRoot: string, entryName: string): { dest: string; rel: string } | null {
  let rel = entryName.replace(/^\.\//, '');
  if (rel.startsWith('package/')) rel = rel.slice('package/'.length);
  if (!rel || rel === '.') return null;
  if (path.isAbsolute(rel)) throw new Error(`unsafe tar entry (absolute path): ${entryName}`);
  const root = path.resolve(destRoot);
  const dest = path.resolve(root, rel);
  if (dest !== root && !dest.startsWith(root + path.sep)) {
    throw new Error(`unsafe tar entry (path traversal): ${entryName}`);
  }
  return { dest, rel: rel.split(path.sep).join('/') };
}

/**
 * Gunzip + extract a `.tgz` buffer into `destDir`. Symlinks/hardlinks and
 * device entries are skipped (never created), absolute/traversal paths throw,
 * and total size/file count are capped (zip-bomb guard). No package code runs.
 */
export async function untarBuffer(
  tgz: Buffer,
  destDir: string,
  opts: { maxTotalBytes?: number; maxFiles?: number } = {},
): Promise<UntarResult> {
  const maxTotalBytes = opts.maxTotalBytes ?? 500_000_000;
  const maxFiles = opts.maxFiles ?? 10_000;
  let tar: Buffer;
  try {
    tar = gunzipSync(tgz);
  } catch (err) {
    throw new Error(`invalid gzip tarball: ${err instanceof Error ? err.message : String(err)}`);
  }
  const entries = parseTar(tar);
  const files: string[] = [];
  let totalBytes = 0;

  for (const entry of entries) {
    const target = safeDest(destDir, entry.name);
    if (!target) continue;
    if (entry.typeflag === '5') {
      await mkdir(target.dest, { recursive: true });
      continue;
    }
    if (entry.typeflag !== '0' && entry.typeflag !== '\0') continue; // links/devices/etc: never materialize
    totalBytes += entry.size;
    if (totalBytes > maxTotalBytes) throw new Error('tarball exceeds maximum extracted size');
    if (files.length >= maxFiles) throw new Error('tarball exceeds maximum file count');
    await mkdir(path.dirname(target.dest), { recursive: true });
    await writeFile(target.dest, entry.data);
    files.push(target.rel);
  }
  return { files, totalBytes };
}
