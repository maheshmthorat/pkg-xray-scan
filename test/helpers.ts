import { createHash } from 'node:crypto';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { gzipSync } from 'node:zlib';

export interface TarEntrySpec {
  name: string;
  content?: string | Buffer;
  typeflag?: string;
  /** USTAR prefix field (for names >100 chars, split as prefix + '/' + name). */
  prefix?: string;
}

const octal = (value: number, len: number): string =>
  value.toString(8).padStart(len - 1, '0') + '\0';

/** Build a minimal USTAR tar buffer (512-byte headers, two zero blocks at the end). */
export function tarBuffer(entries: TarEntrySpec[]): Buffer {
  const chunks: Buffer[] = [];
  for (const entry of entries) {
    const data = entry.content === undefined ? Buffer.alloc(0) : Buffer.isBuffer(entry.content) ? entry.content : Buffer.from(entry.content);
    let name = entry.name;
    let prefix = entry.prefix ?? '';
    if (!prefix && name.length > 100) {
      // Split at the last '/' that keeps both halves in range.
      for (let i = name.lastIndexOf('/'); i > 0; i = name.lastIndexOf('/', i - 1)) {
        const head = name.slice(0, i);
        const tail = name.slice(i + 1);
        if (head.length <= 155 && tail.length <= 100) {
          prefix = head;
          name = tail;
          break;
        }
      }
    }
    const header = Buffer.alloc(512, 0);
    header.write(name, 0, 100, 'utf8');
    header.write(octal(0o644, 8), 100, 'ascii');
    header.write(octal(0, 8), 108, 'ascii');
    header.write(octal(0, 8), 116, 'ascii');
    header.write(octal(data.length, 12), 124, 'ascii');
    header.write(octal(0, 12), 136, 'ascii');
    header.write('        ', 148, 'ascii'); // checksum placeholder (spaces while summing)
    header.write(entry.typeflag ?? '0', 156, 'ascii');
    header.write('ustar\0', 257, 'ascii');
    header.write('00', 263, 'ascii');
    if (prefix) header.write(prefix, 345, 155, 'utf8');
    let sum = 0;
    for (const b of header) sum += b;
    header.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 'ascii');
    chunks.push(header);
    chunks.push(data);
    const pad = (512 - (data.length % 512)) % 512;
    if (pad) chunks.push(Buffer.alloc(pad, 0));
  }
  chunks.push(Buffer.alloc(1024, 0));
  return Buffer.concat(chunks);
}

/** Gzipped tarball from a `{ relativePath: content }` map (npm-style `package/` prefix added). */
export function tarGz(files: Record<string, string | Buffer>): Buffer {
  const entries = Object.entries(files).map(([name, content]) => ({ name: `package/${name}`, content }));
  return gzipSync(tarBuffer(entries));
}

/** Pax extended-header record bytes for `path=<value>`. */
export function paxPathRecord(pathValue: string): string {
  const body = ` path=${pathValue}\n`;
  let len = body.length + 1; // +1 for the length digits themselves (iterate to fixpoint)
  for (;;) {
    const total = String(len).length + body.length;
    if (total === len) break;
    len = total;
  }
  return `${len}${body}`;
}

export const sha512Integrity = (buf: Buffer): string =>
  `sha512-${createHash('sha512').update(buf).digest('base64')}`;

export interface RegistryVersionSpec {
  files: Record<string, string | Buffer>;
  /** Extra manifest fields (scripts, main, bin...). */
  manifest?: Record<string, unknown>;
  publishedAt?: string;
}

export interface RegistryPackageSpec {
  versions: Record<string, RegistryVersionSpec>;
  distTags?: Record<string, string>;
  created?: string;
  maintainers?: Array<{ name: string }>;
  repository?: { type: string; url: string };
  corrupt?: string[]; // "name@version" keys whose tarball bytes get flipped after integrity is computed
}

/**
 * Minimal in-process npm registry for offline tests: serves packuments at
 * `/<encoded-name>` and tarballs at `/t/<encoded-name>/<version>.tgz`, with
 * real sha512 integrity hashes (unless a version is marked corrupt).
 */
export async function startRegistry(packages: Record<string, RegistryPackageSpec>): Promise<{
  url: string;
  close: () => Promise<void>;
}> {
  const tarballs = new Map<string, Buffer>();
  const corrupt = new Set<string>();
  const built: Record<string, { spec: RegistryPackageSpec; tgzs: Record<string, Buffer> }> = {};
  for (const [name, spec] of Object.entries(packages)) {
    const tgzs: Record<string, Buffer> = {};
    for (const [version, v] of Object.entries(spec.versions)) {
      const files: Record<string, string | Buffer> = { ...v.files };
      if (!('package.json' in files)) {
        files['package.json'] = JSON.stringify({ name, version, ...(v.manifest ?? {}) });
      }
      const tgz = tarGz(files);
      tgzs[version] = tgz;
      tarballs.set(`${name}@${version}`, tgz);
      if (spec.corrupt?.includes(`${name}@${version}`)) corrupt.add(`${name}@${version}`);
    }
    built[name] = { spec, tgzs };
  }

  const server = createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    const pathname = url.pathname;
    const tarMatch = pathname.match(/^\/t\/(.+)\/([^/]+)\.tgz$/);
    if (tarMatch) {
      const name = decodeURIComponent(tarMatch[1]);
      const version = tarMatch[2];
      const key = `${name}@${version}`;
      let buf = tarballs.get(key);
      if (!buf) {
        res.writeHead(404).end('{}');
        return;
      }
      if (corrupt.has(key)) {
        buf = Buffer.from(buf);
        buf[20] = buf[20] ^ 0xff;
      }
      res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': buf.length });
      res.end(buf);
      return;
    }
    const name = decodeURIComponent(pathname.slice(1));
    const entry = built[name];
    if (!entry) {
      res.writeHead(404, { 'content-type': 'application/json' }).end('{}');
      return;
    }
    const host = req.headers.host ?? '127.0.0.1';
    const versions: Record<string, unknown> = {};
    const time: Record<string, string> = { created: entry.spec.created ?? '2020-01-01T00:00:00.000Z' };
    for (const [version, v] of Object.entries(entry.spec.versions)) {
      versions[version] = {
        name,
        version,
        ...(v.manifest ?? {}),
        dist: {
          tarball: `http://${host}/t/${encodeURIComponent(name)}/${version}.tgz`,
          integrity: sha512Integrity(tarballs.get(`${name}@${version}`)!),
        },
      };
      time[version] = v.publishedAt ?? '2020-01-02T00:00:00.000Z';
    }
    const versionKeys = Object.keys(entry.spec.versions);
    const packument = {
      name,
      'dist-tags': entry.spec.distTags ?? { latest: versionKeys[versionKeys.length - 1] },
      versions,
      time,
      maintainers: entry.spec.maintainers ?? [{ name: 'dev' }],
      ...(entry.spec.repository ? { repository: entry.spec.repository } : {}),
    };
    res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(packument));
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = (server.address() as AddressInfo).port;
  return {
    url: `http://127.0.0.1:${port}`,
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections?.();
        server.close(() => resolve());
      }),
  };
}
