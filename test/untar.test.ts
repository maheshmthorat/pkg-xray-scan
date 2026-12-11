import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, it } from 'node:test';
import { gzipSync } from 'node:zlib';
import { parseTar, untarBuffer } from '../src/untar.ts';
import { paxPathRecord, tarBuffer } from './helpers.ts';

const dirs: string[] = [];
async function tempDest(): Promise<string> {
  const dir = await mkdtemp(path.join(tmpdir(), 'pkg-xray-test-'));
  dirs.push(dir);
  return dir;
}
afterEach(async () => {
  for (const d of dirs.splice(0)) await rm(d, { recursive: true, force: true });
});

describe('untarBuffer', () => {
  it('extracts files, strips the npm package/ prefix, and creates nested dirs', async () => {
    const dest = await tempDest();
    const tgz = gzipSync(tarBuffer([
      { name: 'package/package.json', content: '{"name":"demo"}' },
      { name: 'package/lib/deep/util.js', content: 'export const x = 1;' },
      { name: 'package/README.md', content: '# demo' },
    ]));
    const { files, totalBytes } = await untarBuffer(tgz, dest);
    assert.deepEqual(files.sort(), ['README.md', 'lib/deep/util.js', 'package.json']);
    assert.equal(await readFile(path.join(dest, 'lib/deep/util.js'), 'utf8'), 'export const x = 1;');
    assert.ok(totalBytes > 0);
  });

  it('rejects ../ path-traversal entries and writes nothing outside', async () => {
    const dest = await tempDest();
    const tgz = gzipSync(tarBuffer([{ name: 'package/../../evil.txt', content: 'pwned' }]));
    await assert.rejects(untarBuffer(tgz, dest), /path traversal/);
    assert.equal(existsSync(path.join(path.dirname(dest), 'evil.txt')), false);
  });

  it('rejects absolute-path entries', async () => {
    const dest = await tempDest();
    const tgz = gzipSync(tarBuffer([{ name: '/etc/evil.txt', content: 'pwned' }]));
    await assert.rejects(untarBuffer(tgz, dest), /absolute path/);
  });

  it('skips symlinks instead of creating them', async () => {
    const dest = await tempDest();
    const tgz = gzipSync(tarBuffer([
      { name: 'package/index.js', content: 'module.exports = 1;' },
      { name: 'package/link-to-etc', content: '/etc/passwd', typeflag: '2' },
    ]));
    const { files } = await untarBuffer(tgz, dest);
    assert.deepEqual(files, ['index.js']);
    assert.equal(existsSync(path.join(dest, 'link-to-etc')), false);
  });

  it('handles long names via USTAR prefix split', async () => {
    const dest = await tempDest();
    const longDir = 'a'.repeat(60);
    const longFile = `${'b'.repeat(60)}.js`;
    const tgz = gzipSync(tarBuffer([{ name: `package/${longDir}/${longFile}`, content: 'x' }]));
    const { files } = await untarBuffer(tgz, dest);
    assert.deepEqual(files, [`${longDir}/${longFile}`]);
    assert.equal(await readFile(path.join(dest, longDir, longFile), 'utf8'), 'x');
  });

  it('honors pax path overrides', async () => {
    const dest = await tempDest();
    const longPath = `package/${'very/long/'.repeat(12)}file.js`;
    const tgz = gzipSync(tarBuffer([
      { name: 'pax-header', content: paxPathRecord(longPath), typeflag: 'x' },
      { name: 'short.js', content: 'pax-content' },
    ]));
    const { files } = await untarBuffer(tgz, dest);
    assert.deepEqual(files, [longPath.slice('package/'.length)]);
    assert.equal(
      await readFile(path.join(dest, longPath.slice('package/'.length)), 'utf8'),
      'pax-content',
    );
  });

  it('rejects invalid gzip data and truncated tars', async () => {
    const dest = await tempDest();
    await assert.rejects(untarBuffer(Buffer.from('not a tarball'), dest), /invalid gzip/);
    const truncated = tarBuffer([{ name: 'package/a.js', content: 'x'.repeat(100) }]).subarray(0, 512 + 10);
    assert.throws(() => parseTar(Buffer.from(truncated)), /truncated/);
  });

  it('enforces the extracted-size cap', async () => {
    const dest = await tempDest();
    const tgz = gzipSync(tarBuffer([{ name: 'package/big.js', content: 'x'.repeat(10_000) }]));
    await assert.rejects(untarBuffer(tgz, dest, { maxTotalBytes: 100 }), /maximum extracted size/);
  });
});

describe('parseTar', () => {
  it('lists entries with resolved names and sizes', () => {
    const tar = tarBuffer([
      { name: 'package/a.txt', content: 'hello' },
      { name: 'package/dir', content: '', typeflag: '5' },
    ]);
    const entries = parseTar(tar);
    assert.equal(entries.length, 2);
    assert.equal(entries[0].name, 'package/a.txt');
    assert.equal(entries[0].size, 5);
    assert.equal(entries[0].data.toString('utf8'), 'hello');
    assert.equal(entries[1].typeflag, '5');
  });
});
