import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { extractStringLiterals, looksEncoded, shannonEntropy } from '../src/entropy.ts';
import { parseSpec, resolveVersion, satisfiesRange } from '../src/fetcher.ts';
import type { Packument } from '../src/types.ts';

describe('shannonEntropy', () => {
  it('is 0 for uniform strings and 1 for a fair coin', () => {
    assert.equal(shannonEntropy(''), 0);
    assert.equal(shannonEntropy('aaaaaaaa'), 0);
    assert.equal(shannonEntropy('abababab'), 1);
  });

  it('scores base64-looking blobs much higher than code identifiers', () => {
    const blob = 'aGVsbG8gd29ybGQgdGhpcyBpcyBhIHRlc3QgcGF5bG9hZDk4NzY1NDMyMTA=';
    assert.ok(shannonEntropy(blob) > 4.5);
    assert.ok(shannonEntropy('getUserHomeDirectory') < shannonEntropy(blob));
  });
});

describe('extractStringLiterals', () => {
  it('finds long literals across quote styles and skips short ones', () => {
    const src = [
      `const a = '${'x'.repeat(50)}';`,
      'const b = "short";',
      'const c = `' + 'y'.repeat(45) + '`;',
    ].join('\n');
    const lits = extractStringLiterals(src);
    assert.equal(lits.length, 2);
    assert.equal(lits[0].value, 'x'.repeat(50));
    assert.equal(lits[0].index, src.indexOf("'"));
    assert.equal(lits[1].value, 'y'.repeat(45));
  });

  it('looksEncoded recognizes hex/base64 alphabets only', () => {
    assert.equal(looksEncoded('deadBEEF0123'), true);
    assert.equal(looksEncoded('aGVsbG8td29ybGQ='), true);
    assert.equal(looksEncoded('hello world this is plain english text!'), false);
    assert.equal(looksEncoded(''), false);
  });
});

describe('parseSpec', () => {
  it('parses unscoped and scoped specs', () => {
    assert.deepEqual(parseSpec('lodash'), { name: 'lodash', spec: undefined });
    assert.deepEqual(parseSpec('lodash@4.17.21'), { name: 'lodash', spec: '4.17.21' });
    assert.deepEqual(parseSpec('@scope/pkg'), { name: '@scope/pkg', spec: undefined });
    assert.deepEqual(parseSpec('@scope/pkg@beta'), { name: '@scope/pkg', spec: 'beta' });
    assert.deepEqual(parseSpec('@scope/pkg@^1.2.0'), { name: '@scope/pkg', spec: '^1.2.0' });
    assert.deepEqual(parseSpec('pkg@'), { name: 'pkg', spec: undefined });
    assert.throws(() => parseSpec('  '), /empty/);
  });
});

const packument = (overrides: Partial<Packument> = {}): Packument => ({
  name: 'demo',
  'dist-tags': { latest: '1.4.0', beta: '2.0.0-beta.1' },
  versions: {
    '1.0.0': { name: 'demo', version: '1.0.0' },
    '1.2.0': { name: 'demo', version: '1.2.0' },
    '1.4.0': { name: 'demo', version: '1.4.0' },
    '2.0.0': { name: 'demo', version: '2.0.0' },
    '2.0.0-beta.1': { name: 'demo', version: '2.0.0-beta.1' },
  },
  ...overrides,
});

describe('resolveVersion', () => {
  it('resolves latest/dist-tags/exact first', () => {
    assert.equal(resolveVersion(packument()), '1.4.0');
    assert.equal(resolveVersion(packument(), 'latest'), '1.4.0');
    assert.equal(resolveVersion(packument(), 'beta'), '2.0.0-beta.1');
    assert.equal(resolveVersion(packument(), '1.2.0'), '1.2.0');
    assert.equal(resolveVersion(packument(), '2.0.0-beta.1'), '2.0.0-beta.1');
  });

  it('resolves ranges to the highest satisfying stable version', () => {
    assert.equal(resolveVersion(packument(), '^1.2.0'), '1.4.0');
    assert.equal(resolveVersion(packument(), '~1.2.0'), '1.2.0');
    assert.equal(resolveVersion(packument(), '>=1.0.0 <2.0.0'), '1.4.0');
    assert.equal(resolveVersion(packument(), '1.x'), '1.4.0');
    assert.equal(resolveVersion(packument(), '1.2.x'), '1.2.0');
    assert.equal(resolveVersion(packument(), '*'), '2.0.0');
  });

  it('falls back to max stable when latest tag is missing', () => {
    const noLatest = packument({ 'dist-tags': {} });
    assert.equal(resolveVersion(noLatest), '2.0.0');
  });

  it('throws on unsatisfiable specs', () => {
    assert.throws(() => resolveVersion(packument(), '^3.0.0'), /no version/);
    assert.throws(() => resolveVersion(packument(), 'nope-tag'), /no version/);
  });
});

describe('satisfiesRange', () => {
  it('handles operators and partials', () => {
    assert.equal(satisfiesRange('1.2.3', '^1.0.0'), true);
    assert.equal(satisfiesRange('2.0.0', '^1.0.0'), false);
    assert.equal(satisfiesRange('0.2.9', '^0.2.3'), true);
    assert.equal(satisfiesRange('0.3.0', '^0.2.3'), false);
    assert.equal(satisfiesRange('1.2.9', '~1.2.3'), true);
    assert.equal(satisfiesRange('1.3.0', '~1.2.3'), false);
    assert.equal(satisfiesRange('1.2.0', '>=1.2.0'), true);
    assert.equal(satisfiesRange('1.1.9', '>=1.2.0'), false);
    assert.equal(satisfiesRange('1.3.0', '>1.2'), true);
    assert.equal(satisfiesRange('1.2.9', '>1.2'), false);
    assert.equal(satisfiesRange('1.2.9', '<=1.2'), true);
    assert.equal(satisfiesRange('1.3.0', '<=1.2'), false);
    assert.equal(satisfiesRange('1.2.3', '1.2.3'), true);
    assert.equal(satisfiesRange('1.2.4', '1.2.3'), false);
  });
});
