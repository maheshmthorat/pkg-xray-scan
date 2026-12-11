# pkg-xray

[![npm](https://img.shields.io/npm/v/%40maheshmthorat16%2Fpkg-xray)](https://www.npmjs.com/package/@maheshmthorat16/pkg-xray) [![license](https://img.shields.io/npm/l/%40maheshmthorat16%2Fpkg-xray)](https://github.com/maheshmthorat/pkg-xray/blob/main/LICENSE)

Inspect what's inside an npm package before you install it.

`npm install <pkg>` automatically executes `preinstall`, `install`, and `postinstall` scripts with your full user permissions — the #1 vector for supply-chain attacks. `pkg-xray` downloads any package tarball (integrity-verified) into an isolated temporary directory **without executing anything**, then statically analyzes lifecycle hooks, bundled files, and registry metadata for obfuscated payloads, dynamic code execution, credential harvesting, and outbound endpoints — and prints a structured risk breakdown before you install.

```text
$ pkg-xray is-odd@3.0.1
is-odd@3.0.1
  Returns true if the given number is odd, and is an integer that does not exceed the JavaScript MAXIMUM_SAFE_INTEGER.
  Tarball 2.7 KB packed · 6.4 KB unpacked · 4 files
  Published 2018-05-31T20:04:53.306Z (3115d ago) · Maintainers (2): doowb, jonschlinkert
  Scanned 1 file(s) · https://registry.npmjs.org/is-odd/-/is-odd-3.0.1.tgz

  LOW (1)
    index.js:2:12  outbound-url — hardcoded URL in executable code
      https://github.com/jonschlinkert/is-odd

  Risk score: 3/100 — SAFE
```

- **Isolated, never executes:** tarballs are fetched, integrity-checked (sha512), and unpacked with a pure-TypeScript USTAR parser — path-traversal entries are rejected, symlinks are never materialized, and no package code ever runs
- **Lifecycle-first analysis:** hooks are printed verbatim, `curl | bash` / inline `node -e` hooks escalate to CRITICAL, and files referenced from hooks are deep-scanned with escalated severities
- **Obfuscation detection:** Shannon entropy over long string literals and single-line payloads, base64/hex blob recognition, `String.fromCharCode` and escape-flood detection
- **Sink & exfiltration rules:** `eval`, `new Function`, `vm` execution, computed `require`/`import`, `child_process`, credential-store paths, bulk `process.env` serialization, raw-IP and hardcoded URL endpoints in code
- **Zero dependencies.** Node.js 20+ built-ins only, ESM + CJS with types.

## Install

```sh
npm install -g @maheshmthorat16/pkg-xray        # provides the `pkg-xray` command
npx -p @maheshmthorat16/pkg-xray pkg-xray <pkg> # or run it without installing
```

The command is `pkg-xray`: `pkg-xray lodash@4.17.21`, `pkg-xray @scope/pkg@beta`, or several packages at once (`pkg-xray pkg-a pkg-b`). Version specs accept exact versions, dist-tags, and ranges (`^1.2.0`, `~1.2`, `>=1.0.0 <2.0.0`, `1.x`).

## Quick start

```sh
pkg-xray some-pkg                       # latest, default scan scope
pkg-xray some-pkg@1.2.3 --all-files     # scan every .js/.ts/.sh file in the tarball
pkg-xray some-pkg --install             # prompt + npm install, only below the risk threshold
pkg-xray some-pkg --json                # machine-readable report (CI)
pkg-xray some-pkg --strict              # exit 1 on MEDIUM+ findings
```

By default pkg-xray scans `package.json` lifecycle hooks plus the files they reference and the package entrypoints (`main`/`module`/`bin`/`exports`). `--all-files` widens that to every `.js`/`.mjs`/`.cjs`/`.ts`/`.tsx`/`.jsx`/`.sh`/`.ps1`/`.bat`/`.cmd` file in the tarball. URLs in `README.md` or `package.json` repository metadata are never treated as code endpoints.

## Detection rules

| Category | Rules (severity before hook-context escalation) |
| --- | --- |
| Lifecycle hooks | `lifecycle-hook` — preinstall/install/postinstall **HIGH**, prepare MEDIUM, prepublishOnly LOW; inline `node -e`/eval or `curl \| bash` upgrades to **CRITICAL** |
| Obfuscation | `high-entropy-string` **HIGH** (encoded literal, entropy > 5.0), `minified-high-entropy` MEDIUM (line > 500 chars & entropy > 5.2), `base64-decode` MEDIUM, `charcode-assembly` MEDIUM, `escape-obfuscation` MEDIUM (≥8 hex/unicode escapes on a line) |
| Dynamic execution | `eval` **CRITICAL**, `new-function` HIGH, `vm-exec` HIGH, `shell-exec` HIGH, `dynamic-require`/`dynamic-import` MEDIUM, `child-process-import` MEDIUM, `shell-option` MEDIUM |
| Credentials & env | `credential-access` HIGH (`.ssh`, `.aws`, `.npmrc`, `.gitconfig`, `id_rsa`…), `env-exfil` HIGH (`JSON.stringify(process.env)`), `env-enumeration` MEDIUM, `env-file-access` LOW |
| Network & exfiltration | `ip-url` MEDIUM (IP-literal endpoint), `raw-ip` MEDIUM, `network-request` MEDIUM, `dns-lookup` MEDIUM, `outbound-url` LOW, `network-fetch` LOW |
| Supply-chain metadata | `bundled-binary` HIGH for `.node`/`.exe`/`.dll`/`.so`/`.dylib`… (MEDIUM for `.sh`/`.ps1`/`.bat`), `new-package` MEDIUM (created < 7 days ago), `missing-repository` LOW, `no-maintainers` LOW |

Findings in files referenced from lifecycle hooks are escalated one severity level (caps at CRITICAL) — the same `eval` is worse inside a `postinstall` script than in a library entrypoint.

## Risk scoring & exit codes

Weighted score 0–100 (`INFO` 0 · `LOW` 3 · `MEDIUM` 8 · `HIGH` 18 · `CRITICAL` 35, capped at 100) plus a verdict:

| Verdict | When |
| --- | --- |
| `SAFE` | score < 10 and no MEDIUM+ findings |
| `REVIEW` | any MEDIUM, or score ≥ 10 |
| `SUSPICIOUS` | any HIGH, or score ≥ 50 |
| `CRITICAL` | any CRITICAL, or score ≥ 80 |

| Situation | Exit code |
| --- | --- |
| No HIGH+ findings | `0` |
| Any HIGH or CRITICAL finding | `1` |
| Any MEDIUM+ finding with `--strict` | `1` |
| `--install` blocked by threshold/CRITICAL verdict | `1` |
| Usage error or scan failure (e.g. unknown package) | `2` |

## Options

| Flag | Description |
| --- | --- |
| `-i, --install` | After scanning, prompt `[y/N] Run npm install <pkg>?` and install on confirmation — only when the score is **below** `--threshold`, and never on a CRITICAL verdict |
| `--threshold <n>` | Install gate, 0–100 (default `50`) |
| `--all-files` | Scan every scannable file (see above) |
| `--json` | JSON report: a single object for one clean scan, otherwise `{ reports, errors }` |
| `--strict` | Exit 1 on any MEDIUM+ finding |
| `--registry <url>` | Registry override (also honors `NPM_CONFIG_REGISTRY`; `NPM_TOKEN` is sent as a Bearer token to that registry only) |
| `--keep-temp` | Keep the extracted temp directory (path printed in the report) |
| `--timeout <ms>` | Per-request timeout (default `30000`) |
| `-h, --help` / `-V, --version` | Help / version |

## In CI

Gate installs on the exit code — no extra tooling needed:

```yaml
- name: Supply-chain check
  run: npx -p @maheshmthorat16/pkg-xray pkg-xray some-pkg@1.2.3 --strict
```

Or archive the structured report as a build artifact:

```yaml
- name: Supply-chain report
  run: npx -p @maheshmthorat16/pkg-xray pkg-xray some-pkg@1.2.3 --json --all-files > pkg-xray-report.json
- uses: actions/upload-artifact@v4
  with: { name: pkg-xray-report, path: pkg-xray-report.json }
```

## Programmatic API

```ts
import { xrayPackage } from '@maheshmthorat16/pkg-xray';

const report = await xrayPackage('some-pkg@^1.2.0', { allFiles: true });
report.verdict;  // 'SAFE' | 'REVIEW' | 'SUSPICIOUS' | 'CRITICAL'
report.score;    // 0–100
report.hooks;    // { postinstall: 'node setup.js' }
report.findings; // [{ rule, severity, file, line, column, snippet, entropy? }]
if (report.score >= 50) throw new Error('refusing to install');
```

`xrayPackage(spec, options?)` accepts `{ registry, token, timeoutMs, allFiles, keepTemp, maxTarballBytes, maxExtractedBytes }`. Also exported: `parseSpec`, `resolveVersion`, `fetchPackument`, `shannonEntropy`, `parseTar`, `untarBuffer`, `analyzePackage`, `scoreFindings`, `formatReport(s)`, and all report/finding types. With `keepTemp: true` the report carries `tempDir` and cleanup becomes your job; otherwise the temp directory is always removed in a `finally` block.

## Safety model & limitations

- **Nothing executes.** No lifecycle scripts, no `require` of package code, no external `tar` binary. Extraction rejects absolute/traversal paths, skips symlinks/devices, and caps download size (200 MB), extracted size (500 MB), and file count (10,000).
- **Integrity first.** The downloaded tarball is verified against the registry manifest's sha512 `integrity` (sha1 `shasum` fallback) before unpacking.
- **Static heuristics only.** Expect both false positives (legitimate minified bundles trip entropy rules; `outbound-url` LOW fires on documentation URLs inside code comments) and false negatives (payloads fetched/decoded at runtime, staged loaders, native-binary droppers are flagged by extension, not disassembled). Treat the verdict as a triage signal, not a proof of safety — same as any scanner.
- Storage/registry access that fails (private packages without a token, huge tarballs over the cap) fails the scan loudly with exit code `2`, never silently.

## Development

```sh
npm install
npm test        # node:test suite — synthetic tarballs + in-process local registry
npm run build   # tsup -> dist/index.js/.cjs (library) + dist/cli.js (executable)
```

Tests use the built-in `node:test` runner and run TypeScript directly, which needs Node.js 22.18 or later.

Layout: `src/types.ts` · `src/untar.ts` · `src/fetcher.ts` · `src/entropy.ts` · `src/analyzer.ts` · `src/reporter.ts` · `src/cli.ts` · `src/index.ts`.

### Publishing (maintainers)

Same pattern as the other apps: a plain publish lands on the `latest` dist-tag, then the same version is mirrored under the `canary` dist-tag.

```bash
npm login                                        # required first — publish returns 404/401 without it
npm publish --access public                      # dist-tag: latest (default)
npm dist-tag add @maheshmthorat16/pkg-xray@0.0.1 canary   # secondary tag, same version
npm view @maheshmthorat16/pkg-xray dist-tags              # verify: { latest: '0.0.1', canary: '0.0.1' }
```

## License

MIT
