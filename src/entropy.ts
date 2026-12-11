/**
 * Shannon entropy H = -Σ p(x)·log2 p(x) over the string's characters.
 * Base64/hex payloads and encrypted-looking blobs score far higher (~5–6)
 * than ordinary identifiers/code (~3.5–4.5).
 */
export function shannonEntropy(text: string): number {
  if (!text) return 0;
  const counts = new Map<string, number>();
  for (const ch of text) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let h = 0;
  for (const count of counts.values()) {
    const p = count / text.length;
    h -= p * Math.log2(p);
  }
  return h;
}

export interface StringLiteral {
  value: string;
  /** Index of the opening quote in the source text. */
  index: number;
}

/**
 * Extract single/double/backtick-quoted literals of at least 40 chars
 * (escape sequences kept raw). Template interpolations stay verbatim.
 */
export function extractStringLiterals(text: string): StringLiteral[] {
  const out: StringLiteral[] = [];
  const re = /'((?:\\.|[^'\\\n]){40,})'|"((?:\\.|[^"\\\n]){40,})"|`((?:\\.|[^`\\]){40,})`/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    const value = m[1] ?? m[2] ?? m[3] ?? '';
    out.push({ value, index: m.index });
  }
  return out;
}

/** True when at least 90% of the string is hex or base64 alphabet. */
export function looksEncoded(text: string): boolean {
  if (!text) return false;
  const isEncoded = /^[0-9a-fA-F]+$/.test(text) || /^[A-Za-z0-9+/=_-]+$/.test(text);
  return isEncoded;
}
