/** Generates the optimized SHA-1, MD5, and RIPEMD-160 compression cores in src/legacy.ts. */
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const SHA1_START = '// BEGIN generated SHA-1 compression';
const SHA1_END = '// END generated SHA-1 compression';
const MD5_START = '// BEGIN generated MD5 compression';
const MD5_END = '// END generated MD5 compression';
const MD5_STEP_START = '// BEGIN generated MD5 steps';
const MD5_STEP_END = '// END generated MD5 steps';
const RIPEMD160_START = '// BEGIN generated RIPEMD-160 compression';
const RIPEMD160_END = '// END generated RIPEMD-160 compression';

const SHA1_K = [0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xca62c1d6];
const EXPECTED_SHA1_K = [1518500249, 1859775393, 2400959708, 3395469782];
const MD5_SHIFTS = [
  [7, 12, 17, 22],
  [5, 9, 14, 20],
  [4, 11, 16, 23],
  [6, 10, 15, 21],
];
const EXPECTED_MD5_INDEX = [
  0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 1, 6, 11, 0, 5, 10, 15, 4, 9, 14, 3, 8, 13,
  2, 7, 12, 5, 8, 11, 14, 1, 4, 7, 10, 13, 0, 3, 6, 9, 12, 15, 2, 0, 7, 14, 5, 12, 3, 10, 1, 8, 15,
  6, 13, 4, 11, 2, 9,
];
// RFC 1321 T[1..64]. These are asserted against the defining sine formula even though runtime code
// retains its compact generated Int32Array rather than embedding the constants.
const EXPECTED_MD5_K = [
  0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
  0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
  0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
  0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
  0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
  0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
  0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
  0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];
const RIPEMD160_KL = [0, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e];
const RIPEMD160_KR = [0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0];
const RIPEMD160_RHO = [7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8];
const RIPEMD160_BASE_SHIFTS = [
  [11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8],
  [12, 13, 11, 15, 6, 9, 9, 7, 12, 15, 11, 13, 7, 8, 7, 7],
  [13, 15, 14, 11, 7, 7, 6, 8, 13, 14, 13, 12, 5, 5, 6, 9],
  [14, 11, 12, 14, 8, 6, 5, 5, 15, 12, 15, 14, 9, 9, 8, 6],
  [15, 12, 13, 13, 9, 5, 8, 6, 14, 11, 12, 11, 8, 6, 5, 5],
];

function ripemd160Tables() {
  const id = Array.from({ length: 16 }, (_, i) => i);
  const pi = id.map((i) => (9 * i + 5) % 16);
  const idxL = [id];
  const idxR = [pi];
  for (let i = 0; i < 4; i++) {
    idxL.push(idxL[i].map((k) => RIPEMD160_RHO[k]));
    idxR.push(idxR[i].map((k) => RIPEMD160_RHO[k]));
  }
  const shiftsL = idxL.map((idx, g) => idx.map((j) => RIPEMD160_BASE_SHIFTS[g][j]));
  const shiftsR = idxR.map((idx, g) => idx.map((j) => RIPEMD160_BASE_SHIFTS[g][j]));
  return { idxL, idxR, shiftsL, shiftsR };
}

function checkTables() {
  assert.deepEqual(
    SHA1_K.map((x) => x >>> 0),
    EXPECTED_SHA1_K
  );
  assert.deepEqual(MD5_SHIFTS.flat(), [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21]);
  const index = Array.from({ length: 64 }, (_, i) =>
    i < 16 ? i : i < 32 ? (5 * i + 1) & 15 : i < 48 ? (3 * i + 5) & 15 : (7 * i) & 15
  );
  assert.deepEqual(index, EXPECTED_MD5_INDEX);
  const k = Array.from(
    { length: 64 },
    (_, i) => Math.floor(2 ** 32 * Math.abs(Math.sin(i + 1))) >>> 0
  );
  assert.deepEqual(k, EXPECTED_MD5_K);

  // Independently compare the 16-word ring recurrence against an ordinary 80-word expansion.
  const initial = Array.from({ length: 16 }, (_, i) => (0x9e3779b9 * (i + 1)) >>> 0);
  const full = initial.slice();
  for (let i = 16; i < 80; i++)
    full[i] = rotl1(full[i - 3] ^ full[i - 8] ^ full[i - 14] ^ full[i - 16]);
  const ring = initial.slice(),
    expanded = initial.slice();
  for (let i = 16; i < 80; i++) {
    const j = i & 15;
    expanded[i] = ring[j] = rotl1(
      ring[(i - 3) & 15] ^ ring[(i - 8) & 15] ^ ring[(i - 14) & 15] ^ ring[j]
    );
  }
  assert.deepEqual(expanded, full);

  // Spot-check RIPEMD-160 derived index and shift tables against the spec.
  const { idxL, idxR, shiftsL, shiftsR } = ripemd160Tables();
  assert.deepEqual(idxL[1], [7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8]);
  assert.deepEqual(idxR[0], [5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12]);
  assert.deepEqual(shiftsL[0], [11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8]);
  assert.deepEqual(shiftsR[0], [8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6]);
}
const rotl1 = (x) => ((x << 1) | (x >>> 31)) >>> 0;
const fmtInt32 = (c) => (c > 0x7fffffff ? `(0x${c.toString(16)} | 0)` : `0x${c.toString(16)}`);

export function generateSHA1() {
  checkTables();
  // Five rounds per group: all 5 working words return to their original names at the end of
  // each group, eliminating per-iteration variable shuffles. Binary `| 0` additions keep JSC in
  // int32, and adding rotl5(a) last keeps the cross-round critical path to 2 cycles.
  const bools = [
    (b, c, d) => `(${d} ^ (${b} & (${c} ^ ${d})))`,
    (b, c, d) => `(${b} ^ (${c} ^ ${d}))`,
    (b, c, d) => `((${b} & ${c}) | (${d} & (${b} | ${c})))`,
    (b, c, d) => `(${b} ^ (${c} ^ ${d}))`,
  ];
  const groups = [
    [0, 15, 0, 0b00000],
    [15, 20, 0, 0b11110],
    [20, 40, 1, 0b11111],
    [40, 60, 2, 0b11111],
    [60, 80, 3, 0b11111],
  ];
  const loops = groups.map(([start, end, p, expandMask]) => {
    const looped = end - start > 5;
    const k = fmtInt32(SHA1_K[p]);
    const lines = looped ? [`    for (let i = ${start}; i < ${end}; i += 5) {`] : [];
    const pad = looped ? '      ' : '    ';
    let [a, b, c, d, e] = ['A', 'B', 'C', 'D', 'E'];
    for (let q = 0; q < 5; q++) {
      const idx = looped ? (q ? `i + ${q}` : 'i') : `${start + q}`;
      const doExpand = ((expandMask >>> q) & 1) === 1;
      let word = `SHA1_W[${idx}]`;
      if (doExpand) {
        const ring = (o) =>
          looped
            ? `SHA1_W[(${(q + o) & 15 ? `i + ${(q + o) & 15}` : 'i'}) & 15]`
            : `SHA1_W[${(start + q + o) & 15}]`;
        lines.push(`${pad}x = ${ring(13)} ^ ${ring(8)} ^ ${ring(2)} ^ ${ring(0)};`);
        lines.push(`${pad}W = ${ring(0)} = (x << 1) | (x >>> 31);`);
        word = 'W';
      }
      lines.push(
        `${pad}${e} = (((((((${e} + ${k}) | 0) + ${word}) | 0) + ${bools[p](b, c, d)}) | 0) + ((${a} << 5) | (${a} >>> 27))) | 0;`
      );
      lines.push(`${pad}${b} = (${b} << 30) | (${b} >>> 2);`);
      [a, b, c, d, e] = [e, a, b, c, d];
    }
    assert.deepEqual([a, b, c, d, e], ['A', 'B', 'C', 'D', 'E']);
    if (looped) lines.push('    }');
    return lines.join('\n');
  });
  return `${SHA1_START}
  // Generated by test/misc/unrolled-legacy.js from RFC 3174. Do not edit by hand.
  // prettier-ignore
  protected process(view: DataView, offset: number): void {
    for (let i = 0; i < 16; i++, offset += 4) SHA1_W[i] = view.getInt32(offset, false);
    let { A, B, C, D, E } = this;
    let x: number, W: number;
${loops.join('\n')}
    this.set((A + this.A) | 0, (B + this.B) | 0, (C + this.C) | 0, (D + this.D) | 0, (E + this.E) | 0);
  }
  ${SHA1_END}`;
}

// Boolean functions parenthesized off the critical path from the newest word `b`.
const MD5_GROUPS = [
  { name: 'md5F', bool: (b, c, d) => `(${d} ^ (${b} & (${c} ^ ${d})))`, index: (x) => x },
  {
    name: 'md5G',
    bool: (b, c, d) => `((${b} & ${d}) ^ (${c} & ~${d}))`,
    index: (x) => `(5 * (${x}) + 1) & 15`,
  },
  {
    name: 'md5H',
    bool: (b, c, d) => `(${b} ^ (${c} ^ ${d}))`,
    index: (x) => `(3 * (${x}) + 5) & 15`,
  },
  { name: 'md5I', bool: (b, c, d) => `(${c} ^ (${b} | ~${d}))`, index: (x) => `(7 * (${x})) & 15` },
];

export function generateMD5Steps() {
  const steps = MD5_GROUPS.map(
    ({
      name,
      bool,
    }) => `const ${name} = (a: number, b: number, c: number, d: number, x: number, s: number): number => {
  const F = (((a + x) | 0) + ${bool('b', 'c', 'd')}) | 0;
  return (b + ((F << s) | (F >>> (32 - s)))) | 0;
};`
  );
  return `${MD5_STEP_START}
// Generated by test/misc/unrolled-legacy.js from RFC 1321. Do not edit by hand.
// One RFC 1321 step per round function: a = b + rotl(a + f(b, c, d) + T[i] + X[k], s).
// Binary \`| 0\` additions keep JSC in int32 and compute \`a + x\` off the critical path from \`b\`.
// prettier-ignore
${steps.join('\n')}
${MD5_STEP_END}`;
}

export function generateMD5() {
  checkTables();
  const roles = ['A', 'D', 'C', 'B'];
  const loops = MD5_GROUPS.map((group, groupIndex) => {
    const start = 16 * groupIndex;
    const lines = [`    for (let i = ${start}; i < ${start + 16}; i += 4) {`];
    for (let q = 0; q < 4; q++) {
      const a = roles[q],
        b = roles[(q + 3) & 3],
        c = roles[(q + 2) & 3],
        d = roles[(q + 1) & 3];
      const x = q ? `i + ${q}` : 'i',
        shift = MD5_SHIFTS[groupIndex][q];
      lines.push(
        `      ${a} = ${group.name}(${a}, ${b}, ${c}, ${d}, (K[${x}] + MD5_W[${group.index(x)}]) | 0, ${shift});`
      );
    }
    lines.push('    }');
    return lines.join('\n');
  });
  return `${MD5_START}
  // Generated by test/misc/unrolled-legacy.js from RFC 1321. Do not edit by hand.
  // prettier-ignore
  protected process(view: DataView, offset: number): void {
    for (let i = 0; i < 16; i++, offset += 4) MD5_W[i] = view.getInt32(offset, true);
    let { A, B, C, D } = this;
${loops.join('\n')}
    this.set((A + this.A) | 0, (B + this.B) | 0, (C + this.C) | 0, (D + this.D) | 0);
  }
  ${MD5_END}`;
}

function ripemd160Bool(group, b, c, d) {
  if (group === 0) return `(${b} ^ (${c} ^ ${d}))`;
  if (group === 1) return `(${d} ^ (${b} & (${c} ^ ${d})))`;
  if (group === 2) return `((${b} | ~${c}) ^ ${d})`;
  if (group === 3) return `((${b} & ${d}) | (${c} & ~${d}))`;
  return `(${b} ^ (${c} | ~${d}))`;
}

export function generateRIPEMD160() {
  checkTables();
  const { idxL, idxR, shiftsL, shiftsR } = ripemd160Tables();
  const lines = [];
  // Keep uniform variable names (`al..el`, `ar..er`) with explicit register rotations: SSA JITs
  // (V8 TurboFan, JSC FTL) eliminate the moves at zero runtime cost while making all 16 lines per
  // group identical except for `W[wi]` and shift `s`, saving ~588 B gzip / ~366 B brotli.
  for (let g = 0; g < 5; g++) {
    const kl = RIPEMD160_KL[g];
    const kr = RIPEMD160_KR[g];
    for (let i = 0; i < 16; i++) {
      {
        const s = shiftsL[g][i];
        const wi = idxL[g][i];
        const wTerm = kl
          ? `((((al + ${fmtInt32(kl)}) | 0) + W[${wi}]) | 0)`
          : `((al + W[${wi}]) | 0)`;
        lines.push(
          `  x = (${wTerm} + ${ripemd160Bool(g, 'bl', 'cl', 'dl')}) | 0; t = (((x << ${s}) | (x >>> ${32 - s})) + el) | 0; al = el; el = dl; dl = (cl << 10) | (cl >>> 22); cl = bl; bl = t;`
        );
      }
      {
        const s = shiftsR[g][i];
        const wi = idxR[g][i];
        const wTerm = kr
          ? `((((ar + ${fmtInt32(kr)}) | 0) + W[${wi}]) | 0)`
          : `((ar + W[${wi}]) | 0)`;
        lines.push(
          `  x = (${wTerm} + ${ripemd160Bool(4 - g, 'br', 'cr', 'dr')}) | 0; t = (((x << ${s}) | (x >>> ${32 - s})) + er) | 0; ar = er; er = dr; dr = (cr << 10) | (cr >>> 22); cr = br; br = t;`
        );
      }
    }
  }
  return `${RIPEMD160_START}
// Generated by test/misc/unrolled-legacy.js from the RIPEMD-160 specification. Do not edit by hand.
// Shared by the class and the one-shot path. Left and right lanes are interleaved 1:1 with
// constant shifts, constant W indices, binary \`| 0\` additions, and uniform SSA-rotated locals.
// prettier-ignore
function ripemd160Compress(S: Int32Array, W: Int32Array): void {
  let al = S[0], ar = al, bl = S[1], br = bl, cl = S[2], cr = cl, dl = S[3], dr = dl,
      el = S[4], er = el, x: number, t: number;
${lines.join('\n')}
  t = (((S[1] + cl) | 0) + dr) | 0;
  S[1] = (((S[2] + dl) | 0) + er) | 0;
  S[2] = (((S[3] + el) | 0) + ar) | 0;
  S[3] = (((S[4] + al) | 0) + br) | 0;
  S[4] = (((S[0] + bl) | 0) + cr) | 0;
  S[0] = t;
}
${RIPEMD160_END}`;
}

function checkRegion(source, startMarker, endMarker, generated) {
  const start = source.indexOf(startMarker),
    end = source.indexOf(endMarker, start);
  assert.notEqual(start, -1, `missing source marker: ${startMarker}`);
  assert.notEqual(end, -1, `missing source marker: ${endMarker}`);
  assert.equal(source.slice(start, end + endMarker.length), generated);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const sha1 = generateSHA1(),
    md5 = generateMD5(),
    md5Steps = generateMD5Steps(),
    ripemd160 = generateRIPEMD160();
  if (process.argv[2] === '--check') {
    const source = readFileSync(new URL('../../src/legacy.ts', import.meta.url), 'utf8');
    checkRegion(source, SHA1_START, SHA1_END, sha1);
    checkRegion(source, MD5_START, MD5_END, md5);
    checkRegion(source, MD5_STEP_START, MD5_STEP_END, md5Steps);
    checkRegion(source, RIPEMD160_START, RIPEMD160_END, ripemd160);
    console.log('src/legacy.ts compressions match generator');
  } else if (process.argv.length === 2)
    console.log(sha1 + '\n\n' + md5Steps + '\n\n' + md5 + '\n\n' + ripemd160);
  else {
    console.error('Usage: node test/misc/unrolled-legacy.js [--check]');
    process.exitCode = 1;
  }
}
