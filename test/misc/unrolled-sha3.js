/** Generates the bit-interleaved, lane-complemented Keccak-p[1600] permutation in src/sha3.ts. */
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const START = '// BEGIN generated SHA3 permutation';
const END = '// END generated SHA3 permutation';

// FIPS 202 round constants, written as ordinary 64-bit hex for independent verification.
const OFFICIAL_IOTA = [
  '0000000000000001',
  '0000000000008082',
  '800000000000808a',
  '8000000080008000',
  '000000000000808b',
  '0000000080000001',
  '8000000080008081',
  '8000000000008009',
  '000000000000008a',
  '0000000000000088',
  '0000000080008009',
  '000000008000000a',
  '000000008000808b',
  '800000000000008b',
  '8000000000008089',
  '8000000000008003',
  '8000000000008002',
  '8000000000000080',
  '000000000000800a',
  '800000008000000a',
  '8000000080008081',
  '8000000000008080',
  '0000000080000001',
  '8000000080008008',
].map((n) => BigInt(`0x${n}`));

// FIPS 202 Algorithm 5 rc(): generate Iota constants from the 8-bit LFSR.
function iotas() {
  const out = [];
  let R = 1n;
  for (let round = 0; round < 24; round++) {
    let value = 0n;
    for (let j = 0; j < 7; j++) {
      R = ((R << 1n) ^ ((R >> 7n) * 0x71n)) % 256n;
      if (R & 2n) value ^= 1n << ((1n << BigInt(j)) - 1n);
    }
    out.push(value);
  }
  assert.deepEqual(out, OFFICIAL_IOTA);
  return out;
}

// Reference bit-interleaving of a 64-bit BigInt: even bits (0,2,...,62) -> e, odd bits (1,3,...,63) -> o.
function splitBI64(v) {
  let e = 0;
  let o = 0;
  for (let i = 0; i < 32; i++) {
    if ((v >> BigInt(2 * i)) & 1n) e |= 1 << i;
    if ((v >> BigInt(2 * i + 1)) & 1n) o |= 1 << i;
  }
  return [e >>> 0, o >>> 0];
}

// FIPS 202 section 3.2.2: the 24 non-(0,0) lanes form one Pi cycle, while the
// triangular numbers give the matching Rho offsets.
function schedules() {
  const pi = [];
  const rot = [];
  for (let round = 0, x = 1, y = 0; round < 24; round++) {
    [x, y] = [y, (2 * x + 3 * y) % 5];
    pi.push(2 * (5 * y + x));
    rot.push((((round + 1) * (round + 2)) / 2) % 64);
  }
  assert.deepEqual(
    pi,
    [20, 14, 22, 34, 36, 6, 10, 32, 16, 42, 48, 8, 30, 46, 38, 26, 24, 4, 40, 28, 44, 18, 12, 2]
  );
  assert.deepEqual(
    rot,
    [1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44]
  );
  return { pi, rot };
}

// Rho offsets by lane: walking the Pi cycle from lane (1, 0), the t-th visited lane rotates by
// rot[t], and pi[t] is the word index that lane moves to. Lane (0, 0) is not rotated.
function rhoOffsets(pi, rot) {
  const R = Array.from({ length: 5 }, () => Array(5).fill(0));
  const seen = new Set(['0,0']);
  for (let t = 0, x = 1, y = 0; t < 24; t++) {
    R[x][y] = rot[t];
    seen.add(`${x},${y}`);
    const lane = pi[t] / 2;
    [x, y] = [lane % 5, Math.floor(lane / 5)];
  }
  assert.equal(seen.size, 25);
  // FIPS 202 Table 2 spot checks: r[x][y] for (1,0), (0,1), (4,4), (2,3), (3,4).
  assert.deepEqual([R[1][0], R[0][1], R[4][4], R[2][3], R[3][4]], [1, 36, 14, 15, 56]);
  return R;
}

const mod5 = (n) => ((n % 5) + 5) % 5;
const laneIdx = (x, y) => x + 5 * y;

// Optimal stationary 6-lane complement mask (minimum 6 NOTs per half-round vs 25 uncomplemented).
// Lane 0 is uncomplemented so Iota needs no adjustment.
const LC_LANES = [1, 7, 8, 14, 17, 22];
const LC_SET = new Set(LC_LANES);

// One bit-interleaved, lane-complemented round from `src` to `dst`.
// Even bits of lane i live in word 2*i, odd bits in word 2*i + 1.
// In bit-interleaved form, 64-bit left rotation by 2k is rotl32(even, k) / rotl32(odd, k),
// and by 2k+1 is rotl32(odd, (k+1)&31) / rotl32(even, k): every rotation is a single 32-bit rol,
// and Theta's odd-word effect needs no rotation at all.
// Processing all 5 planes of even output words then all 5 planes of odd output words keeps only
// 5 `e` temporaries and 5 `c` parities active at a time, cutting x86-64 register spills.
function round(R, src, dst, iota) {
  const colC = [0, 1, 2, 3, 4].map((x) => {
    let p = 0;
    for (let y = 0; y < 5; y++) if (LC_SET.has(laneIdx(x, y))) p ^= 1;
    return p;
  });
  const dC = [0, 1, 2, 3, 4].map((x) => colC[mod5(x + 1)] ^ colC[mod5(x - 1)]);
  const postThetaC = (sx, sy) => ((LC_SET.has(laneIdx(sx, sy)) ? 1 : 0) ^ dC[sx]) === 1;

  const out = ['// Theta θ column effects in bit-interleaved form (odd half needs no shift)'];
  for (let x = 0; x < 5; x++) {
    const n = 2 * mod5(x + 1);
    const p = 2 * mod5(x - 1);
    out.push(`d${2 * x} = rotl(c${n + 1}, 1) ^ c${p};`);
    out.push(`d${2 * x + 1} = c${n} ^ c${p + 1};`);
  }

  let notCount = 0;
  for (let parity = 0; parity < 2; parity++) {
    out.push(`// ${parity === 0 ? 'Even' : 'Odd'}-bit half of all 5 planes: Rho ρ, Pi π, Chi χ`);
    for (let y = 0; y < 5; y++) {
      // Pi fills output lane (x, y) from input lane (sx, x) where sx = (x + 3y) % 5.
      for (let x = 0; x < 5; x++) {
        const sx = mod5(x + 3 * y);
        const r = R[sx][x];
        const oddRot = (r & 1) === 1;
        const k = r >> 1;
        const srcParity = oddRot ? 1 - parity : parity;
        const rot = parity === 0 && oddRot ? (k + 1) & 31 : k;
        const sw = 2 * laneIdx(sx, x) + srcParity;
        const dw = 2 * sx + srcParity;
        const expr = `${src}[${sw}] ^ d${dw}`;
        if (rot === 0) out.push(`e${x} = ${expr};`);
        else out.push(`e${x} = rotl(${expr}, ${rot});`);
      }
      for (let x = 0; x < 5; x++) {
        const x1 = mod5(x + 1);
        const x2 = mod5(x + 2);
        const c0 = postThetaC(mod5(x + 3 * y), x);
        const c1 = postThetaC(mod5(x1 + 3 * y), x1);
        const c2 = postThetaC(mod5(x2 + 3 * y), x2);
        const outC = LC_SET.has(laneIdx(x, y));
        let chi;
        if (c1 && !c2 && outC === c0) chi = `e${x} ^ (e${x1} & e${x2})`;
        else if (!c1 && c2 && outC !== c0) chi = `e${x} ^ (e${x1} | e${x2})`;
        else if (!c1 && !c2 && outC === c0) {
          chi = `e${x} ^ (~e${x1} & e${x2})`;
          notCount++;
        } else if (c1 && c2 && outC === c0) {
          chi = `e${x} ^ (e${x1} & ~e${x2})`;
          notCount++;
        } else if (!c1 && !c2 && outC !== c0) {
          chi = `e${x} ^ (e${x1} | ~e${x2})`;
          notCount++;
        } else if (c1 && c2 && outC !== c0) {
          chi = `e${x} ^ (~e${x1} | e${x2})`;
          notCount++;
        } else if (!c1 && c2 && outC === c0) {
          chi = `~e${x} ^ (e${x1} | e${x2})`;
          notCount++;
        } else {
          chi = `~e${x} ^ (e${x1} & e${x2})`;
          notCount++;
        }
        const dw = 2 * laneIdx(x, y) + parity;
        const cVar = `c${2 * x + parity}`;
        const op = y === 0 ? '=' : '^=';
        const iotaTerm =
          y === 0 && x === 0 ? ` ^ SHA3_IOTA[${parity === 0 ? iota : `${iota} + 24`}]` : '';
        out.push(`v = ${chi}${iotaTerm}; ${dst}[${dw}] = v; ${cVar} ${op} v;`);
      }
    }
  }
  assert.equal(notCount, 12); // 6 NOTs per parity half
  return out;
}

const locals = (p, from) =>
  Array.from({ length: 5 }, (_, i) => `${p}${from + i}: number`).join(', ');
const indent = (n, lines) => lines.map((line) => ' '.repeat(n) + line);

// Emulates the load-time bit-interleaved Iota loop emitted below.
function iotaWordsBI() {
  const even = new Int32Array(24);
  const odd = new Int32Array(24);
  for (let round = 0, R = 1; round < 24; round++) {
    for (let j = 0; j < 7; j++) {
      R = ((R << 1) ^ ((R >> 7) * 0x71)) & 0xff;
      if (R & 2) {
        if (j === 0) even[round] ^= 1;
        else odd[round] ^= 1 << ((1 << (j - 1)) - 1);
      }
    }
  }
  return { even, odd };
}

function generate() {
  const constants = iotas();
  const { even, odd } = iotaWordsBI();
  const refBI = constants.map(splitBI64);
  assert.deepEqual(
    Array.from(even, (n) => n >>> 0),
    refBI.map(([e]) => e)
  );
  assert.deepEqual(
    Array.from(odd, (n) => n >>> 0),
    refBI.map(([, o]) => o)
  );
  const { pi, rot } = schedules();
  const R = rhoOffsets(pi, rot);
  const parity = [];
  for (let x = 0; x < 10; x++)
    parity.push(`c${x} = s[${x}] ^ s[${x + 10}] ^ s[${x + 20}] ^ s[${x + 30}] ^ s[${x + 40}];`);
  // Both round bodies read `a` and write `b`, so they are the same text: the minifier gives the
  // block-scoped aliases the same names, and gzip stores the second body as back-references.
  const body = round(R, 'a', 'b', 'round');
  return [
    START,
    '// Generated by test/misc/unrolled-sha3.js. Do not edit by hand.',
    '// Every typed array read here is an Int32Array: JSC can speculate that Uint32Array loads fit',
    '// in int32 and then keep deoptimizing on words with bit 31 set. XOR results are identical.',
    '// FIPS 202 Algorithm 5 rc() directly in bit-interleaved form: bit 2^j - 1 is bit 0 of the',
    '// even word for j = 0, and bit 2^(j-1) - 1 of the odd word for j = 1..6.',
    'const SHA3_IOTA = /* @__PURE__ */ (() => {',
    '  const t = new Int32Array(48);',
    '  for (let round = 0, R = 1; round < 24; round++) {',
    '    for (let j = 0; j < 7; j++) {',
    '      R = ((R << 1) ^ ((R >> 7) * 0x71)) & 0xff;',
    '      if (R & 2) {',
    '        if (j === 0) t[round] ^= 1;',
    '        else t[round + 24] ^= 1 << ((1 << (j - 1)) - 1);',
    '      }',
    '    }',
    '  }',
    '  return t;',
    '})();',
    '// Bit-interleaved, lane-complemented (lanes 1, 7, 8, 14, 17, 22) Keccak-p[1600].',
    '// Caller converts state to/from bit-interleaved form, flips the 6 complemented lanes,',
    '// and owns/wipes scratch `t`.',
    'const rotl = (x: number, s: number): number => (x << s) | (x >>> (32 - s));',
    '/**',
    ' * Bit-interleaved, lane-complemented Keccak-p[1600] permutation with caller-owned scratch.',
    ' * Lanes 1, 7, 8, 14, 17, and 22 are stored complemented (bitmask 0x424182).',
    ' * @param s - 50-int bit-interleaved, lane-complemented state (mutated in place)',
    ' * @param t - 50-int caller-owned scratch buffer (overwritten; caller must wipe)',
    ' * @param rounds - number of rounds to execute (1..24, default 24)',
    ' * @internal',
    ' */',
    '// prettier-ignore',
    'export function _keccakP1600BI(s: Int32Array, t: Int32Array, rounds: number = 24): void {',
    '  let v: number;',
    `  let ${locals('c', 0)};`,
    `  let ${locals('c', 5)};`,
    `  let ${locals('d', 0)};`,
    `  let ${locals('d', 5)};`,
    `  let ${locals('e', 0)};`,
    ...indent(2, parity),
    '  // Rounds run in pairs s -> t -> s; an odd count replaces the first half with a copy.',
    '  // Both halves read `a` and write `b`: identical text, so gzip stores the second half as a',
    '  // back-reference. The aliases are block-scoped constants and cost nothing at run time.',
    '  const start = 24 - rounds;',
    '  for (let round = start & ~1; round < 24; round++) {',
    '    if (round < start) t.set(s);',
    '    else {',
    '      const a = s, b = t;',
    ...indent(6, body),
    '    }',
    '    round++;',
    '    {',
    '      const a = t, b = s;',
    ...indent(6, body),
    '    }',
    '  }',
    '}',
    END,
  ].join('\n');
}

const generated = generate();
if (process.argv[2] === '--check') {
  const source = readFileSync(new URL('../../src/sha3.ts', import.meta.url), 'utf8');
  const start = source.indexOf(START);
  const end = source.indexOf(END, start);
  assert.notEqual(start, -1, `missing source marker: ${START}`);
  assert.notEqual(end, -1, `missing source marker: ${END}`);
  assert.equal(source.slice(start, end + END.length), generated);
  console.log('src/sha3.ts permutation matches generator');
} else if (process.argv.length === 2) {
  console.log(generated);
} else {
  console.error('Usage: node test/misc/unrolled-sha3.js [--check]');
  process.exit(1);
}
