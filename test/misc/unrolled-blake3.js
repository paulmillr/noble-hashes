/**
 * Generates the two-round loop BLAKE3 compression in src/blake3.ts.
 *
 * The 16 state words and 16 message words stay in locals. Two rounds are spelled out inside a
 * counted 4-iteration loop: the first half runs on every iteration (rounds 0, 2, 4, 6), while the
 * second half and the P^2 message permutation run only for i < 3 (rounds 1, 3, 5). This avoids a
 * separate tail round (smaller bundle and JSC bytecode) while keeping a single counted loop.
 * Each 3-operand G addition is written `(((a + m) | 0) + b) | 0` so JSC keeps int32 truncation
 * on the inner add and moves the message load off `b`'s critical path.
 */
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const START = '// BEGIN generated BLAKE3 compression';
const END = '// END generated BLAKE3 compression';

const ROUNDS = 7;
const ROUNDS_PER_ITERATION = 2;
const ITERATIONS = Math.ceil(ROUNDS / ROUNDS_PER_ITERATION);
const FULL_ITERATIONS = Math.floor(ROUNDS / ROUNDS_PER_ITERATION);
const IV_IMM = [0x6a09e667 | 0, 0xbb67ae85 | 0, 0x3c6ef372 | 0, 0xa54ff53a | 0];

// BLAKE3's message permutation is applied between each of seven rounds.
const MSG_PERMUTATION = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const OFFICIAL_SCHEDULES = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8],
  [3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1],
  [10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6],
  [12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4],
  [9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7],
  [11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13],
];

// MSG_PERMUTATION composed k times: schedule position i of round k reads local m<result[i]>.
function permutationPower(k) {
  let out = Array.from({ length: 16 }, (_, i) => i);
  for (let j = 0; j < k; j++) out = MSG_PERMUTATION.map((i) => out[i]);
  return out;
}

// Cycles of the in-place update "new m[i] = old m[P[i]]"; each needs only one temporary.
function cycles(P) {
  const seen = new Set();
  const out = [];
  for (let start = 0; start < 16; start++) {
    if (seen.has(start) || P[start] === start) continue;
    const cycle = [];
    for (let i = start; !seen.has(i); i = P[i]) {
      seen.add(i);
      cycle.push(i);
    }
    out.push(cycle);
  }
  return out;
}

const STEP = permutationPower(ROUNDS_PER_ITERATION);
const STEP_CYCLES = cycles(STEP);

// Execute the emitted shape symbolically: every round must read the official schedule.
function verifySchedules() {
  const held = Array.from({ length: 16 }, (_, i) => i); // held[n] = message word in local m<n>
  const read = (k) => permutationPower(k).map((n) => held[n]);
  let round = 0;
  for (let iteration = 0; iteration < ITERATIONS; iteration++) {
    assert.deepEqual(read(0), OFFICIAL_SCHEDULES[round++]);
    if (iteration < FULL_ITERATIONS) {
      for (let k = 1; k < ROUNDS_PER_ITERATION; k++)
        assert.deepEqual(read(k), OFFICIAL_SCHEDULES[round++]);
      for (const cycle of STEP_CYCLES) {
        const t = held[cycle[0]];
        for (let i = 0; i < cycle.length - 1; i++) held[cycle[i]] = held[cycle[i + 1]];
        held[cycle[cycle.length - 1]] = t;
      }
    }
  }
  assert.equal(round, ROUNDS);
}

// Four column Gs followed by four diagonal Gs. The four Gs of a half-round are independent, so
// they are interleaved step by step (one line per step, four chains per line): JavaScriptCore
// gains 5-7% on x64 from the exposed parallelism, V8 is unchanged.
const G_INDICES = [
  [0, 4, 8, 12],
  [1, 5, 9, 13],
  [2, 6, 10, 14],
  [3, 7, 11, 15],
  [0, 5, 10, 15],
  [1, 6, 11, 12],
  [2, 7, 8, 13],
  [3, 4, 9, 14],
];

// The eight steps of G(a, b, c, d) with message words x, y.
// Explicit inner `| 0` keeps JSC from promoting the 3-operand add out of int32; adding `m` into
// `a` first also moves the message load off `b`'s critical path.
const G_STEPS = [
  (a, b, c, d, x) => `v${a} = (((v${a} + m${x}) | 0) + v${b}) | 0;`,
  (a, b, c, d) => `v${d} ^= v${a}; v${d} = (v${d} >>> 16) | (v${d} << 16);`,
  (a, b, c, d) => `v${c} = (v${c} + v${d}) | 0;`,
  (a, b, c, d) => `v${b} ^= v${c}; v${b} = (v${b} >>> 12) | (v${b} << 20);`,
  (a, b, c, d, x, y) => `v${a} = (((v${a} + m${y}) | 0) + v${b}) | 0;`,
  (a, b, c, d) => `v${d} ^= v${a}; v${d} = (v${d} >>> 8) | (v${d} << 24);`,
  (a, b, c, d) => `v${c} = (v${c} + v${d}) | 0;`,
  (a, b, c, d) => `v${b} ^= v${c}; v${b} = (v${b} >>> 7) | (v${b} << 25);`,
];

// Four independent Gs (`first` selects columns 0 or diagonals 4), interleaved step by step.
function genHalfRound(order, first, pad) {
  const gs = G_INDICES.slice(first, first + 4);
  return G_STEPS.map(
    (step) =>
      pad +
      gs.map((g, j) => step(...g, order[2 * (first + j)], order[2 * (first + j) + 1])).join(' ')
  ).join('\n');
}

// `label` names the round; `k` selects which power of the permutation its message reads use.
function genRound(k, label, pad) {
  const order = permutationPower(k);
  return [
    `${pad}// ${label}: ${order.join(', ')}`,
    `${pad}// columns`,
    genHalfRound(order, 0, pad),
    `${pad}// diagonals`,
    genHalfRound(order, 4, pad),
  ].join('\n');
}

function genPermute(pad) {
  return STEP_CYCLES.map((cycle) => {
    const moves = [`t = m${cycle[0]}`];
    for (let i = 0; i < cycle.length - 1; i++) moves.push(`m${cycle[i]} = m${cycle[i + 1]}`);
    moves.push(`m${cycle[cycle.length - 1]} = t`);
    return `${pad}${moves.join('; ')};`;
  }).join('\n');
}

function generate() {
  verifySchedules();
  const messages = Array.from(
    { length: 16 },
    (_, i) => `m${i} = msg[offset${i ? ` + ${i}` : ''}] | 0`
  );
  const messageLoads = [];
  for (let i = 0; i < messages.length; i += 4) {
    messageLoads.push(`  let ${messages.slice(i, i + 4).join(', ')};`);
  }
  const firstRound = genRound(0, 'Round 2 * i', '    ');
  const secondRound = genRound(1, 'Round 2 * i + 1', '      ');
  return `${START}
// Generated by test/misc/unrolled-blake3.js. Do not edit by hand.
// \`full = false\` writes the 8-word chaining value; \`full = true\` writes all 16 XOF output words.
// prettier-ignore
function b3Compress(
  msg: Int32Array,
  offset: number,
  cv: Int32Array,
  dst: Int32Array,
  t0: number,
  t1: number,
  blockLen: number,
  flags: number,
  full: boolean
) {
  offset |= 0; t0 |= 0; t1 |= 0; blockLen |= 0; flags |= 0;
  let v0 = cv[0] | 0, v1 = cv[1] | 0, v2 = cv[2] | 0, v3 = cv[3] | 0;
  let v4 = cv[4] | 0, v5 = cv[5] | 0, v6 = cv[6] | 0, v7 = cv[7] | 0;
  let v8 = ${IV_IMM[0]}, v9 = ${IV_IMM[1]}, v10 = ${IV_IMM[2]}, v11 = ${IV_IMM[3]};
  let v12 = t0, v13 = t1, v14 = blockLen, v15 = flags;
${messageLoads.join('\n')}
  // Message indices below name the locals a round reads, not the original message words: after
  // each pair of rounds the locals are permuted so the same code reads the next rounds' schedule.
  for (let i = 0, t = 0; i < ${ITERATIONS}; i++) {
${firstRound}
    if (i < ${FULL_ITERATIONS}) {
${secondRound}
      // Apply the message permutation twice, one temporary per cycle.
${genPermute('      ')}
    }
  }
  if (full) {
    // \`dst\` must not overlap \`cv\`: the second output half rereads the input CV.
    dst[8] = v8 ^ cv[0]; dst[9] = v9 ^ cv[1]; dst[10] = v10 ^ cv[2]; dst[11] = v11 ^ cv[3];
    dst[12] = v12 ^ cv[4]; dst[13] = v13 ^ cv[5]; dst[14] = v14 ^ cv[6]; dst[15] = v15 ^ cv[7];
  }
  dst[0] = v0 ^ v8; dst[1] = v1 ^ v9; dst[2] = v2 ^ v10; dst[3] = v3 ^ v11;
  dst[4] = v4 ^ v12; dst[5] = v5 ^ v13; dst[6] = v6 ^ v14; dst[7] = v7 ^ v15;
}
${END}`;
}

const generated = generate();
if (process.argv[2] === '--check') {
  const source = readFileSync(new URL('../../src/blake3.ts', import.meta.url), 'utf8');
  const start = source.indexOf(START);
  const end = source.indexOf(END, start);
  assert.notEqual(start, -1, `missing source marker: ${START}`);
  assert.notEqual(end, -1, `missing source marker: ${END}`);
  assert.equal(source.slice(start, end + END.length), generated);
  console.log('src/blake3.ts compression matches generator');
} else if (process.argv.length === 2) {
  console.log(generated);
} else {
  console.error('Usage: node test/misc/unrolled-blake3.js [--check]');
  process.exitCode = 1;
}
