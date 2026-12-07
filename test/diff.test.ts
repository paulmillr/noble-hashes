/**
 * Differential tests comparing the current working tree against a pre-unroll baseline
 * (git tag `2.2.0` by default) using seeded property-based tests and adversarial patterns.
 *
 * Usage:
 *   npm run test:diff
 *   DIFF_REF=2.2.0 DIFF_RUNS=200 DIFF_SEED=random npm run test:diff
 *   DIFF_DIR=/tmp/base/package npm run test:diff
 */
import * as fc from '@paulmillr/jsbt/random.js';
import { describe, it } from '@paulmillr/jsbt/test.js';
import { deepStrictEqual as eql } from 'node:assert';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import * as curArgon2 from '../src/argon2.ts';
import * as curBlake1 from '../src/blake1.ts';
import * as curBlake2 from '../src/blake2.ts';
import * as curBlake3 from '../src/blake3.ts';
import * as curHkdf from '../src/hkdf.ts';
import * as curHmac from '../src/hmac.ts';
import * as curLegacy from '../src/legacy.ts';
import * as curPbkdf2 from '../src/pbkdf2.ts';
import * as curScrypt from '../src/scrypt.ts';
import * as curSha2 from '../src/sha2.ts';
import * as curSha3Addons from '../src/sha3-addons.ts';
import * as curSha3 from '../src/sha3.ts';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const DIFF_REF = process.env.DIFF_REF || '2.2.0';
const DIFF_RUNS = parsePositiveInt(process.env.DIFF_RUNS, 100);
const DIFF_SEED = parseSeed(process.env.DIFF_SEED);

function parsePositiveInt(raw: string | undefined, fallback: number): number {
  if (!raw) return fallback;
  const n = Number(raw);
  if (!Number.isSafeInteger(n) || n <= 0)
    throw new Error(`Invalid DIFF_RUNS=${JSON.stringify(raw)}`);
  return n;
}

function parseSeed(raw: string | undefined): number | string | undefined {
  if (raw === 'random') return undefined;
  return raw || '0x5eed220';
}

function assertOpts(numRuns = DIFF_RUNS): fc.AssertOptions {
  return DIFF_SEED === undefined ? { numRuns } : { numRuns, seed: DIFF_SEED };
}

type Library = {
  argon2: Record<string, any>;
  blake1: Record<string, any>;
  blake2: Record<string, any>;
  blake3: Record<string, any>;
  hkdf: Record<string, any>;
  hmac: Record<string, any>;
  legacy: Record<string, any>;
  pbkdf2: Record<string, any>;
  scrypt: Record<string, any>;
  sha2: Record<string, any>;
  sha3: Record<string, any>;
  sha3Addons: Record<string, any>;
};

const CUR: Library = {
  argon2: curArgon2,
  blake1: curBlake1,
  blake2: curBlake2,
  blake3: curBlake3,
  hkdf: curHkdf,
  hmac: curHmac,
  legacy: curLegacy,
  pbkdf2: curPbkdf2,
  scrypt: curScrypt,
  sha2: curSha2,
  sha3: curSha3,
  sha3Addons: curSha3Addons,
};

function prepareBaselineDir(): { dir: string; label: string } {
  if (process.env.DIFF_DIR) {
    const dir = resolve(process.env.DIFF_DIR);
    if (!existsSync(dir)) throw new Error(`DIFF_DIR does not exist: ${dir}`);
    return { dir, label: process.env.DIFF_LABEL || dir };
  }
  let files: string[];
  try {
    files = execFileSync('git', ['ls-tree', '--name-only', DIFF_REF, 'src/'], {
      cwd: ROOT,
      encoding: 'utf8',
    })
      .split('\n')
      .map((line) => line.trim())
      .filter((line) => line.endsWith('.ts'));
  } catch (err) {
    throw new Error(
      `Failed to read git ref "${DIFF_REF}". Fetch the tag (e.g. git fetch origin tag ${DIFF_REF}) ` +
        `or pass DIFF_DIR=/path/to/baseline. Original error: ${(err as Error).message}`
    );
  }
  if (files.length === 0) throw new Error(`No src/*.ts files found at git ref "${DIFF_REF}"`);
  const tmpDir = mkdtempSync(join(tmpdir(), 'noble-hashes-diff-'));
  mkdirSync(join(tmpDir, 'src'), { recursive: true });
  writeFileSync(join(tmpDir, 'package.json'), '{"type":"module"}\n');
  for (const file of files) {
    const content = execFileSync('git', ['show', `${DIFF_REF}:${file}`], { cwd: ROOT });
    writeFileSync(join(tmpDir, file), content);
  }
  // Share the extracted baseline with jsbt cluster workers; only the creator cleans it up on exit.
  process.env.DIFF_DIR = tmpDir;
  process.env.DIFF_LABEL = DIFF_REF;
  process.on('exit', () => {
    try {
      rmSync(tmpDir, { recursive: true, force: true });
    } catch {}
  });
  return { dir: tmpDir, label: DIFF_REF };
}

async function loadBaseline(dir: string): Promise<Library> {
  const srcDir = join(dir, 'src');
  const hasTs = existsSync(join(srcDir, 'sha2.ts'));
  const load = (name: string) => {
    const file = hasTs ? join(srcDir, `${name}.ts`) : join(dir, `${name}.js`);
    return import(pathToFileURL(file).href);
  };
  const [
    argon2,
    blake1,
    blake2,
    blake3,
    hkdf,
    hmac,
    legacy,
    pbkdf2,
    scrypt,
    sha2,
    sha3,
    sha3Addons,
  ] = await Promise.all([
    load('argon2'),
    load('blake1'),
    load('blake2'),
    load('blake3'),
    load('hkdf'),
    load('hmac'),
    load('legacy'),
    load('pbkdf2'),
    load('scrypt'),
    load('sha2'),
    load('sha3'),
    load('sha3-addons'),
  ]);
  return {
    argon2,
    blake1,
    blake2,
    blake3,
    hkdf,
    hmac,
    legacy,
    pbkdf2,
    scrypt,
    sha2,
    sha3,
    sha3Addons,
  };
}

// Block, rate, one-shot, and tree-chunk boundaries across all algorithms.
const BOUNDARY_LENGTHS = [
  0, 1, 2, 3, 4, 7, 8, 15, 16, 27, 28, 31, 32, 33, 54, 55, 56, 63, 64, 65, 71, 72, 73, 103, 104,
  105, 111, 112, 113, 119, 120, 127, 128, 129, 135, 136, 137, 143, 144, 145, 167, 168, 169, 255,
  256, 257, 511, 512, 513, 1023, 1024, 1025, 2048, 2049, 4096, 8191, 8192, 8193,
];

// Byte patterns designed to stress signed/unsigned 32-bit overflow, carry propagation, and BI+LC lanes.
const ADVERSARIAL_PATTERNS: Uint8Array[] = [
  Uint8Array.of(0x00),
  Uint8Array.of(0xff),
  Uint8Array.of(0x80),
  Uint8Array.of(0x7f),
  Uint8Array.of(0x7f, 0xff, 0xff, 0xff), // 0x7fffffff BE / LE carry boundary
  Uint8Array.of(0xff, 0xff, 0xff, 0x7f),
  Uint8Array.of(0x80, 0x00, 0x00, 0x00), // 0x80000000 sign-bit flip
  Uint8Array.of(0x00, 0x00, 0x00, 0x80),
  Uint8Array.of(0x55, 0xaa, 0xff, 0x00),
];

function fillPattern(len: number, pat: Uint8Array): Uint8Array {
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) out[i] = pat[i % pat.length];
  return out;
}

function makeUnaligned(data: Uint8Array, offset: number): Uint8Array {
  const backing = new Uint8Array(data.length + offset + 5);
  backing.fill(0xa5, 0, offset);
  backing.set(data, offset);
  backing.fill(0x5a, offset + data.length);
  return backing.subarray(offset, offset + data.length);
}

function arbBytes(maxLength = 512, minLength = 0): fc.Arbitrary<Uint8Array> {
  const validBoundaries = BOUNDARY_LENGTHS.filter((n) => n >= minLength && n <= maxLength);
  const boundaryLen = fc.constantFrom(...(validBoundaries.length ? validBoundaries : [minLength]));
  const adversarial = fc
    .tuple(boundaryLen, fc.constantFrom(...ADVERSARIAL_PATTERNS), fc.int({ min: 0, max: 7 }))
    .map(([len, pat, off]) => makeUnaligned(fillPattern(len, pat), off));
  const randomBoundary = fc
    .tuple(boundaryLen, fc.int({ min: 0, max: 255 }), fc.int({ min: 0, max: 7 }))
    .map(([len, seedByte, off]) => {
      const out = new Uint8Array(len);
      for (let i = 0; i < len; i++) out[i] = (seedByte + i * 37 + ((i * i) >>> 3)) & 255;
      return makeUnaligned(out, off);
    });
  const randomFree = fc
    .tuple(fc.bytes({ minLength, maxLength }), fc.int({ min: 0, max: 7 }))
    .map(([buf, off]) => makeUnaligned(buf, off));
  return fc.oneof(randomFree, adversarial, randomBoundary);
}

function arbChunks(maxLength = 512): fc.Arbitrary<Uint8Array[]> {
  return fc
    .tuple(
      arbBytes(maxLength),
      fc.array(fc.int({ min: 0, max: 1000 }), { minLength: 0, maxLength: 6 })
    )
    .map(([msg, rawCuts]) => {
      if (rawCuts.length === 0) return [msg];
      const cuts = rawCuts
        .map((c) => (msg.length === 0 ? 0 : c % (msg.length + 1)))
        .sort((a, b) => a - b);
      const chunks: Uint8Array[] = [];
      let prev = 0;
      for (let i = 0; i < cuts.length; i++) {
        chunks.push(makeUnaligned(msg.subarray(prev, cuts[i]), (i + 1) & 7));
        prev = cuts[i];
      }
      chunks.push(makeUnaligned(msg.subarray(prev), (cuts.length + 1) & 7));
      return chunks;
    });
}

function concat(parts: Uint8Array[]): Uint8Array {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let pos = 0;
  for (const p of parts) {
    out.set(p, pos);
    pos += p.length;
  }
  return out;
}

function arbOptionalBytes(
  minLength: number,
  maxLength: number
): fc.Arbitrary<Uint8Array | undefined> {
  return fc.oneof(
    fc.constantFrom(undefined),
    fc
      .tuple(fc.bytes({ minLength, maxLength }), fc.int({ min: 0, max: 7 }))
      .map(([b, off]) => makeUnaligned(b, off))
  );
}

function alignOpts(opts?: Record<string, any>): Record<string, any> | undefined {
  if (!opts) return opts;
  const out: Record<string, any> = {};
  for (const k of Object.keys(opts)) {
    const v = opts[k];
    out[k] = v instanceof Uint8Array ? v.slice() : v;
  }
  return out;
}

function checkFixedHash(cur: any, ref: any, chunks: Uint8Array[], opts?: any): void {
  const msg = concat(chunks);
  const msgUnaligned = makeUnaligned(msg, (msg.length + 1) & 7);
  const msgCopy = msgUnaligned.slice();
  const refOpts = alignOpts(opts);

  // 1. One-shot (unaligned on current, aligned on baseline)
  const curOne = opts === undefined ? cur(msgUnaligned) : cur(msgUnaligned, opts);
  const refOne = refOpts === undefined ? ref(msg) : ref(msg, refOpts);
  eql(curOne, refOne, 'one-shot digest mismatch');
  eql(msgUnaligned, msgCopy, 'one-shot mutated input');

  // 2. Streaming update + mid-stream clone + digest / digestInto
  const curH = opts === undefined ? cur.create() : cur.create(opts);
  const refH = refOpts === undefined ? ref.create() : ref.create(refOpts);
  const mid = chunks.length >> 1;
  let curClone: any;
  let refClone: any;
  for (let i = 0; i < chunks.length; i++) {
    const c = chunks[i];
    const before = c.slice();
    curH.update(c);
    refH.update(before);
    eql(c, before, `streaming update mutated chunk ${i}`);
    if (i === mid) {
      curClone = curH.clone();
      refClone = refH.clone();
    }
  }
  const curStream = curH.digest();
  const refStream = refH.digest();
  eql(curStream, refStream, 'streaming digest mismatch');
  eql(curStream, curOne, 'current streaming vs one-shot mismatch');

  // 3. Cloned state finished via digestInto with trailing sentinel guard bytes
  for (let i = mid + 1; i < chunks.length; i++) {
    curClone.update(chunks[i]);
    refClone.update(chunks[i].slice());
  }
  const curBuf = new Uint8Array(curOne.length + 3).fill(0xee);
  const refBuf = new Uint8Array(refOne.length + 3).fill(0xee);
  curClone.digestInto(curBuf);
  refClone.digestInto(refBuf);
  eql(curBuf, refBuf, 'clone + digestInto mismatch');
}

function checkXofHash(
  cur: any,
  ref: any,
  chunks: Uint8Array[],
  xofLens: number[],
  opts?: Record<string, any>
): void {
  const msg = concat(chunks);
  const msgUnaligned = makeUnaligned(msg, (msg.length + 3) & 7);
  const totalLen = Math.max(
    1,
    xofLens.reduce((a, b) => a + b, 0)
  );
  const refOpts = alignOpts(opts);

  // 1. One-shot with explicit dkLen
  const curOne = cur(msgUnaligned, { ...opts, dkLen: totalLen });
  const refOne = ref(msg, { ...refOpts, dkLen: totalLen });
  eql(curOne, refOne, 'xof one-shot mismatch');

  // 2. Streaming absorb + mid-absorb clone + multi-step xof / xofInto + mid-squeeze clone
  const curH = cur.create(opts);
  const refH = ref.create(refOpts);
  const mid = chunks.length >> 1;
  let curAbsClone: any;
  let refAbsClone: any;
  for (let i = 0; i < chunks.length; i++) {
    curH.update(chunks[i]);
    refH.update(chunks[i].slice());
    if (i === mid) {
      curAbsClone = curH.clone();
      refAbsClone = refH.clone();
    }
  }
  for (let i = mid + 1; i < chunks.length; i++) {
    curAbsClone.update(chunks[i]);
    refAbsClone.update(chunks[i].slice());
  }
  eql(curAbsClone.xof(totalLen), refAbsClone.xof(totalLen), 'mid-absorb clone xof mismatch');

  let pos = 0;
  for (let i = 0; i < xofLens.length; i++) {
    const n = xofLens[i];
    if (i & 1) {
      const cOut = new Uint8Array(n);
      const rOut = new Uint8Array(n);
      curH.xofInto(cOut);
      refH.xofInto(rOut);
      eql(cOut, rOut, `xofInto step ${i} mismatch`);
      eql(cOut, curOne.subarray(pos, pos + n), `xofInto step ${i} vs one-shot mismatch`);
    } else {
      const cOut = curH.xof(n);
      const rOut = refH.xof(n);
      eql(cOut, rOut, `xof step ${i} mismatch`);
      eql(cOut, curOne.subarray(pos, pos + n), `xof step ${i} vs one-shot mismatch`);
    }
    pos += n;
    if (i === 0) {
      const curSqClone = curH.clone();
      const refSqClone = refH.clone();
      const rem = Math.max(1, totalLen - pos + 17);
      eql(curSqClone.xof(rem), refSqClone.xof(rem), 'mid-squeeze clone xof mismatch');
      curSqClone.destroy();
      refSqClone.destroy();
    }
  }
  // If current supports reset() (e.g. ResettableKeccak), verify reuse matches a fresh baseline.
  if (typeof curH.reset === 'function') {
    curH.reset();
    const reversed = chunks.slice().reverse();
    const freshRef = ref.create(refOpts);
    for (const c of reversed) {
      curH.update(c);
      freshRef.update(c.slice());
    }
    eql(curH.xof(totalLen), freshRef.xof(totalLen), 'reset + xof mismatch');
    freshRef.destroy();
  }
  curH.destroy();
  refH.destroy();
  curAbsClone.destroy();
  refAbsClone.destroy();
}

const baselineInfo = prepareBaselineDir();
const REF = await loadBaseline(baselineInfo.dir);

describe(`differential vs ${baselineInfo.label} (runs=${DIFF_RUNS}, seed=${DIFF_SEED ?? 'random'})`, () => {
  describe('fixed hashes (legacy, sha2, sha3, keccak)', () => {
    const hashes: [string, any, any, number][] = [
      ['sha1', CUR.legacy.sha1, REF.legacy.sha1, 2049],
      ['md5', CUR.legacy.md5, REF.legacy.md5, 2049],
      ['ripemd160', CUR.legacy.ripemd160, REF.legacy.ripemd160, 2049],
      ['sha224', CUR.sha2.sha224, REF.sha2.sha224, 2049],
      ['sha256', CUR.sha2.sha256, REF.sha2.sha256, 2049],
      ['sha384', CUR.sha2.sha384, REF.sha2.sha384, 2049],
      ['sha512', CUR.sha2.sha512, REF.sha2.sha512, 2049],
      ['sha512_224', CUR.sha2.sha512_224, REF.sha2.sha512_224, 2049],
      ['sha512_256', CUR.sha2.sha512_256, REF.sha2.sha512_256, 2049],
      ['sha3_224', CUR.sha3.sha3_224, REF.sha3.sha3_224, 2049],
      ['sha3_256', CUR.sha3.sha3_256, REF.sha3.sha3_256, 2049],
      ['sha3_384', CUR.sha3.sha3_384, REF.sha3.sha3_384, 2049],
      ['sha3_512', CUR.sha3.sha3_512, REF.sha3.sha3_512, 2049],
      ['keccak_224', CUR.sha3.keccak_224, REF.sha3.keccak_224, 2049],
      ['keccak_256', CUR.sha3.keccak_256, REF.sha3.keccak_256, 2049],
      ['keccak_384', CUR.sha3.keccak_384, REF.sha3.keccak_384, 2049],
      ['keccak_512', CUR.sha3.keccak_512, REF.sha3.keccak_512, 2049],
    ];
    for (const [name, cur, ref, maxLen] of hashes) {
      it(name, () => {
        fc.assert(
          fc.property(arbChunks(maxLen), (chunks) => {
            checkFixedHash(cur, ref, chunks);
          }),
          assertOpts()
        );
      });
    }

    it('keccakP raw permutation (rounds 1..24)', () => {
      const arbState = fc.oneof(
        fc
          .bytes({ minLength: 200, maxLength: 200 })
          .map((b) => new Uint32Array(b.buffer, b.byteOffset, 50)),
        fc.constantFrom(...ADVERSARIAL_PATTERNS).map((pat) => {
          const b = fillPattern(200, pat);
          return new Uint32Array(b.buffer, b.byteOffset, 50);
        })
      );
      fc.assert(
        fc.property(arbState, fc.int({ min: 1, max: 24 }), (state, rounds) => {
          const c = state.slice();
          const r = state.slice();
          CUR.sha3.keccakP(c, rounds);
          REF.sha3.keccakP(r, rounds);
          eql(c, r, `keccakP rounds=${rounds}`);
        }),
        assertOpts(DIFF_RUNS * 2)
      );
    });
  });

  describe('blake1', () => {
    const cases: [string, any, any, number][] = [
      ['blake224', CUR.blake1.blake224, REF.blake1.blake224, 16],
      ['blake256', CUR.blake1.blake256, REF.blake1.blake256, 16],
      ['blake384', CUR.blake1.blake384, REF.blake1.blake384, 32],
      ['blake512', CUR.blake1.blake512, REF.blake1.blake512, 32],
    ];
    for (const [name, cur, ref, saltLen] of cases) {
      it(name, () => {
        fc.assert(
          fc.property(arbChunks(512), arbOptionalBytes(saltLen, saltLen), (chunks, salt) => {
            checkFixedHash(cur, ref, chunks, salt ? { salt } : undefined);
          }),
          assertOpts()
        );
      });
    }
  });

  describe('blake2', () => {
    const cases: [string, any, any, number, number][] = [
      ['blake2s', CUR.blake2.blake2s, REF.blake2.blake2s, 32, 8],
      ['blake2b', CUR.blake2.blake2b, REF.blake2.blake2b, 64, 16],
    ];
    for (const [name, cur, ref, maxLen, spLen] of cases) {
      it(name, () => {
        fc.assert(
          fc.property(
            arbChunks(512),
            fc.oneof(fc.constantFrom(undefined), fc.int({ min: 1, max: maxLen })),
            arbOptionalBytes(1, maxLen),
            arbOptionalBytes(spLen, spLen),
            arbOptionalBytes(spLen, spLen),
            (chunks, dkLen, key, salt, personalization) => {
              const opts: Record<string, any> = {};
              if (dkLen !== undefined) opts.dkLen = dkLen;
              if (key !== undefined) opts.key = key;
              if (salt !== undefined) opts.salt = salt;
              if (personalization !== undefined) opts.personalization = personalization;
              const hasOpts = Object.keys(opts).length > 0;
              checkFixedHash(cur, ref, chunks, hasOpts ? opts : undefined);
            }
          ),
          assertOpts()
        );
      });
    }
  });

  describe('blake3', () => {
    it('default, keyed, context, multi-chunk tree, and XOF', () => {
      const arbMode = fc.oneof(
        fc.constantFrom({}),
        fc.bytes({ minLength: 32, maxLength: 32 }).map((key) => ({ key: makeUnaligned(key, 3) })),
        fc.bytes({ minLength: 0, maxLength: 96 }).map((context) => ({ context }))
      );
      fc.assert(
        fc.property(
          arbChunks(8193),
          arbMode,
          fc.array(fc.int({ min: 0, max: 200 }), { minLength: 1, maxLength: 5 }),
          (chunks, mode, xofLens) => {
            checkXofHash(CUR.blake3.blake3, REF.blake3.blake3, chunks, xofLens, mode);
          }
        ),
        assertOpts()
      );
    });
  });

  describe('shake & sha3-addons', () => {
    const shakes: [string, any, any][] = [
      ['shake128', CUR.sha3.shake128, REF.sha3.shake128],
      ['shake256', CUR.sha3.shake256, REF.sha3.shake256],
      ['shake128_32', CUR.sha3.shake128_32, REF.sha3.shake128_32],
      ['shake256_64', CUR.sha3.shake256_64, REF.sha3.shake256_64],
    ];
    for (const [name, cur, ref] of shakes) {
      it(name, () => {
        fc.assert(
          fc.property(
            arbChunks(600),
            fc.array(fc.int({ min: 0, max: 256 }), { minLength: 1, maxLength: 5 }),
            (chunks, xofLens) => {
              checkXofHash(cur, ref, chunks, xofLens);
            }
          ),
          assertOpts()
        );
      });
    }

    for (const name of ['cshake128', 'cshake256'] as const) {
      it(name, () => {
        fc.assert(
          fc.property(
            arbChunks(600),
            arbOptionalBytes(0, 64),
            arbOptionalBytes(0, 64),
            fc.array(fc.int({ min: 0, max: 200 }), { minLength: 1, maxLength: 4 }),
            (chunks, NISTfn, personalization, xofLens) => {
              const opts: Record<string, any> = {};
              if (NISTfn !== undefined) opts.NISTfn = NISTfn;
              if (personalization !== undefined) opts.personalization = personalization;
              checkXofHash(CUR.sha3Addons[name], REF.sha3Addons[name], chunks, xofLens, opts);
            }
          ),
          assertOpts()
        );
      });
    }

    for (const name of ['turboshake128', 'turboshake256'] as const) {
      it(name, () => {
        fc.assert(
          fc.property(
            arbChunks(600),
            fc.oneof(fc.constantFrom(undefined), fc.int({ min: 0x01, max: 0x7f })),
            fc.array(fc.int({ min: 0, max: 200 }), { minLength: 1, maxLength: 4 }),
            (chunks, D, xofLens) => {
              const opts = D === undefined ? {} : { D };
              checkXofHash(CUR.sha3Addons[name], REF.sha3Addons[name], chunks, xofLens, opts);
            }
          ),
          assertOpts()
        );
      });
    }

    for (const name of ['kt128', 'kt256'] as const) {
      it(name, () => {
        fc.assert(
          fc.property(
            arbChunks(8193),
            arbOptionalBytes(0, 64),
            fc.array(fc.int({ min: 0, max: 200 }), { minLength: 1, maxLength: 4 }),
            (chunks, personalization, xofLens) => {
              const opts = personalization === undefined ? {} : { personalization };
              checkXofHash(CUR.sha3Addons[name], REF.sha3Addons[name], chunks, xofLens, opts);
            }
          ),
          assertOpts()
        );
      });
    }

    for (const name of ['kmac128', 'kmac256', 'kmac128xof', 'kmac256xof'] as const) {
      const isXof = name.endsWith('xof');
      it(name, () => {
        fc.assert(
          fc.property(
            arbBytes(200),
            arbChunks(400),
            arbOptionalBytes(0, 64),
            fc.int({ min: 1, max: 200 }),
            (key, chunks, personalization, dkLen) => {
              const msg = concat(chunks);
              const opts: Record<string, any> = { dkLen };
              if (personalization !== undefined) opts.personalization = personalization;
              const cur = CUR.sha3Addons[name];
              const ref = REF.sha3Addons[name];
              const curOne = cur(key, msg, opts);
              const refOne = ref(key.slice(), msg, alignOpts(opts));
              eql(curOne, refOne, `${name} one-shot mismatch`);

              const curH = cur.create(key, opts);
              const refH = ref.create(key.slice(), alignOpts(opts));
              for (const c of chunks) {
                curH.update(c);
                refH.update(c.slice());
              }
              const curClone = curH.clone();
              const refClone = refH.clone();
              if (isXof) {
                eql(curH.xof(dkLen), refH.xof(dkLen), `${name} xof mismatch`);
                eql(
                  curClone.xof(dkLen + 19),
                  refClone.xof(dkLen + 19),
                  `${name} clone xof mismatch`
                );
              } else {
                eql(curH.digest(), refH.digest(), `${name} stream digest mismatch`);
                eql(curClone.digest(), refClone.digest(), `${name} clone digest mismatch`);
              }
              curH.destroy();
              refH.destroy();
              curClone.destroy();
              refClone.destroy();
            }
          ),
          assertOpts()
        );
      });
    }

    for (const name of [
      'tuplehash128',
      'tuplehash256',
      'tuplehash128xof',
      'tuplehash256xof',
    ] as const) {
      const isXof = name.endsWith('xof');
      it(name, () => {
        fc.assert(
          fc.property(
            fc.array(arbBytes(180), { minLength: 0, maxLength: 6 }),
            arbOptionalBytes(0, 64),
            fc.int({ min: 1, max: 200 }),
            (items, personalization, dkLen) => {
              const opts: Record<string, any> = { dkLen };
              if (personalization !== undefined) opts.personalization = personalization;
              const cur = CUR.sha3Addons[name];
              const ref = REF.sha3Addons[name];
              eql(cur(items, opts), ref(items, opts), `${name} one-shot mismatch`);

              const curH = cur.create(opts);
              const refH = ref.create(opts);
              for (const item of items) {
                curH.update(item);
                refH.update(item);
              }
              if (isXof) {
                eql(curH.xof(dkLen), refH.xof(dkLen), `${name} xof mismatch`);
              } else {
                eql(curH.digest(), refH.digest(), `${name} digest mismatch`);
              }
              curH.destroy();
              refH.destroy();
            }
          ),
          assertOpts()
        );
      });
    }

    for (const name of [
      'parallelhash128',
      'parallelhash256',
      'parallelhash128xof',
      'parallelhash256xof',
    ] as const) {
      const isXof = name.endsWith('xof');
      it(name, () => {
        fc.assert(
          fc.property(
            arbChunks(400),
            fc.int({ min: 1, max: 64 }),
            arbOptionalBytes(0, 64),
            fc.int({ min: 1, max: 160 }),
            (chunks, blockLen, personalization, dkLen) => {
              const msg = concat(chunks);
              const opts: Record<string, any> = { blockLen, dkLen };
              if (personalization !== undefined) opts.personalization = personalization;
              const cur = CUR.sha3Addons[name];
              const ref = REF.sha3Addons[name];
              eql(cur(msg, opts), ref(msg, opts), `${name} one-shot mismatch`);

              const curH = cur.create(opts);
              const refH = ref.create(opts);
              for (const c of chunks) {
                curH.update(c);
                refH.update(c);
              }
              if (isXof) {
                eql(curH.xof(dkLen), refH.xof(dkLen), `${name} xof mismatch`);
              } else {
                eql(curH.digest(), refH.digest(), `${name} digest mismatch`);
              }
              curH.destroy();
              refH.destroy();
            }
          ),
          assertOpts()
        );
      });
    }

    for (const name of ['HopMAC128', 'HopMAC256'] as const) {
      it(name, () => {
        fc.assert(
          fc.property(
            arbBytes(200),
            arbBytes(300),
            arbBytes(64),
            fc.int({ min: 1, max: 128 }),
            (key, msg, personalization, dkLen) => {
              eql(
                CUR.sha3Addons[name](key, msg, personalization, dkLen),
                REF.sha3Addons[name](key, msg, personalization, dkLen),
                `${name} mismatch`
              );
            }
          ),
          assertOpts()
        );
      });
    }

    it('keccakprg', () => {
      fc.assert(
        fc.property(
          fc.constantFrom(254, 510, 1022),
          fc.array(arbBytes(180, 1), { minLength: 1, maxLength: 4 }),
          fc.array(fc.int({ min: 1, max: 200 }), { minLength: 1, maxLength: 4 }),
          (capacity, entropies, outLens) => {
            const cur = CUR.sha3Addons.keccakprg(capacity);
            const ref = REF.sha3Addons.keccakprg(capacity);
            for (let i = 0; i < entropies.length; i++) {
              cur.addEntropy(entropies[i]);
              ref.addEntropy(entropies[i].slice());
              const len = outLens[i % outLens.length];
              eql(cur.randomBytes(len), ref.randomBytes(len), `keccakprg step ${i} randomBytes`);
              if (i === 0) {
                const cClone = cur.clone();
                const rClone = ref.clone();
                const cOut = new Uint8Array(len + 13);
                const rOut = new Uint8Array(len + 13);
                cClone.xofInto(cOut);
                rClone.xofInto(rOut);
                eql(cOut, rOut, 'keccakprg clone xofInto');
                if (1600 - capacity >= capacity) {
                  cClone.clean();
                  rClone.clean();
                  eql(cClone.randomBytes(len), rClone.randomBytes(len), 'keccakprg clean');
                }
                cClone.destroy();
                rClone.destroy();
              }
            }
            cur.destroy();
            ref.destroy();
          }
        ),
        assertOpts()
      );
    });
  });

  describe('hmac, hkdf, pbkdf2, scrypt, argon2', () => {
    it('hmac across hash families', () => {
      const pairs: [string, any, any][] = [
        ['sha1', CUR.legacy.sha1, REF.legacy.sha1],
        ['md5', CUR.legacy.md5, REF.legacy.md5],
        ['ripemd160', CUR.legacy.ripemd160, REF.legacy.ripemd160],
        ['sha256', CUR.sha2.sha256, REF.sha2.sha256],
        ['sha512', CUR.sha2.sha512, REF.sha2.sha512],
        ['sha3_256', CUR.sha3.sha3_256, REF.sha3.sha3_256],
        ['blake2s', CUR.blake2.blake2s, REF.blake2.blake2s],
        ['blake2b', CUR.blake2.blake2b, REF.blake2.blake2b],
        ['blake3', CUR.blake3.blake3, REF.blake3.blake3],
        ['blake256', CUR.blake1.blake256, REF.blake1.blake256],
      ];
      for (const [name, curH, refH] of pairs) {
        fc.assert(
          fc.property(arbBytes(200), arbChunks(300), (key, chunks) => {
            const msg = concat(chunks);
            eql(
              CUR.hmac.hmac(curH, key, msg),
              REF.hmac.hmac(refH, key, msg),
              `hmac(${name}) one-shot`
            );
            const c = CUR.hmac.hmac.create(curH, key);
            const r = REF.hmac.hmac.create(refH, key);
            for (const ch of chunks) {
              c.update(ch);
              r.update(ch);
            }
            const cClone = c.clone();
            const rClone = r.clone();
            eql(c.digest(), r.digest(), `hmac(${name}) stream`);
            eql(cClone.digest(), rClone.digest(), `hmac(${name}) clone`);
          }),
          assertOpts(Math.max(10, DIFF_RUNS >> 1))
        );
      }
    });

    it('hkdf across hash families', () => {
      const pairs: [string, any, any][] = [
        ['sha256', CUR.sha2.sha256, REF.sha2.sha256],
        ['sha512', CUR.sha2.sha512, REF.sha2.sha512],
        ['sha3_256', CUR.sha3.sha3_256, REF.sha3.sha3_256],
        ['blake2b', CUR.blake2.blake2b, REF.blake2.blake2b],
        ['blake3', CUR.blake3.blake3, REF.blake3.blake3],
      ];
      for (const [name, curH, refH] of pairs) {
        fc.assert(
          fc.property(
            arbBytes(200),
            arbOptionalBytes(0, 150),
            arbOptionalBytes(0, 150),
            fc.int({ min: 1, max: 256 }),
            (ikm, salt, info, dkLen) => {
              eql(
                CUR.hkdf.hkdf(curH, ikm, salt, info, dkLen),
                REF.hkdf.hkdf(refH, ikm, salt, info, dkLen),
                `hkdf(${name})`
              );
              const cPrk = CUR.hkdf.extract(curH, ikm, salt);
              const rPrk = REF.hkdf.extract(refH, ikm, salt);
              eql(cPrk, rPrk, `hkdf.extract(${name})`);
              eql(
                CUR.hkdf.expand(curH, cPrk, info, dkLen),
                REF.hkdf.expand(refH, rPrk, info, dkLen),
                `hkdf.expand(${name})`
              );
            }
          ),
          assertOpts(Math.max(10, DIFF_RUNS >> 1))
        );
      }
    });

    it('pbkdf2 & pbkdf2Async across hash families', async () => {
      const pairs: [string, any, any][] = [
        ['sha1', CUR.legacy.sha1, REF.legacy.sha1],
        ['ripemd160', CUR.legacy.ripemd160, REF.legacy.ripemd160],
        ['sha256', CUR.sha2.sha256, REF.sha2.sha256],
        ['sha512', CUR.sha2.sha512, REF.sha2.sha512],
        ['sha3_256', CUR.sha3.sha3_256, REF.sha3.sha3_256],
        ['blake2s', CUR.blake2.blake2s, REF.blake2.blake2s],
        ['blake2b', CUR.blake2.blake2b, REF.blake2.blake2b],
        ['blake3', CUR.blake3.blake3, REF.blake3.blake3],
      ];
      for (const [name, curH, refH] of pairs) {
        await fc.assert(
          fc.asyncProperty(
            arbBytes(160),
            arbBytes(160),
            fc.int({ min: 1, max: 32 }),
            fc.int({ min: 1, max: 130 }),
            async (password, salt, c, dkLen) => {
              const opts = { c, dkLen };
              const curSync = CUR.pbkdf2.pbkdf2(curH, password, salt, opts);
              const refSync = REF.pbkdf2.pbkdf2(refH, password, salt, opts);
              eql(curSync, refSync, `pbkdf2(${name})`);
              const curAsync = await CUR.pbkdf2.pbkdf2Async(curH, password, salt, opts);
              eql(curAsync, refSync, `pbkdf2Async(${name})`);
            }
          ),
          assertOpts(Math.max(8, DIFF_RUNS >> 2))
        );
      }
    });

    it('scrypt & scryptAsync', async () => {
      await fc.assert(
        fc.asyncProperty(
          arbBytes(100),
          arbBytes(100),
          fc.constantFrom(2, 4, 8, 16, 32, 64),
          fc.constantFrom(1, 2, 3, 4, 8),
          fc.constantFrom(1, 2, 3),
          fc.int({ min: 1, max: 128 }),
          async (password, salt, N, r, p, dkLen) => {
            const opts = { N, r, p, dkLen };
            const curSync = CUR.scrypt.scrypt(password, salt, opts);
            const refSync = REF.scrypt.scrypt(password, salt, opts);
            eql(curSync, refSync, `scrypt(${JSON.stringify(opts)})`);
            const curAsync = await CUR.scrypt.scryptAsync(password, salt, opts);
            eql(curAsync, refSync, `scryptAsync(${JSON.stringify(opts)})`);
          }
        ),
        assertOpts(Math.max(12, DIFF_RUNS >> 1))
      );
    });

    for (const [syncName, asyncName] of [
      ['argon2d', 'argon2dAsync'],
      ['argon2i', 'argon2iAsync'],
      ['argon2id', 'argon2idAsync'],
    ] as const) {
      it(`${syncName} & ${asyncName}`, async () => {
        await fc.assert(
          fc.asyncProperty(
            arbBytes(96),
            fc.bytes({ minLength: 8, maxLength: 64 }),
            fc.constantFrom(0x10, 0x13),
            fc.int({ min: 1, max: 3 }),
            fc.int({ min: 1, max: 4 }),
            fc.int({ min: 0, max: 48 }),
            fc.int({ min: 4, max: 96 }),
            arbOptionalBytes(0, 48),
            arbOptionalBytes(0, 48),
            async (password, salt, version, t, p, mExtra, dkLen, key, personalization) => {
              const m = 8 * p + mExtra;
              const opts: Record<string, any> = { t, m, p, dkLen, version };
              if (key !== undefined) opts.key = key;
              if (personalization !== undefined) opts.personalization = personalization;
              const curSync = CUR.argon2[syncName](password, salt, opts);
              const refSync = REF.argon2[syncName](password.slice(), salt.slice(), alignOpts(opts));
              eql(curSync, refSync, `${syncName}(t=${t}, m=${m}, p=${p}, dkLen=${dkLen})`);
              const curAsync = await CUR.argon2[asyncName](password, salt, opts);
              eql(curAsync, refSync, `${asyncName}(t=${t}, m=${m}, p=${p}, dkLen=${dkLen})`);
            }
          ),
          assertOpts(Math.max(12, DIFF_RUNS >> 1))
        );
      });
    }
  });
});

it.runWhen(import.meta.url);
