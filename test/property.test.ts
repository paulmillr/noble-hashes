import * as fc from '@paulmillr/jsbt/random.js';
import { describe, it, should } from '@paulmillr/jsbt/test.js';
import { deepStrictEqual as eql, ok, throws } from 'node:assert';
import { Buffer } from 'node:buffer';
import * as nodeCrypto from 'node:crypto';
import {
  argon2d,
  argon2dAsync,
  argon2i,
  argon2iAsync,
  argon2id,
  argon2idAsync,
} from '../src/argon2.ts';
import { blake256, blake512 } from '../src/blake1.ts';
import { blake2b, blake2s } from '../src/blake2.ts';
import { blake3 } from '../src/blake3.ts';
import { eskdf } from '../src/eskdf.ts';
import { expand, extract, hkdf } from '../src/hkdf.ts';
import { hmac } from '../src/hmac.ts';
import { md5, ripemd160, sha1 } from '../src/legacy.ts';
import { pbkdf2, pbkdf2Async } from '../src/pbkdf2.ts';
import { sha256, sha512 } from '../src/sha2.ts';
import {
  cshake128,
  cshake256,
  HopMAC128,
  HopMAC256,
  keccakprg,
  kmac128,
  kmac128xof,
  kt128,
  kt256,
  parallelhash128,
  tuplehash128,
  turboshake128,
} from '../src/sha3-addons.ts';
import { keccak_256, sha3_256, shake128, shake256 } from '../src/sha3.ts';
import { concatBytes } from '../src/utils.ts';

const BOUNDARY_LENS = [
  0, 1, 2, 3, 7, 8, 15, 16, 31, 32, 55, 56, 63, 64, 65, 111, 112, 127, 128, 129, 135, 136, 137, 167,
  168, 169, 255, 256, 511, 512, 1023, 1024,
];
const EDGE_WORDS = [
  0x00000000, 0xffffffff, 0x7fffffff, 0x80000000, 0x55aaff00, 0x00ffaa55, 0xfffffffe, 0x00000001,
];
const EXTRA_TAILS = [0, 1, 7, 16];
const XOF_LENS = [0, 1, 7, 16, 32, 63, 64, 65, 135, 136, 137, 167, 168, 169];
const CANARY_BEFORE = 0xa5;
const CANARY_AFTER = 0x5a;

function fillPattern(len: number, kind: number, seedByte: number): Uint8Array {
  const out = new Uint8Array(len);
  if (kind === 0) return out;
  if (kind === 1) return out.fill(0xff);
  if (kind === 2) return out.fill(seedByte);
  if (kind === 3) {
    for (let i = 0; i < len; i++) out[i] = (seedByte + i) & 0xff;
    return out;
  }
  const view = new DataView(out.buffer);
  const le = kind === 4;
  for (let i = 0; i + 4 <= len; i += 4) {
    view.setUint32(i, EDGE_WORDS[(seedByte + (i >> 2)) % EDGE_WORDS.length], le);
  }
  for (let i = len & ~3; i < len; i++) out[i] = (seedByte + i) & 0xff;
  return out;
}

function arbBytes(maxLength = 512, minLength = 0): fc.Arbitrary<Uint8Array> {
  const validLens = BOUNDARY_LENS.filter((n) => n >= minLength && n <= maxLength);
  const boundaryLen = fc.constantFrom(...(validLens.length ? validLens : [minLength]));
  const patterned = fc
    .tuple(boundaryLen, fc.int({ min: 0, max: 5 }), fc.int({ min: 0, max: 255 }))
    .map(([len, kind, seed]) => fillPattern(len, kind, seed));
  return fc.oneof(fc.bytes({ minLength, maxLength }), patterned);
}

type WrappedBytes = {
  view: Uint8Array;
  backing: Uint8Array;
  start: number;
  snapshot: Uint8Array;
};

function wrapBytes(bytes: Uint8Array, offset: number, asBuffer: boolean): WrappedBytes {
  const padBefore = 8 + (offset & 7);
  const backing = new Uint8Array(padBefore + bytes.length + 8);
  backing.fill(CANARY_BEFORE, 0, padBefore);
  backing.set(bytes, padBefore);
  backing.fill(CANARY_AFTER, padBefore + bytes.length);
  const view = asBuffer
    ? Buffer.from(backing.buffer, padBefore, bytes.length)
    : backing.subarray(padBefore, padBefore + bytes.length);
  return { view, backing, start: padBefore, snapshot: bytes.slice() };
}

function assertUnmodified(w: WrappedBytes, label: string) {
  for (let i = 0; i < w.start; i++) eql(w.backing[i], CANARY_BEFORE, `${label}: leading canary`);
  for (let i = 0; i < w.snapshot.length; i++)
    eql(w.backing[w.start + i], w.snapshot[i], `${label}: input mutated`);
  for (let i = w.start + w.snapshot.length; i < w.backing.length; i++)
    eql(w.backing[i], CANARY_AFTER, `${label}: trailing canary`);
}

function assertOwnedOutput(out: Uint8Array, inputs: WrappedBytes[], label: string) {
  ok(out instanceof Uint8Array, `${label}: expected Uint8Array`);
  eql(out.byteOffset, 0, `${label}: non-zero byteOffset`);
  eql(out.buffer.byteLength, out.byteLength, `${label}: oversized backing buffer`);
  for (const inp of inputs) ok(out.buffer !== inp.backing.buffer, `${label}: aliases input buffer`);
}

type GuardedOut = {
  view: Uint8Array;
  backing: Uint8Array;
  start: number;
  length: number;
  extraTail: number;
};

function allocGuardedOutput(length: number, offset: number, extraTail: number): GuardedOut {
  const padBefore = 8 + (offset & 7);
  const viewLen = length + extraTail;
  const backing = new Uint8Array(padBefore + viewLen + 8);
  backing.fill(CANARY_BEFORE, 0, padBefore);
  backing.fill(0xcc, padBefore, padBefore + length);
  backing.fill(CANARY_AFTER, padBefore + length);
  const view = backing.subarray(padBefore, padBefore + viewLen);
  return { view, backing, start: padBefore, length, extraTail };
}

function assertGuardedOutputIntact(g: GuardedOut, expected: Uint8Array, label: string) {
  for (let i = 0; i < g.start; i++) eql(g.backing[i], CANARY_BEFORE, `${label}: leading canary`);
  eql(g.view.subarray(0, g.length), expected, `${label}: digestInto mismatch`);
  for (let i = g.start + g.length; i < g.backing.length; i++)
    eql(g.backing[i], CANARY_AFTER, `${label}: trailing/tail canary clobbered`);
}

function manualHkdf(
  hash: any,
  ikm: Uint8Array,
  salt: Uint8Array | undefined,
  info: Uint8Array | undefined,
  length: number
): Uint8Array {
  const effSalt = salt === undefined ? new Uint8Array(hash.outputLen) : salt;
  const effInfo = info === undefined ? new Uint8Array(0) : info;
  const prk = hmac(hash, effSalt, ikm);
  const res = new Uint8Array(length);
  let prev = new Uint8Array(0);
  let off = 0;
  for (let ctr = 1; off < length; ctr++) {
    const inp = new Uint8Array(prev.length + effInfo.length + 1);
    inp.set(prev);
    inp.set(effInfo, prev.length);
    inp[inp.length - 1] = ctr;
    prev = hmac(hash, prk, inp);
    const take = Math.min(hash.outputLen, length - off);
    res.set(prev.subarray(0, take), off);
    off += take;
  }
  return res;
}

function manualPbkdf2(
  hash: any,
  password: Uint8Array,
  salt: Uint8Array,
  c: number,
  dkLen: number
): Uint8Array {
  const res = new Uint8Array(dkLen);
  const blockInput = new Uint8Array(salt.length + 4);
  blockInput.set(salt);
  const view = new DataView(blockInput.buffer);
  let off = 0;
  for (let block = 1; off < dkLen; block++) {
    view.setUint32(salt.length, block, false);
    let u = hmac(hash, password, blockInput);
    const acc = u.slice();
    for (let iter = 1; iter < c; iter++) {
      u = hmac(hash, password, u);
      for (let i = 0; i < acc.length; i++) acc[i] ^= u[i];
    }
    const take = Math.min(hash.outputLen, dkLen - off);
    res.set(acc.subarray(0, take), off);
    off += take;
  }
  return res;
}

type StatefulSpec = {
  name: string;
  create: () => any;
  oneShot: (msg: Uint8Array, dkLen?: number) => Uint8Array;
  outputLen: number;
  xof?: boolean;
  resettable?: boolean;
  isTuple?: boolean;
  requireAlignedOut?: boolean;
};

const STATEFUL_KEY = new Uint8Array(16).map((_, i) => (i * 17 + 3) & 0xff);
const STATEFUL_PERS = new Uint8Array([0x70, 0x65, 0x72, 0x73]);

const STATEFUL_SPECS: StatefulSpec[] = [
  { name: 'sha256', create: () => sha256.create(), oneShot: (m) => sha256(m), outputLen: 32 },
  { name: 'sha512', create: () => sha512.create(), oneShot: (m) => sha512(m), outputLen: 64 },
  { name: 'sha3_256', create: () => sha3_256.create(), oneShot: (m) => sha3_256(m), outputLen: 32 },
  {
    name: 'keccak_256',
    create: () => keccak_256.create(),
    oneShot: (m) => keccak_256(m),
    outputLen: 32,
  },
  {
    name: 'blake2s',
    create: () => blake2s.create({}),
    oneShot: (m) => blake2s(m),
    outputLen: 32,
    requireAlignedOut: true,
  },
  {
    name: 'blake2b',
    create: () => blake2b.create({}),
    oneShot: (m) => blake2b(m),
    outputLen: 64,
    requireAlignedOut: true,
  },
  {
    name: 'blake3',
    create: () => blake3.create({}),
    oneShot: (m, dkLen) => blake3(m, dkLen === undefined ? {} : { dkLen }),
    outputLen: 32,
    xof: true,
  },
  { name: 'md5', create: () => md5.create(), oneShot: (m) => md5(m), outputLen: 16 },
  { name: 'sha1', create: () => sha1.create(), oneShot: (m) => sha1(m), outputLen: 20 },
  {
    name: 'ripemd160',
    create: () => ripemd160.create(),
    oneShot: (m) => ripemd160(m),
    outputLen: 20,
  },
  {
    name: 'shake128',
    create: () => shake128.create({}),
    oneShot: (m, dkLen) => shake128(m, dkLen === undefined ? {} : { dkLen }),
    outputLen: 16,
    xof: true,
  },
  {
    name: 'shake256',
    create: () => shake256.create({}),
    oneShot: (m, dkLen) => shake256(m, dkLen === undefined ? {} : { dkLen }),
    outputLen: 32,
    xof: true,
  },
  { name: 'blake256', create: () => blake256.create(), oneShot: (m) => blake256(m), outputLen: 32 },
  { name: 'blake512', create: () => blake512.create(), oneShot: (m) => blake512(m), outputLen: 64 },
  {
    name: 'cshake128',
    create: () => cshake128.create({ personalization: STATEFUL_PERS }),
    oneShot: (m, dkLen) =>
      cshake128(m, {
        personalization: STATEFUL_PERS,
        ...(dkLen === undefined ? {} : { dkLen }),
      }),
    outputLen: 16,
    xof: true,
  },
  {
    name: 'turboshake128',
    create: () => turboshake128.create({}),
    oneShot: (m, dkLen) => turboshake128(m, dkLen === undefined ? {} : { dkLen }),
    outputLen: 32,
    xof: true,
  },
  {
    name: 'kt128',
    create: () => kt128.create({ personalization: STATEFUL_PERS }),
    oneShot: (m, dkLen) =>
      kt128(m, {
        personalization: STATEFUL_PERS,
        ...(dkLen === undefined ? {} : { dkLen }),
      }),
    outputLen: 32,
    xof: true,
  },
  {
    name: 'kmac128xof',
    create: () => kmac128xof.create(STATEFUL_KEY, { personalization: STATEFUL_PERS }),
    oneShot: (m, dkLen) =>
      kmac128xof(STATEFUL_KEY, m, {
        personalization: STATEFUL_PERS,
        ...(dkLen === undefined ? {} : { dkLen }),
      }),
    outputLen: kmac128xof.outputLen,
    xof: true,
  },
  {
    name: 'kmac128',
    create: () => kmac128.create(STATEFUL_KEY, { personalization: STATEFUL_PERS }),
    oneShot: (m) => kmac128(STATEFUL_KEY, m, { personalization: STATEFUL_PERS }),
    outputLen: kmac128.outputLen,
  },
  {
    name: 'tuplehash128',
    create: () => tuplehash128.create({ personalization: STATEFUL_PERS }),
    oneShot: (m) => tuplehash128([m], { personalization: STATEFUL_PERS }),
    outputLen: tuplehash128.outputLen,
    isTuple: true,
  },
  {
    name: 'parallelhash128',
    create: () => parallelhash128.create({ blockLen: 16, personalization: STATEFUL_PERS }),
    oneShot: (m) => parallelhash128(m, { blockLen: 16, personalization: STATEFUL_PERS }),
    outputLen: parallelhash128.outputLen,
  },
];

const STATEFUL_OPS = [
  'update',
  'clone',
  'cloneInto',
  'interleaveOneShot',
  'xof',
  'xofInto',
  'digestInto',
  'digest',
  'destroy',
] as const;

describe('property', () => {
  it('StatefulHash model: interleaved update/clone/cloneInto/xof/digestInto/destroy', () => {
    const arbStep = fc.tuple(
      fc.constantFrom(...STATEFUL_OPS),
      fc.int({ min: 0, max: 3 }),
      arbBytes(200),
      fc.constantFrom(...XOF_LENS),
      fc.int({ min: 0, max: 7 }),
      fc.constantFrom(false, true),
      fc.constantFrom(...EXTRA_TAILS)
    );
    fc.assert(
      fc.property(
        fc.constantFrom(...STATEFUL_SPECS),
        fc.array(arbStep, { minLength: 3, maxLength: 10 }),
        (spec, steps) => {
          type Slot = {
            h: any;
            absorbed: Uint8Array[];
            squeezed: number;
            // xof(0) squeezes no bytes but still switches the instance into XOF mode.
            xofStarted: boolean;
            finished: boolean;
            destroyed: boolean;
          };
          const slots: Slot[] = [
            {
              h: spec.create(),
              absorbed: [],
              squeezed: 0,
              xofStarted: false,
              finished: false,
              destroyed: false,
            },
          ];
          const expectedFor = (slot: Slot, dkLen?: number) => {
            if (spec.isTuple) {
              return tuplehash128(slot.absorbed, { personalization: STATEFUL_PERS });
            }
            return spec.oneShot(concatBytes(...slot.absorbed), dkLen);
          };

          for (const [op, slotIdx, payload, xofLen, offset, asBuffer, extraTail] of steps) {
            const slot = slots[slotIdx % slots.length];
            const w = wrapBytes(payload, offset, asBuffer);

            if (op === 'update') {
              if (slot.finished || slot.destroyed || slot.squeezed > 0) {
                throws(() => slot.h.update(w.view));
              } else {
                slot.h.update(w.view);
                slot.absorbed.push(payload.slice());
              }
              assertUnmodified(w, `${spec.name}:update`);
            } else if (op === 'clone' || op === 'cloneInto') {
              if (slot.destroyed || (slot.finished && !spec.xof)) continue;
              if (slots.length < 4 && (op === 'clone' || typeof slot.h._cloneInto === 'function')) {
                const cloned = op === 'clone' ? slot.h.clone() : slot.h._cloneInto(spec.create());
                slots.push({
                  h: cloned,
                  absorbed: slot.absorbed.map((c) => c.slice()),
                  squeezed: slot.squeezed,
                  xofStarted: slot.xofStarted,
                  finished: slot.finished,
                  destroyed: false,
                });
              }
            } else if (op === 'interleaveOneShot') {
              // Interleave an unrelated one-shot hash to catch shared module scratch corruption.
              const inter = spec.isTuple
                ? tuplehash128([w.view], { personalization: STATEFUL_PERS })
                : spec.oneShot(w.view);
              assertOwnedOutput(inter, [w], `${spec.name}:interleaveOneShot`);
              assertUnmodified(w, `${spec.name}:interleaveOneShot`);
            } else if ((op === 'xof' || op === 'xofInto') && spec.xof) {
              if (slot.destroyed || (slot.finished && !slot.xofStarted)) {
                throws(() =>
                  op === 'xof' ? slot.h.xof(xofLen) : slot.h.xofInto(new Uint8Array(xofLen))
                );
              } else {
                const total = slot.squeezed + xofLen;
                const exp =
                  xofLen === 0
                    ? new Uint8Array(0)
                    : expectedFor(slot, total).subarray(slot.squeezed, total);
                if (op === 'xof') {
                  const got = slot.h.xof(xofLen);
                  assertOwnedOutput(got, [], `${spec.name}:xof`);
                  eql(got, exp, `${spec.name}:xof`);
                } else {
                  const g = allocGuardedOutput(xofLen, offset, extraTail);
                  const ret = slot.h.xofInto(g.view.subarray(0, xofLen));
                  ok(ret === g.view.subarray(0, xofLen) || ret.byteLength === xofLen);
                  assertGuardedOutputIntact(g, exp, `${spec.name}:xofInto`);
                }
                slot.squeezed = total;
                slot.xofStarted = true;
                slot.finished = true;
              }
            } else if (op === 'digestInto') {
              if (slot.finished || slot.destroyed || slot.squeezed > 0) {
                throws(() => slot.h.digestInto(new Uint8Array(spec.outputLen)));
              } else if (spec.requireAlignedOut && (offset & 3) !== 0) {
                // Unaligned destination on BLAKE2/3 must throw RangeError without clobbering state/buffer.
                const g = allocGuardedOutput(spec.outputLen, offset, extraTail);
                throws(() => slot.h.digestInto(g.view), RangeError);
                for (let i = 0; i < g.start; i++) eql(g.backing[i], CANARY_BEFORE);
                for (let i = g.start; i < g.start + g.length; i++) eql(g.backing[i], 0xcc);
                for (let i = g.start + g.length; i < g.backing.length; i++)
                  eql(g.backing[i], CANARY_AFTER);
              } else {
                const outOffset = spec.requireAlignedOut ? offset & ~3 : offset;
                const g = allocGuardedOutput(spec.outputLen, outOffset, extraTail);
                slot.h.digestInto(g.view);
                assertGuardedOutputIntact(g, expectedFor(slot), `${spec.name}:digestInto`);
                slot.finished = true;
              }
            } else if (op === 'digest') {
              if (slot.finished || slot.destroyed || slot.squeezed > 0) {
                throws(() => slot.h.digest());
              } else {
                const got = slot.h.digest();
                assertOwnedOutput(got, [], `${spec.name}:digest`);
                eql(got, expectedFor(slot), `${spec.name}:digest`);
                slot.finished = true;
                slot.destroyed = true;
              }
            } else if (op === 'destroy') {
              slot.h.destroy();
              slot.destroyed = true;
            }
          }

          // Finalize every surviving slot to verify nothing corrupted live states.
          for (const slot of slots) {
            if (slot.destroyed) continue;
            if (slot.xofStarted && spec.xof) {
              const tail = 16;
              const exp = expectedFor(slot, slot.squeezed + tail).subarray(
                slot.squeezed,
                slot.squeezed + tail
              );
              eql(slot.h.xof(tail), exp, `${spec.name}:final-xof`);
            } else if (!slot.finished) {
              eql(slot.h.digest(), expectedFor(slot), `${spec.name}:final-digest`);
            }
          }
        }
      ),
      { numRuns: 60 }
    );
  });

  it('NegativeHash: detached buffer, prototype pollution, aliased output, and clean sentinel', () => {
    const cleanCheck = () => {
      const probe = Uint8Array.of(1, 2, 3, 4, 5, 6, 7, 8);
      for (const h of [sha256, sha3_256, blake3]) {
        const direct = h(probe);
        const stream = h.create().update(probe.subarray(0, 3)).update(probe.subarray(3)).digest();
        eql(direct, stream);
        eql(direct.byteOffset, 0);
        eql(direct.buffer.byteLength, direct.byteLength);
      }
    };

    // 1. Detached ArrayBuffer: input either acts as empty or throws cleanly; digestInto must throw.
    for (const h of [sha256, sha3_256, blake2b, blake3]) {
      const ab = new ArrayBuffer(64);
      const detached = new Uint8Array(ab);
      structuredClone(ab, { transfer: [ab] });
      // Only the hash call may throw: a wrong digest (AssertionError) must not be swallowed as a
      // "clean" rejection.
      let out: Uint8Array | undefined;
      try {
        out = h(detached);
      } catch (err) {
        ok(err instanceof Error);
      }
      if (out !== undefined) eql(out, h(new Uint8Array(0)));
      throws(() => h.create().digestInto(detached));
    }

    // 2. Prototype pollution: adding unexpected property on Object.prototype must not alter outputs.
    const sample = Uint8Array.of(0xde, 0xad, 0xbe, 0xef);
    const expSha = sha256(sample);
    const expBlake3 = blake3(sample);
    const expCshake = cshake128(sample);
    const proto = Object.prototype as Record<string, unknown>;
    proto.__noblePropPolluted = 12345;
    try {
      eql(sha256(sample), expSha);
      eql(blake3(sample), expBlake3);
      eql(cshake128(sample), expCshake);
      // An own "__proto__" key would reach Object.assign()'s prototype setter, so options reject it.
      // Assert that exact rejection: accepting any TypeError also passed when the check was gone.
      const parsedOpts = JSON.parse('{"__proto__":{"polluted":true}}');
      throws(() => blake3(sample, parsedOpts), {
        name: 'TypeError',
        message: '"opts.__proto__" is not allowed',
      });
    } finally {
      delete proto.__noblePropPolluted;
    }

    // 3. Aliased input/output buffer across update(shared) + digestInto(shared) / xofInto(shared).
    fc.assert(
      fc.property(arbBytes(128, 64), (msg) => {
        for (const h of [sha256, sha512, sha3_256, blake2s, blake2b, blake3, shake128, shake256]) {
          const expected = h(msg);
          const shared = msg.slice();
          const inst = h.create();
          inst.update(shared);
          const dst = shared.subarray(0, h.outputLen);
          inst.digestInto(dst);
          eql(dst, expected);
        }
        for (const xh of [blake3, shake128, shake256]) {
          const expected = xh(msg, { dkLen: 48 });
          const shared = msg.slice();
          const inst = xh.create({});
          inst.update(shared);
          const dst = shared.subarray(0, 48);
          inst.xofInto(dst);
          eql(dst, expected);
        }
      }),
      { numRuns: 15 }
    );

    cleanCheck();
  });

  if (typeof (nodeCrypto as any).argon2Sync === 'function') {
    it('Argon2 v0x13: node:crypto argon2Sync differential & sync/async parity', async () => {
      const variants = [
        { name: 'argon2d', sync: argon2d, async: argon2dAsync },
        { name: 'argon2i', sync: argon2i, async: argon2iAsync },
        { name: 'argon2id', sync: argon2id, async: argon2idAsync },
      ] as const;
      await fc.assert(
        fc.asyncProperty(
          fc.constantFrom(...variants),
          arbBytes(64, 0),
          arbBytes(32, 8),
          fc.int({ min: 1, max: 3 }),
          fc.int({ min: 1, max: 3 }),
          fc.int({ min: 0, max: 4 }),
          fc.int({ min: 4, max: 64 }),
          fc.oneof(fc.constantFrom(undefined), arbBytes(32, 1)),
          fc.oneof(fc.constantFrom(undefined), arbBytes(32, 1)),
          fc.int({ min: 0, max: 7 }),
          fc.constantFrom(false, true),
          async (variant, password, salt, t, p, mFactor, dkLen, key, pers, offset, asBuffer) => {
            const m = Math.max(8 * p, 8 * p + mFactor * 4 * p);
            const pwW = wrapBytes(password, offset, asBuffer);
            const saltW = wrapBytes(salt, (offset + 1) & 7, !asBuffer);
            const keyW = key ? wrapBytes(key, (offset + 2) & 7, asBuffer) : undefined;
            const persW = pers ? wrapBytes(pers, (offset + 3) & 7, !asBuffer) : undefined;
            const opts: Record<string, unknown> = { t, m, p, dkLen, version: 0x13 };
            if (keyW) opts.key = keyW.view;
            if (persW) opts.personalization = persW.view;

            const syncOut = variant.sync(pwW.view, saltW.view, opts as any);
            const asyncOut = await variant.async(pwW.view, saltW.view, {
              ...opts,
              asyncTick: 1,
            } as any);
            const nodeParams: Record<string, unknown> = {
              message: password,
              nonce: salt,
              parallelism: p,
              tagLength: dkLen,
              memory: m,
              passes: t,
            };
            if (key && key.length > 0) nodeParams.secret = key;
            if (pers && pers.length > 0) nodeParams.associatedData = pers;
            const nodeOut = new Uint8Array(
              (nodeCrypto as any).argon2Sync(variant.name, nodeParams)
            );

            eql(syncOut, nodeOut, `${variant.name}: sync vs node:crypto`);
            eql(asyncOut, syncOut, `${variant.name}: async vs sync`);
            const inputs = [pwW, saltW, ...(keyW ? [keyW] : []), ...(persW ? [persW] : [])];
            assertOwnedOutput(syncOut, inputs, `${variant.name}:sync`);
            assertOwnedOutput(asyncOut, inputs, `${variant.name}:async`);
            for (const inp of inputs) assertUnmodified(inp, variant.name);
          }
        ),
        { numRuns: 20 }
      );
    });
  }

  it('SHA3-addons algebraic invariants: cSHAKE==SHAKE, HopMAC==KT(KT), KeccakPRG', () => {
    fc.assert(
      fc.property(
        arbBytes(300),
        fc.int({ min: 1, max: 128 }),
        fc.int({ min: 0, max: 7 }),
        fc.constantFrom(false, true),
        (msg, dkLen, offset, asBuffer) => {
          const w = wrapBytes(msg, offset, asBuffer);
          eql(cshake128(w.view, { dkLen }), shake128(w.view, { dkLen }));
          eql(cshake256(w.view, { dkLen }), shake256(w.view, { dkLen }));
          assertUnmodified(w, 'cshake==shake');
        }
      ),
      { numRuns: 30 }
    );

    fc.assert(
      fc.property(
        arbBytes(128),
        arbBytes(300),
        arbBytes(64),
        fc.int({ min: 1, max: 96 }),
        fc.int({ min: 0, max: 7 }),
        (key, msg, pers, dkLen, offset) => {
          const kW = wrapBytes(key, offset, false);
          const mW = wrapBytes(msg, (offset + 1) & 7, true);
          const pW = wrapBytes(pers, (offset + 2) & 7, false);
          const got128 = HopMAC128(kW.view, mW.view, pW.view, dkLen);
          const exp128 = kt128(kW.view, {
            personalization: kt128(mW.view, { personalization: pW.view, dkLen: 32 }),
            dkLen,
          });
          eql(got128, exp128, 'HopMAC128 algebraic identity');
          assertOwnedOutput(got128, [kW, mW, pW], 'HopMAC128');

          const got256 = HopMAC256(kW.view, mW.view, pW.view, dkLen);
          const exp256 = kt256(kW.view, {
            personalization: kt256(mW.view, { personalization: pW.view, dkLen: 64 }),
            dkLen,
          });
          eql(got256, exp256, 'HopMAC256 algebraic identity');
          assertOwnedOutput(got256, [kW, mW, pW], 'HopMAC256');
          assertUnmodified(kW, 'HopMAC key');
          assertUnmodified(mW, 'HopMAC msg');
          assertUnmodified(pW, 'HopMAC pers');
        }
      ),
      { numRuns: 25 }
    );

    fc.assert(
      fc.property(
        fc.constantFrom(254, 382, 510, 638, 766),
        arbBytes(128, 1),
        fc.int({ min: 1, max: 96 }),
        fc.int({ min: 0, max: 7 }),
        fc.constantFrom(...EXTRA_TAILS),
        (cap, entropy, len, offset, extraTail) => {
          const entW = wrapBytes(entropy, offset, false);
          const a = keccakprg(cap);
          const b = keccakprg(cap);
          a.addEntropy(entW.view);
          b.addEntropy(entW.view);
          const cloned = a.clone();
          const outA = a.randomBytes(len);
          const g = allocGuardedOutput(len, offset, extraTail);
          b.xofInto(g.view.subarray(0, len));
          assertGuardedOutputIntact(g, outA, 'keccakprg:xofInto');
          eql(cloned.randomBytes(len), outA, 'keccakprg:clone');
          assertOwnedOutput(outA, [entW], 'keccakprg');
          assertUnmodified(entW, 'keccakprg:entropy');
          a.clean();
          b.clean();
          cloned.clean();
        }
      ),
      { numRuns: 25 }
    );
  });

  it('HKDF & PBKDF2 pure-JS RFC 5869/2898 oracle for non-Node hashes and >1024B info', async () => {
    const hashes = [blake3, shake128, shake256, keccak_256, blake2s, blake2b] as const;

    fc.assert(
      fc.property(
        fc.constantFrom(...hashes),
        arbBytes(128),
        fc.oneof(fc.constantFrom(undefined), arbBytes(128)),
        fc.oneof(
          fc.constantFrom(undefined),
          arbBytes(128),
          fc.bytes({ minLength: 1025, maxLength: 1100 })
        ),
        fc.int({ min: 1, max: 160 }),
        fc.int({ min: 0, max: 7 }),
        fc.constantFrom(false, true),
        (hash, ikm, salt, info, len, offset, asBuffer) => {
          const ikmW = wrapBytes(ikm, offset, asBuffer);
          const saltW =
            salt === undefined ? undefined : wrapBytes(salt, (offset + 1) & 7, !asBuffer);
          const infoW =
            info === undefined ? undefined : wrapBytes(info, (offset + 2) & 7, asBuffer);
          const direct = hkdf(hash, ikmW.view, saltW?.view, infoW?.view, len);
          const prk = extract(hash, ikmW.view, saltW?.view);
          const split = expand(hash, prk, infoW?.view, len);
          const expected = manualHkdf(hash, ikm, salt, info, len);
          eql(direct, expected, 'hkdf vs RFC 5869 manual');
          eql(split, direct, 'hkdf vs extract+expand');
          const inputs = [ikmW, ...(saltW ? [saltW] : []), ...(infoW ? [infoW] : [])];
          assertOwnedOutput(direct, inputs, 'hkdf');
          assertOwnedOutput(prk, inputs, 'hkdf:extract');
          assertOwnedOutput(split, inputs, 'hkdf:expand');
          ok(split.buffer !== prk.buffer, 'hkdf:expand aliases prk');
          for (const inp of inputs) assertUnmodified(inp, 'hkdf');
        }
      ),
      { numRuns: 35 }
    );

    await fc.assert(
      fc.asyncProperty(
        fc.constantFrom(...hashes),
        arbBytes(96),
        arbBytes(96),
        fc.int({ min: 1, max: 8 }),
        fc.int({ min: 1, max: 96 }),
        fc.int({ min: 0, max: 7 }),
        async (hash, pwd, salt, c, dkLen, offset) => {
          const pwdW = wrapBytes(pwd, offset, false);
          const saltW = wrapBytes(salt, (offset + 1) & 7, true);
          const syncOut = pbkdf2(hash, pwdW.view, saltW.view, { c, dkLen });
          const asyncOut = await pbkdf2Async(hash, pwdW.view, saltW.view, {
            c,
            dkLen,
            asyncTick: 1,
          });
          const expected = manualPbkdf2(hash, pwd, salt, c, dkLen);
          eql(syncOut, expected, 'pbkdf2 vs RFC 2898 manual');
          eql(asyncOut, syncOut, 'pbkdf2Async vs pbkdf2');
          assertOwnedOutput(syncOut, [pwdW, saltW], 'pbkdf2');
          assertOwnedOutput(asyncOut, [pwdW, saltW], 'pbkdf2Async');
          assertUnmodified(pwdW, 'pbkdf2:pwd');
          assertUnmodified(saltW, 'pbkdf2:salt');
        }
      ),
      { numRuns: 20 }
    );
  });

  if (
    typeof nodeCrypto.scryptSync === 'function' &&
    typeof nodeCrypto.pbkdf2Sync === 'function' &&
    typeof nodeCrypto.hkdfSync === 'function'
  ) {
    it('ESKDF: independent node:crypto oracle across protocols, accountIds, and expire()', async () => {
      const user = 'alice@example.com';
      const pass = 'correct-horse-battery-staple';
      const kdf = await eskdf(user, pass);
      const scr = nodeCrypto.scryptSync(`${pass}\x01`, `${user}\x01`, 32, {
        N: 2 ** 19,
        r: 8,
        p: 1,
        maxmem: 1024 * 1024 * 1024,
      });
      const pbk = nodeCrypto.pbkdf2Sync(`${pass}\x02`, `${user}\x02`, 2 ** 17, 32, 'sha256');
      const seed = Uint8Array.from(scr, (b, i) => b ^ pbk[i]);

      ok(/^[0-9A-F]{2}(:[0-9A-F]{2}){5}$/.test(kdf.fingerprint));
      const fpBytes = kdf.deriveChildKey('fingerprint', 0).subarray(0, 6);
      const expectedFp = Array.from(fpBytes, (b) =>
        b.toString(16).padStart(2, '0').toUpperCase()
      ).join(':');
      eql(kdf.fingerprint, expectedFp);

      const protocols = ['aes', 'ssh', 'tor', 'file', 'password', 'ed25519'] as const;
      const strProtocols = new Set(['ssh', 'tor', 'file', 'password']);
      const moduli = [
        'fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141',
        '1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed',
      ] as const;

      fc.assert(
        fc.property(
          fc.constantFrom(...protocols),
          fc.oneof(fc.int({ min: 0, max: 10000 }), fc.constantFrom('acct0', 'wallet-1', 'primary')),
          fc.constantFrom('default', 'keyLength', 'modulus'),
          fc.int({ min: 16, max: 64 }),
          fc.constantFrom(...moduli),
          (protocol, accountId, optMode, keyLength, modulusHex) => {
            if (typeof accountId === 'string' && !strProtocols.has(protocol)) {
              throws(() => kdf.deriveChildKey(protocol, accountId), TypeError);
              return;
            }
            const salt =
              typeof accountId === 'string'
                ? Buffer.from(accountId, 'utf8')
                : (() => {
                    const b = Buffer.alloc(4);
                    b.writeUInt32BE(accountId, 0);
                    return b;
                  })();
            const info = Buffer.from(protocol, 'utf8');
            let got: Uint8Array;
            let expected: Uint8Array;
            if (optMode === 'modulus') {
              const modulus = BigInt(`0x${modulusHex}`);
              got = kdf.deriveChildKey(protocol, accountId, { modulus });
              const byteLen = Math.ceil(modulus.toString(2).length / 8);
              const raw = Buffer.from(nodeCrypto.hkdfSync('sha256', seed, salt, info, byteLen + 8));
              const reduced = (BigInt(`0x${raw.toString('hex')}`) % (modulus - 1n)) + 1n;
              expected = new Uint8Array(
                Buffer.from(reduced.toString(16).padStart(byteLen * 2, '0'), 'hex')
              );
            } else if (optMode === 'keyLength') {
              got = kdf.deriveChildKey(protocol, accountId, { keyLength });
              expected = new Uint8Array(nodeCrypto.hkdfSync('sha256', seed, salt, info, keyLength));
            } else {
              got = kdf.deriveChildKey(protocol, accountId);
              expected = new Uint8Array(nodeCrypto.hkdfSync('sha256', seed, salt, info, 32));
            }
            eql(got, expected, `eskdf:${protocol}:${optMode}`);
            assertOwnedOutput(got, [], `eskdf:${protocol}`);
          }
        ),
        { numRuns: 20 }
      );

      kdf.expire();
      throws(() => kdf.deriveChildKey('aes', 0));
    });
  }
});

should.runWhen(import.meta.url);
