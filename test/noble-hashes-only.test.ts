// noble-hashes only tests (non-shared). This file exists for implementation-specific
// details that should not leak into shared test helpers reused by other projects
// such as awasm-noble.
import { describe, it } from '@paulmillr/jsbt/test.js';
import { deepStrictEqual as eql, notDeepStrictEqual, rejects, throws } from 'node:assert';
import { runInNewContext } from 'node:vm';
import { _primeRoots, HashMD, SHA224_IV, SHA256_IV, SHA384_IV, SHA512_IV } from '../src/_md.ts';
import { argon2id, argon2idAsync } from '../src/argon2.ts';
import { blake256, blake512 } from '../src/blake1.ts';
import { _BLAKE2s, blake2b, blake2s } from '../src/blake2.ts';
import { _BLAKE3, blake3 } from '../src/blake3.ts';
import { expand, hkdf } from '../src/hkdf.ts';
import { _RIPEMD160, ripemd160 } from '../src/legacy.ts';
import { pbkdf2, pbkdf2Async } from '../src/pbkdf2.ts';
import { scrypt, scryptAsync } from '../src/scrypt.ts';
import {
  _KMAC,
  cshake128,
  keccakprg,
  kmac128,
  kt128,
  parallelhash128,
  tuplehash128,
  turboshake128,
} from '../src/sha3-addons.ts';
import { _SHA256, sha224, sha256, sha384, sha512, sha512_224, sha512_256 } from '../src/sha2.ts';
import {
  Keccak,
  ResettableKeccak,
  keccak_224,
  keccak_256,
  keccak_384,
  keccak_512,
  sha3_224,
  sha3_256,
  sha3_384,
  sha3_512,
  shake128,
  shake256,
} from '../src/sha3.ts';
import { checkOpts, copyBytes, createHasher, hexToBytes, utf8ToBytes } from '../src/utils.ts';
import * as webcrypto from '../src/webcrypto.ts';
import { schedulerAbort } from './utils.ts';

describe('noble-hashes only', () => {
  it('HashMD requires family-local clone implementations', () => {
    // A shared clone feedback site becomes megamorphic across state layouts and materializes the
    // get() tuple, leaving chaining state in an allocation the library cannot explicitly wipe.
    eql(Object.prototype.hasOwnProperty.call(HashMD.prototype, '_cloneInto'), false);
  });
  it('HashMD validates constructor sizes and isLE', () => {
    class T extends (HashMD as any) {}
    for (const isLE of [1, 'true', null, undefined])
      throws(() => new T(64, 32, 8, isLE), TypeError, String(isLE));
    throws(() => new T('64', 32, 8, false), TypeError);
    throws(() => new T(64, null, 8, false), TypeError);
    throws(() => new T(64, 32, 1.5, false), RangeError);
    throws(() => new T(-1, 32, 8, false), RangeError);
  });
  it('short SHA-2 ignores a live shared schedule when block processing fails', () => {
    const message = Uint8Array.of(1, 2, 3);
    const expected = sha224(message);
    class InterruptedSHA256 extends _SHA256 {
      protected process(view: DataView, offset: number): void {
        super.process(view, offset);
        // The short hash must initialize its padding even while the shared schedule is live.
        eql(sha224(message), expected);
        throw new Error('interrupted');
      }
    }
    for (const length of [0, 64, 128]) {
      const state = new InterruptedSHA256();
      const input = new Uint8Array(length);
      throws(() => state.update(input).digest(), /interrupted/);
      state.destroy();
    }
  });
  it('KMAC and KeccakPRG write directly into destination bytes', () => {
    class Destination extends Uint8Array {
      set(): never {
        throw new Error('unexpected destination set');
      }
      subarray(): never {
        throw new Error('unexpected destination subarray');
      }
    }
    const key = Uint8Array.of(1, 2, 3);
    const msg = Uint8Array.of(4, 5);
    const expected = kmac128(key, msg);
    for (const extra of [0, 5]) {
      const out = new Destination(expected.length + extra).fill(0xaa);
      kmac128.create(key).update(msg).digestInto(out);
      eql(Uint8Array.from(out), Uint8Array.of(...expected, ...new Uint8Array(extra).fill(0xaa)));
    }
    const prg = keccakprg();
    prg.addEntropy(key);
    const copy = prg.clone();
    const out = new Destination(2 * prg.blockLen + 1);
    eql(prg.xofInto(out) === out, true);
    eql(Uint8Array.from(out), copy.randomBytes(out.length));
    prg.destroy();
    copy.destroy();
  });
  it('_primeRoots derives SHA256 IV/K and rejects corrupted roots', () => {
    eql(
      Array.from(SHA256_IV),
      [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
      ]
    );
    throws(() => _primeRoots(new Uint32Array(8), Math.sqrt, 0), /invalid SHA2 constants/);
    throws(
      () =>
        _primeRoots(
          new Uint32Array(8),
          (p) => (p === 19 ? Math.sqrt(p) + 1e-9 : Math.sqrt(p)),
          -1516613119
        ),
      /invalid SHA2 constants/
    );
    throws(
      () =>
        _primeRoots(
          new Int32Array(64),
          (p) => (p === 193 ? Math.cbrt(p) + 1e-9 : Math.cbrt(p)),
          -366505483
        ),
      /invalid SHA2 constants/
    );
  });
  it('option values use TypeError for wrong types and RangeError for bad values', async () => {
    const pw = 'password';
    const salt = 'saltsalt';
    const a = { t: 1, m: 8, p: 1 };
    for (const k of ['t', 'm', 'p', 'dkLen', 'maxmem', 'version']) {
      for (const v of [null, '8', true]) {
        throws(() => argon2id(pw, salt, { ...a, [k]: v }), TypeError, `${k}=${v}`);
        await rejects(() => argon2idAsync(pw, salt, { ...a, [k]: v }), TypeError, `${k}=${v}`);
      }
      for (const v of [NaN, -1, 1.5])
        throws(() => argon2id(pw, salt, { ...a, [k]: v }), RangeError, `${k}=${v}`);
    }
    throws(() => argon2id(pw, salt, { ...a, dkLen: 3 }), RangeError);
    throws(() => argon2id(pw, salt, { ...a, p: 0 }), RangeError);
    throws(() => argon2id(pw, salt, { ...a, m: 7 }), RangeError);
    throws(() => argon2id(pw, salt, { ...a, version: 0x11 }), RangeError);
    throws(() => argon2id(pw, salt, { ...a, maxmem: 1024 }), RangeError);
    throws(() => argon2id(pw, 'short', a), RangeError);
    throws(() => argon2id(pw, salt, { ...a, onProgress: null as any }), TypeError);
    const s = { N: 2, r: 1, p: 1 };
    throws(() => scrypt(pw, salt, { ...s, dkLen: 0 }), RangeError);
    throws(() => scrypt(pw, salt, { ...s, maxmem: 1 }), RangeError);
    throws(() => scrypt(pw, salt, { ...s, onProgress: null as any }), TypeError);
    await rejects(() => scryptAsync(pw, salt, { ...s, onProgress: 1 as any }), TypeError);
    throws(() => pbkdf2(sha256, pw, salt, { c: 1, dkLen: 0 }), RangeError);
    await rejects(() => pbkdf2Async(sha256, pw, salt, { c: 1, dkLen: 0 }), RangeError);
    await rejects(
      () => webcrypto.pbkdf2(webcrypto.sha256, pw, salt, { c: 1, dkLen: 0 }),
      RangeError
    );
    await rejects(
      () => webcrypto.pbkdf2(webcrypto.sha256, pw, salt, { c: 1, dkLen: 2 ** 29 }),
      RangeError
    );
    const msg = Uint8Array.of(1);
    for (const v of [null, '1', true]) {
      throws(() => turboshake128(msg, { D: v as any }), TypeError, `D=${v}`);
      throws(() => turboshake128(msg, { dkLen: v as any }), TypeError, `dkLen=${v}`);
    }
    for (const v of [0, 0x80, 1.5, NaN, -1])
      throws(() => turboshake128(msg, { D: v }), RangeError, `D=${v}`);
    throws(() => turboshake128(msg, { dkLen: 0 }), RangeError);
    throws(() => kt128(msg, { dkLen: 0 }), RangeError);
  });
  it('SHA224/256 short one-shot paths match stateful hashing', () => {
    const hashes = [sha224, sha256];
    const lengths = [0, 1, 3, 4, 31, 32, 52, 54, 55, 56, 63, 64, 65, 111, 112, 119, 120, 127];
    for (const hash of hashes) {
      for (const len of lengths) {
        for (let offset = 0; offset < 4; offset++) {
          const backing = Uint8Array.from(
            { length: len + offset + 5 },
            (_, i) => (len + 29 * i) & 255
          );
          const msg = backing.subarray(offset, offset + len);
          const before = msg.slice();
          eql(hash(msg), hash.create().update(msg).digest(), `len=${len}, offset=${offset}`);
          eql(msg, before, `input mutation: len=${len}, offset=${offset}`);
        }
      }

      const first = hash(Uint8Array.of(1));
      const saved = first.slice();
      eql(hash(Uint8Array.of(2)), hash.create().update(Uint8Array.of(2)).digest());
      eql(first, saved, 'returned output aliases reusable scratch');
      eql(
        hash(Buffer.from([1, 2, 3])),
        hash
          .create()
          .update(Buffer.from([1, 2, 3]))
          .digest()
      );
      const crossRealm = runInNewContext('Uint8Array.from([1, 2, 3])');
      eql(hash(crossRealm), hash.create().update(crossRealm).digest());
      eql(Object.isFrozen(hash), true);
      eql(hash.length, 2);
      eql(hash.blockLen, 64);
      eql(hash.outputLen, hash === sha224 ? 28 : 32);
      eql(hash.canXOF, false);
    }

    let nested: Uint8Array | undefined;
    class ReentrantBytes extends Uint8Array {
      get length() {
        nested = sha256(Uint8Array.of(9));
        return super.length;
      }
    }
    const reentrant = new ReentrantBytes(32);
    reentrant.set(Uint8Array.from({ length: 32 }, (_, i) => i));
    eql(sha256(reentrant), sha256.create().update(reentrant).digest());
    eql(nested, sha256.create().update(Uint8Array.of(9)).digest());

    // The old wrapper constructed its state (and copied the mutable exported IV) before update()
    // could invoke input getters. Exotic inputs remain stateful to preserve that ordering.
    const savedReentrantIV = SHA256_IV[0];
    class IVMutatingLength extends Uint8Array {
      get length() {
        SHA256_IV[0] = savedReentrantIV ^ 1;
        return super.length;
      }
    }
    const ivMutating = new IVMutatingLength([1, 2, 3]);
    try {
      SHA256_IV[0] = savedReentrantIV;
      const expected = sha256.create().update(ivMutating).digest();
      SHA256_IV[0] = savedReentrantIV;
      eql(sha256(ivMutating), expected, 'constructor-before-input-access ordering');
    } finally {
      SHA256_IV[0] = savedReentrantIV;
    }

    // Even an otherwise ordinary view can shadow metadata with an own getter. It must take the
    // stateful path before that getter runs, for the same constructor/IV ordering guarantee.
    const ownLength = Uint8Array.of(1, 2, 3);
    Object.defineProperty(ownLength, 'length', {
      get() {
        SHA256_IV[0] = savedReentrantIV ^ 1;
        return 3;
      },
    });
    try {
      SHA256_IV[0] = savedReentrantIV;
      const expected = sha256.create().update(ownLength).digest();
      SHA256_IV[0] = savedReentrantIV;
      eql(sha256(ownLength), expected, 'own metadata constructor ordering');
    } finally {
      SHA256_IV[0] = savedReentrantIV;
    }

    // A Proxy can report Uint8Array.prototype while failing ArrayBuffer.isView(), and numeric
    // property traps can reenter hashing while the outer call is reading message bytes. Keep
    // proxies on the stateful path so they cannot alias the direct path's leased schedule.
    let proxyNested: Uint8Array | undefined;
    const proxyTarget = Uint8Array.from({ length: 32 }, (_, i) => i);
    const proxy = new Proxy(proxyTarget, {
      get(target, prop) {
        if (typeof prop === 'string' && /^\d+$/.test(prop))
          proxyNested = sha256.create().update(Uint8Array.of(9)).digest();
        if (prop === 'length') return target.length;
        return Reflect.get(target, prop, target);
      },
    });
    eql(sha256(proxy), sha256.create().update(proxy).digest());
    eql(proxyNested, sha256.create().update(Uint8Array.of(9)).digest());

    // A non-byte typed array can have Uint8Array.prototype forged onto it. Check its intrinsic
    // typed-array brand before direct byte loads; the existing validator keeps it stateful.
    const forgedBrand = new Int8Array([1, -1, 3, 4, 5]);
    Object.setPrototypeOf(forgedBrand, Uint8Array.prototype);
    eql(
      sha256(forgedBrand as Uint8Array),
      sha256
        .create()
        .update(forgedBrand as Uint8Array)
        .digest()
    );

    // Full-block subclass metadata affects the stateful DataView traversal. The optimized wrapper
    // must detect forged intrinsic slots and preserve either the stateful digest or its error.
    class ForgedOffset extends Uint8Array {
      get byteOffset() {
        return super.byteOffset + 1;
      }
    }
    const forgedOffset = new ForgedOffset(64);
    let directError: unknown;
    let statefulError: unknown;
    try {
      sha256(forgedOffset);
    } catch (error) {
      directError = error;
    }
    try {
      sha256.create().update(forgedOffset).digest();
    } catch (error) {
      statefulError = error;
    }
    eql((directError as Error)?.constructor, (statefulError as Error)?.constructor);
    eql((directError as Error)?.message, (statefulError as Error)?.message);

    // Overridden lengths retain the pre-existing stateful behavior instead of controlling the
    // direct padding traversal.
    for (const forgedLength of [-1, 54, 64]) {
      class ForgedLength extends Uint8Array {
        get length() {
          return forgedLength;
        }
      }
      const forged = new ForgedLength([1, 2, 3]);
      if (forgedLength === 64) {
        throws(() => sha256(forged), RangeError);
        throws(() => sha256.create().update(forged).digest(), RangeError);
      } else eql(sha256(forged), sha256.create().update(forged).digest());
    }
    for (const [hash, IV] of [
      [sha224, SHA224_IV],
      [sha256, SHA256_IV],
    ] as const) {
      const savedIV = IV[0];
      try {
        IV[0] ^= 1;
        const msg = Uint8Array.of(1, 2, 3);
        eql(hash(msg), hash.create().update(msg).digest(), 'mutable exported IV');
      } finally {
        IV[0] = savedIV;
      }
    }
    throws(() => sha256({} as Uint8Array));
    eql(sha256(Uint8Array.of(1)), sha256.create().update(Uint8Array.of(1)).digest());
  });
  it('SHA384/512/512t short one-shot paths match stateful hashing', () => {
    const hashes = [
      [sha384, 48],
      [sha512, 64],
      [sha512_224, 28],
      [sha512_256, 32],
    ] as const;
    // 0..111 bytes pad into one block, 112..239 into two; 240+ stays stateful.
    const lengths = [0, 1, 7, 8, 9, 63, 64, 110, 111, 112, 113, 127, 128, 129, 238, 239, 240, 255];
    for (const [hash, outputLen] of hashes) {
      for (const len of lengths) {
        for (let offset = 0; offset < 8; offset++) {
          const backing = Uint8Array.from(
            { length: len + offset + 9 },
            (_, i) => (len + 29 * i) & 255
          );
          const msg = backing.subarray(offset, offset + len);
          const before = msg.slice();
          eql(hash(msg), hash.create().update(msg).digest(), `len=${len}, offset=${offset}`);
          eql(msg, before, `input mutation: len=${len}, offset=${offset}`);
        }
      }
      const first = hash(Uint8Array.of(1));
      const saved = first.slice();
      eql(hash(Uint8Array.of(2)), hash.create().update(Uint8Array.of(2)).digest());
      eql(first, saved, 'returned output aliases reusable scratch');
      eql(
        hash(Buffer.from([1, 2, 3])),
        hash
          .create()
          .update(Buffer.from([1, 2, 3]))
          .digest()
      );
      const crossRealm = runInNewContext('Uint8Array.from([1, 2, 3])');
      eql(hash(crossRealm), hash.create().update(crossRealm).digest());
      const forgedBrand = new Int8Array([1, -1, 3, 4, 5]);
      Object.setPrototypeOf(forgedBrand, Uint8Array.prototype);
      eql(
        hash(forgedBrand as Uint8Array),
        hash
          .create()
          .update(forgedBrand as Uint8Array)
          .digest()
      );
      eql(Object.isFrozen(hash), true);
      eql(hash.length, 2);
      eql(hash.blockLen, 128);
      eql(hash.outputLen, outputLen);
      eql(hash.canXOF, false);
      throws(() => hash({} as Uint8Array));
    }

    // One-shot calls share scratch with stateful process(); interleaving must not corrupt either.
    const long = Uint8Array.from({ length: 1000 }, (_, i) => (i * 7) & 255);
    const streaming = sha512.create().update(long.subarray(0, 300));
    eql(sha512(long.subarray(0, 50)), sha512.create().update(long.subarray(0, 50)).digest());
    streaming.update(long.subarray(300));
    eql(streaming.digest(), sha512.create().update(long).digest());

    let nested: Uint8Array | undefined;
    class ReentrantBytes extends Uint8Array {
      get length() {
        nested = sha512(Uint8Array.of(9));
        return super.length;
      }
    }
    const reentrant = new ReentrantBytes(32);
    reentrant.set(Uint8Array.from({ length: 32 }, (_, i) => i));
    eql(sha512(reentrant), sha512.create().update(reentrant).digest());
    eql(nested, sha512.create().update(Uint8Array.of(9)).digest());

    let proxyNested: Uint8Array | undefined;
    const proxyTarget = Uint8Array.from({ length: 32 }, (_, i) => i);
    const proxy = new Proxy(proxyTarget, {
      get(target, prop) {
        if (typeof prop === 'string' && /^\d+$/.test(prop)) proxyNested = sha512(Uint8Array.of(9));
        if (prop === 'length') return target.length;
        return Reflect.get(target, prop, target);
      },
    });
    eql(sha512(proxy), sha512.create().update(proxy).digest());
    eql(proxyNested, sha512.create().update(Uint8Array.of(9)).digest());

    // The exported IV tables are mutable; the direct path must read them on every call.
    for (const [hash, IV] of [
      [sha384, SHA384_IV],
      [sha512, SHA512_IV],
    ] as const) {
      for (const idx of [0, 15]) {
        const savedIV = IV[idx];
        try {
          IV[idx] ^= 1;
          const msg = Uint8Array.of(1, 2, 3);
          eql(hash(msg), hash.create().update(msg).digest(), 'mutable exported IV');
        } finally {
          IV[idx] = savedIV;
        }
      }
    }
  });
  it('SHA3/Keccak short one-shot paths match stateful hashing', () => {
    const hashes = [
      [sha3_224, 144, 28],
      [sha3_256, 136, 32],
      [sha3_384, 104, 48],
      [sha3_512, 72, 64],
      [keccak_224, 144, 28],
      [keccak_256, 136, 32],
      [keccak_384, 104, 48],
      [keccak_512, 72, 64],
    ] as const;
    for (const [hash, blockLen, outputLen] of hashes) {
      const lengths = [0, 1, 3, 4, 31, 32, blockLen - 1, blockLen, blockLen + 1];
      for (const len of lengths) {
        for (let offset = 0; offset < 4; offset++) {
          const backing = Uint8Array.from(
            { length: len + offset + 5 },
            (_, i) => (len + 29 * i) & 255
          );
          const msg = backing.subarray(offset, offset + len);
          const before = msg.slice();
          eql(hash(msg), hash.create().update(msg).digest(), `len=${len}, offset=${offset}`);
          eql(msg, before, `input mutation: len=${len}, offset=${offset}`);
        }
      }
      eql(hash.blockLen, blockLen);
      eql(hash.outputLen, outputLen);
      eql(hash.canXOF, false);
      eql(Object.isFrozen(hash), true);
      eql(hash.length, 2);
    }

    const first = sha3_256(Uint8Array.of(1));
    const saved = first.slice();
    eql(sha3_256(Uint8Array.of(2)), sha3_256.create().update(Uint8Array.of(2)).digest());
    eql(first, saved, 'returned output aliases reusable scratch');
    const buffer = Buffer.from([1, 2, 3]);
    eql(sha3_256(buffer), sha3_256.create().update(buffer).digest());
    const crossRealm = runInNewContext('Uint8Array.from([1, 2, 3])');
    eql(sha3_256(crossRealm), sha3_256.create().update(crossRealm).digest());

    const ownLength = Uint8Array.of(1, 2, 3);
    Object.defineProperty(ownLength, 'length', { get: () => 3 });
    eql(sha3_256(ownLength), sha3_256.create().update(ownLength).digest());
    const forgedBrand = new Int8Array([1, -1, 3, 4, 5]);
    Object.setPrototypeOf(forgedBrand, Uint8Array.prototype);
    eql(
      sha3_256(forgedBrand as Uint8Array),
      sha3_256
        .create()
        .update(forgedBrand as Uint8Array)
        .digest()
    );

    const proto = Object.getPrototypeOf(sha3_256.create());
    const update = proto.update;
    let updateCalls = 0;
    Object.defineProperty(proto, 'update', {
      configurable: true,
      value(this: any, msg: Uint8Array) {
        updateCalls++;
        return update.call(this, msg);
      },
    });
    try {
      sha3_256(Uint8Array.of(1, 2, 3));
      eql(updateCalls, 0, 'plain short input did not use the direct path');
      sha3_256(new Uint8Array(136));
      eql(updateCalls, 1, 'long input did not use the stateful path');
      sha3_256(Buffer.from([1, 2, 3]));
      eql(updateCalls, 2, 'Buffer input did not use the stateful path');
    } finally {
      Object.defineProperty(proto, 'update', { configurable: true, value: update });
    }

    const NativeUint8Array = Uint8Array;
    const outer = Uint8Array.from({ length: 32 }, (_, i) => i * 7);
    const inner = Uint8Array.of(7, 8, 9);
    const expectedOuter = sha3_256.create().update(outer).digest();
    const expectedInner = sha3_256.create().update(inner).digest();
    let nested: Uint8Array | undefined;
    let entered = false;
    class ReentrantOutput extends NativeUint8Array {
      constructor(length: number) {
        super(length);
        if (!entered && length === 32) {
          entered = true;
          nested = sha3_256(inner);
        }
      }
    }
    try {
      (globalThis as any).Uint8Array = ReentrantOutput;
      eql(NativeUint8Array.from(sha3_256(outer)), expectedOuter);
      eql(NativeUint8Array.from(nested!), expectedInner);
    } finally {
      (globalThis as any).Uint8Array = NativeUint8Array;
    }
    eql(sha3_256(outer), expectedOuter, 'shared state was not restored after reentry');
    class ThrowingOutput extends NativeUint8Array {
      constructor(length: number) {
        super(length);
        if (length === 32) throw new Error('forced output failure');
      }
    }
    try {
      (globalThis as any).Uint8Array = ThrowingOutput;
      throws(() => sha3_256(outer), /forced output failure/);
    } finally {
      (globalThis as any).Uint8Array = NativeUint8Array;
    }
    eql(sha3_256(outer), expectedOuter, 'shared state was not restored after an exception');
    throws(() => sha3_256({} as Uint8Array));
  });
  it('ResettableKeccak BI+LC-native state: reset, destroy, _cloneInto, XOF alignment, and subclasses', () => {
    // 1. shake128/shake256 return ResettableKeccak (subclass of Keccak); Keccak itself has no reset().
    const k = shake256.create().update(Uint8Array.of(1, 2, 3));
    eql(k instanceof ResettableKeccak, true);
    eql(k instanceof Keccak, true);
    eql('reset' in new Keccak(136, 0x06, 32), false);
    eql('reset' in cshake128.create(), false);
    // destroy() must zero every byte (not leave LC -1 lanes) on both ResettableKeccak and KeccakFixed.
    k.xof(32);
    k.destroy();
    eql((k as any).state, new Uint8Array(200));
    throws(() => k.update(Uint8Array.of(1)), /destroyed/);
    const kf = sha3_256.create().update(Uint8Array.of(1, 2, 3));
    kf.digest();
    eql((kf as any).stateI32, new Int32Array(50));

    // 2. reset() restores LC-zero after update() or xofInto(), and rejects destroyed instances.
    const r = shake128.create();
    const out = new Uint8Array(504);
    for (let i = 0; i < 4; i++) {
      const seed = Uint8Array.from({ length: 34 }, (_, j) => (i * 37 + j * 13) & 255);
      r.reset().update(seed).xofInto(out);
      eql(out, shake128(seed, { dkLen: 504 }), `reset xof iter=${i}`);
    }
    // Partial update followed by reset() wipes absorbed prefix before next hash.
    const seedA = Uint8Array.from({ length: 66 }, (_, j) => (j * 11 + 5) & 255);
    const seedB = Uint8Array.from({ length: 66 }, (_, j) => (j * 23 + 9) & 255);
    r.reset().update(seedA);
    r.reset().update(seedB).xofInto(out);
    eql(out, shake128(seedB, { dkLen: 504 }));
    r.destroy();
    throws(() => r.reset(), /destroyed/);
    // digestInto() / digest() destroy the instance, so reset() must reject them too.
    const dOut = new Uint8Array(32);
    const rd = shake256.create();
    rd.update(seedA).digestInto(dOut);
    eql(dOut, shake256(seedA, { dkLen: 32 }));
    eql((rd as any).state, new Uint8Array(200));
    throws(() => rd.reset(), /destroyed/);

    // Cross-class _cloneInto between standard Keccak and BI+LC ResettableKeccak must throw.
    const plain = new Keccak(136, 0x1f, 32, true).update(seedA);
    const resettable = shake256.create().update(seedB);
    throws(() => plain._cloneInto(resettable), TypeError);
    throws(() => resettable._cloneInto(plain as any), TypeError);
    plain.destroy();
    resettable.destroy();

    // 3. Cached-prefix _cloneInto(tmp) reuse (SLH-DSA pattern) and unaligned XOF output views.
    const pub = Uint8Array.from({ length: 32 }, (_, i) => i + 1);
    const base = shake256.create().update(pub);
    const tmp = shake256.create();
    for (let off = 0; off < 4; off++) {
      const addr = Uint8Array.from({ length: 32 }, (_, i) => (off * 17 + i) & 255);
      const inp = Uint8Array.from({ length: 32 }, (_, i) => (off * 29 + i) & 255);
      const full = new Uint8Array(96);
      full.set(pub, 0);
      full.set(addr, 32);
      full.set(inp, 64);
      const backing = new Uint8Array(840 + off + 3);
      const view = backing.subarray(off, off + 840);
      base._cloneInto(tmp).update(addr).update(inp).xofInto(view);
      eql(view, shake256(full, { dkLen: 840 }), `prefix clone off=${off}`);
    }
    // Streaming multi-block xofInto across full-block and partial-block boundaries.
    const streamMsg = Uint8Array.from({ length: 200 }, (_, i) => (i * 7 + 3) & 255);
    const expectedStream = shake128(streamMsg, { dkLen: 1000 });
    const sh = shake128.create().update(streamMsg);
    const parts = [168, 168, 13, 336, 315];
    const gathered = new Uint8Array(1000);
    for (let i = 0, pos = 0; i < parts.length; i++) {
      sh.xofInto(gathered.subarray(pos, pos + parts[i]));
      pos += parts[i];
    }
    eql(gathered, expectedStream);
    sh.destroy();
    base.destroy();
    tmp.destroy();

    // 4. ResettableKeccak matches Keccak across odd blockLen, high-bit suffix, rounds, and suffix > 255.
    const msg = Uint8Array.from({ length: 300 }, (_, i) => (i * 19 + 1) & 255);
    for (const blockLen of [72, 136, 137, 168]) {
      for (const suffix of [0x01, 0x06, 0x1f, 0x86, 0xff, 0x106]) {
        for (const len of [0, 1, blockLen - 1, blockLen, blockLen + 1, 300]) {
          const slice = msg.subarray(0, len);
          eql(
            new ResettableKeccak(blockLen, suffix, 32, true, 12).update(slice).digest(),
            new Keccak(blockLen, suffix, 32, true, 12).update(slice).digest(),
            `blockLen=${blockLen} suffix=${suffix} len=${len}`
          );
        }
      }
    }

    // 5. Custom Keccak subclasses overriding keccak(), finish(), or replacing state32 stay on
    // standard byte layout and match plain Keccak semantics.
    class CustomKeccakPerm extends Keccak {
      calls = 0;
      protected keccak(): void {
        this.calls++;
        this.state[0] ^= 0x55;
        super.keccak();
      }
    }
    const ck1 = new CustomKeccakPerm(136, 0x06, 32).update(msg);
    const ck2 = ck1._cloneInto(new CustomKeccakPerm(136, 0x06, 32)) as CustomKeccakPerm;
    const ckOut1 = ck1.digest();
    const ckOut2 = ck2.digest();
    eql(ckOut1, ckOut2);
    eql(ck1.calls, 3);
    const tweaked = msg.slice();
    tweaked[0] ^= 0x55;
    eql(
      new CustomKeccakPerm(136, 0x06, 32).update(msg.subarray(0, 10)).digest(),
      sha3_256(tweaked.subarray(0, 10))
    );

    class CustomFinish extends Keccak {
      protected finish(): void {
        if (this.finished) return;
        this.finished = true;
        this.state[this.pos] ^= 0x06;
        this.state[this.blockLen - 1] ^= 0x80;
        this.keccak();
      }
    }
    eql(new CustomFinish(136, 0x06, 32).update(msg).digest(), sha3_256(msg));

    class ReplacedState extends Keccak {
      constructor() {
        super(136, 0x06, 32);
        const buf = new ArrayBuffer(200);
        this.state = new Uint8Array(buf);
        this.state32 = new Uint32Array(buf);
      }
    }
    eql(new ReplacedState().update(msg).digest(), sha3_256(msg));

    const key = Uint8Array.from([1, 2, 3, 4]);
    const refKmac = kmac128(key, msg.subarray(0, 20));
    class CustomKmacFinish extends _KMAC {
      protected finish(): void {
        if (!this.finished) this.update(Uint8Array.of(128, 1));
        if (this.finished) return;
        this.finished = true;
        this.state[this.pos] ^= this.suffix;
        this.state[this.blockLen - 1] ^= 0x80;
        this.keccak();
      }
    }
    eql(new CustomKmacFinish(168, 16, false, key).update(msg.subarray(0, 20)).digest(), refKmac);
  });
  it('BLAKE2s default short one-shot path matches stateful hashing', () => {
    for (let len = 0; len <= 70; len++) {
      for (let offset = 0; offset < 4; offset++) {
        const backing = Uint8Array.from(
          { length: len + offset + 5 },
          (_, i) => (len + 29 * i) & 255
        );
        const msg = backing.subarray(offset, offset + len);
        const before = msg.slice();
        eql(blake2s(msg), blake2s.create().update(msg).digest(), `len=${len}, offset=${offset}`);
        eql(msg, before, `input mutation: len=${len}, offset=${offset}`);
      }
    }
    const msg = Uint8Array.of(1, 2, 3);
    eql(blake2s(msg, {}), blake2s.create({}).update(msg).digest());
    const first = blake2s(Uint8Array.of(1));
    const saved = first.slice();
    eql(blake2s(Uint8Array.of(2)), blake2s.create().update(Uint8Array.of(2)).digest());
    eql(first, saved, 'returned output aliases reusable scratch');
    const buffer = Buffer.from(msg);
    eql(blake2s(buffer), blake2s.create().update(buffer).digest());
    const crossRealm = runInNewContext('Uint8Array.from([1, 2, 3])');
    eql(blake2s(crossRealm), blake2s.create().update(crossRealm).digest());
    eql(blake2s.blockLen, 64);
    eql(blake2s.outputLen, 32);
    eql(blake2s.canXOF, false);
    eql(Object.isFrozen(blake2s), true);
    eql(blake2s.length, 2);

    const ownLength = Uint8Array.of(1, 2, 3);
    Object.defineProperty(ownLength, 'length', { get: () => 3 });
    eql(blake2s(ownLength), blake2s.create().update(ownLength).digest());
    const forgedBrand = new Int8Array([1, -1, 3, 4, 5]);
    Object.setPrototypeOf(forgedBrand, Uint8Array.prototype);
    eql(
      blake2s(forgedBrand as Uint8Array),
      blake2s
        .create()
        .update(forgedBrand as Uint8Array)
        .digest()
    );

    const descriptor = Object.getOwnPropertyDescriptor(_BLAKE2s.prototype, 'compress')!;
    const compress = descriptor.value;
    let compressCalls = 0;
    Object.defineProperty(_BLAKE2s.prototype, 'compress', {
      configurable: true,
      value(this: _BLAKE2s, ...args: any[]) {
        compressCalls++;
        return compress.apply(this, args);
      },
    });
    try {
      blake2s(msg);
      eql(compressCalls, 0, 'plain default input did not use the captured direct core');
      blake2s(msg, {});
      eql(compressCalls, 1, 'options did not use the stateful path');
      blake2s(Buffer.from(msg));
      eql(compressCalls, 2, 'Buffer input did not use the stateful path');
      blake2s(new Uint8Array(65));
      eql(compressCalls, 4, 'long input did not use the stateful path');
    } finally {
      Object.defineProperty(_BLAKE2s.prototype, 'compress', descriptor);
    }

    const NativeUint8Array = Uint8Array;
    const outer = Uint8Array.from({ length: 32 }, (_, i) => i * 11);
    const inner = Uint8Array.of(7, 8, 9);
    const expectedOuter = blake2s.create().update(outer).digest();
    const expectedInner = blake2s.create().update(inner).digest();
    let nested: Uint8Array | undefined;
    let entered = false;
    class ReentrantOutput extends NativeUint8Array {
      constructor(length: number) {
        super(length);
        if (!entered && length === 32) {
          entered = true;
          nested = blake2s(inner);
        }
      }
    }
    try {
      (globalThis as any).Uint8Array = ReentrantOutput;
      eql(NativeUint8Array.from(blake2s(outer)), expectedOuter);
      eql(NativeUint8Array.from(nested!), expectedInner);
    } finally {
      (globalThis as any).Uint8Array = NativeUint8Array;
    }
    eql(blake2s(outer), expectedOuter, 'shared state was not restored after reentry');
    class ThrowingOutput extends NativeUint8Array {
      constructor(length: number) {
        super(length);
        if (length === 32) throw new Error('forced output failure');
      }
    }
    try {
      (globalThis as any).Uint8Array = ThrowingOutput;
      throws(() => blake2s(outer), /forced output failure/);
    } finally {
      (globalThis as any).Uint8Array = NativeUint8Array;
    }
    eql(blake2s(outer), expectedOuter, 'shared state was not restored after an exception');
    throws(() => blake2s({} as Uint8Array));
  });
  it('RIPEMD-160 short one-shot path matches stateful hashing', () => {
    for (let len = 0; len <= 128; len++) {
      for (let offset = 0; offset < 4; offset++) {
        const backing = Uint8Array.from(
          { length: len + offset + 5 },
          (_, i) => (len + 29 * i) & 255
        );
        const msg = backing.subarray(offset, offset + len);
        const before = msg.slice();
        eql(
          ripemd160(msg),
          ripemd160.create().update(msg).digest(),
          `len=${len}, offset=${offset}`
        );
        eql(msg, before, `input mutation: len=${len}, offset=${offset}`);
      }
    }

    const first = ripemd160(Uint8Array.of(1));
    const saved = first.slice();
    eql(ripemd160(Uint8Array.of(2)), ripemd160.create().update(Uint8Array.of(2)).digest());
    eql(first, saved, 'returned output aliases reusable scratch');
    eql(
      ripemd160(Buffer.from([1, 2, 3])),
      ripemd160
        .create()
        .update(Buffer.from([1, 2, 3]))
        .digest()
    );
    const crossRealm = runInNewContext('Uint8Array.from([1, 2, 3])');
    eql(ripemd160(crossRealm), ripemd160.create().update(crossRealm).digest());
    eql(Object.isFrozen(ripemd160), true);
    eql(ripemd160.length, 2);
    eql(ripemd160.blockLen, 64);
    eql(ripemd160.outputLen, 20);
    eql(ripemd160.canXOF, false);

    let nested: Uint8Array | undefined;
    class ReentrantBytes extends Uint8Array {
      get length() {
        nested = ripemd160(Uint8Array.of(9));
        return super.length;
      }
    }
    const reentrant = new ReentrantBytes(32);
    reentrant.set(Uint8Array.from({ length: 32 }, (_, i) => i));
    eql(ripemd160(reentrant), ripemd160.create().update(reentrant).digest());
    eql(nested, ripemd160.create().update(Uint8Array.of(9)).digest());

    // Reenter the direct path after the stateful compressor has populated its schedule. The two
    // paths must use disjoint scratch or the nested digest will corrupt the outer block.
    const outerMsg = Uint8Array.from({ length: 64 }, (_, i) => i * 17);
    const outerExpected = ripemd160.create().update(outerMsg).digest();
    // process() reads its chaining-state array after filling the block schedule and before
    // compressing, so a getter on it reenters the direct path at that point.
    const outer = new _RIPEMD160() as any;
    const state = outer.S;
    nested = undefined;
    Object.defineProperty(outer, 'S', {
      configurable: true,
      get() {
        if (nested === undefined) nested = ripemd160(Uint8Array.of(7, 8, 9));
        return state;
      },
    });
    eql(outer.update(outerMsg).digest(), outerExpected);
    eql(
      nested,
      ripemd160
        .create()
        .update(Uint8Array.of(7, 8, 9))
        .digest()
    );

    const ownLength = Uint8Array.of(1, 2, 3);
    Object.defineProperty(ownLength, 'length', {
      get() {
        nested = ripemd160(Uint8Array.of(4, 5, 6));
        return 3;
      },
    });
    eql(ripemd160(ownLength), ripemd160.create().update(ownLength).digest());
    eql(
      nested,
      ripemd160
        .create()
        .update(Uint8Array.of(4, 5, 6))
        .digest()
    );

    const forgedBrand = new Int8Array([1, -1, 3, 4, 5]);
    Object.setPrototypeOf(forgedBrand, Uint8Array.prototype);
    eql(
      ripemd160(forgedBrand as Uint8Array),
      ripemd160
        .create()
        .update(forgedBrand as Uint8Array)
        .digest()
    );
    throws(() => ripemd160({} as Uint8Array));
  });
  it('HKDF supports cloneable tree hashes', () => {
    const input = Uint8Array.of(1, 2, 3);
    eql(
      hkdf(blake3, input, input, input, 32),
      hexToBytes('5dc160b282b3d9ba657831b7af270b6f15eebb2b8042bfd2258670799bfd9de7')
    );
  });
  it('standalone HKDF expand repeatedly supports tree hashes', () => {
    const prk = Uint8Array.from({ length: 32 }, (_, i) => i + 1);
    const info = Uint8Array.of(1, 2, 3);
    const expected = hexToBytes(
      'ccbc393a25bc4f7f4f0835d4d62858667fed95058e4c0e4ddeab6cae5b4520ac' +
        '603f8046cd5b376edefc189577a8b859a3cef2294fdbd66a98388b7b66c0949f'
    );
    // Every call creates and destroys its own alternating worker, including BLAKE3's tree stack
    // and keyed state, so separate complete outputs must remain identical.
    eql(expand(blake3, prk, info, 64), expected);
    eql(expand(blake3, prk, info, 64), expected);
  });
  it('PBKDF2 supports cloneable tree hashes', async () => {
    const input = Uint8Array.of(1, 2, 3);
    eql(
      pbkdf2(blake3, input, input, { c: 2, dkLen: 32 }),
      hexToBytes('4992a32e0807d4cfbb908ae8ad70afcfe268a993fb954419edea595d24f967b7')
    );
    const expected = hexToBytes(
      '174ac2c563bd99606730bf2a88410f38ab83b72d38f7bb2b0cb0ebfcc37a9b79' +
        '140887ec4caec3618da6026a0c5f5c8ddb26878342f751e35fec1759e9a9e85d'
    );
    // Repeat the multi-block c=1 path to catch state accidentally retained between calls.
    eql(pbkdf2(blake3, input, input, { c: 1, dkLen: 64 }), expected);
    eql(pbkdf2(blake3, input, input, { c: 1, dkLen: 64 }), expected);
    const key = Uint8Array.from({ length: 32 }, (_, i) => i + 1);
    const wide = createHasher(() => blake3.create({ key, dkLen: 96 }));
    const wideExpected = hexToBytes(
      'bc66243fdfcf1ab7dca2943e66ef545baf38a378668e81c0e915973f1ae60de3' +
        '3d9da5adb2cc72a493d6bd126591c366b00eff42739e9fafffd51c3f6e57bb0c' +
        '596aa8919da0abd5bcc95ad7267e6d7d1b6af38f5e715530768c3d60da0d0566' +
        '91ec46c39b1476fd3fad92a38996fc501059401d39c342ca0ebf1d73194ea57dc' +
        '8d90e83cceaae9e722bba3bbe1bd0a1064b4052d485b7c7b856fd91dd28af814' +
        '505cbe52e3a2a5c2bdeca16672aad82a1dc0b3c10ee575e4ddf4fbacbce4986'
    );
    // Pad reuse must size digest scratch for configured XOF outputs wider than one hash block.
    eql(
      [
        pbkdf2(wide, input, input, { c: 2, dkLen: 192 }),
        await pbkdf2Async(wide, input, input, { c: 2, dkLen: 192, asyncTick: 0 }),
      ],
      [wideExpected, wideExpected]
    );
  });
  it('option bags: own keys only, Object.prototype pollution ignored, any prototype', async () => {
    const msg = Uint8Array.of(1, 2, 3);
    const b16 = new Uint8Array(16).fill(7);
    const b32 = new Uint8Array(32).fill(9);
    type Run = (opts: any) => Uint8Array | Promise<Uint8Array>;
    // [name, run, required own options, option key, non-default value]
    const cases: [string, Run, object, string, unknown][] = [
      ['blake256 salt', (o) => blake256(msg, o), {}, 'salt', b16],
      ['blake2b key', (o) => blake2b(msg, o), {}, 'key', b32],
      ['blake2s dkLen', (o) => blake2s(msg, o), {}, 'dkLen', 16],
      ['blake3 dkLen', (o) => blake3(msg, o), {}, 'dkLen', 64],
      ['blake3 context', (o) => blake3(msg, o), {}, 'context', b16],
      ['shake128 dkLen', (o) => shake128(msg, o), {}, 'dkLen', 64],
      ['cshake128 personalization', (o) => cshake128(msg, o), {}, 'personalization', b16],
      ['cshake128 NISTfn', (o) => cshake128(msg, o), {}, 'NISTfn', b16],
      ['kmac128 personalization', (o) => kmac128(b32, msg, o), {}, 'personalization', b16],
      ['tuplehash128 dkLen', (o) => tuplehash128([msg], o), {}, 'dkLen', 64],
      ['parallelhash128 blockLen', (o) => parallelhash128(msg, o), {}, 'blockLen', 1],
      ['turboshake128 D', (o) => turboshake128(msg, o), {}, 'D', 0x0b],
      ['kt128 personalization', (o) => kt128(msg, o), {}, 'personalization', b16],
      ['pbkdf2 dkLen', (o) => pbkdf2(sha256, msg, msg, o), { c: 2 }, 'dkLen', 16],
      ['pbkdf2Async dkLen', (o) => pbkdf2Async(sha256, msg, msg, o), { c: 2 }, 'dkLen', 16],
      ['scrypt dkLen', (o) => scrypt(msg, msg, o), { N: 16, r: 1, p: 1 }, 'dkLen', 16],
      ['scryptAsync dkLen', (o) => scryptAsync(msg, msg, o), { N: 16, r: 1, p: 1 }, 'dkLen', 16],
      ['argon2id key', (o) => argon2id(msg, b16, o), { m: 8, p: 1 }, 'key', b16],
      ['argon2id t', (o) => argon2id(msg, b16, o), { m: 8, p: 1 }, 't', 1],
      [
        'argon2idAsync personalization',
        (o) => argon2idAsync(msg, b16, o),
        { t: 1, m: 8, p: 1 },
        'personalization',
        b16,
      ],
      [
        'webcrypto.pbkdf2 dkLen',
        (o) => webcrypto.pbkdf2(webcrypto.sha256, msg, msg, o),
        { c: 2 },
        'dkLen',
        16,
      ],
      [
        'createHasher oid',
        // Read only the own `oid`: a plain `.oid` lookup on the returned function would itself
        // see Object.prototype pollution through Function.prototype.
        (o) => {
          const h = createHasher(sha256.create, o);
          return Object.prototype.hasOwnProperty.call(h, 'oid') ? (h.oid as any) : Uint8Array.of();
        },
        {},
        'oid',
        b16,
      ],
    ];
    for (const [name, run, base, key, value] of cases) {
      const expDefault = await run({ ...base });
      const expSet = await run({ ...base, [key]: value });
      notDeepStrictEqual(expSet, expDefault, name);
      // (a) Object.prototype pollution of a real option key: ignored, no throw.
      let res;
      (Object.prototype as any)[key] = value;
      try {
        res = run({ ...base });
      } finally {
        delete (Object.prototype as any)[key];
      }
      eql(await res, expDefault, name + ' pollution');
      // (b) value inherited from a non-Object.prototype object: TypeError.
      const inherited = Object.assign(Object.create({ [key]: value }), base);
      let err: unknown;
      try {
        await run(inherited);
      } catch (e) {
        err = e;
      }
      if (!(err instanceof TypeError) || !/must be an own property/.test(err.message))
        throw new Error(name + ' inherited: expected TypeError, got ' + err);
      // (c) class instance with own field.
      class Opts {
        constructor() {
          Object.assign(this, base, { [key]: value });
        }
      }
      eql(await run(new Opts()), expSet, name + ' class');
      // (d) object from another realm; (e) null-prototype object.
      const foreign = Object.assign(runInNewContext('({})'), base, { [key]: value });
      eql(await run(foreign), expSet, name + ' vm');
      const nullProto = Object.assign(Object.create(null), base, { [key]: value });
      eql(await run(nullProto), expSet, name + ' null proto');
    }
    // Own getters and non-enumerable own properties are honoured.
    const getter = Object.defineProperty({}, 'dkLen', { get: () => 64, enumerable: false });
    eql(blake3(msg, getter), blake3(msg, { dkLen: 64 }));
    // Exotic built-ins (any realm) are rejected instead of being read as empty options.
    eql(blake3(msg, new Proxy({ dkLen: 64 }, {})), blake3(msg, { dkLen: 64 }));
    for (const o of [
      new Date(),
      new Map(),
      new Set(),
      /x/,
      new Error('x'),
      Promise.resolve(),
      Object(1),
      Object('s'),
      new ArrayBuffer(1),
      (function () {
        return arguments;
      })(),
      runInNewContext('new Map()'),
    ])
      throws(() => blake3(msg, o as any), TypeError);
    // Inherited class-prototype getter is rejected.
    class Proto {
      get dkLen() {
        return 64;
      }
    }
    throws(() => blake3(msg, new Proto() as any), /"dkLen" option must be an own property/);
    // checkOpts: only known keys are checked; pollution never shows up in the merged result.
    (Object.prototype as any).dkLen = 1;
    try {
      const merged: any = checkOpts({ asyncTick: 10 }, { c: 1 }, 'opts', ['dkLen']);
      eql({ ...merged }, { asyncTick: 10, c: 1 });
      eql(merged.dkLen, undefined);
    } finally {
      delete (Object.prototype as any).dkLen;
    }
    throws(() => checkOpts({ a: 1 }, Object.create({ a: 2 })), TypeError);
    throws(() => checkOpts({}, Object.create({ b: 2 }), 'opts', ['b']), TypeError);
    eql({ ...checkOpts({}, Object.create({ x: 2 })) }, {}); // unknown inherited key: not consumed
    throws(() => checkOpts({}, Uint8Array.of(1) as any), TypeError);
  });
  it('rejects __proto__ option injection', () => {
    const input = Uint8Array.of(1, 2, 3);
    const kdfOpts = JSON.parse('{"__proto__":{"c":1}}');
    throws(() => pbkdf2(sha256, input, input, kdfOpts), /opts\.__proto__/);

    const hashOpts: any = Object.create(null);
    hashOpts.__proto__ = { key: new Uint8Array(32) };
    throws(() => blake3(input, hashOpts), /opts\.__proto__/);
  });
  it('WebCrypto PBKDF2 rejects backend-overflowing iterations before native calls', async () => {
    const cryptoDescriptor = Object.getOwnPropertyDescriptor(globalThis, 'crypto');
    let backendCalls = 0;
    Object.defineProperty(globalThis, 'crypto', {
      configurable: true,
      value: {
        subtle: {
          importKey() {
            backendCalls++;
            throw new Error('native WebCrypto must not be called');
          },
        },
      },
    });
    try {
      await rejects(
        () =>
          webcrypto.pbkdf2(webcrypto.sha256, 'password', 'salt', {
            c: 2 ** 31,
            dkLen: 32,
          }),
        /"c" exceeds WebCrypto backend limit/
      );
    } finally {
      if (cryptoDescriptor) Object.defineProperty(globalThis, 'crypto', cryptoDescriptor);
      else delete (globalThis as any).crypto;
    }
    eql(backendCalls, 0);
  });
  it('PBKDF2-BLAKE3 does not abandon live keyed CV stacks', () => {
    const abandoned: Uint32Array[] = [];
    class TrackedBLAKE3 extends _BLAKE3 {
      _cloneInto(to?: _BLAKE3): _BLAKE3 {
        if (to) abandoned.push(...((to as any).stack as Uint32Array[]));
        return super._cloneInto(to);
      }
    }
    const password = Uint8Array.from({ length: 33 }, (_, i) => (1 + 29 * i + i * i) & 255);
    const salt = Uint8Array.from({ length: 9001 }, (_, i) => (2 + 29 * i + i * i) & 255);
    const opts = { c: 2, dkLen: 65 };
    const tracked = createHasher(() => new TrackedBLAKE3());
    eql(pbkdf2(tracked, password, salt, opts), pbkdf2(blake3, password, salt, opts));
    // Replacing a reusable tree destination must not orphan password-derived CVs that final
    // destroy() can no longer reach. Retained references make every abandoned entry observable.
    eql(
      abandoned.map((item) => Uint32Array.from(item)),
      abandoned.map((item) => new Uint32Array(item.length))
    );
  });
  it('PBKDF2 async c=1 yields between output blocks', async () => {
    let digests = 0;
    class CountingSHA256 extends _SHA256 {
      digestInto(out: Uint8Array): void {
        digests++;
        super.digestInto(out);
      }
    }
    const hash = createHasher(() => new CountingSHA256());
    let afterFirstYield = -1;
    queueMicrotask(() => {
      afterFirstYield = digests;
    });
    const output = await pbkdf2Async(hash, 'password', 'salt', {
      c: 1,
      dkLen: 128,
      asyncTick: 0,
    });
    // Each block needs two raw hash digests. The first queued microtask must run after block one,
    // not after all four blocks, or asyncTick cannot keep a long c=1 expansion responsive.
    eql(
      { afterFirstYield, digests, output },
      {
        afterFirstYield: 2,
        digests: 8,
        output: hexToBytes(
          '120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17' +
            'b4dbf3a2f3dad3377264bb7b8e8330d4efc7451418617dabef683735361cdc1' +
            '8c22cd7fe60fa40e91c65849e1f60c0d8b62a7b2dbd0d3dfd75fb8498a5c2' +
            '131ab02b66de5e7dad0c54f172ee4b25fc800dea31e40a5d0e9547b365d911' +
            '8b5fd4b'
        ),
      }
    );
  });
  it.serial('async KDFs clean state if their scheduler continuation is aborted', async () => {
    const argonReason = new Error('Argon2 task aborted');
    const argonWipes: number[] = [];
    let argonError: unknown;
    const fillU32 = Uint32Array.prototype.fill;
    const fillI32 = Int32Array.prototype.fill;
    Uint32Array.prototype.fill = function (value, start, end) {
      // Address scratch is [address, input, zero, tmp] = 4 blocks; memory is 8 blocks. Count only
      // whole-array wipes: block() may also zero-fill single 256-word ranges.
      if (value === 0 && start === undefined && (this.length === 1024 || this.length === 2048))
        argonWipes.push(this.length);
      return fillU32.call(this, value, start, end);
    };
    Int32Array.prototype.fill = function (value, start, end) {
      if (value === 0 && start === undefined && (this.length === 1024 || this.length === 2048))
        argonWipes.push(this.length);
      return fillI32.call(this, value, start, end);
    };
    try {
      await schedulerAbort(argonReason, () =>
        argon2idAsync('password', 'saltsalt', {
          t: 1,
          m: 8,
          p: 1,
          dkLen: 32,
          asyncTick: 0,
        })
      );
    } catch (error) {
      argonError = error;
    } finally {
      Uint32Array.prototype.fill = fillU32;
      Int32Array.prototype.fill = fillI32;
    }

    const pbkdf2Reason = new Error('PBKDF2 task aborted');
    const states: TrackedSHA256[] = [];
    class TrackedSHA256 extends _SHA256 {
      wiped = false;
      constructor() {
        super();
        states.push(this);
      }
      destroy(): void {
        this.wiped = true;
        super.destroy();
      }
    }
    const tracked = createHasher(() => new TrackedSHA256());
    states.length = 0; // Ignore createHasher's metadata probe.
    let pbkdf2Error: unknown;
    try {
      await schedulerAbort(pbkdf2Reason, () =>
        pbkdf2Async(tracked, 'password', 'salt', { c: 2, dkLen: 32, asyncTick: 0 })
      );
    } catch (error) {
      pbkdf2Error = error;
    }

    const scryptReason = new Error('scrypt task aborted');
    const scryptWipes: string[] = [];
    const fill8 = Uint8Array.prototype.fill;
    const scryptFillU32 = Uint32Array.prototype.fill;
    const scryptFillI32 = Int32Array.prototype.fill;
    Uint8Array.prototype.fill = function (value, start, end) {
      if (value === 0 && this.length === 128) scryptWipes.push('B:128');
      return fill8.call(this, value, start, end);
    };
    Uint32Array.prototype.fill = function (value, start, end) {
      if (value === 0 && this.length === 512) scryptWipes.push('V:512');
      if (value === 0 && this.length === 32) scryptWipes.push('tmp:32');
      return scryptFillU32.call(this, value, start, end);
    };
    Int32Array.prototype.fill = function (value, start, end) {
      if (value === 0 && this.length === 512) scryptWipes.push('V:512');
      if (value === 0 && this.length === 32) scryptWipes.push('tmp:32');
      return scryptFillI32.call(this, value, start, end);
    };
    let scryptError: unknown;
    try {
      await schedulerAbort(scryptReason, () =>
        scryptAsync('password', 'salt', {
          N: 16,
          r: 1,
          p: 1,
          dkLen: 32,
          asyncTick: 0,
        })
      );
    } catch (error) {
      scryptError = error;
    } finally {
      Uint8Array.prototype.fill = fill8;
      Uint32Array.prototype.fill = scryptFillU32;
      Int32Array.prototype.fill = scryptFillI32;
    }

    eql(
      {
        argon2: { error: argonError, wipes: argonWipes },
        pbkdf2: { error: pbkdf2Error, wipes: states.map((state) => state.wiped) },
        scrypt: { error: scryptError, wipes: scryptWipes },
      },
      {
        argon2: { error: argonReason, wipes: [1024, 2048] },
        pbkdf2: { error: pbkdf2Reason, wipes: [true, true, true, true] },
        scrypt: { error: scryptReason, wipes: ['B:128', 'V:512', 'tmp:32'] },
      }
    );
  });
  it('concurrent configured/tree KDF calls do not interfere', async () => {
    const key = Uint8Array.from({ length: 32 }, (_, i) => 255 - i);
    const configured = createHasher(() => blake3.create({ key }));
    const input = Uint8Array.from({ length: 65 }, (_, i) => (17 * i + 3) & 255);
    const info = Uint8Array.of(4, 5, 6);
    const expected = [
      [
        '28fdc4f4c9b2595f9ec604fa57fdda8212753fa885954064490c6b9a880bf7a7' +
          'c70a21c1d915ac305c397e0a8f45f52f265b4edd94a6c3d69e363216d18b023e',
        '09782c90827231b9f1f8a5d84dabdc2d3bca2275c0a88113ec9e91f8c396ea0d' +
          '1200fd6cbfc8c15ae3919223266c331bf1c323bbb56a51a79bf1394bf287b291',
        '935328addc0612161c15b65f07a5c15fc9fa6fb2277bf5d380e38f6e6c950a47' +
          'f5bb89c26ee354bfc80c01af8a2c73a299c27010e38a8e34c3c4439cd71f0dff',
      ],
      [
        '208ca168a73101f8404eaffabda7fcc3fb21b05ee9f4d51c15f1b16d1d2529c2' +
          'c733889097f3c4ea1171294a88cab218088785849565c00b0ff63f26af2aeddb',
        '3461bf0323fbb804219b3a448fdc5facb276e8fb4a055e7d6a308411963173e1' +
          '51e685ca151043fd09272cebfe7a9e0cf0ca4a8f8925a3370db48f5f78d1d7b0',
        '704049a338296c219f6e99a9a5a4022a9239b2f1fdc1930fd99d9ea00fb10587' +
          'b17025b9fc27317ad17c18b5132ea46cbb355dc2e3835958b746139932d00310',
      ],
    ].map((pair) => pair.map(hexToBytes));
    const actual = [];
    for (const hash of [sha256, configured]) {
      const length = 2 * hash.outputLen;
      const concurrent = await Promise.all([
        pbkdf2Async(hash, input, info, { c: 1, dkLen: length }),
        pbkdf2Async(hash, info, input, { c: 1, dkLen: length }),
      ]);
      actual.push([
        expand(hash, input, info, length),
        pbkdf2(hash, input, info, { c: 1, dkLen: length }),
        await pbkdf2Async(hash, input, info, { c: 1, dkLen: length }),
        ...concurrent,
        expand(hash, input, info, length),
      ]);
    }
    // Exercise sequential and concurrent clone destinations with flat and configured tree hashes;
    // every complete result must be independent of the surrounding call order.
    eql(
      actual,
      expected.map(([expandOut, pbkdfOut, reverseOut]) => [
        expandOut,
        pbkdfOut,
        pbkdfOut,
        pbkdfOut,
        reverseOut,
        expandOut,
      ])
    );
  });
  it('BLAKE1 destroy wipes retained message blocks and counters', () => {
    for (const hash of [blake256, blake512]) {
      const secret = Uint8Array.from({ length: hash.blockLen }, (_, i) => i + 1);
      const instance: any = hash.create();
      // Split a full block so it is assembled in the internal buffer before compression.
      instance.update(secret.subarray(0, -1)).update(secret.subarray(-1));
      eql(instance.buffer, secret);
      instance.destroy();
      eql(
        { buffer: instance.buffer, length: instance.length, pos: instance.pos },
        { buffer: new Uint8Array(hash.blockLen), length: 0, pos: 0 }
      );
    }
  });
  it('BLAKE1 unsalted clone replacements clear dead buffers and reuse immutable state', () => {
    const suffix = Uint8Array.of(1, 2, 3);
    const hashes = [blake256, blake512];
    const expected = hashes.map((hash) => {
      const block = new Uint8Array(hash.blockLen).fill(hash.outputLen);
      return {
        constantsShared: true,
        saltShared: true,
        partialBuffer: new Uint8Array(hash.blockLen),
        alignedBuffer: new Uint8Array(hash.blockLen),
        digest: hash.create().update(block).update(suffix).digest(),
      };
    });
    const actual = hashes.map((hash) => {
      const block = new Uint8Array(hash.blockLen).fill(hash.outputLen);
      const stale = new Uint8Array(hash.blockLen).fill(0xa5);
      const empty: any = hash.create();
      const partialTarget: any = hash.create().update(stale.subarray(0, -1));
      empty._cloneInto(partialTarget);
      partialTarget.destroy();
      const partialBuffer = copyBytes(partialTarget.buffer);
      empty.destroy();

      const source: any = hash.create().update(block);
      // Split a full block so it passes through the internal buffer before eager compression,
      // leaving known stale bytes in an otherwise block-aligned destination.
      const target: any = hash.create().update(stale.subarray(0, -1)).update(stale.subarray(-1));
      source._cloneInto(target);
      const constantsShared = target.constants === source.constants;
      const saltShared = target.salt === source.salt;
      const alignedBuffer = copyBytes(target.buffer);
      source.destroy();
      const digest = target.update(suffix).digest();
      return { constantsShared, saltShared, partialBuffer, alignedBuffer, digest };
    });
    // Replacing either a partial destination or an eagerly compressed aligned destination must
    // discard its old message bytes. Unsalted constants and the sentinel remain immutable and
    // safe to share across independently destroyable clones.
    eql(actual, expected);
  });
  it('BLAKE1 salted clone destinations remain independent and reusable', () => {
    const prefix = Uint8Array.of(4, 5, 6);
    const suffix = Uint8Array.of(7, 8, 9);
    const hashes = [
      { hash: blake256, saltLen: 16 },
      { hash: blake512, saltLen: 32 },
    ];
    const expected = hashes.map(({ hash, saltLen }) => {
      const salt1 = Uint8Array.from({ length: saltLen }, (_, i) => i + 1);
      const salt2 = Uint8Array.from({ length: saltLen }, (_, i) => 255 - i);
      return {
        arraysReused: [true, true],
        first: hash.create({ salt: salt1 }).update(prefix).update(suffix).digest(),
        second: hash.create({ salt: salt2 }).update(prefix).update(suffix).digest(),
      };
    });
    const actual = hashes.map(({ hash, saltLen }) => {
      const salt1 = Uint8Array.from({ length: saltLen }, (_, i) => i + 1);
      const salt2 = Uint8Array.from({ length: saltLen }, (_, i) => 255 - i);
      const source1: any = hash.create({ salt: salt1 }).update(prefix);
      const target: any = hash.create({ salt: salt2 });
      const constants = target.constants;
      const salt = target.salt;
      source1._cloneInto(target);
      const firstReuse = target.constants === constants && target.salt === salt;
      source1.destroy();
      const first = target.update(suffix).digest();
      const source2: any = hash.create({ salt: salt2 }).update(prefix);
      source2._cloneInto(target);
      const secondReuse = target.constants === constants && target.salt === salt;
      source2.destroy();
      const second = target.update(suffix).digest();
      return { arraysReused: [firstReuse, secondReuse], first, second };
    });
    // Destroying either source must not wipe its clone, and cloning into the already-destroyed
    // destination must restore its private salt-derived arrays without allocating replacements.
    eql(actual, expected);
  });
  it('BLAKE3 clones share only immutable default IV', () => {
    const key = Uint8Array.from({ length: 32 }, (_, i) => i + 1);
    const context = utf8ToBytes('BLAKE3 clone context');
    const prefix = Uint8Array.of(1, 2, 3);
    const suffix = Uint8Array.of(4, 5, 6);
    const plain1: any = blake3.create();
    const plain2: any = blake3.create();
    const sharedIV = plain1.IV;
    const expectedIV = Uint32Array.from(sharedIV);
    const keyedTarget: any = blake3.create({ key });
    const oldKeyedIV = keyedTarget.IV;
    plain1.destroy();
    plain2._cloneInto(keyedTarget);

    const keyedSource: any = blake3.create({ key }).update(prefix);
    const defaultTarget: any = blake3.create();
    keyedSource._cloneInto(defaultTarget);
    const keyedPrivate = defaultTarget.IV !== sharedIV && defaultTarget.IV !== keyedSource.IV;
    keyedSource.destroy();

    const contextSource: any = blake3.create({ context }).update(prefix);
    const contextTarget: any = blake3.create({ key });
    const contextTargetIV = contextTarget.IV;
    contextSource._cloneInto(contextTarget);
    contextSource.destroy();

    // Default IV is immutable and survives destruction of any sharing instance. Configured IVs
    // remain private, reusable, and independently destroyable across both clone directions.
    eql(
      {
        defaultShared: plain2.IV === sharedIV,
        defaultAfterDestroy: Uint32Array.from(plain2.IV),
        defaultIntoKeyed: keyedTarget.IV === sharedIV,
        oldKeyedIV: Uint32Array.from(oldKeyedIV),
        keyedPrivate,
        keyedDigest: defaultTarget.update(suffix).digest(),
        contextReused: contextTarget.IV === contextTargetIV,
        contextDigest: contextTarget.update(suffix).digest(),
      },
      {
        defaultShared: true,
        defaultAfterDestroy: expectedIV,
        defaultIntoKeyed: true,
        oldKeyedIV: new Uint32Array(8),
        keyedPrivate: true,
        keyedDigest: blake3.create({ key }).update(prefix).update(suffix).digest(),
        contextReused: true,
        contextDigest: blake3.create({ context }).update(prefix).update(suffix).digest(),
      }
    );
  });
  it('BLAKE3 merges CVs with full-width chunk counters', () => {
    const TWO32 = 2 ** 32;
    const boundaries = [
      { chunks: TWO32, stackSize: 32, expectedSize: 1 },
      { chunks: 2 * TWO32, stackSize: 33, expectedSize: 1 },
      { chunks: 3 * TWO32, stackSize: 33, expectedSize: 2 },
    ];
    const actual = boundaries.map(({ chunks, stackSize }) => {
      const hash: any = new _BLAKE3();
      hash.chunksDone = chunks - 1;
      hash.chunkPos = 15;
      hash.stack = Array.from({ length: stackSize }, (_, i) =>
        Uint32Array.from({ length: 8 }, () => i + 1)
      );
      const oldest = Uint32Array.from(hash.stack[0]);
      // Complete the synthetic boundary chunk directly: hashing 3 * 2^32 chunks would require
      // 12 TiB of input, but the tree merge depends only on this counter and valid stack shape.
      hash.compress(new Uint32Array(16));
      const stack = hash.stack as Uint32Array[];
      const result = {
        chunks: hash.chunksDone,
        stackSize: stack.length,
        oldestPreserved:
          stack.length > 1 && stack[0].every((word, wordPos) => word === oldest[wordPos]),
      };
      hash.destroy();
      return result;
    });
    eql(
      actual,
      boundaries.map(({ chunks, expectedSize }) => ({
        chunks,
        stackSize: expectedSize,
        oldestPreserved: expectedSize > 1,
      }))
    );
  });
  it('BLAKE3 unfinished clones skip dead output scratch and wipe stale XOF output', () => {
    const key = Uint8Array.from({ length: 32 }, (_, i) => 255 - i);
    const prefix = Uint8Array.of(1, 2, 3);
    const suffix = Uint8Array.of(4, 5, 6);
    const source: any = blake3.create().update(prefix);
    // Unfinished BLAKE3 overwrites this output scratch before reading it. Poisoning the dead
    // bytes makes an unnecessary clone copy observable without changing the hash state.
    source.bufferOut32.fill(0xa5a5a5a5);
    const unfinished: any = blake3.create({ key }).update(Uint8Array.of(7));
    const liveXof: any = blake3.create({ key }).update(Uint8Array.of(8));
    liveXof.xof(17);
    const destroyed: any = blake3.create({ key }).update(Uint8Array.of(9));
    destroyed.digest();
    const targets = [unfinished, liveXof, destroyed];
    const outputs = targets.map((target) => target.bufferOut32 as Uint32Array);
    for (const target of targets) source._cloneInto(target);
    const digest = blake3.create().update(prefix).update(suffix).digest();

    const finished = blake3.create({ dkLen: 128 }).update(prefix);
    const expected = blake3.create({ dkLen: 128 }).update(prefix);
    finished.xof(17);
    expected.xof(17);
    const finishedTarget = blake3.create({ dkLen: 128 });
    finished._cloneInto(finishedTarget);
    // A live keyed XOF destination contains key-derived output and must be wiped; unfinished and
    // destroyed destinations are already clean. Finished source output remains live clone state.
    eql(
      {
        outputs: outputs.map((output) => Uint32Array.from(output)),
        digests: targets.map((target) => target.update(suffix).digest()),
        finished: finishedTarget.xof(193),
      },
      {
        outputs: Array.from({ length: 3 }, () => new Uint32Array(16)),
        digests: Array.from({ length: 3 }, () => copyBytes(digest)),
        finished: expected.xof(193),
      }
    );
  });
  it('BLAKE2 digestInto rejects unaligned output views', () => {
    const out = new Uint8Array(33).subarray(1);
    const msg = utf8ToBytes('abc');
    throws(
      () => blake2b.create({ dkLen: 32 }).update(msg).digestInto(out),
      (err) => {
        eql(err instanceof RangeError, true);
        eql(err.message, '"output" expected 4-byte aligned byteOffset, got 1');
        return true;
      }
    );
  });
});

it.runWhen(import.meta.url);
