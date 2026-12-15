/**
 * Blake1 legacy hash function, one of SHA3 proposals.
 * Rarely used. Check out blake2 or blake3 instead.
 * {@link https://www.aumasson.jp/blake/blake.pdf}
 *
 * In the best case, there are 0 allocations.
 *
 * Differences from blake2:
 *
 * - BE instead of LE
 * - Paddings, similar to MD5, RIPEMD, SHA1, SHA2, but:
 *     - length flag is located before actual length
 *     - padding block is compressed differently (no lengths)
 * Instead of msg[sigma[k]], we have `msg[sigma[k]] ^ constants[sigma[k-1]]`
 * (-1 for g1, g2 without -1)
 * - Salt is XOR-ed into constants instead of state
 * - Salt is XOR-ed with output in `compress`
 * - Additional rows (+64 bytes) in SIGMA for new rounds
 * - Different round count:
 *     - 14 / 10 rounds in blake256 / blake2s
 *     - 16 / 12 rounds in blake512 / blake2b
 * - blake512: G1b: rotr 24 -> 25, G2b: rotr 63 -> 11
 * @module
 */
import { BSIGMA } from './_blake.ts';
import { SHA224_IV, SHA256_IV, SHA384_IV, SHA512_IV } from './_md.ts';
import * as u64 from './_u64.ts';
// prettier-ignore
import { _createHasher, abytes, aexists, aoutput, checkOpts, clean, createView, type CHash, type Hash } from './utils.ts';

// BLAKE-224/256 and BLAKE-384/512 use generated loop-form scalar cores: one serial-G round body
// over locals, with message words and companion constants read through BSIGMA. Fully unrolled
// split-u64 BLAKE-512 bodies are too large for V8's optimizing tier and gain nothing on JSC.

/** Blake1 options. Basically just `salt`. */
export type BlakeOpts = {
  /** Optional salt mixed into initialization. */
  salt?: Uint8Array;
};

// Shared unsalted sentinel, sized for the 64-bit path and reused by the 32-bit path via prefix.
const EMPTY_SALT = /* @__PURE__ */ new Int32Array(8);

abstract class BLAKE1<T extends BLAKE1<T>> implements Hash<T> {
  readonly canXOF = false;
  protected finished = false;
  protected length = 0;
  protected pos = 0;
  protected destroyed = false;
  // For partial updates less than block size
  protected buffer: Uint8Array;
  protected view: DataView;
  protected salt: Int32Array;
  abstract compress(view: DataView, offset: number, withLength?: boolean): void;
  protected abstract get(): number[];
  // Each state layout must own this call site. At a monomorphic site TurboFan inlines get()/set()
  // and scalar-replaces the tuple, so no secret-bearing array is allocated. Sharing this site
  // across the 32/64-bit layouts materializes the tuple, which cannot be explicitly wiped, and
  // regresses clone-heavy KDFs.
  abstract _cloneInto(to?: T): T;

  readonly blockLen: number;
  readonly outputLen: number;
  private lengthFlag: number;
  private counterLen: number;
  protected constants: Int32Array;

  constructor(
    blockLen: number,
    outputLen: number,
    lengthFlag: number,
    counterLen: number,
    saltLen: number,
    constants: Int32Array,
    opts: BlakeOpts = {}
  ) {
    opts = checkOpts({}, opts, 'opts', ['salt']);
    const { salt } = opts;
    this.blockLen = blockLen;
    this.outputLen = outputLen;
    this.lengthFlag = lengthFlag;
    this.counterLen = counterLen;
    this.buffer = new Uint8Array(blockLen);
    this.view = createView(this.buffer);
    if (salt !== undefined) {
      let slt = salt;
      abytes(slt, 4 * saltLen, 'salt');
      // if (slt.length !== 4 * saltLen) throw new Error('wrong salt length');
      const salt32 = (this.salt = new Int32Array(saltLen));
      const sv = createView(slt);
      this.constants = constants.slice();
      for (let i = 0, offset = 0; i < salt32.length; i++, offset += 4) {
        salt32[i] = sv.getInt32(offset, false);
        this.constants[i] ^= salt32[i];
      }
    } else {
      this.salt = EMPTY_SALT;
      this.constants = constants;
    }
  }
  update(data: Uint8Array): this {
    aexists(this);
    abytes(data);
    // From _md, but update length before each compress
    const { view, buffer, blockLen } = this;
    const len = data.length;
    let dataView;
    for (let pos = 0; pos < len; ) {
      const take = Math.min(blockLen - this.pos, len - pos);
      // Fast path only when there is no buffered partial block: `take === blockLen` implies
      // `this.pos === 0`, so we can process full blocks directly from the input view.
      if (take === blockLen) {
        if (!dataView) dataView = createView(data);
        for (; blockLen <= len - pos; pos += blockLen) {
          this.length += blockLen;
          this.compress(dataView, pos);
        }
        continue;
      }
      // When the whole input is buffered in one go (common for short messages), passing `data`
      // directly avoids allocating a subarray view.
      buffer.set(pos === 0 && take === len ? data : data.subarray(pos, pos + take), this.pos);
      this.pos += take;
      pos += take;
      if (this.pos === blockLen) {
        this.length += blockLen;
        this.compress(view, 0, true);
        this.pos = 0;
      }
    }
    return this;
  }
  destroy(): void {
    this.destroyed = true;
    clean(this.buffer);
    this.length = 0;
    this.pos = 0;
    if (this.salt !== EMPTY_SALT) {
      clean(this.salt, this.constants);
    }
  }
  protected _cloneIntoMeta(to: T): T {
    const { buffer, length, finished, destroyed, constants, salt, pos } = this;
    if (pos) to.buffer.set(buffer);
    // At pos=0 the source buffer is dead. Discard an unfinished destination's old message bytes;
    // finished digestInto() workers are already clean, so hot KDF resets skip this fill.
    else if (to.destroyed || (!to.finished && (to.length || to.pos))) clean(to.buffer);
    // Clone salt-derived arrays by value so destroying the clone cannot wipe the source instance.
    if (salt === EMPTY_SALT) {
      to.constants = constants; // Immutable; sentinel keeps destroy() from wiping it.
      to.salt = EMPTY_SALT;
    } else if (to.salt === EMPTY_SALT) {
      to.constants = constants.slice();
      to.salt = salt.slice();
    } else {
      to.constants.set(constants); // Reuse independently owned salted arrays.
      to.salt.set(salt);
    }
    to.destroyed = destroyed;
    to.finished = finished;
    to.length = length;
    to.pos = pos;
    return to;
  }
  clone(): T {
    return this._cloneInto();
  }
  digestInto(out: Uint8Array): void {
    aexists(this);
    aoutput(out, this);
    this.finished = true;
    // Padding
    const { buffer, blockLen, counterLen, lengthFlag, view } = this;
    buffer.fill(0, this.pos); // clean buf
    const counterBits = (this.length + this.pos) * 8;
    const counterPos = blockLen - counterLen - 1;
    buffer[this.pos] |= 0b1000_0000; // End block flag
    this.length += this.pos; // add unwritten length
    // Not enough in buffer for length: write what we have.
    if (this.pos > counterPos) {
      this.compress(view, 0);
      clean(buffer);
      this.pos = 0;
    }
    // Difference with md: here we have lengthFlag!
    buffer[counterPos] |= lengthFlag; // Length flag
    // We always set 8 byte length flag. Because length will overflow significantly sooner.
    u64.setU64FromNum(view, blockLen - 8, counterBits, false);
    // Blake1 omits the counter from the extra all-padding block; only the block that still carries
    // message bytes mixes in the final bit length.
    this.compress(view, 0, this.pos !== 0);
    // Write output
    clean(buffer);
    // digest() passes our own `buffer` as `out`; reuse its cached view instead of allocating one.
    const v = out === buffer ? view : createView(out);
    const state = this.get();
    for (let i = 0; i < this.outputLen / 4; ++i) v.setUint32(i * 4, state[i]);
  }
  digest(): Uint8Array<ArrayBuffer> {
    const { buffer, outputLen } = this;
    this.digestInto(buffer);
    // Return a copy so callers do not alias the instance scratch buffer used during finalization.
    const res = buffer.slice(0, outputLen);
    this.destroy();
    return res;
  }
}

// Blake1-256 / Blake1-224 constant table `C256` (first 16 words of `C512`).
const B32C = /* @__PURE__ */ Int32Array.from([
  0x243f6a88, 0x85a308d3, 0x13198a2e, 0x03707344, 0xa4093822, 0x299f31d0, 0x082efa98, 0xec4e6c89,
  0x452821e6, 0x38d01377, 0xbe5466cf, 0x34e90c6c, 0xc0ac29b7, 0xc97c50dd, 0x3f84d5b5, 0xb5470917,
]);
// Blake1-512 / Blake1-384 constant table `C512`, split into signed Int32Array `[high32, low32]`.
const B64C = /* @__PURE__ */ (() => {
  const t = new Int32Array(32);
  t.set(B32C);
  t.set(
    [
      0x9216d5d9, 0x8979fb1b, 0xd1310ba6, 0x98dfb5ac, 0x2ffd72db, 0xd01adfb7, 0xb8e1afed,
      0x6a267e96, 0xba7c9045, 0xf12c7f99, 0x24a19947, 0xb3916cf7, 0x0801f2e2, 0x858efc16,
      0x636920d8, 0x71574e69,
    ],
    16
  );
  return t;
})();

// Blake1-256 IV cloned from SHA-256 as signed Int32Array.
const B256_IV = /* @__PURE__ */ Int32Array.from(SHA256_IV);
// Blake1-224 IV cloned from SHA-224 as signed Int32Array.
const B224_IV = /* @__PURE__ */ Int32Array.from(SHA224_IV);
// Blake1-384 IV cloned from the SHA-384 high-then-low 32-bit halves.
const B384_IV = /* @__PURE__ */ Int32Array.from(SHA384_IV);
// Blake1-512 IV cloned from the SHA-512 high-then-low 32-bit halves.
const B512_IV = /* @__PURE__ */ Int32Array.from(SHA512_IV);

// Blake1-256 companion constant for each flat 14-round schedule position: G mixes m[sigma[2i]] with
// c[sigma[2i + 1]] and vice versa, so position k pairs with k ^ 1 inside its 16-entry row.
const B256_T = /* @__PURE__ */ (() => {
  const t = new Int32Array(224);
  for (let k = 0; k < 224; k++) t[k] = B32C[BSIGMA[k ^ 1]];
  return t;
})();
// Off-heap synchronous message-word scratch for the 32-bit Blake1 path, wiped after every block.
const B256_W = /* @__PURE__ */ new Int32Array(/* @__PURE__ */ new ArrayBuffer(64));

class BLAKE1_32B extends BLAKE1<BLAKE1_32B> {
  protected S: Int32Array;
  constructor(outputLen: number, IV: Int32Array, lengthFlag: number, opts: BlakeOpts = {}) {
    super(64, outputLen, lengthFlag, 8, 4, B32C, opts);
    this.S = IV.slice();
  }
  protected get(): number[] {
    return this.S as unknown as number[];
  }
  _cloneInto(to?: BLAKE1_32B): BLAKE1_32B {
    (to ||= new (this.constructor as any)() as BLAKE1_32B).S.set(this.S);
    return this._cloneIntoMeta(to);
  }
  destroy(): void {
    super.destroy();
    clean(this.S);
  }
  // BEGIN generated BLAKE1-256 compression
  // Generated by test/misc/unrolled-blake1.js from the BLAKE submission SIGMA. Do not edit.
  // Staged 4-chain loop form with binary `| 0` additions and Int32Array state/scratch/constants
  // keeps V8 and JSC in int32 arithmetic without bloating bundle size.
  // prettier-ignore
  compress(view: DataView, offset: number, withLength = true): void {
    const W = B256_W, H = this.S;
    for (let i = 0; i < 16; i++) W[i] = view.getInt32(offset + 4 * i, false);
    let v00 = H[0], v01 = H[1], v02 = H[2], v03 = H[3];
    let v04 = H[4], v05 = H[5], v06 = H[6], v07 = H[7];
    const K = this.constants;
    let v08 = K[0], v09 = K[1], v10 = K[2], v11 = K[3];
    const bits = withLength ? this.length * 8 : 0;
    let v12 = K[4] ^ (bits | 0), v13 = K[5] ^ (bits | 0);
    let v14 = K[6] ^ ((bits / 4294967296) | 0), v15 = K[7] ^ ((bits / 4294967296) | 0);
    const S = BSIGMA, T = B256_T;
    for (let j = 0; j < 224; j += 16) {
      v00 = (((v00 + (W[S[j]] ^ T[j])) | 0) + v04) | 0;
      v01 = (((v01 + (W[S[j + 2]] ^ T[j + 2])) | 0) + v05) | 0;
      v02 = (((v02 + (W[S[j + 4]] ^ T[j + 4])) | 0) + v06) | 0;
      v03 = (((v03 + (W[S[j + 6]] ^ T[j + 6])) | 0) + v07) | 0;
      v12 ^= v00; v12 = (v12 >>> 16) | (v12 << 16);
      v13 ^= v01; v13 = (v13 >>> 16) | (v13 << 16);
      v14 ^= v02; v14 = (v14 >>> 16) | (v14 << 16);
      v15 ^= v03; v15 = (v15 >>> 16) | (v15 << 16);
      v08 = (v08 + v12) | 0;
      v09 = (v09 + v13) | 0;
      v10 = (v10 + v14) | 0;
      v11 = (v11 + v15) | 0;
      v04 ^= v08; v04 = (v04 >>> 12) | (v04 << 20);
      v05 ^= v09; v05 = (v05 >>> 12) | (v05 << 20);
      v06 ^= v10; v06 = (v06 >>> 12) | (v06 << 20);
      v07 ^= v11; v07 = (v07 >>> 12) | (v07 << 20);
      v00 = (((v00 + (W[S[j + 1]] ^ T[j + 1])) | 0) + v04) | 0;
      v01 = (((v01 + (W[S[j + 3]] ^ T[j + 3])) | 0) + v05) | 0;
      v02 = (((v02 + (W[S[j + 5]] ^ T[j + 5])) | 0) + v06) | 0;
      v03 = (((v03 + (W[S[j + 7]] ^ T[j + 7])) | 0) + v07) | 0;
      v12 ^= v00; v12 = (v12 >>> 8) | (v12 << 24);
      v13 ^= v01; v13 = (v13 >>> 8) | (v13 << 24);
      v14 ^= v02; v14 = (v14 >>> 8) | (v14 << 24);
      v15 ^= v03; v15 = (v15 >>> 8) | (v15 << 24);
      v08 = (v08 + v12) | 0;
      v09 = (v09 + v13) | 0;
      v10 = (v10 + v14) | 0;
      v11 = (v11 + v15) | 0;
      v04 ^= v08; v04 = (v04 >>> 7) | (v04 << 25);
      v05 ^= v09; v05 = (v05 >>> 7) | (v05 << 25);
      v06 ^= v10; v06 = (v06 >>> 7) | (v06 << 25);
      v07 ^= v11; v07 = (v07 >>> 7) | (v07 << 25);
      v00 = (((v00 + (W[S[j + 8]] ^ T[j + 8])) | 0) + v05) | 0;
      v01 = (((v01 + (W[S[j + 10]] ^ T[j + 10])) | 0) + v06) | 0;
      v02 = (((v02 + (W[S[j + 12]] ^ T[j + 12])) | 0) + v07) | 0;
      v03 = (((v03 + (W[S[j + 14]] ^ T[j + 14])) | 0) + v04) | 0;
      v15 ^= v00; v15 = (v15 >>> 16) | (v15 << 16);
      v12 ^= v01; v12 = (v12 >>> 16) | (v12 << 16);
      v13 ^= v02; v13 = (v13 >>> 16) | (v13 << 16);
      v14 ^= v03; v14 = (v14 >>> 16) | (v14 << 16);
      v10 = (v10 + v15) | 0;
      v11 = (v11 + v12) | 0;
      v08 = (v08 + v13) | 0;
      v09 = (v09 + v14) | 0;
      v05 ^= v10; v05 = (v05 >>> 12) | (v05 << 20);
      v06 ^= v11; v06 = (v06 >>> 12) | (v06 << 20);
      v07 ^= v08; v07 = (v07 >>> 12) | (v07 << 20);
      v04 ^= v09; v04 = (v04 >>> 12) | (v04 << 20);
      v00 = (((v00 + (W[S[j + 9]] ^ T[j + 9])) | 0) + v05) | 0;
      v01 = (((v01 + (W[S[j + 11]] ^ T[j + 11])) | 0) + v06) | 0;
      v02 = (((v02 + (W[S[j + 13]] ^ T[j + 13])) | 0) + v07) | 0;
      v03 = (((v03 + (W[S[j + 15]] ^ T[j + 15])) | 0) + v04) | 0;
      v15 ^= v00; v15 = (v15 >>> 8) | (v15 << 24);
      v12 ^= v01; v12 = (v12 >>> 8) | (v12 << 24);
      v13 ^= v02; v13 = (v13 >>> 8) | (v13 << 24);
      v14 ^= v03; v14 = (v14 >>> 8) | (v14 << 24);
      v10 = (v10 + v15) | 0;
      v11 = (v11 + v12) | 0;
      v08 = (v08 + v13) | 0;
      v09 = (v09 + v14) | 0;
      v05 ^= v10; v05 = (v05 >>> 7) | (v05 << 25);
      v06 ^= v11; v06 = (v06 >>> 7) | (v06 << 25);
      v07 ^= v08; v07 = (v07 >>> 7) | (v07 << 25);
      v04 ^= v09; v04 = (v04 >>> 7) | (v04 << 25);
    }
    for (let i = 0; i < 16; i++) W[i] = 0;
    const s = this.salt;
    H[0] ^= v00 ^ v08 ^ s[0]; H[1] ^= v01 ^ v09 ^ s[1];
    H[2] ^= v02 ^ v10 ^ s[2]; H[3] ^= v03 ^ v11 ^ s[3];
    H[4] ^= v04 ^ v12 ^ s[0]; H[5] ^= v05 ^ v13 ^ s[1];
    H[6] ^= v06 ^ v14 ^ s[2]; H[7] ^= v07 ^ v15 ^ s[3];
  }
  // END generated BLAKE1-256 compression
}

// Shared synchronous message-word scratch for the 64-bit Blake1 path, wiped after every block.
const B512_W = /* @__PURE__ */ new Int32Array(32);
// Pre-doubled BLAKE1-512 SIGMA schedule (`2 * BSIGMA[k]`) for split-u64 word indexing.
const BSIGMA2 = /* @__PURE__ */ (() => {
  const t = new Uint8Array(256);
  for (let i = 0; i < 256; i++) t[i] = BSIGMA[i] << 1;
  return t;
})();
// Blake1-512 companion constants as [high, low] for each flat 16-round schedule position k:
// c[sigma[k ^ 1]], derived at import before any instance can expose `B64C` as its constants.
const B512_T = /* @__PURE__ */ (() => {
  const t = new Int32Array(512);
  for (let k = 0; k < 256; k++) {
    t[2 * k] = B64C[2 * BSIGMA[k ^ 1]];
    t[2 * k + 1] = B64C[2 * BSIGMA[k ^ 1] + 1];
  }
  return t;
})();

class BLAKE1_64B extends BLAKE1<BLAKE1_64B> {
  protected S: Int32Array;
  constructor(outputLen: number, IV: Int32Array, lengthFlag: number, opts: BlakeOpts = {}) {
    super(128, outputLen, lengthFlag, 16, 8, B64C, opts);
    this.S = IV.slice();
  }
  protected get(): number[] {
    return this.S as unknown as number[];
  }
  _cloneInto(to?: BLAKE1_64B): BLAKE1_64B {
    (to ||= new (this.constructor as any)() as BLAKE1_64B).S.set(this.S);
    return this._cloneIntoMeta(to);
  }
  destroy(): void {
    super.destroy();
    clean(this.S);
  }
  // BEGIN generated BLAKE1-512 compression
  // Generated by test/misc/unrolled-blake1.js from the BLAKE submission SIGMA. Do not edit.
  // Loop form with split-u64 work vector in locals, pure int32 unsigned-compare carries, and
  // pre-doubled BSIGMA2. Int32 scratch and constants keep JSC off float64 paths.
  // prettier-ignore
  compress(view: DataView, offset: number, withLength = true): void {
    const W = B512_W, H = this.S;
    for (let i = 0; i < 32; i++) W[i] = view.getInt32(offset + 4 * i, false);
    let v00h = H[0], v00l = H[1];
    let v01h = H[2], v01l = H[3];
    let v02h = H[4], v02l = H[5];
    let v03h = H[6], v03l = H[7];
    let v04h = H[8], v04l = H[9];
    let v05h = H[10], v05l = H[11];
    let v06h = H[12], v06l = H[13];
    let v07h = H[14], v07l = H[15];
    const K = this.constants;
    let v08h = K[0], v08l = K[1];
    let v09h = K[2], v09l = K[3];
    let v10h = K[4], v10l = K[5];
    let v11h = K[6], v11l = K[7];
    let v12h = K[8], v12l = K[9];
    let v13h = K[10], v13l = K[11];
    let v14h = K[12], v14l = K[13];
    let v15h = K[14], v15l = K[15];
    if (withLength) {
      const bits = this.length * 8;
      const h = (bits / 4294967296) | 0, l = bits | 0;
      v12h ^= h; v12l ^= l; v13h ^= h; v13l ^= l;
    }
    let low = 0, th = 0, tl = 0, w = 0;
    const S2 = BSIGMA2, T = B512_T;
    for (let j = 0, t = 0; j < 256; j += 16, t += 32) {
      w = S2[j];
      tl = (v00l + v04l) | 0; th = +((tl >>> 0) < (v00l >>> 0));
      low = W[w + 1] ^ T[t + 1]; v00l = (tl + low) | 0; th = (th + +((v00l >>> 0) < (tl >>> 0))) | 0;
      v00h = (((((v00h + v04h) | 0) + (W[w] ^ T[t])) | 0) + th) | 0;
      th = v12h ^ v00h; v12h = v12l ^ v00l; v12l = th;
      tl = (v08l + v12l) | 0; v08h = (((v08h + v12h) | 0) + +((tl >>> 0) < (v08l >>> 0))) | 0; v08l = tl;
      th = v04h ^ v08h; tl = v04l ^ v08l;
      v04h = (th >>> 25) | (tl << 7); v04l = (tl >>> 25) | (th << 7);
      w = S2[j + 1];
      tl = (v00l + v04l) | 0; th = +((tl >>> 0) < (v00l >>> 0));
      low = W[w + 1] ^ T[t + 2 + 1]; v00l = (tl + low) | 0; th = (th + +((v00l >>> 0) < (tl >>> 0))) | 0;
      v00h = (((((v00h + v04h) | 0) + (W[w] ^ T[t + 2])) | 0) + th) | 0;
      th = v12h ^ v00h; tl = v12l ^ v00l;
      v12h = (th >>> 16) | (tl << 16); v12l = (tl >>> 16) | (th << 16);
      tl = (v08l + v12l) | 0; v08h = (((v08h + v12h) | 0) + +((tl >>> 0) < (v08l >>> 0))) | 0; v08l = tl;
      th = v04h ^ v08h; tl = v04l ^ v08l;
      v04h = (th >>> 11) | (tl << 21); v04l = (tl >>> 11) | (th << 21);
      w = S2[j + 2];
      tl = (v01l + v05l) | 0; th = +((tl >>> 0) < (v01l >>> 0));
      low = W[w + 1] ^ T[t + 4 + 1]; v01l = (tl + low) | 0; th = (th + +((v01l >>> 0) < (tl >>> 0))) | 0;
      v01h = (((((v01h + v05h) | 0) + (W[w] ^ T[t + 4])) | 0) + th) | 0;
      th = v13h ^ v01h; v13h = v13l ^ v01l; v13l = th;
      tl = (v09l + v13l) | 0; v09h = (((v09h + v13h) | 0) + +((tl >>> 0) < (v09l >>> 0))) | 0; v09l = tl;
      th = v05h ^ v09h; tl = v05l ^ v09l;
      v05h = (th >>> 25) | (tl << 7); v05l = (tl >>> 25) | (th << 7);
      w = S2[j + 3];
      tl = (v01l + v05l) | 0; th = +((tl >>> 0) < (v01l >>> 0));
      low = W[w + 1] ^ T[t + 6 + 1]; v01l = (tl + low) | 0; th = (th + +((v01l >>> 0) < (tl >>> 0))) | 0;
      v01h = (((((v01h + v05h) | 0) + (W[w] ^ T[t + 6])) | 0) + th) | 0;
      th = v13h ^ v01h; tl = v13l ^ v01l;
      v13h = (th >>> 16) | (tl << 16); v13l = (tl >>> 16) | (th << 16);
      tl = (v09l + v13l) | 0; v09h = (((v09h + v13h) | 0) + +((tl >>> 0) < (v09l >>> 0))) | 0; v09l = tl;
      th = v05h ^ v09h; tl = v05l ^ v09l;
      v05h = (th >>> 11) | (tl << 21); v05l = (tl >>> 11) | (th << 21);
      w = S2[j + 4];
      tl = (v02l + v06l) | 0; th = +((tl >>> 0) < (v02l >>> 0));
      low = W[w + 1] ^ T[t + 8 + 1]; v02l = (tl + low) | 0; th = (th + +((v02l >>> 0) < (tl >>> 0))) | 0;
      v02h = (((((v02h + v06h) | 0) + (W[w] ^ T[t + 8])) | 0) + th) | 0;
      th = v14h ^ v02h; v14h = v14l ^ v02l; v14l = th;
      tl = (v10l + v14l) | 0; v10h = (((v10h + v14h) | 0) + +((tl >>> 0) < (v10l >>> 0))) | 0; v10l = tl;
      th = v06h ^ v10h; tl = v06l ^ v10l;
      v06h = (th >>> 25) | (tl << 7); v06l = (tl >>> 25) | (th << 7);
      w = S2[j + 5];
      tl = (v02l + v06l) | 0; th = +((tl >>> 0) < (v02l >>> 0));
      low = W[w + 1] ^ T[t + 10 + 1]; v02l = (tl + low) | 0; th = (th + +((v02l >>> 0) < (tl >>> 0))) | 0;
      v02h = (((((v02h + v06h) | 0) + (W[w] ^ T[t + 10])) | 0) + th) | 0;
      th = v14h ^ v02h; tl = v14l ^ v02l;
      v14h = (th >>> 16) | (tl << 16); v14l = (tl >>> 16) | (th << 16);
      tl = (v10l + v14l) | 0; v10h = (((v10h + v14h) | 0) + +((tl >>> 0) < (v10l >>> 0))) | 0; v10l = tl;
      th = v06h ^ v10h; tl = v06l ^ v10l;
      v06h = (th >>> 11) | (tl << 21); v06l = (tl >>> 11) | (th << 21);
      w = S2[j + 6];
      tl = (v03l + v07l) | 0; th = +((tl >>> 0) < (v03l >>> 0));
      low = W[w + 1] ^ T[t + 12 + 1]; v03l = (tl + low) | 0; th = (th + +((v03l >>> 0) < (tl >>> 0))) | 0;
      v03h = (((((v03h + v07h) | 0) + (W[w] ^ T[t + 12])) | 0) + th) | 0;
      th = v15h ^ v03h; v15h = v15l ^ v03l; v15l = th;
      tl = (v11l + v15l) | 0; v11h = (((v11h + v15h) | 0) + +((tl >>> 0) < (v11l >>> 0))) | 0; v11l = tl;
      th = v07h ^ v11h; tl = v07l ^ v11l;
      v07h = (th >>> 25) | (tl << 7); v07l = (tl >>> 25) | (th << 7);
      w = S2[j + 7];
      tl = (v03l + v07l) | 0; th = +((tl >>> 0) < (v03l >>> 0));
      low = W[w + 1] ^ T[t + 14 + 1]; v03l = (tl + low) | 0; th = (th + +((v03l >>> 0) < (tl >>> 0))) | 0;
      v03h = (((((v03h + v07h) | 0) + (W[w] ^ T[t + 14])) | 0) + th) | 0;
      th = v15h ^ v03h; tl = v15l ^ v03l;
      v15h = (th >>> 16) | (tl << 16); v15l = (tl >>> 16) | (th << 16);
      tl = (v11l + v15l) | 0; v11h = (((v11h + v15h) | 0) + +((tl >>> 0) < (v11l >>> 0))) | 0; v11l = tl;
      th = v07h ^ v11h; tl = v07l ^ v11l;
      v07h = (th >>> 11) | (tl << 21); v07l = (tl >>> 11) | (th << 21);
      w = S2[j + 8];
      tl = (v00l + v05l) | 0; th = +((tl >>> 0) < (v00l >>> 0));
      low = W[w + 1] ^ T[t + 16 + 1]; v00l = (tl + low) | 0; th = (th + +((v00l >>> 0) < (tl >>> 0))) | 0;
      v00h = (((((v00h + v05h) | 0) + (W[w] ^ T[t + 16])) | 0) + th) | 0;
      th = v15h ^ v00h; v15h = v15l ^ v00l; v15l = th;
      tl = (v10l + v15l) | 0; v10h = (((v10h + v15h) | 0) + +((tl >>> 0) < (v10l >>> 0))) | 0; v10l = tl;
      th = v05h ^ v10h; tl = v05l ^ v10l;
      v05h = (th >>> 25) | (tl << 7); v05l = (tl >>> 25) | (th << 7);
      w = S2[j + 9];
      tl = (v00l + v05l) | 0; th = +((tl >>> 0) < (v00l >>> 0));
      low = W[w + 1] ^ T[t + 18 + 1]; v00l = (tl + low) | 0; th = (th + +((v00l >>> 0) < (tl >>> 0))) | 0;
      v00h = (((((v00h + v05h) | 0) + (W[w] ^ T[t + 18])) | 0) + th) | 0;
      th = v15h ^ v00h; tl = v15l ^ v00l;
      v15h = (th >>> 16) | (tl << 16); v15l = (tl >>> 16) | (th << 16);
      tl = (v10l + v15l) | 0; v10h = (((v10h + v15h) | 0) + +((tl >>> 0) < (v10l >>> 0))) | 0; v10l = tl;
      th = v05h ^ v10h; tl = v05l ^ v10l;
      v05h = (th >>> 11) | (tl << 21); v05l = (tl >>> 11) | (th << 21);
      w = S2[j + 10];
      tl = (v01l + v06l) | 0; th = +((tl >>> 0) < (v01l >>> 0));
      low = W[w + 1] ^ T[t + 20 + 1]; v01l = (tl + low) | 0; th = (th + +((v01l >>> 0) < (tl >>> 0))) | 0;
      v01h = (((((v01h + v06h) | 0) + (W[w] ^ T[t + 20])) | 0) + th) | 0;
      th = v12h ^ v01h; v12h = v12l ^ v01l; v12l = th;
      tl = (v11l + v12l) | 0; v11h = (((v11h + v12h) | 0) + +((tl >>> 0) < (v11l >>> 0))) | 0; v11l = tl;
      th = v06h ^ v11h; tl = v06l ^ v11l;
      v06h = (th >>> 25) | (tl << 7); v06l = (tl >>> 25) | (th << 7);
      w = S2[j + 11];
      tl = (v01l + v06l) | 0; th = +((tl >>> 0) < (v01l >>> 0));
      low = W[w + 1] ^ T[t + 22 + 1]; v01l = (tl + low) | 0; th = (th + +((v01l >>> 0) < (tl >>> 0))) | 0;
      v01h = (((((v01h + v06h) | 0) + (W[w] ^ T[t + 22])) | 0) + th) | 0;
      th = v12h ^ v01h; tl = v12l ^ v01l;
      v12h = (th >>> 16) | (tl << 16); v12l = (tl >>> 16) | (th << 16);
      tl = (v11l + v12l) | 0; v11h = (((v11h + v12h) | 0) + +((tl >>> 0) < (v11l >>> 0))) | 0; v11l = tl;
      th = v06h ^ v11h; tl = v06l ^ v11l;
      v06h = (th >>> 11) | (tl << 21); v06l = (tl >>> 11) | (th << 21);
      w = S2[j + 12];
      tl = (v02l + v07l) | 0; th = +((tl >>> 0) < (v02l >>> 0));
      low = W[w + 1] ^ T[t + 24 + 1]; v02l = (tl + low) | 0; th = (th + +((v02l >>> 0) < (tl >>> 0))) | 0;
      v02h = (((((v02h + v07h) | 0) + (W[w] ^ T[t + 24])) | 0) + th) | 0;
      th = v13h ^ v02h; v13h = v13l ^ v02l; v13l = th;
      tl = (v08l + v13l) | 0; v08h = (((v08h + v13h) | 0) + +((tl >>> 0) < (v08l >>> 0))) | 0; v08l = tl;
      th = v07h ^ v08h; tl = v07l ^ v08l;
      v07h = (th >>> 25) | (tl << 7); v07l = (tl >>> 25) | (th << 7);
      w = S2[j + 13];
      tl = (v02l + v07l) | 0; th = +((tl >>> 0) < (v02l >>> 0));
      low = W[w + 1] ^ T[t + 26 + 1]; v02l = (tl + low) | 0; th = (th + +((v02l >>> 0) < (tl >>> 0))) | 0;
      v02h = (((((v02h + v07h) | 0) + (W[w] ^ T[t + 26])) | 0) + th) | 0;
      th = v13h ^ v02h; tl = v13l ^ v02l;
      v13h = (th >>> 16) | (tl << 16); v13l = (tl >>> 16) | (th << 16);
      tl = (v08l + v13l) | 0; v08h = (((v08h + v13h) | 0) + +((tl >>> 0) < (v08l >>> 0))) | 0; v08l = tl;
      th = v07h ^ v08h; tl = v07l ^ v08l;
      v07h = (th >>> 11) | (tl << 21); v07l = (tl >>> 11) | (th << 21);
      w = S2[j + 14];
      tl = (v03l + v04l) | 0; th = +((tl >>> 0) < (v03l >>> 0));
      low = W[w + 1] ^ T[t + 28 + 1]; v03l = (tl + low) | 0; th = (th + +((v03l >>> 0) < (tl >>> 0))) | 0;
      v03h = (((((v03h + v04h) | 0) + (W[w] ^ T[t + 28])) | 0) + th) | 0;
      th = v14h ^ v03h; v14h = v14l ^ v03l; v14l = th;
      tl = (v09l + v14l) | 0; v09h = (((v09h + v14h) | 0) + +((tl >>> 0) < (v09l >>> 0))) | 0; v09l = tl;
      th = v04h ^ v09h; tl = v04l ^ v09l;
      v04h = (th >>> 25) | (tl << 7); v04l = (tl >>> 25) | (th << 7);
      w = S2[j + 15];
      tl = (v03l + v04l) | 0; th = +((tl >>> 0) < (v03l >>> 0));
      low = W[w + 1] ^ T[t + 30 + 1]; v03l = (tl + low) | 0; th = (th + +((v03l >>> 0) < (tl >>> 0))) | 0;
      v03h = (((((v03h + v04h) | 0) + (W[w] ^ T[t + 30])) | 0) + th) | 0;
      th = v14h ^ v03h; tl = v14l ^ v03l;
      v14h = (th >>> 16) | (tl << 16); v14l = (tl >>> 16) | (th << 16);
      tl = (v09l + v14l) | 0; v09h = (((v09h + v14h) | 0) + +((tl >>> 0) < (v09l >>> 0))) | 0; v09l = tl;
      th = v04h ^ v09h; tl = v04l ^ v09l;
      v04h = (th >>> 11) | (tl << 21); v04l = (tl >>> 11) | (th << 21);
    }
    for (let i = 0; i < 32; i++) W[i] = 0;
    const s = this.salt;
    H[0] ^= v00h ^ v08h ^ s[0]; H[1] ^= v00l ^ v08l ^ s[1];
    H[2] ^= v01h ^ v09h ^ s[2]; H[3] ^= v01l ^ v09l ^ s[3];
    H[4] ^= v02h ^ v10h ^ s[4]; H[5] ^= v02l ^ v10l ^ s[5];
    H[6] ^= v03h ^ v11h ^ s[6]; H[7] ^= v03l ^ v11l ^ s[7];
    H[8] ^= v04h ^ v12h ^ s[0]; H[9] ^= v04l ^ v12l ^ s[1];
    H[10] ^= v05h ^ v13h ^ s[2]; H[11] ^= v05l ^ v13l ^ s[3];
    H[12] ^= v06h ^ v14h ^ s[4]; H[13] ^= v06l ^ v14l ^ s[5];
    H[14] ^= v07h ^ v15h ^ s[6]; H[15] ^= v07l ^ v15l ^ s[7];
  }
  // END generated BLAKE1-512 compression
}

/** Internal blake1-224 hash class. */
export class _BLAKE224 extends BLAKE1_32B {
  constructor(opts: BlakeOpts = {}) {
    super(28, B224_IV, 0b0000_0000, opts);
  }
}
/** Internal blake1-256 hash class. */
export class _BLAKE256 extends BLAKE1_32B {
  constructor(opts: BlakeOpts = {}) {
    super(32, B256_IV, 0b0000_0001, opts);
  }
}
/** Internal blake1-384 hash class. */
export class _BLAKE384 extends BLAKE1_64B {
  constructor(opts: BlakeOpts = {}) {
    super(48, B384_IV, 0b0000_0000, opts);
  }
}
/** Internal blake1-512 hash class. */
export class _BLAKE512 extends BLAKE1_64B {
  constructor(opts: BlakeOpts = {}) {
    super(64, B512_IV, 0b0000_0001, opts);
  }
}
/**
 * Blake1-224 hash function.
 * @param msg - message bytes to hash
 * @param opts - Optional Blake1 settings. See {@link BlakeOpts}. If set,
 *   `opts.salt` must be exactly 16 bytes.
 * @returns Digest bytes.
 * @example
 * Hash a message with Blake1-224.
 * ```ts
 * blake224(new Uint8Array([97, 98, 99]));
 * ```
 */
export const blake224: CHash<_BLAKE224, BlakeOpts> = /* @__PURE__ */ _createHasher(
  (opts) => new _BLAKE224(opts)
);
/**
 * Blake1-256 hash function.
 * @param msg - message bytes to hash
 * @param opts - Optional Blake1 settings. See {@link BlakeOpts}. If set,
 *   `opts.salt` must be exactly 16 bytes.
 * @returns Digest bytes.
 * @example
 * Hash a message with Blake1-256.
 * ```ts
 * blake256(new Uint8Array([97, 98, 99]));
 * ```
 * @example
 * Hash a message with Blake1-256 and a 16-byte salt.
 * ```ts
 * blake256(new Uint8Array([97, 98, 99]), { salt: new Uint8Array(16) });
 * ```
 */
export const blake256: CHash<_BLAKE256, BlakeOpts> = /* @__PURE__ */ _createHasher(
  (opts) => new _BLAKE256(opts)
);
/**
 * Blake1-384 hash function.
 * @param msg - message bytes to hash
 * @param opts - Optional Blake1 settings. See {@link BlakeOpts}. If set,
 *   `opts.salt` must be exactly 32 bytes.
 * @returns Digest bytes.
 * @example
 * Hash a message with Blake1-384.
 * ```ts
 * blake384(new Uint8Array([97, 98, 99]));
 * ```
 */
export const blake384: CHash<_BLAKE384, BlakeOpts> = /* @__PURE__ */ _createHasher(
  (opts) => new _BLAKE384(opts)
);
/**
 * Blake1-512 hash function.
 * @param msg - message bytes to hash
 * @param opts - Optional Blake1 settings. See {@link BlakeOpts}. If set,
 *   `opts.salt` must be exactly 32 bytes.
 * @returns Digest bytes.
 * @example
 * Hash a message with Blake1-512.
 * ```ts
 * blake512(new Uint8Array([97, 98, 99]));
 * ```
 */
export const blake512: CHash<_BLAKE512, BlakeOpts> = /* @__PURE__ */ _createHasher(
  (opts) => new _BLAKE512(opts)
);
