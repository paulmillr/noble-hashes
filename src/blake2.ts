/**
 * blake2b (64-bit) & blake2s (8 to 32-bit) hash functions.
 * BLAKE2s is generally faster in JS because the language has no native u64 arithmetic.
 * @module
 */
import { BSIGMA, G1s, G2s } from './_blake.ts';
import { SHA256_IV } from './_md.ts';
// prettier-ignore
import {
  _createHasher, _wrapShortHash, abytes, aexists, anumber, aoutput,
  checkOpts,
  clean, copyBytes, isLE,
  swap32IfBE, swap8IfBE,
  u32,
  type CHash,
  type Hash
} from './utils.ts';

/**
 * Blake hash options.
 * `dkLen` is output length. `key` is used in MAC mode. `salt` is used in
 * KDF mode.
 */
export type Blake2Opts = {
  /** Desired digest length in bytes. RFC 7693 uses 1..64 for blake2b and 1..32 for blake2s. */
  dkLen?: number;
  /** Optional MAC key. */
  key?: Uint8Array;
  /** Optional salt mixed into initialization. */
  salt?: Uint8Array;
  /** Optional personalization bytes. */
  personalization?: Uint8Array;
};
// Option keys read by the BLAKE2 constructors.
const B2_KEYS = ['dkLen', 'key', 'salt', 'personalization'];

// Same IV words as `SHA512_IV`, stored as signed Int32Array LE low/high halves for int32 loads.
const B2B_IV = /* @__PURE__ */ Int32Array.from([
  0xf3bcc908, 0x6a09e667, 0x84caa73b, 0xbb67ae85, 0xfe94f82b, 0x3c6ef372, 0x5f1d36f1, 0xa54ff53a,
  0xade682d1, 0x510e527f, 0x2b3e6c1f, 0x9b05688c, 0xfb41bd6b, 0x1f83d9ab, 0x137e2179, 0x5be0cd19,
]);
// Pre-doubled BLAKE2b SIGMA schedule (`2 * BSIGMA[k]`) for direct split-u64 word indexing.
const BSIGMA2 = /* @__PURE__ */ (() => {
  const t = new Uint8Array(192);
  for (let i = 0; i < 192; i++) t[i] = BSIGMA[i] << 1;
  return t;
})();

// Word-view constructor for message blocks. BLAKE2 picks Int32Array: JSC speculates that
// Uint32Array loads fit int32, and message words >= 2^31 then keep short-input compression out of
// its optimizing tiers (x86 bun: blake2s 32 B 2.6 µs -> 0.2 µs). BLAKE3 passes Int32Array too.
type WordView<W> = new (buffer: ArrayBufferLike, byteOffset: number, length: number) => W;
// byteSwap32 swaps element-wise, so it is equally correct on Int32Array views.
const swapWordsIfBE = swap32IfBE as unknown as (u: Uint32Array | Int32Array) => void;

function checkBlake2Opts(
  outputLen: number,
  opts: Blake2Opts | undefined = {},
  keyLen: number,
  saltLen: number,
  persLen: number
) {
  anumber(keyLen);
  // RFC 7693 §2.1 requires digest length nn in 1..keyLen (keyLen doubles as
  // the per-variant max for both key and digest lengths: 64 for b, 32 for s).
  if (outputLen <= 0 || outputLen > keyLen)
    throw new Error('"dkLen" must be 1..' + keyLen + ', got ' + outputLen);
  const { key, salt, personalization } = opts;
  // This API uses `undefined` for the RFC 7693 `kk = 0` case, so a provided key must be non-empty.
  if (key !== undefined) {
    // Validate the type before reading `.length`: null/number keys must get the abytes() error.
    abytes(key, undefined, 'key');
    if (key.length < 1 || key.length > keyLen)
      throw new Error('"key" expected to be undefined or of length=1..' + keyLen);
  }
  if (salt !== undefined) abytes(salt, saltLen, 'salt');
  if (personalization !== undefined) abytes(personalization, persLen, 'personalization');
}

/** Internal base class for BLAKE2. */
export abstract class _BLAKE2<
  T extends _BLAKE2<T, any>,
  W extends Uint32Array | Int32Array = Uint32Array,
> implements Hash<T>
{
  protected abstract compress(msg: W, offset: number, isLast: boolean): void;
  protected abstract get(): number[];
  abstract destroy(): void;
  protected S?: Int32Array;
  protected buffer: Uint8Array;
  protected buffer32: W;
  private readonly words: WordView<W>;
  protected finished = false;
  protected destroyed = false;
  protected length: number = 0;
  protected pos: number = 0;
  readonly blockLen: number;
  readonly outputLen: number;
  readonly canXOF: boolean = false;

  constructor(blockLen: number, outputLen: number, words?: WordView<W>) {
    anumber(blockLen);
    anumber(outputLen);
    this.blockLen = blockLen;
    this.outputLen = outputLen;
    this.buffer = new Uint8Array(blockLen);
    this.words = words || (Uint32Array as unknown as WordView<W>);
    this.buffer32 = new this.words(this.buffer.buffer, 0, blockLen >>> 2);
  }
  update(data: Uint8Array): this {
    aexists(this);
    abytes(data);
    // Main difference with other hashes: there is flag for last block,
    // so we cannot process current block before we know that there
    // is the next one. This significantly complicates logic and reduces ability
    // to do zero-copy processing
    const { blockLen, buffer, buffer32 } = this;
    const len = data.length;
    const offset = data.byteOffset;
    const buf = data.buffer;
    for (let pos = 0; pos < len; ) {
      // If buffer is full and we still have input (don't process last block, same as blake2s)
      if (this.pos === blockLen) {
        swapWordsIfBE(buffer32);
        this.compress(buffer32, 0, false);
        swapWordsIfBE(buffer32);
        this.pos = 0;
      }
      const take = Math.min(blockLen - this.pos, len - pos);
      const dataOffset = offset + pos;
      // Zero-copy only on LE for full, 4-byte-aligned, non-final blocks:
      // on BE, byte-swapping a view over `data.buffer` would mutate caller/shared memory in place.
      if (isLE && take === blockLen && !(dataOffset % 4) && pos + take < len) {
        const data32 = new this.words(buf, dataOffset, Math.floor((len - pos) / 4));
        for (let pos32 = 0; pos + blockLen < len; pos32 += buffer32.length, pos += blockLen) {
          this.length += blockLen;
          this.compress(data32, pos32, false);
        }
        continue;
      }
      // When the whole input is buffered in one go (common for short messages), passing `data`
      // directly avoids allocating a subarray view.
      buffer.set(pos === 0 && take === len ? data : data.subarray(pos, pos + take), this.pos);
      this.pos += take;
      this.length += take;
      pos += take;
    }
    return this;
  }
  digestInto(out: Uint8Array): void {
    aexists(this);
    aoutput(out, this);
    // Reject unaligned views explicitly instead of hiding them behind a full scratch copy.
    if (out.byteOffset & 3)
      throw new RangeError('"output" expected 4-byte aligned byteOffset, got ' + out.byteOffset);
    const { pos, buffer32 } = this;
    this.finished = true;
    // Padding
    this.buffer.fill(0, pos);
    swapWordsIfBE(buffer32);
    this.compress(buffer32, 0, true);
    swapWordsIfBE(buffer32);
    const state = this.get();
    // digest() passes our own `buffer` as `out`; reuse its cached u32 view instead of allocating.
    const out32 = out === this.buffer ? buffer32 : u32(out);
    const full = Math.floor(this.outputLen / 4);
    for (let i = 0; i < full; i++) out32[i] = swap8IfBE(state[i]);
    const tail = this.outputLen % 4;
    if (!tail) return;
    const off = full * 4;
    const word = state[full];
    for (let i = 0; i < tail; i++) out[off + i] = word >>> (8 * i);
  }
  digest(): Uint8Array<ArrayBuffer> {
    const { buffer, outputLen } = this;
    this.digestInto(buffer);
    // Return a copy so callers do not alias the instance scratch buffer used during finalization.
    const res = buffer.slice(0, outputLen);
    this.destroy();
    return res;
  }
  _cloneInto(to?: T): T {
    const { buffer, length, finished, destroyed, outputLen, pos } = this;
    // Recreate only `dkLen`; key/salt/personalization are already absorbed into the copied state.
    to ||= new (this.constructor as any)({ dkLen: outputLen }) as T;
    if (this.S) to.S!.set(this.S);
    // Last-block-aware lazy compression keeps the pending block live even when full.
    to.buffer.set(buffer);
    to.destroyed = destroyed;
    to.finished = finished;
    to.length = length;
    to.pos = pos;
    // @ts-ignore
    to.outputLen = outputLen;
    return to;
  }
  clone(): T {
    return this._cloneInto();
  }
}

/** Internal blake2b hash class with state stored as LE u32 low/high halves. */
export class _BLAKE2b extends _BLAKE2<_BLAKE2b, Int32Array> {
  // Same IV words as SHA-512 / BLAKE2b, encoded as LE u32 low/high halves.
  protected override S: Int32Array = B2B_IV.slice();

  constructor(opts: Blake2Opts = {}) {
    opts = checkOpts({}, opts, 'opts', B2_KEYS);
    const olen = opts.dkLen === undefined ? 64 : opts.dkLen;
    super(128, olen, Int32Array);
    checkBlake2Opts(olen, opts, 64, 16, 16);
    let { key, personalization, salt } = opts;
    let keyLength = 0;
    if (key !== undefined) {
      abytes(key, undefined, 'key');
      keyLength = key.length;
    }
    const H = this.S;
    // RFC 7693 §2.5: xor `p[0] = 0x0101kknn` into the low 32 bits of `h[0]`;
    // the high 32 bits stay at `IV[0]`.
    H[0] ^= this.outputLen | (keyLength << 8) | (0x01 << 16) | (0x01 << 24);
    if (salt !== undefined) {
      // Copy: u32() would throw on views with byteOffset not divisible by 4.
      const slt = u32(copyBytes(salt));
      for (let i = 0; i < 4; i++) H[8 + i] ^= swap8IfBE(slt[i]);
    }
    if (personalization !== undefined) {
      // Copy: u32() would throw on views with byteOffset not divisible by 4.
      const pers = u32(copyBytes(personalization));
      for (let i = 0; i < 4; i++) H[12 + i] ^= swap8IfBE(pers[i]);
    }
    if (key !== undefined) {
      // Pad to blockLen and update
      const tmp = new Uint8Array(this.blockLen);
      tmp.set(key);
      this.update(tmp);
      // The padded copy holds key material; buffer/state keep what they need.
      clean(tmp);
    }
  }
  protected get(): number[] {
    return this.S as unknown as number[];
  }
  // BEGIN generated BLAKE2b compression
  // Generated by test/misc/unrolled-blake2.js from RFC 7693 SIGMA. Do not edit by hand.
  // Work vector in 32 scalar locals, one round body looped twelve times with pure int32
  // unsigned-compare carries and pre-doubled BSIGMA2 (avoids float64 carries and divisions).
  // prettier-ignore
  protected compress(msg: Int32Array, offset: number, isLast: boolean): void {
    const length = this.length, H = this.S;
    let v0l = H[0], v0h = H[1];
    let v1l = H[2], v1h = H[3];
    let v2l = H[4], v2h = H[5];
    let v3l = H[6], v3h = H[7];
    let v4l = H[8], v4h = H[9];
    let v5l = H[10], v5h = H[11];
    let v6l = H[12], v6h = H[13];
    let v7l = H[14], v7h = H[15];
    let v8l = B2B_IV[0], v8h = B2B_IV[1];
    let v9l = B2B_IV[2], v9h = B2B_IV[3];
    let v10l = B2B_IV[4], v10h = B2B_IV[5];
    let v11l = B2B_IV[6], v11h = B2B_IV[7];
    let v12l = B2B_IV[8] ^ (length | 0), v12h = B2B_IV[9] ^ ((length / 4294967296) | 0);
    let v13l = B2B_IV[10], v13h = B2B_IV[11];
    let v14l = isLast ? ~B2B_IV[12] : B2B_IV[12], v14h = isLast ? ~B2B_IV[13] : B2B_IV[13];
    let v15l = B2B_IV[14], v15h = B2B_IV[15];
    let xh = 0, xl = 0, m = 0;
    const S = BSIGMA2;
    for (let j = 0; j < 192; j += 16) {
      m = S[j]; xl = (v0l + v4l) | 0; xh = +((xl >>> 0) < (v0l >>> 0)); v0l = (xl + msg[offset + m]) | 0; xh = (xh + +((v0l >>> 0) < (xl >>> 0))) | 0; v0h = (((((v0h + v4h) | 0) + msg[offset + m + 1]) | 0) + xh) | 0;
      xh = v12h ^ v0h; xl = v12l ^ v0l; v12h = xl; v12l = xh;
      xl = (v8l + v12l) | 0; v8h = (((v8h + v12h) | 0) + +((xl >>> 0) < (v8l >>> 0))) | 0; v8l = xl;
      xh = v4h ^ v8h; xl = v4l ^ v8l; v4h = (xh >>> 24) | (xl << 8); v4l = (xh << 8) | (xl >>> 24);
      m = S[j + 1]; xl = (v0l + v4l) | 0; xh = +((xl >>> 0) < (v0l >>> 0)); v0l = (xl + msg[offset + m]) | 0; xh = (xh + +((v0l >>> 0) < (xl >>> 0))) | 0; v0h = (((((v0h + v4h) | 0) + msg[offset + m + 1]) | 0) + xh) | 0;
      xh = v12h ^ v0h; xl = v12l ^ v0l; v12h = (xh >>> 16) | (xl << 16); v12l = (xh << 16) | (xl >>> 16);
      xl = (v8l + v12l) | 0; v8h = (((v8h + v12h) | 0) + +((xl >>> 0) < (v8l >>> 0))) | 0; v8l = xl;
      xh = v4h ^ v8h; xl = v4l ^ v8l; v4h = (xh << 1) | (xl >>> 31); v4l = (xh >>> 31) | (xl << 1);
      m = S[j + 2]; xl = (v1l + v5l) | 0; xh = +((xl >>> 0) < (v1l >>> 0)); v1l = (xl + msg[offset + m]) | 0; xh = (xh + +((v1l >>> 0) < (xl >>> 0))) | 0; v1h = (((((v1h + v5h) | 0) + msg[offset + m + 1]) | 0) + xh) | 0;
      xh = v13h ^ v1h; xl = v13l ^ v1l; v13h = xl; v13l = xh;
      xl = (v9l + v13l) | 0; v9h = (((v9h + v13h) | 0) + +((xl >>> 0) < (v9l >>> 0))) | 0; v9l = xl;
      xh = v5h ^ v9h; xl = v5l ^ v9l; v5h = (xh >>> 24) | (xl << 8); v5l = (xh << 8) | (xl >>> 24);
      m = S[j + 3]; xl = (v1l + v5l) | 0; xh = +((xl >>> 0) < (v1l >>> 0)); v1l = (xl + msg[offset + m]) | 0; xh = (xh + +((v1l >>> 0) < (xl >>> 0))) | 0; v1h = (((((v1h + v5h) | 0) + msg[offset + m + 1]) | 0) + xh) | 0;
      xh = v13h ^ v1h; xl = v13l ^ v1l; v13h = (xh >>> 16) | (xl << 16); v13l = (xh << 16) | (xl >>> 16);
      xl = (v9l + v13l) | 0; v9h = (((v9h + v13h) | 0) + +((xl >>> 0) < (v9l >>> 0))) | 0; v9l = xl;
      xh = v5h ^ v9h; xl = v5l ^ v9l; v5h = (xh << 1) | (xl >>> 31); v5l = (xh >>> 31) | (xl << 1);
      m = S[j + 4]; xl = (v2l + v6l) | 0; xh = +((xl >>> 0) < (v2l >>> 0)); v2l = (xl + msg[offset + m]) | 0; xh = (xh + +((v2l >>> 0) < (xl >>> 0))) | 0; v2h = (((((v2h + v6h) | 0) + msg[offset + m + 1]) | 0) + xh) | 0;
      xh = v14h ^ v2h; xl = v14l ^ v2l; v14h = xl; v14l = xh;
      xl = (v10l + v14l) | 0; v10h = (((v10h + v14h) | 0) + +((xl >>> 0) < (v10l >>> 0))) | 0; v10l = xl;
      xh = v6h ^ v10h; xl = v6l ^ v10l; v6h = (xh >>> 24) | (xl << 8); v6l = (xh << 8) | (xl >>> 24);
      m = S[j + 5]; xl = (v2l + v6l) | 0; xh = +((xl >>> 0) < (v2l >>> 0)); v2l = (xl + msg[offset + m]) | 0; xh = (xh + +((v2l >>> 0) < (xl >>> 0))) | 0; v2h = (((((v2h + v6h) | 0) + msg[offset + m + 1]) | 0) + xh) | 0;
      xh = v14h ^ v2h; xl = v14l ^ v2l; v14h = (xh >>> 16) | (xl << 16); v14l = (xh << 16) | (xl >>> 16);
      xl = (v10l + v14l) | 0; v10h = (((v10h + v14h) | 0) + +((xl >>> 0) < (v10l >>> 0))) | 0; v10l = xl;
      xh = v6h ^ v10h; xl = v6l ^ v10l; v6h = (xh << 1) | (xl >>> 31); v6l = (xh >>> 31) | (xl << 1);
      m = S[j + 6]; xl = (v3l + v7l) | 0; xh = +((xl >>> 0) < (v3l >>> 0)); v3l = (xl + msg[offset + m]) | 0; xh = (xh + +((v3l >>> 0) < (xl >>> 0))) | 0; v3h = (((((v3h + v7h) | 0) + msg[offset + m + 1]) | 0) + xh) | 0;
      xh = v15h ^ v3h; xl = v15l ^ v3l; v15h = xl; v15l = xh;
      xl = (v11l + v15l) | 0; v11h = (((v11h + v15h) | 0) + +((xl >>> 0) < (v11l >>> 0))) | 0; v11l = xl;
      xh = v7h ^ v11h; xl = v7l ^ v11l; v7h = (xh >>> 24) | (xl << 8); v7l = (xh << 8) | (xl >>> 24);
      m = S[j + 7]; xl = (v3l + v7l) | 0; xh = +((xl >>> 0) < (v3l >>> 0)); v3l = (xl + msg[offset + m]) | 0; xh = (xh + +((v3l >>> 0) < (xl >>> 0))) | 0; v3h = (((((v3h + v7h) | 0) + msg[offset + m + 1]) | 0) + xh) | 0;
      xh = v15h ^ v3h; xl = v15l ^ v3l; v15h = (xh >>> 16) | (xl << 16); v15l = (xh << 16) | (xl >>> 16);
      xl = (v11l + v15l) | 0; v11h = (((v11h + v15h) | 0) + +((xl >>> 0) < (v11l >>> 0))) | 0; v11l = xl;
      xh = v7h ^ v11h; xl = v7l ^ v11l; v7h = (xh << 1) | (xl >>> 31); v7l = (xh >>> 31) | (xl << 1);
      m = S[j + 8]; xl = (v0l + v5l) | 0; xh = +((xl >>> 0) < (v0l >>> 0)); v0l = (xl + msg[offset + m]) | 0; xh = (xh + +((v0l >>> 0) < (xl >>> 0))) | 0; v0h = (((((v0h + v5h) | 0) + msg[offset + m + 1]) | 0) + xh) | 0;
      xh = v15h ^ v0h; xl = v15l ^ v0l; v15h = xl; v15l = xh;
      xl = (v10l + v15l) | 0; v10h = (((v10h + v15h) | 0) + +((xl >>> 0) < (v10l >>> 0))) | 0; v10l = xl;
      xh = v5h ^ v10h; xl = v5l ^ v10l; v5h = (xh >>> 24) | (xl << 8); v5l = (xh << 8) | (xl >>> 24);
      m = S[j + 9]; xl = (v0l + v5l) | 0; xh = +((xl >>> 0) < (v0l >>> 0)); v0l = (xl + msg[offset + m]) | 0; xh = (xh + +((v0l >>> 0) < (xl >>> 0))) | 0; v0h = (((((v0h + v5h) | 0) + msg[offset + m + 1]) | 0) + xh) | 0;
      xh = v15h ^ v0h; xl = v15l ^ v0l; v15h = (xh >>> 16) | (xl << 16); v15l = (xh << 16) | (xl >>> 16);
      xl = (v10l + v15l) | 0; v10h = (((v10h + v15h) | 0) + +((xl >>> 0) < (v10l >>> 0))) | 0; v10l = xl;
      xh = v5h ^ v10h; xl = v5l ^ v10l; v5h = (xh << 1) | (xl >>> 31); v5l = (xh >>> 31) | (xl << 1);
      m = S[j + 10]; xl = (v1l + v6l) | 0; xh = +((xl >>> 0) < (v1l >>> 0)); v1l = (xl + msg[offset + m]) | 0; xh = (xh + +((v1l >>> 0) < (xl >>> 0))) | 0; v1h = (((((v1h + v6h) | 0) + msg[offset + m + 1]) | 0) + xh) | 0;
      xh = v12h ^ v1h; xl = v12l ^ v1l; v12h = xl; v12l = xh;
      xl = (v11l + v12l) | 0; v11h = (((v11h + v12h) | 0) + +((xl >>> 0) < (v11l >>> 0))) | 0; v11l = xl;
      xh = v6h ^ v11h; xl = v6l ^ v11l; v6h = (xh >>> 24) | (xl << 8); v6l = (xh << 8) | (xl >>> 24);
      m = S[j + 11]; xl = (v1l + v6l) | 0; xh = +((xl >>> 0) < (v1l >>> 0)); v1l = (xl + msg[offset + m]) | 0; xh = (xh + +((v1l >>> 0) < (xl >>> 0))) | 0; v1h = (((((v1h + v6h) | 0) + msg[offset + m + 1]) | 0) + xh) | 0;
      xh = v12h ^ v1h; xl = v12l ^ v1l; v12h = (xh >>> 16) | (xl << 16); v12l = (xh << 16) | (xl >>> 16);
      xl = (v11l + v12l) | 0; v11h = (((v11h + v12h) | 0) + +((xl >>> 0) < (v11l >>> 0))) | 0; v11l = xl;
      xh = v6h ^ v11h; xl = v6l ^ v11l; v6h = (xh << 1) | (xl >>> 31); v6l = (xh >>> 31) | (xl << 1);
      m = S[j + 12]; xl = (v2l + v7l) | 0; xh = +((xl >>> 0) < (v2l >>> 0)); v2l = (xl + msg[offset + m]) | 0; xh = (xh + +((v2l >>> 0) < (xl >>> 0))) | 0; v2h = (((((v2h + v7h) | 0) + msg[offset + m + 1]) | 0) + xh) | 0;
      xh = v13h ^ v2h; xl = v13l ^ v2l; v13h = xl; v13l = xh;
      xl = (v8l + v13l) | 0; v8h = (((v8h + v13h) | 0) + +((xl >>> 0) < (v8l >>> 0))) | 0; v8l = xl;
      xh = v7h ^ v8h; xl = v7l ^ v8l; v7h = (xh >>> 24) | (xl << 8); v7l = (xh << 8) | (xl >>> 24);
      m = S[j + 13]; xl = (v2l + v7l) | 0; xh = +((xl >>> 0) < (v2l >>> 0)); v2l = (xl + msg[offset + m]) | 0; xh = (xh + +((v2l >>> 0) < (xl >>> 0))) | 0; v2h = (((((v2h + v7h) | 0) + msg[offset + m + 1]) | 0) + xh) | 0;
      xh = v13h ^ v2h; xl = v13l ^ v2l; v13h = (xh >>> 16) | (xl << 16); v13l = (xh << 16) | (xl >>> 16);
      xl = (v8l + v13l) | 0; v8h = (((v8h + v13h) | 0) + +((xl >>> 0) < (v8l >>> 0))) | 0; v8l = xl;
      xh = v7h ^ v8h; xl = v7l ^ v8l; v7h = (xh << 1) | (xl >>> 31); v7l = (xh >>> 31) | (xl << 1);
      m = S[j + 14]; xl = (v3l + v4l) | 0; xh = +((xl >>> 0) < (v3l >>> 0)); v3l = (xl + msg[offset + m]) | 0; xh = (xh + +((v3l >>> 0) < (xl >>> 0))) | 0; v3h = (((((v3h + v4h) | 0) + msg[offset + m + 1]) | 0) + xh) | 0;
      xh = v14h ^ v3h; xl = v14l ^ v3l; v14h = xl; v14l = xh;
      xl = (v9l + v14l) | 0; v9h = (((v9h + v14h) | 0) + +((xl >>> 0) < (v9l >>> 0))) | 0; v9l = xl;
      xh = v4h ^ v9h; xl = v4l ^ v9l; v4h = (xh >>> 24) | (xl << 8); v4l = (xh << 8) | (xl >>> 24);
      m = S[j + 15]; xl = (v3l + v4l) | 0; xh = +((xl >>> 0) < (v3l >>> 0)); v3l = (xl + msg[offset + m]) | 0; xh = (xh + +((v3l >>> 0) < (xl >>> 0))) | 0; v3h = (((((v3h + v4h) | 0) + msg[offset + m + 1]) | 0) + xh) | 0;
      xh = v14h ^ v3h; xl = v14l ^ v3l; v14h = (xh >>> 16) | (xl << 16); v14l = (xh << 16) | (xl >>> 16);
      xl = (v9l + v14l) | 0; v9h = (((v9h + v14h) | 0) + +((xl >>> 0) < (v9l >>> 0))) | 0; v9l = xl;
      xh = v4h ^ v9h; xl = v4l ^ v9l; v4h = (xh << 1) | (xl >>> 31); v4l = (xh >>> 31) | (xl << 1);
    }
    H[0] ^= v0l ^ v8l; H[1] ^= v0h ^ v8h;
    H[2] ^= v1l ^ v9l; H[3] ^= v1h ^ v9h;
    H[4] ^= v2l ^ v10l; H[5] ^= v2h ^ v10h;
    H[6] ^= v3l ^ v11l; H[7] ^= v3h ^ v11h;
    H[8] ^= v4l ^ v12l; H[9] ^= v4h ^ v12h;
    H[10] ^= v5l ^ v13l; H[11] ^= v5h ^ v13h;
    H[12] ^= v6l ^ v14l; H[13] ^= v6h ^ v14h;
    H[14] ^= v7l ^ v15l; H[15] ^= v7h ^ v15h;
  }
  // END generated BLAKE2b compression
  destroy(): void {
    this.destroyed = true;
    clean(this.buffer32, this.S);
  }
}

/**
 * Blake2b hash function. 64-bit.
 * @param msg - message that would be hashed
 * @param opts - Optional output, MAC, salt, and personalization settings.
 *   `dkLen` must be 1..64 bytes; `salt` and `personalization`, if present,
 *   must be 16 bytes each. See {@link Blake2Opts}.
 * @returns Digest bytes.
 * @example
 * Hash a message with Blake2b.
 * ```ts
 * blake2b(new Uint8Array([97, 98, 99]));
 * ```
 * @example
 * Hash a message with Blake2b while selecting output, MAC, salt, and personalization settings.
 * ```ts
 * blake2b(new Uint8Array([97, 98, 99]), {
 *   dkLen: 32,
 *   key: new Uint8Array(32),
 *   salt: new Uint8Array(16),
 *   personalization: new Uint8Array(16),
 * });
 * ```
 */
export const blake2b: CHash<_BLAKE2b, Blake2Opts> = /* @__PURE__ */ _createHasher(
  (opts) => new _BLAKE2b(opts)
);

// =================
// Blake2S
// =================

/** Internal type, 16 numbers. */
// prettier-ignore
export type _Num16 = {
  v0: number; v1: number; v2: number; v3: number;
  v4: number; v5: number; v6: number; v7: number;
  v8: number; v9: number; v10: number; v11: number;
  v12: number; v13: number; v14: number; v15: number;
};

/**
 * BLAKE2-compress core method.
 * Runs only the round function over a caller-supplied local vector; callers initialize `v0..v15`
 * and apply the final `h[i] ^= v[i] ^ v[i + 8]` fold themselves.
 * @param s - flattened sigma schedule bytes
 * @param offset - starting word offset inside `msg`, not a byte offset
 * @param msg - message words
 * @param rounds - round count to execute
 * @param v0 - state word 0
 * @param v1 - state word 1
 * @param v2 - state word 2
 * @param v3 - state word 3
 * @param v4 - state word 4
 * @param v5 - state word 5
 * @param v6 - state word 6
 * @param v7 - state word 7
 * @param v8 - state word 8
 * @param v9 - state word 9
 * @param v10 - state word 10
 * @param v11 - state word 11
 * @param v12 - state word 12
 * @param v13 - state word 13
 * @param v14 - state word 14
 * @param v15 - state word 15
 * @returns Updated compression state words.
 * @example
 * Run the BLAKE2 compression core on zeroed state and message words.
 * ```ts
 * import { _compress } from '@noble/hashes/blake2.js';
 * const state = _compress(
 *   new Uint8Array(16),
 *   0,
 *   new Uint32Array(16),
 *   1,
 *   0, 0, 0, 0, 0, 0, 0, 0,
 *   0, 0, 0, 0, 0, 0, 0, 0
 * );
 * state.v0;
 * ```
 */
// prettier-ignore
export function _compress(
  s: Uint8Array, offset: number, msg: Uint32Array, rounds: number,
  v0: number, v1: number, v2: number, v3: number, v4: number, v5: number, v6: number, v7: number,
  v8: number, v9: number, v10: number, v11: number, v12: number, v13: number, v14: number, v15: number,
): _Num16 {
  let j = 0;
  for (let i = 0; i < rounds; i++) {
    ({ a: v0, b: v4, c: v8, d: v12 } = G1s(v0, v4, v8, v12, msg[offset + s[j++]]));
    ({ a: v0, b: v4, c: v8, d: v12 } = G2s(v0, v4, v8, v12, msg[offset + s[j++]]));
    ({ a: v1, b: v5, c: v9, d: v13 } = G1s(v1, v5, v9, v13, msg[offset + s[j++]]));
    ({ a: v1, b: v5, c: v9, d: v13 } = G2s(v1, v5, v9, v13, msg[offset + s[j++]]));
    ({ a: v2, b: v6, c: v10, d: v14 } = G1s(v2, v6, v10, v14, msg[offset + s[j++]]));
    ({ a: v2, b: v6, c: v10, d: v14 } = G2s(v2, v6, v10, v14, msg[offset + s[j++]]));
    ({ a: v3, b: v7, c: v11, d: v15 } = G1s(v3, v7, v11, v15, msg[offset + s[j++]]));
    ({ a: v3, b: v7, c: v11, d: v15 } = G2s(v3, v7, v11, v15, msg[offset + s[j++]]));

    ({ a: v0, b: v5, c: v10, d: v15 } = G1s(v0, v5, v10, v15, msg[offset + s[j++]]));
    ({ a: v0, b: v5, c: v10, d: v15 } = G2s(v0, v5, v10, v15, msg[offset + s[j++]]));
    ({ a: v1, b: v6, c: v11, d: v12 } = G1s(v1, v6, v11, v12, msg[offset + s[j++]]));
    ({ a: v1, b: v6, c: v11, d: v12 } = G2s(v1, v6, v11, v12, msg[offset + s[j++]]));
    ({ a: v2, b: v7, c: v8, d: v13 } = G1s(v2, v7, v8, v13, msg[offset + s[j++]]));
    ({ a: v2, b: v7, c: v8, d: v13 } = G2s(v2, v7, v8, v13, msg[offset + s[j++]]));
    ({ a: v3, b: v4, c: v9, d: v14 } = G1s(v3, v4, v9, v14, msg[offset + s[j++]]));
    ({ a: v3, b: v4, c: v9, d: v14 } = G2s(v3, v4, v9, v14, msg[offset + s[j++]]));
  }
  return { v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15 };
}

// Blake2s reuses the SHA-256 IV words as signed int32 snapshot.
const B2S_IV = /* @__PURE__ */ Int32Array.from(SHA256_IV);

/** Internal blake2s hash class. */
export class _BLAKE2s extends _BLAKE2<_BLAKE2s, Int32Array> {
  // Internal state, same as SHA-256
  protected override S: Int32Array = B2S_IV.slice();

  constructor(opts: Blake2Opts = {}) {
    opts = checkOpts({}, opts, 'opts', B2_KEYS);
    const olen = opts.dkLen === undefined ? 32 : opts.dkLen;
    super(64, olen, Int32Array);
    checkBlake2Opts(olen, opts, 32, 8, 8);
    let { key, personalization, salt } = opts;
    let keyLength = 0;
    if (key !== undefined) {
      abytes(key, undefined, 'key');
      keyLength = key.length;
    }
    const H = this.S;
    // RFC 7693 §2.5: xor `p[0] = 0x0101kknn` directly into `h[0]`, since
    // BLAKE2s stores each state word as one `u32`.
    H[0] ^= this.outputLen | (keyLength << 8) | (0x01 << 16) | (0x01 << 24);
    if (salt !== undefined) {
      // Copy: u32() would throw on views with byteOffset not divisible by 4.
      const slt = u32(copyBytes(salt as Uint8Array));
      H[4] ^= swap8IfBE(slt[0]);
      H[5] ^= swap8IfBE(slt[1]);
    }
    if (personalization !== undefined) {
      // Copy: u32() would throw on views with byteOffset not divisible by 4.
      const pers = u32(copyBytes(personalization as Uint8Array));
      H[6] ^= swap8IfBE(pers[0]);
      H[7] ^= swap8IfBE(pers[1]);
    }
    if (key !== undefined) {
      // Pad to blockLen and update
      const tmp = new Uint8Array(this.blockLen);
      tmp.set(key);
      this.update(tmp);
      // The padded copy holds key material; buffer/state keep what they need.
      clean(tmp);
    }
  }
  protected get(): number[] {
    return this.S as unknown as number[];
  }
  // BEGIN generated BLAKE2s compression
  // Generated by test/misc/unrolled-blake2.js from RFC 7693 SIGMA. Do not edit by hand.
  // Loop form with binary `| 0` additions and separate `^=` before shifts; smaller than ten
  // unrolled rounds while keeping both V8 and JSC in int32 arithmetic.
  // prettier-ignore
  protected compress(msg: Int32Array, offset: number, isLast: boolean): void {
    const length = this.length, H = this.S;
    let v0 = H[0], v1 = H[1], v2 = H[2], v3 = H[3];
    let v4 = H[4], v5 = H[5], v6 = H[6], v7 = H[7];
    // B2S_IV is a module-evaluation snapshot of exported mutable SHA256_IV; retain those semantics.
    let v8 = B2S_IV[0], v9 = B2S_IV[1], v10 = B2S_IV[2], v11 = B2S_IV[3];
    let v12 = B2S_IV[4] ^ (length | 0), v13 = B2S_IV[5] ^ ((length / 4294967296) | 0);
    let v14 = isLast ? ~B2S_IV[6] : B2S_IV[6], v15 = B2S_IV[7];
    const S = BSIGMA;
    for (let j = 0; j < 160; j += 16) {
      v0 = (((v0 + (msg[offset + S[j]] | 0)) | 0) + v4) | 0;
      v1 = (((v1 + (msg[offset + S[j + 2]] | 0)) | 0) + v5) | 0;
      v2 = (((v2 + (msg[offset + S[j + 4]] | 0)) | 0) + v6) | 0;
      v3 = (((v3 + (msg[offset + S[j + 6]] | 0)) | 0) + v7) | 0;
      v12 ^= v0; v12 = (v12 >>> 16) | (v12 << 16);
      v13 ^= v1; v13 = (v13 >>> 16) | (v13 << 16);
      v14 ^= v2; v14 = (v14 >>> 16) | (v14 << 16);
      v15 ^= v3; v15 = (v15 >>> 16) | (v15 << 16);
      v8 = (v8 + v12) | 0;
      v9 = (v9 + v13) | 0;
      v10 = (v10 + v14) | 0;
      v11 = (v11 + v15) | 0;
      v4 ^= v8; v4 = (v4 >>> 12) | (v4 << 20);
      v5 ^= v9; v5 = (v5 >>> 12) | (v5 << 20);
      v6 ^= v10; v6 = (v6 >>> 12) | (v6 << 20);
      v7 ^= v11; v7 = (v7 >>> 12) | (v7 << 20);
      v0 = (((v0 + (msg[offset + S[j + 1]] | 0)) | 0) + v4) | 0;
      v1 = (((v1 + (msg[offset + S[j + 3]] | 0)) | 0) + v5) | 0;
      v2 = (((v2 + (msg[offset + S[j + 5]] | 0)) | 0) + v6) | 0;
      v3 = (((v3 + (msg[offset + S[j + 7]] | 0)) | 0) + v7) | 0;
      v12 ^= v0; v12 = (v12 >>> 8) | (v12 << 24);
      v13 ^= v1; v13 = (v13 >>> 8) | (v13 << 24);
      v14 ^= v2; v14 = (v14 >>> 8) | (v14 << 24);
      v15 ^= v3; v15 = (v15 >>> 8) | (v15 << 24);
      v8 = (v8 + v12) | 0;
      v9 = (v9 + v13) | 0;
      v10 = (v10 + v14) | 0;
      v11 = (v11 + v15) | 0;
      v4 ^= v8; v4 = (v4 >>> 7) | (v4 << 25);
      v5 ^= v9; v5 = (v5 >>> 7) | (v5 << 25);
      v6 ^= v10; v6 = (v6 >>> 7) | (v6 << 25);
      v7 ^= v11; v7 = (v7 >>> 7) | (v7 << 25);
      v0 = (((v0 + (msg[offset + S[j + 8]] | 0)) | 0) + v5) | 0;
      v1 = (((v1 + (msg[offset + S[j + 10]] | 0)) | 0) + v6) | 0;
      v2 = (((v2 + (msg[offset + S[j + 12]] | 0)) | 0) + v7) | 0;
      v3 = (((v3 + (msg[offset + S[j + 14]] | 0)) | 0) + v4) | 0;
      v15 ^= v0; v15 = (v15 >>> 16) | (v15 << 16);
      v12 ^= v1; v12 = (v12 >>> 16) | (v12 << 16);
      v13 ^= v2; v13 = (v13 >>> 16) | (v13 << 16);
      v14 ^= v3; v14 = (v14 >>> 16) | (v14 << 16);
      v10 = (v10 + v15) | 0;
      v11 = (v11 + v12) | 0;
      v8 = (v8 + v13) | 0;
      v9 = (v9 + v14) | 0;
      v5 ^= v10; v5 = (v5 >>> 12) | (v5 << 20);
      v6 ^= v11; v6 = (v6 >>> 12) | (v6 << 20);
      v7 ^= v8; v7 = (v7 >>> 12) | (v7 << 20);
      v4 ^= v9; v4 = (v4 >>> 12) | (v4 << 20);
      v0 = (((v0 + (msg[offset + S[j + 9]] | 0)) | 0) + v5) | 0;
      v1 = (((v1 + (msg[offset + S[j + 11]] | 0)) | 0) + v6) | 0;
      v2 = (((v2 + (msg[offset + S[j + 13]] | 0)) | 0) + v7) | 0;
      v3 = (((v3 + (msg[offset + S[j + 15]] | 0)) | 0) + v4) | 0;
      v15 ^= v0; v15 = (v15 >>> 8) | (v15 << 24);
      v12 ^= v1; v12 = (v12 >>> 8) | (v12 << 24);
      v13 ^= v2; v13 = (v13 >>> 8) | (v13 << 24);
      v14 ^= v3; v14 = (v14 >>> 8) | (v14 << 24);
      v10 = (v10 + v15) | 0;
      v11 = (v11 + v12) | 0;
      v8 = (v8 + v13) | 0;
      v9 = (v9 + v14) | 0;
      v5 ^= v10; v5 = (v5 >>> 7) | (v5 << 25);
      v6 ^= v11; v6 = (v6 >>> 7) | (v6 << 25);
      v7 ^= v8; v7 = (v7 >>> 7) | (v7 << 25);
      v4 ^= v9; v4 = (v4 >>> 7) | (v4 << 25);
    }
    H[0] ^= v0 ^ v8; H[1] ^= v1 ^ v9;
    H[2] ^= v2 ^ v10; H[3] ^= v3 ^ v11;
    H[4] ^= v4 ^ v12; H[5] ^= v5 ^ v13;
    H[6] ^= v6 ^ v14; H[7] ^= v7 ^ v15;
  }
  // END generated BLAKE2s compression
  destroy(): void {
    this.destroyed = true;
    clean(this.buffer32, this.S);
  }
}

function blake2sWrap(stateful: CHash<_BLAKE2s, Blake2Opts>): CHash<_BLAKE2s, Blake2Opts> {
  type B2SState = { length: number; S: Int32Array };
  const sharedState: B2SState = { length: 0, S: new Int32Array(8) };
  // Off-heap Int32Array keeps compress() monomorphic with _BLAKE2.buffer32.
  const sharedMsg = new Int32Array(new ArrayBuffer(64));
  let busy = false;
  // Capture the generated method before callers can mutate the exported class prototype. Its
  // receiver is our closed numeric record, never an exported or externally reachable instance.
  const compress = Function.prototype.call.bind((_BLAKE2s.prototype as any).compress) as (
    state: B2SState,
    msg: Int32Array,
    offset: number,
    isLast: boolean
  ) => void;

  function core(
    input: Uint8Array,
    len: number,
    msg: Int32Array,
    state: B2SState
  ): Uint8Array<ArrayBuffer> {
    let pos = 0;
    for (; pos + 4 <= len; pos += 4)
      msg[pos >>> 2] =
        input[pos] | (input[pos + 1] << 8) | (input[pos + 2] << 16) | (input[pos + 3] << 24);
    let word = 0;
    for (let shift = 0; pos < len; pos++, shift += 8) word |= input[pos] << shift;
    if (pos & 3) msg[pos >>> 2] = word;

    const S = state.S;
    state.length = len;
    S.set(B2S_IV);
    S[0] ^= 0x01010020;
    compress(state, msg, 0, true);

    const out = new Uint8Array(32);
    for (let i = 0; i < 8; i++) {
      const v = S[i];
      const off = i << 2;
      out[off] = v;
      out[off + 1] = v >>> 8;
      out[off + 2] = v >>> 16;
      out[off + 3] = v >>> 24;
    }
    return out as Uint8Array<ArrayBuffer>;
  }

  const hashOneShot = (input: Uint8Array, len: number): Uint8Array<ArrayBuffer> => {
    const shared = !busy;
    const state = shared ? sharedState : { length: 0, S: new Int32Array(8) };
    const words = shared ? sharedMsg : new Int32Array(16);
    if (shared) busy = true;
    try {
      return core(input, len, words, state);
    } finally {
      for (let i = 0; i < 16; i++) words[i] = 0;
      for (let i = 0; i < 8; i++) state.S[i] = 0;
      state.length = 0;
      if (shared) busy = false;
    }
  };
  // Even an empty options object stays stateful: validating it is part of the existing API.
  return _wrapShortHash(stateful, 64, hashOneShot, true);
}

/**
 * Blake2s hash function. Focuses on 8-bit to 32-bit platforms.
 * @param msg - message that would be hashed
 * @param opts - Optional output, MAC, salt, and personalization settings.
 *   `dkLen` must be 1..32 bytes; `salt` and `personalization`, if present,
 *   must be 8 bytes each. See {@link Blake2Opts}.
 * @returns Digest bytes.
 * @example
 * Hash a message with Blake2s.
 * ```ts
 * blake2s(new Uint8Array([97, 98, 99]));
 * ```
 * @example
 * Hash a message with Blake2s while selecting output, MAC, salt, and personalization settings.
 * ```ts
 * blake2s(new Uint8Array([97, 98, 99]), {
 *   dkLen: 16,
 *   key: new Uint8Array(32),
 *   salt: new Uint8Array(8),
 *   personalization: new Uint8Array(8),
 * });
 * ```
 */
export const blake2s: CHash<_BLAKE2s, Blake2Opts> = /* @__PURE__ */ blake2sWrap(
  /* @__PURE__ */ _createHasher((opts) => new _BLAKE2s(opts))
);
