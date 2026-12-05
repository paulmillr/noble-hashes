# BLAKE2 speed-up notes

## Current vs 2.4.0

arm64 (Apple M5 Pro; V8 = Node 26.14, JSC = system `jsc -m`), V8 median time, speed-up on V8 and JSC:

| Case               |    2.4.0 |     now |    V8 |   JSC |
| ------------------ | -------: | ------: | ----: | ----: |
| blake2s 32 B       |   912 ns |  160 ns | 5.71x | 2.54x |
| blake2s 1 MiB      | 10.56 ms | 1.62 ms | 6.52x | 1.90x |
| blake2s keyed 32 B |  1.65 µs |  544 ns | 3.03x | 1.27x |
| blake2b 1 MiB      | 12.21 ms | 2.80 ms | 4.36x | 4.11x |

x86 (Ryzen 9 9900X; V8 = Node 24.23, JSC = Bun 1.4.5), V8 median time, speed-up on V8 and JSC:

| Case               |    2.4.0 |     now |    V8 |                JSC |
| ------------------ | -------: | ------: | ----: | -----------------: |
| blake2s 32 B       |  1.33 µs |  202 ns | 6.67x | 2.52-6.66x bimodal |
| blake2s 1 MiB      | 14.25 ms | 2.09 ms | 6.80x |              1.48x |
| blake2s keyed 32 B |  2.38 µs |  921 ns | 2.60x | 1.07-3.28x bimodal |
| blake2b 1 MiB      | 13.59 ms | 4.72 ms | 2.88x |              1.78x |

gzip bytes of the tree-shaken export (esbuild via bismar):

| Export    | 2.4.0 |  now | delta |
| --------- | ----: | ---: | ----: |
| `blake2s` |  3169 | 4095 |  +926 |
| `blake2b` |  3583 | 4175 |  +592 |

## Shipped

| Change                                                                                                | Result                                                                                  |
| ----------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------- |
| BLAKE2s: one staged round body run ten times, state in scalar locals                                  | arm64 JSC 1 MiB 0.67x -> 1.72x of 2.4.0                                                 |
| BLAKE2s: message words read through flat `BSIGMA` as `msg[offset + S[j]] \| 0`                        | rows are not powers of one permutation                                                  |
| BLAKE2s: default-options one-shot for one 64-byte block via `_wrapShortHash`                          | V8 32 B 4.08x                                                                           |
| Public generic `_compress` kept                                                                       | arbitrary-round API                                                                     |
| Generator `--check` verifies `BSIGMA` against RFC 7693                                                | auditability                                                                            |
| `_BLAKE2` word-view type: BLAKE2s/2b read messages through `Int32Array` (BLAKE3 keeps `Uint32Array`)  | x86 JSC BLAKE2s 32 B 12.2x, keyed 6.6x, 1 MiB 0.96x; +31 B                              |
| BLAKE2b: one round body over scalar split-u64 locals x12, offsets from `BSIGMA`; `Gb`, `BBUF` removed | x86 1 MiB V8 2.01x, JSC 1.42x; +129 B; work vector in locals, no longer wiped per block |
| BLAKE2b: pure int32 branchless `+((xl >>> 0) < (al >>> 0))` carries, `Int32Array` `B2B_IV`, pre-doubled `BSIGMA2` | x86 vs prior: 1 MiB V8 1.17x (3.93 ms), JSC 1.98x (4.33 ms), 32 B JSC 1.51x (1.01 µs); +15 B gz |
| BLAKE2s: binary `\| 0` additions, separate `^=`, `Int32Array` `B2S_IV`, off-heap one-shot `sharedMsg` | x86 vs prior: 1 MiB V8 1.04x (2.16 ms), JSC 1.02x, 32 B JSC 1.09x; -14 B gz |

## Rejected

| Change                                                                                                     | Result                                                                                      |
| ---------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------- |
| BLAKE2s fully unrolled ten rounds                                                                          | V8 13-20% faster, JSC 2.4-2.6x slower; +309 B gzip                                          |
| BLAKE2s block copied to `Int32Array` scratch first                                                         | slower on V8 and JSC                                                                        |
| BLAKE2s each round's 16 words loaded into locals                                                           | slower on V8 and JSC                                                                        |
| BLAKE2s two round bodies per iteration; serial vs staged G                                                 | no difference                                                                               |
| BLAKE2s static with repeated message reads (x64)                                                           | JSC loses on loads                                                                          |
| BLAKE2s typed vector with complete-G helper                                                                | 86 / 278 / 63 MiB/s                                                                         |
| BLAKE2b file-local split helpers                                                                           | 71 / 69 / 30 MiB/s                                                                          |
| BLAKE2b dynamic combined-G                                                                                 | 88 / 75 / 36 MiB/s                                                                          |
| BLAKE2b four-16-bit-limb carries                                                                           | 77 / 66 / 52 MiB/s; SM +45%, V8/JSC slower                                                  |
| BLAKE2b fully scalar split-u64, unrolled                                                                   | x64 Aug: 169 / 3 / 144 MiB/s JSC cliff; x86 bun: no cliff, 1.35-1.53x, but +1105 B gzip     |
| BLAKE2b fully generated awasm-style                                                                        | 34.7 kB gzip                                                                                |
| Reusable exported-class instance for one-shot                                                              | unsafe: overridable methods see retained state                                              |
| Byte decoding instead of zero-copy aligned traversal                                                       | no benefit                                                                                  |
| Counter kept in locals through aligned updates (s and b)                                                   | 0.97-1.01x; changes protected `compress`; +36-66 B                                          |
| `Int32Array` for buffered blocks, `Uint32Array` for aligned input                                          | two array types in one compressor: V8 1 MiB 0.59x, JSC 0.81x                                |
| Drop `\| 0` after `Int32Array` message reads                                                               | JSC 32 B 0.88x, 1 MiB 0.80x                                                                 |
| Packed `hashMany` / worker pool                                                                            | BLAKE2s one-shot already beats packed; pool 3 workers 2.4-2.85x, startup 9-36 ms; app-level |
| BLAKE2b helper form: combined half-G helpers, numeric carries, 96 emitted G calls, typed wiped work vector | superseded by the scalar loop: x86 1 MiB 2.01x V8, 1.42x JSC                                |
| BLAKE2b ternary carry `(xl >>> 0) < (al >>> 0) ? 1 : 0`                                                    | branches and mispredicts (~50%): V8 0.29x (16.1 ms), JSC 0.57x (15.0 ms); use unary `+`     |
| BLAKE2b bitwise carry `((a & b) \| ((a \| b) & ~s)) >>> 31`                                                | slower than unary `+` compare on both engines (V8 5.62 ms, JSC 5.99 ms) and larger          |

The arm64 JSC slowdown of the unrolled cores was not the `Uint32Array` speculation issue:
per-process timings were tight and disabling FTL made it slower still. The x86 JSC short-input
regression was: fixed by the `Int32Array` word view above.

Before the scalar loop, BLAKE2b was ~1.4x faster than 2.4.0 on x86 V8 (1.2-1.3x on JSC) because of
one combined `Gb` (half the BBUF traffic of 2.4.0's `G1b` + `G2b`), numeric carries instead of an
object per half-G, and constant message offsets.

## Untested / open

- BLAKE2s unrolled vs loop on x86 contradicts arm64: unrolled is V8 1.40x / JSC 1.18-1.23x at 1 MiB,
  but 0.83-0.87x at 32 B, +278 B gzip. Re-check arm64 JSC before switching.
- BLAKE2b one-shot path (not tested, by choice).
- SpiderMonkey for everything.
