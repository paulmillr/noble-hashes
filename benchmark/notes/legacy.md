# Legacy hashes speed-up notes

Speed does not make SHA-1, MD5, or RIPEMD-160 any safer to use.

## Current vs 2.4.0

arm64 (Apple M5 Pro; V8 = Node 26.14, JSC = system `jsc -m`), V8 median time, speed-up on V8 and JSC:

| Case            |   2.4.0 |     now |    V8 |   JSC |
| --------------- | ------: | ------: | ----: | ----: |
| ripemd160 32 B  |  519 ns |  169 ns | 3.07x | 2.41x |
| ripemd160 100 B |  896 ns |  299 ns | 2.99x | 2.38x |
| ripemd160 1 MiB | 5.32 ms | 1.71 ms | 3.12x | 2.09x |
| sha1 1 MiB      | 2.29 ms | 1.04 ms | 2.20x | 2.30x |
| md5 1 MiB       | 3.76 ms | 1.20 ms | 3.14x | 4.80x |

x86 (Ryzen 9 9900X; V8 = Node 24.23, JSC = Bun 1.4.5), V8 median time, speed-up on V8 and JSC:

| Case            |   2.4.0 |     now |    V8 |   JSC |
| --------------- | ------: | ------: | ----: | ----: |
| ripemd160 32 B  |  634 ns |  316 ns | 2.03x | 1.56x |
| ripemd160 100 B |  988 ns |  552 ns | 1.79x | 1.48x |
| ripemd160 1 MiB | 4.23 ms | 3.65 ms | 1.16x | 1.09x |
| sha1 1 MiB      | 2.26 ms | 1.57 ms | 1.44x | 1.91x |
| md5 1 MiB       | 8.08 ms | 1.34 ms | 6.06x | 3.25x |

gzip bytes of the tree-shaken export (esbuild via bismar):

| Export      | 2.4.0 |  now | delta |
| ----------- | ----: | ---: | ----: |
| `ripemd160` |  2597 | 3477 |  +880 |
| `sha1`      |  2225 | 2864 |  +639 |
| `md5`       |  2264 | 2792 |  +528 |

## Shipped

| Change                                                                                                                                 | Result                                               |
| -------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------- |
| SHA-1: 16-word rolling ring (RFC 3174 method 2), four fixed phases                                                                     | x64 1 MiB +17% / +36% / +27%                         |
| MD5: four fixed operations per phase-loop iteration, rotations / lanes resolved                                                        | x64 1 MiB +102% / +232% / +63%                       |
| RIPEMD-160: one fixed-group `ripemd160Compress(S, W)`, ten 16-step loops                                                               | arm64 1 MiB 1.98x V8 / 1.15x JSC                     |
| RIPEMD-160: class state in a private `Int32Array(5)`, block in `Int32Array` scratch                                                    | drops `ripemd_f`, `Kl160`, `Kr160`                   |
| RIPEMD-160: two-block (119 B) one-shot on the shared compressor                                                                        | 32 B 2.0x, 100 B 2.2x V8; +33 B over 55 B            |
| Typed schedule scratch, wiped                                                                                                          | no retained message schedule                         |
| Generated regions checked by `test/misc/unrolled-legacy.js`                                                                            | auditability                                         |
| MD5: `K` as `Int32Array.from` (plain `Array` kept 32 of 64 constants as doubles), `MD5_W` as `Int32Array`, four per-phase step helpers | x86 V8 1 MiB 3.69x, JSC 32 B 5.7x; -63 B             |
| SHA-1: four rounds per ring iteration, `SHA1_W` as `Int32Array`, constants >= 2^31 as int32                                            | x86 1 MiB V8 1.21x, JSC 1.46x; V8 32 B 0.96x; +218 B |
| SHA-1: 5-round unroll (no variable shuffles), binary `\| 0` critical-path additions, 3-op Ch / 4-op Maj, off-heap `SHA1_W`             | x86 1 MiB vs prior: V8 1.33x (1.17 ms), JSC 1.17x (1.31 ms); +158 B gz |
| MD5: binary `\| 0` additions in steps + callers, critical-path parenthesized booleans, off-heap `MD5_W`                                | x86 1 MiB vs prior: V8 1.31x (1.02 ms), JSC 1.83x (1.05 ms); +13 B gz |
| RIPEMD-160: 1:1 interleaved L/R unrolled `ripemd160Compress` with uniform SSA-rotated locals, binary `\| 0` additions, critical-path booleans, off-heap scratch, drop redundant one-shot zeroing & runtime permutation tables | x86 vs prior: V8 32 B 1.92x (160 ns), 100 B 1.72x (320 ns), 1 MiB 2.52x (1.45 ms); JSC 2.40x (159 ns) / 2.35x (298 ns) / 3.29x (1.58 ms); +676 B gz (3968 B gz) |

## Rejected

| Change                                                                           | Result                                             |
| -------------------------------------------------------------------------------- | -------------------------------------------------- |
| SHA-1 phase split with the 80-word schedule                                      | only +6% / +5% / +1%                               |
| Fully generated SHA-1 80 rounds                                                  | source / JIT cost                                  |
| Fully static preloaded MD5                                                       | 663 / 434 / 237 MiB/s for +33-36% gzip             |
| Giant typed-message / scalar-preload / interleaved RIPEMD                        | ~450 / 7 / 190 MiB/s: JSC cliff                    |
| RIPEMD one-shot as a second fixed-group copy beside the old table/dispatch class | +270 B gzip; class 1 MiB unchanged                 |
| Capture the exported class compressor for one-shot                               | shared scratch, reentry corrupts digests           |
| Change shared `HashMD.update` traversal                                          | compressor dominates; broad risk                   |
| SHA-1 x2 / x5 rings (x86)                                                        | x2 V8 1.06x, JSC 1.33x, +126 B; x5 = x4 for +403 B |
| SHA-1 Ch / Maj expression rewrites (mux, or, `+` of disjoint terms)              | within ±3% both engines                            |
| MD5 one step per iteration or one 64-step loop                                   | ~195 B smaller than helpers; JSC 1 MiB -5-12%      |
| RIPEMD-160 constants >= 2^31 written as int32                                    | 1.00x both engines                                 |
| Worker pool / packed `hashMany`                                                  | 3 workers 1.5-2.6x; startup 10-30 ms; app-level    |

The shared ten-loop RIPEMD-160 compressor has no JSC cliff on x86 either: ~198 MiB/s at 1 MiB,
unimodal per process (the August giant-function forms ran at 7 MiB/s).

## Untested / open

- SHA-1 / MD5 one-shot paths (not tested, by choice): an earlier prototype gave +43-102% at 32 B but
  was unsafe (shared scratch).
- SpiderMonkey for everything.
