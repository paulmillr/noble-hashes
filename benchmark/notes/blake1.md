# BLAKE1 speed-up notes

## Current vs 2.4.0

arm64 (Apple M5 Pro; V8 = Node 26.14, JSC = system `jsc -m`), V8 median time, speed-up on V8 and JSC:

| Case           |    2.4.0 |     now |    V8 |   JSC |
| -------------- | -------: | ------: | ----: | ----: |
| blake256 32 B  |  1.14 µs |  413 ns | 2.76x | 4.41x |
| blake256 1 MiB | 15.07 ms | 2.48 ms | 6.09x | 1.90x |
| blake512 1 MiB | 16.60 ms | 4.06 ms | 4.09x | 3.91x |

x86 (Ryzen 9 9900X; V8 = Node 24.23, JSC = Bun 1.4.5), V8 median time, speed-up on V8 and JSC:

| Case           |    2.4.0 |     now |    V8 |                JSC |
| -------------- | -------: | ------: | ----: | -----------------: |
| blake256 32 B  |  1.71 µs |  751 ns | 2.28x | 1.06-3.02x bimodal |
| blake256 1 MiB | 20.56 ms | 4.11 ms | 5.03x |              1.17x |
| blake512 1 MiB | 19.47 ms | 6.31 ms | 3.09x |              1.90x |

gzip bytes of the tree-shaken export (esbuild via bismar):

| Export     | 2.4.0 |  now | delta |
| ---------- | ----: | ---: | ----: |
| `blake256` |  3335 | 3776 |  +441 |
| `blake512` |  3832 | 4493 |  +661 |

## Shipped

| Change                                                                                                                       | Result                                                                                  |
| ---------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------- |
| BLAKE-224/256: one serial-G round body run fourteen times                                                                    | arm64 JSC 1 MiB 0.79x -> 1.38x of 2.4.0                                                 |
| BLAKE-256: message loaded once per block into a wiped `Int32Array(16)` (`getInt32`)                                          | read through `BSIGMA`                                                                   |
| BLAKE-256: companion constants `B256_T[k] = B32C[BSIGMA[k ^ 1]]` derived at import                                           | no runtime constant dispatch                                                            |
| Stateful wrappers, salt, virtual `compress` kept                                                                             | API compatibility                                                                       |
| Generator `--check` verifies `BSIGMA` for fourteen rounds and the `B256_T` rule                                              | auditability                                                                            |
| BLAKE-384/512: one round body over 32 scalar locals x16, `BSIGMA` + import-built `B512_T`, message in wiped `Int32Array(32)` | x86 1 MiB V8 2.04x, JSC 1.42x; +298 B; work vector in locals, no longer wiped per block |
| BLAKE-224/256: staged 4-chain G with binary `\| 0` additions, separate `^=`, `Int32Array` IV/constants/salt, off-heap `B256_W` | x86 vs prior: 1 MiB V8 1.13x (4.21 ms), JSC 1.17x (3.19 ms), 32 B JSC 1.15x (504 ns); -18 B gz |
| BLAKE-384/512: pure int32 branchless `+((tl >>> 0) < (al >>> 0))` carries, `Int32Array` IV/constants/salt, pre-doubled `BSIGMA2` | x86 vs prior: 1 MiB JSC 1.78x (6.51 ms), 32 B JSC 1.49x (1.25 µs), V8 0.96x (7.12 ms); +99 B gz |

## Rejected

| Change                                                                                                        | Result                                                                    |
| ------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------- |
| BLAKE-256 fourteen fully unrolled rounds                                                                      | V8 11-27% faster, JSC 1.4-1.8x slower; +866 B gzip                        |
| BLAKE-256 staged G order (loop form)                                                                          | no faster                                                                 |
| BLAKE-256 direct `DataView` reads per use                                                                     | no faster on arm64; x64 JSC -44% at 32 B, SM collapse                     |
| BLAKE-256 typed state with complete-G helper                                                                  | 1.39x / 1.62x baseline on V8 only                                         |
| BLAKE-256 four-chain staged static (x64)                                                                      | JSC -8%, SM unstable                                                      |
| BLAKE-512 dynamic combined-G                                                                                  | up to -44% on SM                                                          |
| BLAKE-512 four-16-bit-limb carries                                                                            | failed differential validation                                            |
| BLAKE-512 fully generated awasm-style                                                                         | ~243 kB source plus 20 MiB buffer                                         |
| Reusable exported-class instance for one-shot                                                                 | unsafe under overrides / reentry                                          |
| Remove BLAKE-512 scratch wiping                                                                               | security regression for a small gain                                      |
| BLAKE-512 fully scalar split-u64, 16 rounds unrolled in locals                                                | V8 32 B 64-79 µs (0.03x), 1 MiB 0.67x; JSC 0.98-1.14x                     |
| Counter kept in locals across aligned blocks (BLAKE-256)                                                      | V8 0.85-0.93x at every size; JSC 1.04-1.18x; changes `compress` contract  |
| Worker pool for independent messages                                                                          | 3 workers 2.0-3.2x V8, 2.2-2.8x JSC; startup 9-23 ms; app-level, any hash |
| BLAKE-384/512 helper form: combined half-G helpers, numeric carries, 128 emitted G calls, typed wiped vectors | superseded by the scalar loop: x86 1 MiB 2.04x V8, 1.42x JSC              |
| BLAKE-384/512 ternary carry `(tl >>> 0) < (al >>> 0) ? 1 : 0`                                                 | branches and mispredicts: V8 0.30x (22.8 ms), JSC 0.55x (21.0 ms); use `+` |

## Untested / open

- BLAKE-256 unrolled vs loop on x86 is a policy call: unrolled is V8 1.17x at 32 B and 1.88x at
  1 MiB but JSC 0.86x / 0.79x, for +922 B gzip. A two-round loop body is 0.96-1.04x.
- Closed BLAKE-256 one-shot: unrolled-era prototype gave 1.7-2.7x at 32 B (inputs through 55 B)
  for +33% gzip; never made safe (private state, reentry, `finally` cleanup).
- Other carry formulas inside the BLAKE-512 loop form.
- SpiderMonkey for the BLAKE-512 loop form.
