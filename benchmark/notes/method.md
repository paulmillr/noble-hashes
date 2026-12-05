# Speed-up method and cross-cutting notes

Pure JavaScript only (no WASM). Current numbers in each file:

- arm64: Apple M5 Pro, macOS; Node 26.14 (V8) and system JSC (`jsc -m`).
- x86: Ryzen 9 9900X, Linux; Node 24.23 (V8) only.

Result columns in the Shipped / Rejected tables are what the experiment measured at the time
(x64 rows list V8 / JSC / SpiderMonkey); use them for direction, not as current speeds.

Baseline for every "vs 2.4.0" figure is the published 2.4.0 release.

## Method

- One fresh process per sample: warm up 300 ms, time seven 80 ms windows, keep the best. The first
  digest is compared across trees.
- Trees are interleaved; round `r` rotates tree order by `r`. Report medians of within-round ratios.
- Script: [`benchmark/compare.ts`](../compare.ts); x86 numbers used `--cpu 11` (`taskset`) and 7
  rounds. arm64 used 2 rounds; its JSC column ran the same cases and child loop under `jsc -m`
  (`preciseTime()` clock, `TextEncoder` shim), in parallel with the V8 run, no CPU pinning.
- Bundle sizes: `bismar -bsm` on a `tsc` build; per-export entries are one-line re-exports. The
  current sizes include ~280-460 B gzip of shared `utils.ts` growth (option / error hardening) on
  every export, visible even on barely changed `sha1` / `md5`.
- JSC short inputs can be bimodal: inspect per-process distributions, not medians alone.
  In the tables, "bimodal" gives the min-max of per-process ratios when they spread more than
  1.5x; either tree can be the bimodal one (on x86 SHA-256 32 B it is now only 2.4.0). The x86 V8
  and JSC runs went in parallel, 7 interleaved rounds each, on CPUs 11 and 10. On arm64 JSC every
  bimodal case is 2.4.0 only; the current tree stays within 1.1x per process.

## JavaScriptCore `Uint32Array` pitfall

JSC's DFG speculates that `Uint32Array` loads fit int32. A word with bit 31 set takes an overflow
OSR exit; after repeated exits the function stays in Baseline and never reaches FTL. Symptoms:
data-dependent, bimodal, 2-50x slower short-input timings (SHA3-256 32 B ranged 801 ns-40 µs per
process; BLAKE3 glue lost 16% at 1 KiB; SHA-512 compressor ~10% slower).
On x86 Bun the same issue made SHA-256 32 B, MD5 32 B and BLAKE2s short inputs 3-12x slower
than the `Int32Array` forms now shipped.

Fix: read through `Int32Array` views wherever the value is only XORed, stored, or compared. Costs
nothing on V8. Keep a compressor's own input array type monomorphic.

Separate JSC effect: fully unrolled 10-14 round bodies (BLAKE2s, BLAKE-256) run slower in JSC's top
tier than compact loops (0.67-0.79x of 2.4.0); not a deopt issue.

## Cross-cutting costs every importer pays

- Anything registered on an exported hash object (the removed PBKDF2 accelerators: ~0.7-1.0 KB gzip
  each) cannot be tree-shaken.
- Full unroll vs two-round loop bodies: 230 B gzip for BLAKE3, 300 B for Argon2, 555 B for Keccak,
  for 0-8% on arm64. Loop forms won on JSC for BLAKE2s and BLAKE-256.
- BLAKE3 keyed / derive-key / XOF one-shot: ~950 B gzip for MAC / KDF / XOF callers only (removed).

## Not verified

- SpiderMonkey and x86 JSC for the current tree. Loop-form compressors (BLAKE2s,
  BLAKE-256, BLAKE3, Argon2, SHA-3) carry the most register-allocation risk.
- Big-endian hosts.
