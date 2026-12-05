# PBKDF2 speed-up notes

PBKDF2 runs on the generic HMAC engine; it gains only from the SHA-2 compressor and `HashMD` glue
changes in [sha2.md](./sha2.md). Both feedback accelerators were built, measured, and removed.

## Current vs 2.4.0

arm64 (Apple M5 Pro; V8 = Node 26.14, JSC = system `jsc -m`), V8 median time, speed-up on V8 and JSC:

| Case                  |   2.4.0 |     now |    V8 |   JSC |
| --------------------- | ------: | ------: | ----: | ----: |
| pbkdf2-sha256 c=16384 | 9.95 ms | 5.98 ms | 1.66x | 1.80x |
| pbkdf2-sha512 c=4096  | 8.08 ms | 5.41 ms | 1.49x | 1.49x |

x86 (Ryzen 9 9900X; V8 = Node 24.23, JSC = Bun 1.4.5), V8 median time, speed-up on V8 and JSC:

| Case                  |   2.4.0 |     now |    V8 |   JSC |
| --------------------- | ------: | ------: | ----: | ----: |
| pbkdf2-sha256 c=16384 | 9.42 ms | 7.57 ms | 1.24x | 1.16x |
| pbkdf2-sha512 c=4096  | 7.25 ms | 6.30 ms | 1.15x | 1.15x |

gzip bytes of the tree-shaken export (esbuild via bismar):

| Export   | 2.4.0 |  now | delta |
| -------- | ----: | ---: | ----: |
| `pbkdf2` |  2007 | 2409 |  +402 |

## Rejected

| Change                                                                                            | Result                                                                                          |
| ------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------- |
| SHA-256 feedback accelerator (fixed 96-byte one-block legs from HMAC midstates, `U`/`T` in words) | 2.0x vs 2.4.0 on arm64 V8; ~1.0 KB gzip on every `sha256` import; removed                       |
| SHA-512 feedback accelerator on the shared `sha512Compress`                                       | 1.26x over generic (V8 `c=2^14` 21.3 vs 26.8 ms); ~700 B gzip on every `sha512` import; removed |
| Registry `pbkdf2Register` / `pbkdf2Get` / `pbkdf2Guard` with descriptor guards                    | needed for the accelerators; removed with them                                                  |
| Accelerating `c = 1` or low counts                                                                | setup / tiering loss; regresses scrypt                                                          |
| Accelerating `asyncTick = 0`                                                                      | per-yield descriptor checks erase the gain                                                      |
| Specialize by hash shape / name, or a public marker on hash wrappers                              | forgeable / observable API                                                                      |
| Import SHA-2 directly from generic PBKDF2                                                         | dependency cycle, forced bundle cost                                                            |
| SHA-224/384/512-t cores                                                                           | poor size ROI                                                                                   |
| Interleave two output blocks                                                                      | helps only `dkLen > hLen`; duplicates the core                                                  |
| Rehash ipad/opad per round; reset generic HMAC states only                                        | repeats midstate work / still serializes twice per round                                        |

The accelerators cost every hash importer because tree shaking cannot remove a registration on the
hash object. That is the reason they were removed, not speed.

## Untested / open

- Accelerator imported from `pbkdf2.ts` or a separate `sha2-pbkdf2` entry, so only PBKDF2 users pay.
- Persistent worker pool for independent derivations (baseline 4 workers ~3.8x at `c = 10000`).
  One chain is serial.
