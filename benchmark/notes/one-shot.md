# Short one-shot wrapper notes

`_wrapShortHash` in `src/utils.ts` holds the shared eligibility policy for direct one-shot paths:
SHA-224/256 (119 B), SHA-384/512/512-t (239 B), RIPEMD-160 (119 B), fixed-output SHA3/Keccak
(below the rate), default BLAKE2s (64 B), default BLAKE3 (1 KiB). Each algorithm keeps its own
padding, compression, scratch lease, reentry allocation, serialization, and wipe.

Eligible: intrinsic same-realm plain `Uint8Array` (prototype exactly `Uint8Array.prototype`, no own
`length` / `buffer` / `byteOffset` / `byteLength`) within the length cutoff, and `opts ===
undefined` where required (BLAKE2s / BLAKE3 send even `{}` to the stateful path). Everything else
(Buffer, subclasses, proxies, cross-realm or forged views) calls the stateful wrapper before any
user-visible access.

## Shipped

| Change                                                                 | Result                                                               |
| ---------------------------------------------------------------------- | -------------------------------------------------------------------- |
| Policy centralized in `_wrapShortHash`                                 | speed within noise; -247 B gzip combined, +15-23 B per single export |
| Hot loops in callees outside the lexical `try/finally` cleanup         | V8 fully optimizes them                                              |
| Glue reads through `Int32Array` views; compressor keeps one array type | avoids JSC deopt on bit-31 words                                     |

## Rejected

| Change                                                          | Result                                                  |
| --------------------------------------------------------------- | ------------------------------------------------------- |
| Generic `withScratch` helper / cleanup callbacks in the wrapper | hot callbacks; incompatible state shapes                |
| Reusing or capturing an exported class instance / compressor    | overridable methods, shared scratch, reentry corruption |
| Loops inside `try/finally`                                      | V8 does not fully optimize                              |

## Untested / open

- One-shot paths for SHA-1, MD5, BLAKE2b, BLAKE-256, SHAKE / XOF options.
- SpiderMonkey for the wrapper and every arm64-era one-shot path.
