# PBKDF2 speed-up notes

PBKDF2 runs on the generic HMAC engine; it gains only from the SHA-2 compressor and `HashMD` glue
changes in [sha2.md](./sha2.md). Both feedback accelerators were built, measured, and removed.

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
