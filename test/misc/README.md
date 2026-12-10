# misc

Miscellaneous items that can be useful when developing or testing.

`unrolled-` files generate optimized hash permutations and compression functions from compact,
spec-derived schedules.

`unrolled-argon2.js` generates the current Argon2 permutation: one four-chain interleaved half-round
run twice (columns, then diagonals via rotated locals), with the block XORs fused into its loads
and stores. Run it with `--check` to ensure the generator and the generated region of
`src/argon2.ts` stay in sync.

`unrolled-blake3.js` generates the current two-round loop BLAKE3 compression (two spelled-out
rounds inside a counted four-iteration loop skipping the second round and `P^2` permutation on
iteration 3, with split int32 additions `(((a + m) | 0) + b) | 0` and signed IV immediates). It
verifies that every round reads the official message schedule; run it with `--check` to ensure
the generator and `src/blake3.ts` stay in sync.

`unrolled-blake1.js` generates the fixed BLAKE-384/512 schedule and the loop-form BLAKE-224/256
compression, which reads message words through `BSIGMA` and companion constants through `B256_T`.
It verifies the BLAKE submission's SIGMA rows and constants; run it with `--check` to ensure the
generator, both tables, and `src/blake1.ts` stay in sync.

`unrolled-blake2.js` generates the fixed BLAKE2b round schedule and the loop-form BLAKE2s
compression, whose single round body reads message words through `BSIGMA`. It verifies the RFC 7693
SIGMA rows; run it with `--check` to ensure the generator, `BSIGMA`, and `src/blake2.ts` stay in sync.

`unrolled-sha3.js` generates the current bit-interleaved, parity-split, 6-lane-complemented
Keccak-p[1600] permutation (`_keccakP1600BI`, two rounds per loop iteration as two textually
identical bodies, early parity) and the load-time bit-interleaved Iota loop. It derives and
verifies the FIPS 202 Iota, Rho, and Pi schedules; run it with `--check` to ensure the generator
and `src/sha3.ts` stay in sync.

`unrolled-legacy.js` generates the 5-round unrolled SHA-1 compression, the binary-`| 0` MD5
step helpers and grouped compression loops, and the 1:1 left/right interleaved RIPEMD-160
compressor shared by its class and one-shot path. It independently checks the SHA-1 rolling
schedule, the RFC 1321 constants, shifts, and message indices, and the RIPEMD-160 derived
index/shift tables; run it with `--check` to ensure the generator and `src/legacy.ts` stay in sync.

`unrolled-sha2.js` generates the shared SHA-256 two-round ring `sha256Compress()` used by both
`SHA2_32B.process()` and the short one-shot path (with inline shifts, `Int32Array` schedule/K, and
binary `| 0` critical-path additions). It also checks the emitted `SHA256_K` table against cube
roots of the first 64 primes; run it with `--check` to ensure the generator and `src/sha2.ts` stay
in sync.

`sha2-constants.js` checks the SHA-512 round constants, which `src/sha2.ts` derives at import
instead of shipping a table. Run it with `--check` to ensure all 80 words agree between the
FIPS 180-4 table, an independent cube-root derivation, and the derivation block in `src/sha2.ts`.

`unrolled-scrypt.js` generates the scalar-carry Salsa20/8 BlockMix used for every `r`: one Salsa
body per 64-byte half-block, alternating between the even and odd output halves. Run it with
`--check` to ensure the generated core in `src/scrypt.ts` stays in sync.
