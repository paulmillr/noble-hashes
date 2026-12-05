# Speed-up notes

Pure-JS optimization notes, one per primitive: current speed and size versus 2.4.0 on arm64 and
x86, what shipped, what was measured and rejected, and what is still untested.

- [method.md](./method.md): benchmark method, JavaScriptCore JIT pitfalls, what was never verified
- [one-shot.md](./one-shot.md): shared short-input wrapper (`_wrapShortHash`)
- [sha2.md](./sha2.md), [sha3.md](./sha3.md), [blake1.md](./blake1.md), [blake2.md](./blake2.md),
  [blake3.md](./blake3.md), [legacy.md](./legacy.md)
- [pbkdf2.md](./pbkdf2.md), [scrypt.md](./scrypt.md), [argon2.md](./argon2.md)

Re-run the comparison with [`compare.ts`](../compare.ts).
