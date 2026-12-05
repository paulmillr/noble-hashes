/**
 * Compare two builds of the library, e.g. the 2.4.0 release against the working tree.
 * Method is described in benchmark/notes/method.md.
 *
 *   npm run build
 *   mkdir /tmp/base && cd /tmp/base && npm pack @noble/hashes@2.4.0 && tar xf noble-hashes-*.tgz
 *   node benchmark/compare.ts /tmp/base/package [curDir=.] [--rounds 7] [--filter regexp] [--cpu 11]
 *
 * Every sample is a fresh process: warm up 300 ms, time seven 80 ms windows, keep the best.
 * Rounds interleave the two trees, rotating their order each round; the speed-up is the median of
 * within-round ratios. First digests must match across trees.
 */
import { execFileSync } from 'node:child_process';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const SELF = fileURLToPath(import.meta.url);

async function loadCases(dir: string): Promise<Record<string, () => Uint8Array>> {
  const m = (f: string) => import(resolve(dir, `${f}.js`));
  const { sha256, sha512 } = await m('sha2');
  const { sha1, md5, ripemd160 } = await m('legacy');
  const { sha3_256 } = await m('sha3');
  const { kmac256, turboshake128 } = await m('sha3-addons');
  const { blake2s, blake2b } = await m('blake2');
  const { blake256, blake512 } = await m('blake1');
  const { blake3 } = await m('blake3');
  const { hmac } = await m('hmac');
  const { pbkdf2 } = await m('pbkdf2');
  const { scrypt } = await m('scrypt');
  const { argon2id } = await m('argon2');
  const buf = (n: number) => {
    const b = new Uint8Array(n);
    for (let i = 0; i < n; i++) b[i] = (i * 31 + 7) & 255;
    return b;
  };
  const B32 = buf(32),
    B100 = buf(100),
    K1 = buf(1024),
    M1 = buf(1 << 20);
  const K32 = buf(32).reverse();
  // prettier-ignore
  return {
    'sha256 32 B': () => sha256(B32),
    'sha256 100 B': () => sha256(B100),
    'sha256 1 MiB': () => sha256(M1),
    'sha512 32 B': () => sha512(B32),
    'sha512 1 MiB': () => sha512(M1),
    'hmac-sha256 32 B': () => hmac(sha256, K32, B32),
    'sha3_256 32 B': () => sha3_256(B32),
    'sha3_256 1 MiB': () => sha3_256(M1),
    'turboshake128 1 MiB': () => turboshake128(M1),
    'kmac256 32 B': () => kmac256(K32, B32),
    'blake3 32 B': () => blake3(B32),
    'blake3 1 KiB': () => blake3(K1),
    'blake3 1 MiB': () => blake3(M1),
    'blake3 keyed 32 B': () => blake3(B32, { key: K32 }),
    'blake3 XOF 64 KiB': () => blake3(B32, { dkLen: 65536 }),
    'blake2s 32 B': () => blake2s(B32),
    'blake2s keyed 32 B': () => blake2s(B32, { key: K32 }),
    'blake2s 1 MiB': () => blake2s(M1),
    'blake2b 1 MiB': () => blake2b(M1),
    'blake256 32 B': () => blake256(B32),
    'blake256 1 MiB': () => blake256(M1),
    'blake512 1 MiB': () => blake512(M1),
    'ripemd160 32 B': () => ripemd160(B32),
    'ripemd160 100 B': () => ripemd160(B100),
    'ripemd160 1 MiB': () => ripemd160(M1),
    'sha1 1 MiB': () => sha1(M1),
    'md5 1 MiB': () => md5(M1),
    'pbkdf2-sha256 c=16384': () => pbkdf2(sha256, B32, K32, { c: 16384, dkLen: 32 }),
    'pbkdf2-sha512 c=4096': () => pbkdf2(sha512, B32, K32, { c: 4096, dkLen: 64 }),
    'scrypt N=2^14 r=8': () => scrypt(B32, K32, { N: 1 << 14, r: 8, p: 1, dkLen: 32 }),
    'scrypt N=2^14 r=1': () => scrypt(B32, K32, { N: 1 << 14, r: 1, p: 1, dkLen: 32 }),
    'scrypt N=2^10 r=8 p=4': () => scrypt(B32, K32, { N: 1 << 10, r: 8, p: 4, dkLen: 32 }),
    'argon2id m=1 MiB t=3': () => argon2id(B32, K32, { t: 3, m: 1024, p: 1 }),
    'argon2id m=128 MiB': () => argon2id(B32, K32, { t: 1, m: 128 * 1024, p: 1 }),
  };
}

// Child: time one case in one tree, print "<ns per op> <digest prefix>".
async function runCase(dir: string, name: string) {
  const fn = (await loadCases(dir))[name];
  if (!fn) throw new Error('unknown case: ' + name);
  const hex = Buffer.from(fn()).toString('hex').slice(0, 16);
  const now = () => performance.now();
  const t0 = now();
  while (now() - t0 < 300) fn();
  let best = Infinity;
  for (let w = 0; w < 7; w++) {
    let n = 0,
      e;
    const s = now();
    do {
      fn();
      n++;
    } while ((e = now()) - s < 80);
    best = Math.min(best, ((e - s) * 1e6) / n);
  }
  console.log(best.toFixed(1), hex);
}

const median = (a: number[]) => {
  const s = [...a].sort((x, y) => x - y);
  const m = s.length >> 1;
  return s.length & 1 ? s[m] : (s[m - 1] + s[m]) / 2;
};
const fmt = (ns: number) =>
  ns >= 1e6
    ? `${(ns / 1e6).toFixed(2)} ms`
    : ns >= 1e3
      ? `${(ns / 1e3).toFixed(2)} µs`
      : `${ns.toFixed(0)} ns`;

async function main() {
  const argv = process.argv.slice(2);
  if (argv[0] === '--case') return runCase(argv[1], argv[2]);
  const opt = (k: string, d: string) => {
    const i = argv.indexOf(k);
    if (i === -1) return d;
    const v = argv[i + 1];
    argv.splice(i, 2);
    return v;
  };
  const rounds = +opt('--rounds', '7');
  const filter = new RegExp(opt('--filter', ''));
  const cpu = opt('--cpu', '');
  const [base, cur = '.'] = argv;
  if (!base)
    throw new Error(
      'usage: node benchmark/compare.ts <baseDir> [curDir] [--rounds n] [--filter re] [--cpu n]'
    );
  const trees = { base: resolve(base), now: resolve(cur) };
  const names = Object.keys(trees) as (keyof typeof trees)[];
  const cases = Object.keys(await loadCases(trees.now)).filter((c) => filter.test(c));
  const res: Record<string, { base: number[]; now: number[]; ratio: number[]; bad: boolean }> = {};
  for (let r = 0; r < rounds; r++) {
    for (const c of cases) {
      const row: Record<string, [number, string]> = {};
      for (let k = 0; k < names.length; k++) {
        const t = names[(k + r) % names.length];
        const args = ['--max-old-space-size=4096', SELF, '--case', trees[t], c];
        const out = cpu
          ? execFileSync('taskset', ['-c', cpu, process.execPath, ...args])
          : execFileSync(process.execPath, args);
        const [ns, hex] = out.toString().trim().split(' ');
        row[t] = [+ns, hex];
      }
      const e = (res[c] ??= { base: [], now: [], ratio: [], bad: false });
      e.base.push(row.base[0]);
      e.now.push(row.now[0]);
      e.ratio.push(row.base[0] / row.now[0]);
      if (row.base[1] !== row.now[1]) e.bad = true;
    }
    console.error(`round ${r + 1}/${rounds} done`);
  }
  console.log('| Case | base | now | speed-up | spread |');
  console.log('| ---- | ---: | --: | -------: | -----: |');
  for (const [c, e] of Object.entries(res)) {
    const spread = `${Math.min(...e.ratio).toFixed(2)}-${Math.max(...e.ratio).toFixed(2)}`;
    const sp = `${median(e.ratio).toFixed(2)}x${e.bad ? ' DIGEST MISMATCH' : ''}`;
    console.log(`| ${c} | ${fmt(median(e.base))} | ${fmt(median(e.now))} | ${sp} | ${spread} |`);
  }
}

main();
