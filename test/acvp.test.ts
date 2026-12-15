import { describe, it } from '@paulmillr/jsbt/test.js';
import { deepStrictEqual as eql } from 'node:assert';
import { pathToFileURL } from 'node:url';
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from '../src/utils.ts';
import { PLATFORMS } from './platform.ts';
import { jsonGZ } from './utils.ts';

const loadACVP = (name, gzip = true) => {
  const json = (fname) =>
    jsonGZ(`vectors/acvp-vectors/acvp/${name}/${fname}.json${gzip ? '.gz' : ''}`);
  const prompt = json('prompt');
  const expectedResult = json('expectedResults');
  const internalProjection = json('internalProjection');
  //const registration = json('registration');
  eql(prompt.testGroups.length, expectedResult.testGroups.length);
  eql(prompt.testGroups.length, internalProjection.testGroups.length);
  const groups = [];
  for (let gid = 0; gid < prompt.testGroups.length; gid++) {
    const { tests: pTests } = prompt.testGroups[gid];
    const { tests: erTests } = expectedResult.testGroups[gid];
    const { tests: ipTests, ...ipInfo } = internalProjection.testGroups[gid];
    const group = { info: { ip: ipInfo }, tests: [] };
    eql(pTests.length, erTests.length);
    eql(pTests.length, ipTests.length);
    for (let tid = 0; tid < pTests.length; tid++) {
      group.tests.push({ ip: ipTests[tid] });
    }
    groups.push(group);
  }
  return groups;
};

// SHAKE squeezes low bits first. The pinned SHAKE-1.0 vectors store them in place,
// while the SP 800-185 vectors left-align the same bits in their last output byte.
const prefix = (bytes: Uint8Array, bits: number, leftAligned = false) => {
  const tail = bits % 8;
  if (!tail) return bytes.subarray(0, bits / 8);
  const out = bytes.slice(0, Math.ceil(bits / 8));
  const i = out.length - 1;
  out[i] = leftAligned ? out[i] >>> (8 - tail) : out[i] & ((1 << tail) - 1);
  return out;
};

const MC = {
  sha2: {
    standard: (info, seed, fn, opts) => {
      const res = [];
      for (let j = 0; j < 100; j++) {
        let a = seed;
        let b = seed;
        let c = seed;
        let md;
        for (let i = 0; i < 1000; i++) {
          const msg = concatBytes(a, b, c);
          md = fn(msg, opts);
          a = b;
          b = c;
          c = md;
        }
        res.push(md);
        seed = md;
      }
      return res;
    },
    alternate: (info, seed, fn, opts) => {
      const initialSeedLength = seed.length;
      const res = [];
      for (let j = 0; j < 100; j++) {
        let a = seed;
        let b = seed;
        let c = seed;
        let md;
        for (let i = 0; i < 1000; i++) {
          let msg = concatBytes(a, b, c);
          if (msg.length >= initialSeedLength) msg = msg.subarray(0, initialSeedLength);
          else msg = concatBytes(msg, new Uint8Array(initialSeedLength - msg.length));
          md = fn(msg, opts);
          a = b;
          b = c;
          c = md;
        }
        res.push(md);
        seed = md;
      }
      return res;
    },
  },
  sha3: {
    standard: (info, seed, fn, opts) => {
      const res = [];
      for (let j = 0; j < 100; j++) {
        let md = seed;
        for (let i = 0; i < 1000; i++) md = fn(md, opts);
        res.push(md);
        seed = md;
      }
      return res;
    },
    alternate: (info, seed, fn, opts) => {
      const initialSeedLength = seed.length;
      const res = [];
      for (let j = 0; j < 100; j++) {
        let md = seed;
        for (let i = 0; i < 1000; i++) {
          let msg = md;
          if (msg.length >= initialSeedLength) msg = msg.subarray(0, initialSeedLength);
          else msg = concatBytes(msg, new Uint8Array(initialSeedLength - msg.length));
          md = fn(msg, opts);
        }
        res.push(md);
        seed = md;
      }
      return res;
    },
  },
  shake: {
    standard: (info, seed, fn, opts) => {
      const minOutBytes = info.minOutLen / 8;
      const maxOutBytes = info.maxOutLen / 8;
      const range = maxOutBytes - minOutBytes + 1;
      const res = [];
      const initialSeedLength = 128 / 8;
      let outputLen = maxOutBytes;
      for (let j = 0; j < 100; j++) {
        let md = seed;
        for (let i = 0; i < 1000; i++) {
          let msg = md;
          if (msg.length >= initialSeedLength) msg = msg.subarray(0, initialSeedLength);
          else msg = concatBytes(msg, new Uint8Array(initialSeedLength - msg.length));
          md = fn(msg, { ...opts, dkLen: outputLen });
          const RightmostOutputBits = (md[md.length - 2] << 8) | md[md.length - 1];
          outputLen = minOutBytes + (RightmostOutputBits % range);
        }
        res.push(md);
        seed = md;
      }
      return res;
    },
  },
  // cshake/tuple/parallel: bit level increments :(
};

const DEFAULT_PLATFORM = PLATFORMS.noble || Object.values(PLATFORMS)[0];
const BT = { describe, it };
function run(variant: string, platform: any, isSlow = false, { describe, it } = BT) {
  const {
    hmac,
    sha1,
    pbkdf2,
    sha224,
    sha256,
    sha384,
    sha512,
    sha512_224,
    sha512_256,
    cshake128,
    cshake256,
    kmac128,
    kmac128xof,
    kmac256,
    kmac256xof,
    parallelhash128,
    parallelhash128xof,
    parallelhash256,
    parallelhash256xof,
    tuplehash128,
    tuplehash128xof,
    tuplehash256,
    tuplehash256xof,
    sha3_224,
    sha3_256,
    sha3_384,
    sha3_512,
    shake128,
    shake256,
  } = platform;
  const HASHES = {
    'SHA2-224': { lib: sha224, vector: 'SHA2-224-1.0', MC: MC.sha2 },
    'SHA2-256': { lib: sha256, vector: 'SHA2-256-1.0', MC: MC.sha2 },
    'SHA2-384': { lib: sha384, vector: 'SHA2-384-1.0', MC: MC.sha2 },
    'SHA2-512': { lib: sha512, vector: 'SHA2-512-1.0', MC: MC.sha2 },
    'SHA2-512-224': { lib: sha512_224, vector: 'SHA2-512-224-1.0', MC: MC.sha2 },
    'SHA2-512-256': { lib: sha512_256, vector: 'SHA2-512-256-1.0', MC: MC.sha2 },
    // sha3
    'SHA3-224': { lib: sha3_224, vector: 'SHA3-224-2.0', MC: MC.sha3 },
    'SHA3-256': { lib: sha3_256, vector: 'SHA3-256-2.0', MC: MC.sha3 },
    // `stream`: a bit-length output is a prefix of the same XOF stream.
    'SHAKE-128': { lib: shake128, vector: 'SHAKE-128-1.0', MC: MC.shake, stream: true },
    'SHAKE-256': { lib: shake256, vector: 'SHAKE-256-1.0', MC: MC.shake, stream: true },
    'cSHAKE-128': { lib: cshake128, vector: 'cSHAKE-128-1.0', stream: true },
    'cSHAKE-256': { lib: cshake256, vector: 'cSHAKE-256-1.0', stream: true },

    'ParallelHash-128': {
      lib: parallelhash128,
      xof: parallelhash128xof,
      vector: 'ParallelHash-128-1.0',
    },
    'ParallelHash-256': {
      lib: parallelhash256,
      xof: parallelhash256xof,
      vector: 'ParallelHash-256-1.0',
    },
    'TupleHash-128': {
      lib: tuplehash128,
      xof: tuplehash128xof,
      vector: 'TupleHash-128-1.0',
    },
    'TupleHash-256': {
      lib: tuplehash256,
      xof: tuplehash256xof,
      vector: 'TupleHash-256-1.0',
    },
  };

  const MAC = {
    hmacSha1: { lib: hmac, hash: sha1, vector: 'HMAC-SHA-1-2.0' },
    hmacSha224: { lib: hmac, hash: sha224, vector: 'HMAC-SHA2-224-2.0' },
    hmacSha256: { lib: hmac, hash: sha256, vector: 'HMAC-SHA2-256-2.0' },
    hmacSha384: { lib: hmac, hash: sha384, vector: 'HMAC-SHA2-384-2.0' },
    hmacSha512: { lib: hmac, hash: sha512, vector: 'HMAC-SHA2-512-2.0' },
    hmacSha512_224: { lib: hmac, hash: sha512_224, vector: 'HMAC-SHA2-512-224-2.0' },
    hmacSha512_256: { lib: hmac, hash: sha512_256, vector: 'HMAC-SHA2-512-256-2.0' },
    hmacSha3_224: { lib: hmac, hash: sha3_224, vector: 'HMAC-SHA3-224-2.0' },
    hmacSha3_256: { lib: hmac, hash: sha3_256, vector: 'HMAC-SHA3-256-2.0' },
    hmacSha3_384: { lib: hmac, hash: sha3_384, vector: 'HMAC-SHA3-384-2.0' },
    hmacSha3_512: { lib: hmac, hash: sha3_512, vector: 'HMAC-SHA3-512-2.0' },
    kmac128: {
      lib: kmac128,
      xof: kmac128xof,
      vector: 'KMAC-128-1.0',
    },
    kmac256: {
      lib: kmac256,
      xof: kmac256xof,
      vector: 'KMAC-256-1.0',
    },
  };

  describe(`ACVP${isSlow ? ' slow' : ''} (${variant})`, () => {
    for (const name in HASHES) {
      const { lib, xof, vector, MC, stream } = HASHES[name];
      // Optional SHA3 addon entrypoints are not available on every platform.
      if (!lib) continue;
      it(name, () => {
        const groups = loadACVP(vector);
        // Count executed vectors: every skip below is silent, so an all-skipped loop must fail.
        let ran = 0;
        const check = (actual, expected) => {
          eql(actual, expected);
          ran++;
        };
        for (const { info, tests } of groups) {
          // Optional XOF entrypoints are not available on every platform.
          if (info.ip.xof && !xof) continue;
          // Normal CI covers ordinary vectors; the scheduled slow suite covers only LDT.
          if ((info.ip.testType === 'LDT') !== isSlow) continue;
          // Do not skip whole groups by `outLenIncrement`: groups with bit-granular increments
          // still hold byte-aligned vectors, and those are filtered per test below.
          const isStream = !!(stream || info.ip.xof);
          for (const t of tests) {
            if (t.ip.len % 8) continue; // we don't support less than bit input
            // Bit-length output: fixed-length modes encode L, so only an XOF prefix stream can be
            // checked by squeezing a whole number of bytes and taking the requested bits.
            const outBits = t.ip.outLen === undefined ? 0 : t.ip.outLen % 8;
            if (outBits && !(isStream && t.ip.md && !t.ip.tuple)) continue;
            const opts = {
              personalization: t.ip.customization ? utf8ToBytes(t.ip.customization) : undefined,
              NISTfn: t.ip.functionName,
              // Fixed-output hash vectors omit outLen, so avoid passing NaN through.
              dkLen: t.ip.outLen === undefined ? undefined : Math.ceil(t.ip.outLen / 8),
              blockLen: t.ip.blockSize,
            };
            const fn = info.ip.xof ? xof : lib;
            // MonteCarlo
            if (t.ip.resultsArray) {
              if (!MC) continue;
              const mt = MC[info.ip.mctVersion || 'standard'];
              const msg = t.ip.tuple ? t.ip.tuple.map(hexToBytes) : hexToBytes(t.ip.msg);
              const res = mt(info.ip, msg, fn, opts);
              const exp = t.ip.resultsArray.map((i) => hexToBytes(i.md));
              check(res, exp);
            } else if (t.ip.tuple) {
              const msg = t.ip.tuple.map(hexToBytes);
              check(fn(msg, opts), hexToBytes(t.ip.md));
            } else if (t.ip.largeMsg) {
              // expansionTechnique
              // This can be like 17gb, so we cannot do this in non-stream mode
              const { content, contentLength, fullLength } = t.ip.largeMsg;
              if (contentLength % 8 || fullLength % 8) continue;
              const c = hexToBytes(content);
              const h = fn.create(opts);
              for (let left = fullLength / 8; left; ) {
                const take = Math.min(c.length, left);
                h.update(c.subarray(0, take));
                left -= take;
              }
              check(h.digest(), hexToBytes(t.ip.md));
            } else if (t.ip.md) {
              const msg = hexToBytes(t.ip.msg);
              const got = fn(msg, opts);
              const expected = hexToBytes(t.ip.md);
              if (outBits) {
                const leftAligned = !name.startsWith('SHAKE-');
                check(prefix(got, t.ip.outLen), prefix(expected, t.ip.outLen, leftAligned));
              } else check(got, expected);
            } else {
              throw new Error('unexpected');
            }
          }
        }
        // The slow suite only runs LDT groups, which most algorithms do not have.
        if (!isSlow && ran === 0) throw new Error(`${name}: no ACVP vectors were executed`);
      });
    }
    // MAC and PBKDF vectors have no LDT groups and are already run by normal CI.
    if (isSlow) return;
    for (const name in MAC) {
      const { lib, xof, hash, vector } = MAC[name];
      if (!lib) continue;
      it(name, () => {
        const groups = loadACVP(vector);
        // Count executed vectors: every skip below is silent, so an all-skipped loop must fail.
        let ran = 0;
        for (const { info, tests } of groups) {
          // Optional XOF entrypoints are not available on every platform.
          if (info.ip.xof && !xof) continue;
          for (const t of tests) {
            // skip bit level input
            if (t.ip.msgLen && t.ip.msgLen % 8) continue;
            if (t.ip.keyLen && t.ip.keyLen % 8) continue;
            // Bit-length MAC: fixed-length KMAC encodes L, so only KMACXOF (a prefix stream) can be
            // checked by truncating the byte output.
            const macBits = t.ip.macLen % 8;
            if (macBits && !info.ip.xof) continue;
            const msg = hexToBytes(t.ip.msg);
            const key = hexToBytes(t.ip.key);
            const fn = info.ip.xof ? xof : lib;
            const opts = {
              personalization: t.ip.customizationHex
                ? hexToBytes(t.ip.customizationHex)
                : t.ip.customization
                  ? utf8ToBytes(t.ip.customization)
                  : undefined,
              NISTfn: t.ip.functionName,
              dkLen: Math.ceil(t.ip.macLen / 8),
            };
            const res = hash ? fn(hash, key, msg, opts) : fn(key, msg, opts);
            const got = prefix(res, t.ip.macLen);
            const exp = prefix(hexToBytes(t.ip.mac), t.ip.macLen, true);
            // This library exposes MAC generation, not verification: a negative vector passes
            // when the generated MAC differs from the vector's wrong one.
            if (t.ip.testPassed === false) eql(bytesToHex(got) === bytesToHex(exp), false);
            else eql(got, exp);
            ran++;
          }
        }
        if (ran === 0) throw new Error(`${name}: no ACVP vectors were executed`);
      });
    }
    it('pbkdf2', () => {
      const groups = loadACVP('PBKDF-1.0');
      for (const { info, tests } of groups) {
        const { lib: hash } = HASHES[info.ip.hmacAlg];
        for (const t of tests) {
          const res = pbkdf2(hash, t.ip.password, hexToBytes(t.ip.salt), {
            c: t.ip.iterationCount,
            dkLen: t.ip.keyLen / 8,
          });
          eql(res, hexToBytes(t.ip.derivedKey));
        }
      }
    });
  });
}

export function acvpTests(isSlow = false, variant = 'noble', platform = DEFAULT_PLATFORM, bt = BT) {
  run(variant, platform, isSlow, bt);
}
// Compatibility for external test hosts that imported the old misspelled helper.
export const avcpTests = acvpTests;

if (import.meta.url === pathToFileURL(process.argv[1]).href) acvpTests();

it.runWhen(import.meta.url);
