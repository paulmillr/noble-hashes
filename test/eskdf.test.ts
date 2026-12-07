import { describe, it } from '@paulmillr/jsbt/test.js';
import { deepStrictEqual as eql, equal, rejects, throws } from 'node:assert';
import { runInNewContext } from 'node:vm';
import { eskdf } from '../src/eskdf.ts';
import { bytesToHex as toHex } from '../src/utils.ts';
import { json } from './utils.ts';
const vectors = json('./vectors/eskdf.json');

describe('eskdf', () => {
  it.serial('main seed vectors', async () => {
    for (const v of vectors.derive_main_seed.valid) {
      const { fingerprint, username, password } = v;
      const keyc = await eskdf(username, password);
      try {
        // Main seed bytes are intentionally not exposed by eskdf().
        equal(keyc.fingerprint, fingerprint);
      } finally {
        keyc.expire();
      }
    }

    // The username is validated first, so a vector with both fields invalid never reaches the
    // password checks: also pair each invalid field with a valid counterpart.
    const validLen = (s: string) => s.length >= 8 && s.length <= 255;
    for (const v of vectors.derive_main_seed.invalid) {
      const { username, password } = v;
      await rejects(() => eskdf(username, password), /^Error: invalid (username|password)$/);
      if (!validLen(username))
        await rejects(() => eskdf(username, 'test2test'), /^Error: invalid username$/);
      if (!validLen(password))
        await rejects(() => eskdf('test@test.com', password), /^Error: invalid password$/);
    }
  });

  it.serial('child key vectors', async () => {
    const { username, password } = vectors.derive_child_key.seed;
    let e = await eskdf(username, password);
    try {
      for (const v of vectors.derive_child_key.valid) {
        const { output, protocol, account_id, key_length, modulus } = v;
        const opt =
          key_length != null
            ? { keyLength: key_length }
            : modulus != null
              ? { modulus: BigInt('0x' + modulus) }
              : undefined;
        const key = e.deriveChildKey(protocol, account_id, opt);
        equal(toHex(key), output);
      }
    } finally {
      e.expire();
    }
    e = await eskdf(username, password);
    try {
      for (const v of vectors.derive_child_key.invalid) {
        const { protocol, account_id } = v;
        throws(() => e.deriveChildKey(protocol, account_id));
      }
      throws(() => e.deriveChildKey('aes', 0, { keyLength: 64, modulus: BigInt(65537) }));
    } finally {
      e.expire();
    }
  });

  it.serial('child key types and expiry', async () => {
    const keyc = await eskdf('test@test.com', 'test2test');
    try {
      eql(
        toHex(keyc.deriveChildKey('ssh', 'test')),
        '3bc39ad06a15d4867aaa53f4025077ecca7cd33b3f5b9da131b50586601726fa'
      );
      eql(
        toHex(keyc.deriveChildKey('ssh', 0)),
        'd7b14774e815d429e75b5f366b0df4eff32343e94f1b30a5e12eaab682974667'
      );

      throws(() => keyc.deriveChildKey('ssh', 'test', { keyLength: 1, modulus: 1 }));
      throws(() => keyc.deriveChildKey('ssh', 'test', {}));
      eql(
        toHex(keyc.deriveChildKey('ssh', 0, { keyLength: 16 })),
        'd7b14774e815d429e75b5f366b0df4ef'
      );
      throws(() => keyc.deriveChildKey('ssh', 'test', { modulus: -1n }));
      throws(() => keyc.deriveChildKey('ssh', 'test', { modulus: 1n }));
      eql(
        toHex(keyc.deriveChildKey('ssh', 0, { modulus: 2n ** 128n - 1n })),
        'e75b5f366b0df4f1a285d2d31f46d8f8'
      );
      throws(() => keyc.deriveChildKey('ssh', ''));
      throws(() => keyc.deriveChildKey('ssh', '1'.repeat(256)));
      throws(() => keyc.deriveChildKey('tmp', 'test'));
      throws(() => keyc.deriveChildKey('ssh', true));
      throws(() => keyc.deriveChildKey('ssh', 100n));
      throws(() => keyc.deriveChildKey('ssh', new Uint8Array(10)));
      // Would share HKDF salt (HMAC key) with another id
      throws(() => keyc.deriveChildKey('ssh', 'test\0'));
      throws(() => keyc.deriveChildKey('ssh', '\0'));
      // This long id has a digest that is itself a valid short UTF-8 id.
      throws(
        () => keyc.deriveChildKey('ssh', 'backup/2026/' + 'a'.repeat(53) + '27034004'),
        /digest/
      );
      throws(() => keyc.deriveChildKey('ssh', 'test\ud800'));
      throws(() => keyc.deriveChildKey('ssh', '\udffftest'));
      eql(keyc.deriveChildKey('ssh', '1'.repeat(64)).length, 32);
      eql(keyc.deriveChildKey('ssh', '\u00e9'.repeat(32)).length, 32);
      eql(keyc.deriveChildKey('ssh', '\0test').length, 32);
      eql(keyc.deriveChildKey('ssh', 'test\u{1f600}').length, 32);
      // Independent HKDF-SHA256 vectors for previously supported long names.
      for (const [id, hex] of [
        ['1'.repeat(65), '005124d2c26bc243aa47d3b7dac703f9715bbcd53992564180cda4171df1c33d'],
        ['é'.repeat(33), 'b0519ed1a001877a92e475b32d7007db457dbab60faa41e19e3a5540db8f861b'],
        ['x'.repeat(255), '872aa925e6664dbde01829fc16ba209c1de92e7565d2443dc555a58783355853'],
      ])
        eql(toHex(keyc.deriveChildKey('ssh', id)), hex);
      // Options: `undefined` means defaults; `null` and non-object options are wrong types.
      throws(() => keyc.deriveChildKey('ssh', 'test', null as any), TypeError);
      throws(() => keyc.deriveChildKey('ssh', 'test', 32 as any), TypeError);
      for (const keyLength of [null, '16', undefined, true])
        throws(() => keyc.deriveChildKey('ssh', 0, { keyLength } as any), TypeError);
      for (const keyLength of [NaN, 16.5, -1, 15, 8193])
        throws(() => keyc.deriveChildKey('ssh', 0, { keyLength }), RangeError);
      throws(() => keyc.deriveChildKey('ssh', 0, { modulus: null } as any), TypeError);
      throws(() => keyc.deriveChildKey('ssh', 0, { modulus: 2 ** 128 } as any), TypeError);
      throws(() => keyc.deriveChildKey('ssh', 0, { modulus: 128n }), RangeError);
      // Account ids: wrong kind -> TypeError; right kind, bad value -> RangeError.
      for (const id of [null, true, 1n, new Uint8Array(1)])
        throws(() => keyc.deriveChildKey('ssh', id as any), TypeError);
      throws(() => keyc.deriveChildKey('aes', 'test'), TypeError);
      for (const id of [-1, 1.5, NaN, 2 ** 32, '', 'x'.repeat(256), 'test\0', 'test\ud800'])
        throws(() => keyc.deriveChildKey('ssh', id), RangeError, JSON.stringify(id));
      const shortKey = keyc.deriveChildKey('ssh', 'test', { keyLength: 16 });
      throws(
        () => keyc.deriveChildKey('ssh', 'test', Object.create({ keyLength: 16 })),
        /must be an own property/
      );
      // Prototype does not matter: class instances, other-realm and null-prototype objects work.
      class KeyOpts {
        keyLength = 16;
      }
      eql(keyc.deriveChildKey('ssh', 'test', new KeyOpts()), shortKey);
      eql(keyc.deriveChildKey('ssh', 'test', runInNewContext('({ keyLength: 16 })')), shortKey);
      const nullProto = Object.assign(Object.create(null), { keyLength: 16 });
      eql(keyc.deriveChildKey('ssh', 'test', nullProto), shortKey);
      (Object.prototype as any).keyLength = 16;
      try {
        eql(keyc.deriveChildKey('ssh', 'test', { modulus: 2n ** 128n - 1n }).length, 16);
        eql(keyc.deriveChildKey('ssh', 'test', undefined).length, 32);
      } finally {
        delete (Object.prototype as any).keyLength;
      }
      // Expire
      keyc.expire();
      throws(() => keyc.deriveChildKey('ssh', 'test'));
      throws(() => keyc.deriveChildKey('ssh', 0));
    } finally {
      keyc.expire();
    }
  });

  it.serial('protocol names', async () => {
    const keyc = await eskdf('test@test.com', 'test2test');
    try {
      eql(keyc.deriveChildKey('ssh', 'acct').length, 32);
      eql(keyc.deriveChildKey('tor', 'acct').length, 32);
      eql(keyc.deriveChildKey('file', 'acct').length, 32);
      eql(keyc.deriveChildKey('password123', 'acct').length, 32);
      throws(() => keyc.deriveChildKey('assh', 'acct'));
      throws(() => keyc.deriveChildKey('mentor', 'acct'));
      throws(() => keyc.deriveChildKey('profile', 'acct'));
      throws(() => keyc.deriveChildKey('xsshx', 'acct'));
    } finally {
      keyc.expire();
    }
  });
});

it.runWhen(import.meta.url);
