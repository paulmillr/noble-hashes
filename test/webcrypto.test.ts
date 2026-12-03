import { describe, it } from '@paulmillr/jsbt/test.js';
import { deepStrictEqual as eql, rejects, throws } from 'node:assert';
import { pathToFileURL } from 'node:url';
import { PLATFORMS } from './platform.ts';

const BT = { describe, it };
export function test(variant: string, platform: any, { describe, it } = BT) {
  const { hkdf, hmac, pbkdf2, sha256, sha384, sha512, web: webcrypto } = platform;
  const HASHES = {
    // sha1: { noble: sha1, web: webcrypto.sha1 },
    sha256: { noble: sha256, web: webcrypto.sha256 },
    sha384: { noble: sha384, web: webcrypto.sha384 },
    sha512: { noble: sha512, web: webcrypto.sha512 },
  };

  const BUF1 = new Uint8Array([1, 2, 3]);
  const BUF2 = new Uint8Array([4, 5, 6, 7]);
  const BUF3 = new Uint8Array([8, 9, 10]);
  describe(`webcrypto (${variant})`, () => {
    it('uses own hash names and ignores inherited HMAC key lengths', async () => {
      const inherited = Object.setPrototypeOf((msg: Uint8Array) => sha256(msg), webcrypto.sha256);
      await rejects(() => webcrypto.hmac(inherited, BUF1, BUF2), /non-web hash/);
      await rejects(() => webcrypto.hkdf(inherited, BUF1, BUF2, BUF3, 10), /non-web hash/);
      await rejects(() => webcrypto.pbkdf2(inherited, BUF1, BUF2, { c: 1 }), /non-web hash/);
      const expected = hmac(sha256, BUF1, BUF2);
      const previous = Object.getOwnPropertyDescriptor(Object.prototype, 'length');
      Object.defineProperty(Object.prototype, 'length', {
        configurable: true,
        writable: true,
        value: 8,
      });
      let tag;
      try {
        tag = webcrypto.hmac(webcrypto.sha256, BUF1, BUF2);
      } finally {
        if (previous) Object.defineProperty(Object.prototype, 'length', previous);
        else delete (Object.prototype as any).length;
      }
      eql(await tag, expected);
    });
    for (const [name, { noble, web }] of Object.entries(HASHES)) {
      describe(name, () => {
        it('Basic', async () => {
          eql(await web(BUF1), noble(BUF1));
          eql(web.blockLen, noble.blockLen);
          eql(web.outputLen, noble.outputLen);
        });
        it('descriptor is immutable', async () => {
          const desc = Object.getOwnPropertyDescriptor(web, 'webCryptoName');
          throws(() => {
            web.webCryptoName = 'SHA-512';
          });
          eql(Object.getOwnPropertyDescriptor(web, 'webCryptoName'), desc);
          eql(await webcrypto.hmac(web, BUF1, BUF2), hmac(noble, BUF1, BUF2));
        });
        it('Stream', async () => {
          throws(() => web.create());
          throws(() => hmac.create(web, BUF1));
        });
        it('HMAC', async () => {
          eql(await webcrypto.hmac(web, BUF1, BUF2), hmac(noble, BUF1, BUF2));
        });
        it('hkdf', async () => {
          eql(await webcrypto.hkdf(web, BUF1, BUF2, BUF3, 10), hkdf(noble, BUF1, BUF2, BUF3, 10));
          // No info
          eql(
            await webcrypto.hkdf(web, BUF1, BUF2, undefined, 10),
            hkdf(noble, BUF1, BUF2, undefined, 10)
          );
          // No salt
          eql(
            await webcrypto.hkdf(web, BUF1, undefined, undefined, 10),
            hkdf(noble, BUF1, undefined, undefined, 10)
          );
          // 1k bytes
          eql(
            await webcrypto.hkdf(web, BUF1, undefined, undefined, 1000),
            hkdf(noble, BUF1, undefined, undefined, 1000)
          );
          await rejects(
            () => webcrypto.hkdf(web, BUF1, BUF2, BUF3, 255 * web.outputLen + 1),
            /Length must be <= 255\*HashLen/
          );
          // 8 * 2^29 wraps to zero in WebCrypto's unsigned-long bit-length argument.
          await rejects(
            () => webcrypto.hkdf(web, BUF1, BUF2, BUF3, 2 ** 29),
            /Length must be <= 255\*HashLen/
          );
        });
        it('pbkdf2', async () => {
          eql(
            await webcrypto.pbkdf2(web, BUF1, BUF2, { c: 1 }),
            pbkdf2(noble, BUF1, BUF2, { c: 1 })
          );
          eql(
            await webcrypto.pbkdf2(web, 'pwd', 'salt', { c: 11 }),
            pbkdf2(noble, 'pwd', 'salt', { c: 11 })
          );
          eql(
            await webcrypto.pbkdf2(web, 'pwd', 'salt', { c: 11, dkLen: 1000 }),
            pbkdf2(noble, 'pwd', 'salt', { c: 11, dkLen: 1000 })
          );
          await rejects(() => webcrypto.pbkdf2(web, 'pwd', 'salt', { c: 1, dkLen: 0 }));
          // 8 * 2^29 wraps to zero in WebCrypto's unsigned-long bit-length argument.
          await rejects(
            () => webcrypto.pbkdf2(web, 'pwd', 'salt', { c: 1, dkLen: 2 ** 29 }),
            /derived key too long/
          );
        });
        if (name === 'sha256')
          it('snapshots inputs before asynchronous WebCrypto steps', async () => {
            const key = new Uint8Array([1, 2, 3]);
            const message = new Uint8Array([4, 5, 6]);
            const keyCopy = key.slice();
            const messageCopy = message.slice();
            const mac = webcrypto.hmac(web, key, message);
            key.fill(7);
            message.fill(8);
            eql(await mac, hmac(noble, keyCopy, messageCopy));

            const ikm = new Uint8Array([9, 10, 11]);
            const salt = new Uint8Array([12, 13, 14]);
            const info = new Uint8Array([15, 16, 17]);
            const ikmCopy = ikm.slice();
            const saltCopy = salt.slice();
            const infoCopy = info.slice();
            const mutableHash = Object.assign((msg: Uint8Array) => web(msg), {
              create: web.create,
              webCryptoName: web.webCryptoName,
              outputLen: web.outputLen,
              blockLen: web.blockLen,
            });
            const okm = webcrypto.hkdf(mutableHash, ikm, salt, info, 16);
            ikm.fill(18);
            salt.fill(19);
            info.fill(20);
            mutableHash.webCryptoName = 'SHA-512';
            mutableHash.outputLen = 64;
            eql(await okm, hkdf(noble, ikmCopy, saltCopy, infoCopy, 16));

            const password = new Uint8Array([21, 22, 23]);
            const pbSalt = new Uint8Array([24, 25, 26]);
            const passwordCopy = password.slice();
            const pbSaltCopy = pbSalt.slice();
            const opts = { c: 1, dkLen: 16 };
            const derived = webcrypto.pbkdf2(web, password, pbSalt, opts);
            password.fill(27);
            pbSalt.fill(28);
            opts.c = 2;
            opts.dkLen = 32;
            eql(await derived, pbkdf2(noble, passwordCopy, pbSaltCopy, { c: 1, dkLen: 16 }));
          });
        if (name === 'sha256')
          it('pbkdf2 wipes library-owned UTF-8 input copies', async () => {
            const markers = new Set(['web-password-owned-marker', 'web-salt-owned-marker']);
            const wiped = Object.fromEntries([...markers].map((marker) => [marker, 0]));
            const fill = Uint8Array.prototype.fill;
            Uint8Array.prototype.fill = function (value, start, end) {
              if (value === 0 && this.length < 128) {
                let text = '';
                for (const byte of this) text += String.fromCharCode(byte);
                if (markers.has(text)) wiped[text]++;
              }
              return fill.call(this, value, start, end);
            };
            try {
              await webcrypto.pbkdf2(web, 'web-password-owned-marker', 'web-salt-owned-marker', {
                c: 1,
              });
            } finally {
              Uint8Array.prototype.fill = fill;
            }
            eql(wiped, { 'web-password-owned-marker': 2, 'web-salt-owned-marker': 2 });
          });
      });
    }
  });
}

if (import.meta.url === pathToFileURL(process.argv[1]).href)
  for (const k in PLATFORMS) test(k, PLATFORMS[k]);

it.runWhen(import.meta.url);
