import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  generateKeypair,
  generateSymmetricKey,
  deriveSharedSecret,
  encrypt,
  decrypt,
  packEncrypted,
  unpackEncrypted,
  computeBobId,
} from '../src/crypto.js';

describe('crypto — symmetric (BROADCAST mode)', () => {
  it('generates a random 256-bit symmetric key', () => {
    const key = generateSymmetricKey();
    assert.equal(key.length, 64); // 32 bytes hex
    const key2 = generateSymmetricKey();
    assert.notEqual(key, key2); // random
  });

  it('encrypts/decrypts with symmetric key', () => {
    const key = generateSymmetricKey();
    const plaintext = Buffer.from('ShadowWeave BROADCAST test');
    const { iv, ciphertext, authTag } = encrypt(plaintext, key);
    const decrypted = decrypt(iv, ciphertext, authTag, key);
    assert.deepEqual(decrypted, plaintext);
  });

  it('fails to decrypt with wrong symmetric key', () => {
    const key1 = generateSymmetricKey();
    const key2 = generateSymmetricKey();
    const plaintext = Buffer.from('secret');
    const { iv, ciphertext, authTag } = encrypt(plaintext, key1);
    assert.throws(() => decrypt(iv, ciphertext, authTag, key2));
  });

  it('pack/unpack roundtrip with symmetric key', () => {
    const key = generateSymmetricKey();
    const plaintext = Buffer.from('pack test broadcast');
    const encrypted = encrypt(plaintext, key);
    const packed = packEncrypted(encrypted);
    const unpacked = unpackEncrypted(packed);
    const decrypted = decrypt(unpacked.iv, unpacked.ciphertext, unpacked.authTag, key);
    assert.deepEqual(decrypted, plaintext);
  });
});

describe('crypto — ECDH (DIRECT mode)', () => {
  it('generates a valid keypair', () => {
    const kp = generateKeypair();
    assert.equal(kp.publicKey.length, 64);
    assert.equal(kp.secretKey.length, 64);
  });

  it('derives same shared secret from both sides', () => {
    const alice = generateKeypair();
    const bob = generateKeypair();
    const secretAlice = deriveSharedSecret(alice.secretKey, bob.publicKey);
    const secretBob = deriveSharedSecret(bob.secretKey, alice.publicKey);
    assert.deepEqual(secretAlice, secretBob);
    assert.equal(secretAlice.length, 32);
  });

  it('encrypts/decrypts with ECDH shared secret', () => {
    const alice = generateKeypair();
    const bob = generateKeypair();
    const key = deriveSharedSecret(alice.secretKey, bob.publicKey);
    const plaintext = Buffer.from('DIRECT mode test');
    const { iv, ciphertext, authTag } = encrypt(plaintext, key);
    const decrypted = decrypt(iv, ciphertext, authTag, key);
    assert.deepEqual(decrypted, plaintext);
  });

  it('Eve cannot decrypt (wrong key)', () => {
    const alice = generateKeypair();
    const bob = generateKeypair();
    const eve = generateKeypair();
    const key = deriveSharedSecret(alice.secretKey, bob.publicKey);
    const wrongKey = deriveSharedSecret(eve.secretKey, bob.publicKey);
    const plaintext = Buffer.from('for bob only');
    const { iv, ciphertext, authTag } = encrypt(plaintext, key);
    assert.throws(() => decrypt(iv, ciphertext, authTag, wrongKey));
  });
});

describe('crypto — HMAC BOB-ID', () => {
  it('computes deterministic BOB-ID for same day', () => {
    const bob = generateKeypair();
    const day = 20000;
    const id1 = computeBobId(bob.publicKey, day);
    const id2 = computeBobId(bob.publicKey, day);
    assert.equal(id1, id2);
    assert.equal(id1.length, 32); // 16 bytes hex
  });

  it('different day produces different BOB-ID', () => {
    const bob = generateKeypair();
    const id1 = computeBobId(bob.publicKey, 20000);
    const id2 = computeBobId(bob.publicKey, 20001);
    assert.notEqual(id1, id2);
  });

  it('different keys produce different BOB-IDs', () => {
    const bob1 = generateKeypair();
    const bob2 = generateKeypair();
    const day = 20000;
    assert.notEqual(
      computeBobId(bob1.publicKey, day),
      computeBobId(bob2.publicKey, day),
    );
  });
});
