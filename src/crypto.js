import nacl from 'tweetnacl';
import { randomBytes, createCipheriv, createDecipheriv, createHash, createHmac } from 'node:crypto';

// ─── Key generation ───

export function generateKeypair() {
  const kp = nacl.box.keyPair();
  return {
    publicKey: Buffer.from(kp.publicKey).toString('hex'),
    secretKey: Buffer.from(kp.secretKey).toString('hex'),
  };
}

export function generateSymmetricKey() {
  return randomBytes(32).toString('hex');
}

// ─── ECDH (DIRECT mode) ───

export function deriveSharedSecret(mySecretHex, theirPublicHex) {
  const mySecret = Uint8Array.from(Buffer.from(mySecretHex, 'hex'));
  const theirPublic = Uint8Array.from(Buffer.from(theirPublicHex, 'hex'));
  const raw = nacl.box.before(theirPublic, mySecret);
  return createHash('sha256').update(raw).digest();
}

// ─── AES-256-GCM ───

export function encrypt(plaintext, key) {
  const keyBuf = Buffer.isBuffer(key) ? key : Buffer.from(key, 'hex');
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', keyBuf, iv);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return { iv, ciphertext, authTag };
}

export function decrypt(iv, ciphertext, authTag, key) {
  const keyBuf = Buffer.isBuffer(key) ? key : Buffer.from(key, 'hex');
  const decipher = createDecipheriv('aes-256-gcm', keyBuf, iv);
  decipher.setAuthTag(authTag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

export function packEncrypted({ iv, ciphertext, authTag }) {
  return Buffer.concat([iv, authTag, ciphertext]);
}

export function unpackEncrypted(packed) {
  const iv = packed.subarray(0, 12);
  const authTag = packed.subarray(12, 28);
  const ciphertext = packed.subarray(28);
  return { iv, ciphertext, authTag };
}

// ─── HMAC BOB-ID (DIRECT mode) ───

export function computeBobId(bobPublicKeyHex, dayTimestamp) {
  const day = dayTimestamp || Math.floor(Date.now() / 86400000);
  const dayBuf = Buffer.alloc(8);
  dayBuf.writeBigUInt64BE(BigInt(day));
  const hmac = createHmac('sha256', Buffer.from(bobPublicKeyHex, 'hex'))
    .update(dayBuf)
    .digest();
  return hmac.subarray(0, 16).toString('hex');
}
