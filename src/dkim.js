/**
 * DKIM-camouflaged DNS TXT encoding for BROADCAST mode.
 *
 * Encrypted CID is embedded in a fake DKIM TXT record:
 *   v=DKIM1; k=rsa; p=<base64(AES-GCM(CID, key))>
 *
 * This looks identical to a legitimate DKIM signing key.
 * Every domain has these — high entropy is expected.
 */

import { encrypt, packEncrypted, decrypt, unpackEncrypted } from './crypto.js';

const DKIM_SELECTOR = 'sw._domainkey';

/**
 * Encode an IPFS CID into a DKIM TXT record value.
 * The CID is encrypted with the symmetric key before embedding.
 */
export function cidToDKIM(cidString, keyHex) {
  const cidBuf = Buffer.from(cidString, 'utf-8');
  const encrypted = encrypt(cidBuf, keyHex);
  const packed = packEncrypted(encrypted);
  const b64 = packed.toString('base64');
  return `v=DKIM1; k=rsa; p=${b64}`;
}

/**
 * Extract and decrypt IPFS CID from a DKIM TXT record value.
 */
export function dkimToCID(dkimValue, keyHex) {
  const match = dkimValue.match(/p=([A-Za-z0-9+/=]+)/);
  if (!match) throw new Error('No p= field found in DKIM record');
  const packed = Buffer.from(match[1], 'base64');
  const { iv, ciphertext, authTag } = unpackEncrypted(packed);
  const cidBuf = decrypt(iv, ciphertext, authTag, keyHex);
  return cidBuf.toString('utf-8');
}

/**
 * Generate DNS TXT record for a domain.
 */
export function generateDKIMRecord(domain, cidString, keyHex) {
  const value = cidToDKIM(cidString, keyHex);
  return {
    subdomain: DKIM_SELECTOR,
    fullName: `${DKIM_SELECTOR}.${domain}`,
    type: 'TXT',
    value,
    ttl: 3600,
  };
}

/**
 * Generate zonefile entry.
 */
export function generateDKIMZonefile(domain, cidString, keyHex) {
  const record = generateDKIMRecord(domain, cidString, keyHex);
  return [
    `; ShadowWeave DKIM record for ${domain}`,
    `; Encrypted IPFS CID — looks like a standard DKIM key`,
    '',
    `${record.fullName}.\t${record.ttl}\tIN\tTXT\t"${record.value}"`,
  ].join('\n');
}

export { DKIM_SELECTOR };
