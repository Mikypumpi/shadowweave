import { base32ToHex } from './cert.js';

/**
 * Lookup a ShadowWeave public key from Certificate Transparency logs.
 * Searches crt.sh for certificates with pk-<base32> SAN entries.
 */
export async function lookupPublicKey(domain) {
  const url = `https://crt.sh/?q=${encodeURIComponent(domain)}&output=json`;
  const res = await fetch(url);
  if (!res.ok) throw new Error(`crt.sh returned ${res.status}`);

  const certs = await res.json();

  for (const cert of certs) {
    const names = cert.name_value || '';
    const lines = names.split('\n');
    for (const name of lines) {
      // base32 format: pk-<52 chars>.domain
      const b32match = name.match(/^pk-([a-z2-7]{52})\./i);
      if (b32match) {
        return base32ToHex(b32match[1]);
      }
      // hex format (legacy): pk-<64 chars>.domain
      const hexmatch = name.match(/^pk-([a-f0-9]{64})\./i);
      if (hexmatch) {
        return hexmatch[1];
      }
    }
  }

  throw new Error(`No ShadowWeave public key found in CT logs for ${domain}`);
}
