import { execFileSync } from 'node:child_process';
import { writeFileSync, unlinkSync, mkdtempSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';

/**
 * RFC 4648 base32 alphabet (lowercase, DNS-safe: only a-z and 2-7).
 */
const B32 = 'abcdefghijklmnopqrstuvwxyz234567';

/**
 * Encode bytes to base32 (no padding). DNS-safe: a-z, 2-7 only.
 * 32 bytes → 52 chars → "pk-" + 52 = 55 chars (under 63 DNS label limit)
 */
export function hexToBase32(hex) {
  const bytes = Buffer.from(hex, 'hex');
  let bits = 0, value = 0, out = '';
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += B32[(value >>> bits) & 0x1f];
    }
  }
  if (bits > 0) {
    out += B32[(value << (5 - bits)) & 0x1f];
  }
  return out;
}

/**
 * Decode base32 (no padding) back to hex.
 */
export function base32ToHex(b32) {
  let bits = 0, value = 0;
  const out = [];
  for (const ch of b32.toLowerCase()) {
    const idx = B32.indexOf(ch);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((value >>> bits) & 0xff);
    }
  }
  return Buffer.from(out).toString('hex');
}

/**
 * Generate an OpenSSL CSR with the X25519 public key encoded
 * in a Subject Alternative Name (SAN) subdomain.
 *
 * The SAN entry looks like: pk-<base32_public_key>.domain.cz
 * base32 encoding: 32 bytes → 52 chars, DNS-safe (a-z, 2-7 only)
 * This gets recorded in Certificate Transparency logs permanently.
 *
 * Returns: { csr: string, keyFile: string, csrFile: string, san: string }
 */
export function generateCSR(domain, publicKeyHex) {
  const pubkeyB32 = hexToBase32(publicKeyHex);
  const san = `pk-${pubkeyB32}.${domain}`;
  const tmp = mkdtempSync(join(tmpdir(), 'shadowweave-'));
  const keyPath = join(tmp, 'server.key');
  const csrPath = join(tmp, 'server.csr');
  const confPath = join(tmp, 'openssl.cnf');

  // OpenSSL config with SAN
  const conf = `
[req]
default_bits = 2048
prompt = no
default_md = sha256
distinguished_name = dn
req_extensions = v3_req

[dn]
CN = ${domain}

[v3_req]
subjectAltName = @alt_names

[alt_names]
DNS.1 = ${domain}
DNS.2 = ${san}
`;

  writeFileSync(confPath, conf);

  // Generate RSA key
  execFileSync('openssl', ['genrsa', '-out', keyPath, '2048'], { stdio: 'pipe' });

  // Generate CSR
  execFileSync('openssl', [
    'req', '-new',
    '-key', keyPath,
    '-out', csrPath,
    '-config', confPath,
  ], { stdio: 'pipe' });

  // Read CSR content
  const csr = execFileSync('cat', [csrPath], { encoding: 'utf-8' });

  // Clean up config (keep key and CSR for user)
  unlinkSync(confPath);

  return { csr, keyFile: keyPath, csrFile: csrPath, san };
}

/**
 * Verify a CSR contains the expected SAN with the public key.
 */
export function verifyCSR(csrPath) {
  const output = execFileSync('openssl', [
    'req', '-in', csrPath, '-noout', '-text',
  ], { encoding: 'utf-8' });

  const sanMatch = output.match(/DNS:pk-([a-z2-7]+)\./i);
  return sanMatch ? base32ToHex(sanMatch[1]) : null;
}
