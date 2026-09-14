import { readFileSync } from 'node:fs';

/**
 * IPFS provider interface:
 *   upload(buffer: Buffer) → Promise<string>  (returns CID)
 */

/**
 * Pinata IPFS provider.
 * Uses Pinata's pinFileToIPFS REST API.
 */
export class PinataProvider {
  constructor({ apiKey, secret } = {}) {
    this.apiKey = apiKey || process.env.PINATA_API_KEY;
    this.secret = secret || process.env.PINATA_SECRET;
    if (!this.apiKey || !this.secret) {
      throw new Error('PINATA_API_KEY and PINATA_SECRET must be set');
    }
  }

  async upload(buffer, filename = 'shadowweave-payload') {
    // Build multipart form data manually to avoid extra dependencies
    const boundary = `----ShadowWeave${Date.now()}`;
    const header = [
      `--${boundary}`,
      `Content-Disposition: form-data; name="file"; filename="${filename}"`,
      'Content-Type: application/octet-stream',
      '',
    ].join('\r\n');
    const footer = `\r\n--${boundary}--\r\n`;

    const body = Buffer.concat([
      Buffer.from(header + '\r\n'),
      buffer,
      Buffer.from(footer),
    ]);

    const res = await fetch('https://api.pinata.cloud/pinning/pinFileToIPFS', {
      method: 'POST',
      headers: {
        'Content-Type': `multipart/form-data; boundary=${boundary}`,
        pinata_api_key: this.apiKey,
        pinata_secret_api_key: this.secret,
      },
      body,
    });

    if (!res.ok) {
      const text = await res.text();
      throw new Error(`Pinata upload failed (${res.status}): ${text}`);
    }

    const data = await res.json();
    return data.IpfsHash;
  }
}

/**
 * Mock provider for testing — returns a deterministic CID.
 */
export class MockProvider {
  constructor(fixedCid = 'bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi') {
    this.fixedCid = fixedCid;
    this.lastUpload = null;
  }

  async upload(buffer) {
    this.lastUpload = buffer;
    return this.fixedCid;
  }
}

/**
 * Create an IPFS provider by name.
 */
export function createProvider(name = 'pinata', opts = {}) {
  switch (name) {
    case 'pinata':
      return new PinataProvider(opts);
    case 'mock':
      return new MockProvider(opts.cid);
    default:
      throw new Error(`Unknown IPFS provider: ${name}`);
  }
}
