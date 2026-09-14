import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { generateZonefile, generateCloudflareRecords } from '../src/dns.js';

describe('dns', () => {
  const testCID = 'bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi';
  const domain = 'example.cz';

  it('generates valid zonefile', () => {
    const zonefile = generateZonefile(domain, testCID);

    // Should contain AAAA records
    assert.ok(zonefile.includes('IN\tAAAA'));

    // Should have 5 records (59 byte CID / 12 bytes per fragment)
    const records = zonefile.split('\n').filter((l) => l.includes('IN\tAAAA'));
    assert.equal(records.length, 5);

    // Records should use sw0, sw1, ... subdomains
    assert.ok(records[0].startsWith(`sw0.${domain}`));
    assert.ok(records[4].startsWith(`sw4.${domain}`));
  });

  it('generates Cloudflare-compatible records', () => {
    const records = generateCloudflareRecords(domain, testCID);

    assert.equal(records.length, 5);
    for (const r of records) {
      assert.equal(r.type, 'AAAA');
      assert.ok(r.name.startsWith('sw'));
      assert.ok(r.name.endsWith(domain));
      assert.equal(r.proxied, false);
      assert.equal(typeof r.content, 'string');
    }
  });
});
