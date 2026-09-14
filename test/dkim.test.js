import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { generateSymmetricKey } from '../src/crypto.js';
import { cidToDKIM, dkimToCID, generateDKIMRecord, generateDKIMZonefile, DKIM_SELECTOR } from '../src/dkim.js';

describe('dkim', () => {
  const testCID = 'bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi';
  const domain = 'example.cz';

  it('roundtrips CID through DKIM encoding', () => {
    const key = generateSymmetricKey();
    const dkim = cidToDKIM(testCID, key);
    const decoded = dkimToCID(dkim, key);
    assert.equal(decoded, testCID);
  });

  it('DKIM value looks like a real DKIM record', () => {
    const key = generateSymmetricKey();
    const dkim = cidToDKIM(testCID, key);
    assert.ok(dkim.startsWith('v=DKIM1; k=rsa; p='));
    assert.ok(dkim.length > 50);
  });

  it('fails to decrypt with wrong key', () => {
    const key1 = generateSymmetricKey();
    const key2 = generateSymmetricKey();
    const dkim = cidToDKIM(testCID, key1);
    assert.throws(() => dkimToCID(dkim, key2));
  });

  it('generates valid DNS record', () => {
    const key = generateSymmetricKey();
    const record = generateDKIMRecord(domain, testCID, key);
    assert.equal(record.type, 'TXT');
    assert.equal(record.subdomain, DKIM_SELECTOR);
    assert.equal(record.fullName, `${DKIM_SELECTOR}.${domain}`);
    assert.ok(record.value.includes('v=DKIM1'));
  });

  it('generates valid zonefile', () => {
    const key = generateSymmetricKey();
    const zonefile = generateDKIMZonefile(domain, testCID, key);
    assert.ok(zonefile.includes('IN\tTXT'));
    assert.ok(zonefile.includes(DKIM_SELECTOR));
    assert.ok(zonefile.includes('v=DKIM1'));
  });
});
