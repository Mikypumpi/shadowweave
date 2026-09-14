import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  cidToIPv6Fragments,
  ipv6FragmentsToCID,
  formatIPv6,
  parseIPv6,
} from '../src/codec.js';

describe('codec', () => {
  const testCID = 'bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi';

  it('encodes CID to IPv6 fragments', () => {
    const fragments = cidToIPv6Fragments(testCID);
    assert.ok(fragments.length > 0);
    // CID is 59 chars, 12 bytes payload per fragment → ceil(59/12) = 5
    assert.equal(fragments.length, 5);

    // Each fragment should be a valid IPv6 address (8 groups of 4 hex chars)
    for (const f of fragments) {
      const groups = f.split(':');
      assert.equal(groups.length, 8);
    }
  });

  it('roundtrips CID through IPv6 encoding', () => {
    const fragments = cidToIPv6Fragments(testCID);
    const decoded = ipv6FragmentsToCID(fragments);
    assert.equal(decoded, testCID);
  });

  it('handles fragments in random order', () => {
    const fragments = cidToIPv6Fragments(testCID);
    // Shuffle
    const shuffled = [...fragments].reverse();
    const decoded = ipv6FragmentsToCID(shuffled);
    assert.equal(decoded, testCID);
  });

  it('handles short CIDs', () => {
    const shortCID = 'QmTest123';
    const fragments = cidToIPv6Fragments(shortCID);
    const decoded = ipv6FragmentsToCID(fragments);
    assert.equal(decoded, shortCID);
  });

  it('formatIPv6/parseIPv6 roundtrip', () => {
    const buf = Buffer.from('0000000c6261666279626569676479', 'hex');
    const padded = Buffer.alloc(16, 0);
    buf.copy(padded);

    const formatted = formatIPv6(padded);
    const parsed = parseIPv6(formatted);
    assert.deepEqual(parsed, padded);
  });

  it('parseIPv6 handles :: shorthand', () => {
    const parsed = parseIPv6('::1');
    const expected = Buffer.alloc(16, 0);
    expected[15] = 1;
    assert.deepEqual(parsed, expected);
  });
});
