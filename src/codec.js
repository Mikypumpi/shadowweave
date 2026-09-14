/**
 * CID ↔ IPv6 AAAA record encoding/decoding.
 *
 * Each IPv6 address (16 bytes) is structured as:
 *   [4 bytes: offset (uint32 BE)] [12 bytes: payload]
 *
 * The offset indicates the byte position of this fragment's payload
 * within the full CID byte string. This allows reassembly without
 * knowing the total fragment count upfront.
 */

/**
 * Encode a CID string into an array of IPv6 address strings.
 */
export function cidToIPv6Fragments(cidString) {
  const cidBytes = Buffer.from(cidString, 'utf-8');
  const PAYLOAD_SIZE = 12;
  const fragments = [];

  for (let offset = 0; offset < cidBytes.length; offset += PAYLOAD_SIZE) {
    const chunk = cidBytes.subarray(offset, offset + PAYLOAD_SIZE);

    // Build 16-byte IPv6 address: 4 bytes offset + 12 bytes payload
    const addr = Buffer.alloc(16, 0);
    addr.writeUInt32BE(offset, 0);
    chunk.copy(addr, 4);

    fragments.push(formatIPv6(addr));
  }

  return fragments;
}

/**
 * Decode an array of IPv6 address strings back into a CID string.
 * Fragments can arrive in any order — they are sorted by offset.
 */
export function ipv6FragmentsToCID(ipv6Array) {
  const parts = ipv6Array.map((addr) => {
    const buf = parseIPv6(addr);
    const offset = buf.readUInt32BE(0);
    const payload = buf.subarray(4);
    return { offset, payload };
  });

  // Sort by offset
  parts.sort((a, b) => a.offset - b.offset);

  // Concatenate payloads
  const full = Buffer.concat(parts.map((p) => p.payload));

  // Trim trailing null bytes (last fragment may be padded)
  let end = full.length;
  while (end > 0 && full[end - 1] === 0) end--;

  return full.subarray(0, end).toString('utf-8');
}

/**
 * Format a 16-byte buffer as a standard IPv6 address string.
 */
export function formatIPv6(buf) {
  const groups = [];
  for (let i = 0; i < 16; i += 2) {
    groups.push(buf.readUInt16BE(i).toString(16).padStart(4, '0'));
  }
  return groups.join(':');
}

/**
 * Parse a standard IPv6 address string into a 16-byte buffer.
 * Handles :: expansion.
 */
export function parseIPv6(str) {
  // Expand :: shorthand
  if (str.includes('::')) {
    const [left, right] = str.split('::');
    const leftGroups = left ? left.split(':') : [];
    const rightGroups = right ? right.split(':') : [];
    const missing = 8 - leftGroups.length - rightGroups.length;
    const allGroups = [...leftGroups, ...Array(missing).fill('0'), ...rightGroups];
    str = allGroups.join(':');
  }

  const groups = str.split(':');
  const buf = Buffer.alloc(16);
  for (let i = 0; i < 8; i++) {
    buf.writeUInt16BE(parseInt(groups[i], 16), i * 2);
  }
  return buf;
}
