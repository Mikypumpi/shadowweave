import { cidToIPv6Fragments } from './codec.js';

/**
 * Generate a DNS zonefile snippet with AAAA records
 * encoding an IPFS CID as IPv6 address fragments.
 *
 * Uses numbered subdomains (sw0, sw1, ...) so the records
 * look like a small server cluster — plausible and boring.
 */
export function generateZonefile(domain, cid) {
  const fragments = cidToIPv6Fragments(cid);
  const lines = [
    `; ShadowWeave AAAA records for ${domain}`,
    `; ${fragments.length} fragments encoding IPFS CID`,
    `; Import these into your DNS provider (Cloudflare, etc.)`,
    '',
  ];

  for (let i = 0; i < fragments.length; i++) {
    lines.push(`sw${i}.${domain}.\tIN\tAAAA\t${fragments[i]}`);
  }

  return lines.join('\n');
}

/**
 * Generate Cloudflare API-compatible JSON for batch AAAA record creation.
 */
export function generateCloudflareRecords(domain, cid) {
  const fragments = cidToIPv6Fragments(cid);
  return fragments.map((ipv6, i) => ({
    type: 'AAAA',
    name: `sw${i}.${domain}`,
    content: ipv6,
    ttl: 3600,
    proxied: false,
  }));
}
