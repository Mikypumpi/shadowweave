# ShadowWeave

**Steganographic messaging over public internet infrastructure.**

ShadowWeave hides encrypted messages inside legitimate DNS records, IPFS, and Certificate Transparency logs. Every component looks like normal internet traffic — a DKIM email signing key, an IPFS-pinned file, a TLS certificate. A censor would have to break email authentication, content-addressable storage, or HTTPS transparency to interfere.

> **Status:** Research / proof of concept. Not audited. Do not use for anything where your safety depends on it.

## How it works

### BROADCAST mode — one to many

Publish encrypted content that anyone with the key can read.

```
You                          DNS                    IPFS
 │                            │                      │
 ├─ encrypt(file, key) ───────┼──── upload ──────────┤
 │                            │                      │
 ├─ encrypt(CID, key) ────────┤                      │
 │   embed in DKIM TXT ──────►│                      │
 │                            │                      │
 │  shadow://domain.cz#key    │                      │
 └────────────────────────────┘                      │
                                                     │
Reader                       DNS                    IPFS
 │                            │                      │
 ├─ DNS lookup ──────────────►│                      │
 │◄─ fake DKIM record ────── │                      │
 ├─ decrypt(DKIM.p, key) ─── CID                    │
 ├─ fetch(CID) ──────────────┼─────────────────────►│
 │◄─ encrypted blob ─────────┼──────────────────────│
 └─ decrypt(blob, key) ─── plaintext                │
```

The IPFS CID is encrypted and stored in the `p=` field of a DKIM DNS TXT record (`sw._domainkey.yourdomain.com`). It looks identical to a real email signing key — high-entropy base64 is expected there.

Share the link as `shadow://yourdomain.com#key` (key in URL fragment, never sent to server) or send the key separately for higher security.

### DIRECT mode — one to one

Send an encrypted message to a specific recipient using ECDH key exchange and Certificate Transparency logs as a delivery channel.

```
Alice (sender)                         Bob (receiver)
 │                                      │
 ├─ ECDH(alice.sk, bob.pk) ── shared secret
 │                                      ├─ ECDH(bob.sk, alice.pk) ── same secret
 │                                      │
 ├─ encrypt(file, secret) ─── IPFS     │
 ├─ encrypt(CID, secret) ─── base32    │
 │                                      │
 ├─ BOB-ID = HMAC(bob.pk, day)         ├─ BOB-ID = HMAC(bob.pk, day)
 │                                      │
 ├─ Request TLS cert for:              │
 │   [cid-chunks].[bob-id].duckdns.org │
 │        │                             │
 │        ▼                             │
 │   Certificate Transparency Log       │
 │   (public, append-only)              │
 │        │                             │
 │        └─────────────────────────────┤
 │                                      ├─ Certstream (real-time CT feed)
 │                                      ├─ Find BOB-ID match
 │                                      ├─ Extract CID from subdomains
 │                                      ├─ Fetch from IPFS
 │                                      └─ Decrypt with shared secret
```

**BOB-ID** rotates daily (HMAC of recipient's public key + day number), so an observer cannot link messages to the same recipient across days.

## Why this is hard to block

| Layer | What ShadowWeave uses it for | Why it can't be removed |
|-------|------------------------------|------------------------|
| DNS TXT / DKIM | Encrypted pointer to content | Every domain has DKIM records; blocking them breaks email |
| IPFS | Encrypted content storage | Decentralized, content-addressed, used by legitimate services |
| CT Logs | Message delivery (DIRECT mode) | Mandatory for HTTPS; browsers reject certs not logged here |
| Let's Encrypt | Cert issuance for CT delivery | Free CA, essential infrastructure |

## Install

```bash
npm install
```

Set up IPFS (using [Pinata](https://pinata.cloud)):

```bash
cp .env.example .env
# Edit .env with your Pinata API credentials
```

## Usage

### Generate keys (DIRECT mode)

```bash
node src/cli.js keygen
# → ~/.shadowweave/keypair.json
```

### Publish content (BROADCAST)

```bash
node src/cli.js broadcast message.html \
  --domain yourdomain.com \
  --provider pinata

# Output:
#   shadow://yourdomain.com#<64-char-hex-key>
#   DNS TXT record to add: sw._domainkey.yourdomain.com
```

Then add the generated TXT record to your domain's DNS.

### Send to a specific person (DIRECT)

```bash
node src/cli.js direct message.html \
  --recipient <their-public-key-hex>

# Output:
#   Certificate domain to register
#   BOB-ID for today
```

Then issue a Let's Encrypt certificate for the generated subdomain (e.g., via `acme.sh` + DuckDNS).

### Receive messages (DIRECT)

```bash
node src/daemon.js --sender <sender-public-key-hex>

# Connects to Certstream, watches for your BOB-ID
# Auto-downloads and decrypts when a message arrives
```

### Browser reader (BROADCAST)

Open `assembler/read.html` in a browser. Paste a `shadow://` link to resolve and decrypt content entirely client-side using DNS-over-HTTPS and Web Crypto API.

## Architecture

```
src/
  cli.js        CLI — keygen, broadcast, direct commands
  daemon.js     Bob daemon — Certstream listener for DIRECT mode
  crypto.js     AES-256-GCM, X25519 ECDH, HMAC BOB-ID
  dkim.js       DKIM steganography — hide CIDs in TXT records
  codec.js      CID ↔ IPv6 AAAA record encoding (alternative channel)
  dns.js        DNS zonefile and Cloudflare record generation
  ipfs.js       IPFS upload (Pinata provider + mock for testing)
  cert.js       CSR generation with public key in SAN field
  ctlog.js      CT log lookup via crt.sh

assembler/
  read.html     Minimal browser reader (BROADCAST)
  index.html    Full reader with BROADCAST + DIRECT UI
  shadowweave.js  Client-side resolve, decrypt, render

test/
  *.test.js     Node.js test:test runner — crypto, codec, DKIM, DNS
```

## Tests

```bash
npm test
```

## Threat model

**What ShadowWeave protects against:**
- Content-level censorship (encrypted, indistinguishable from normal traffic)
- Domain takedowns (content lives on IPFS, pointer can move to any domain)
- Link sharing detection (URL fragment `#key` never leaves the browser)

**What it does NOT protect against:**
- Traffic analysis (DNS query patterns, IPFS fetch timing are visible at network level)
- Targeted surveillance with endpoint access
- Rate-limited channels (DNS propagation is slow; Let's Encrypt has issuance limits)
- IPFS node deanonymization (use Tor/VPN for IPFS operations)

## Disclaimer

This is a research project exploring steganographic communication channels. It is provided for educational and authorized security research purposes only. The authors are not responsible for misuse. The cryptographic implementation has not been independently audited.

## License

[MIT](LICENSE)
