#!/usr/bin/env node

import { Command } from 'commander';
import { readFileSync, writeFileSync, mkdirSync, existsSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { homedir } from 'node:os';
import 'dotenv/config';

import { generateKeypair, generateSymmetricKey, deriveSharedSecret, encrypt, packEncrypted, computeBobId } from './crypto.js';
import { cidToDKIM, generateDKIMZonefile, generateDKIMRecord } from './dkim.js';
import { createProvider } from './ipfs.js';

const KEYS_DIR = join(homedir(), '.shadowweave');

function ensureKeysDir() {
  if (!existsSync(KEYS_DIR)) mkdirSync(KEYS_DIR, { recursive: true });
}

function loadKeypair() {
  const path = join(KEYS_DIR, 'keypair.json');
  if (!existsSync(path)) return null;
  return JSON.parse(readFileSync(path, 'utf-8'));
}

function saveKeypair(kp) {
  ensureKeysDir();
  writeFileSync(join(KEYS_DIR, 'keypair.json'), JSON.stringify(kp, null, 2));
}

const program = new Command();

program
  .name('shadowweave')
  .description('ShadowWeave Protocol — Invisible publishing & messaging')
  .version('0.3.0');

// ─── keygen ───
program
  .command('keygen')
  .description('Generate a new X25519 keypair (for DIRECT mode)')
  .option('-f, --force', 'Overwrite existing keypair')
  .action((opts) => {
    const existing = loadKeypair();
    if (existing && !opts.force) {
      console.error('Keypair already exists. Use --force to overwrite.');
      process.exit(1);
    }
    const kp = generateKeypair();
    saveKeypair(kp);
    console.log('Keypair generated → ~/.shadowweave/keypair.json');
    console.log(`Public key:  ${kp.publicKey}`);
    console.log(`Secret key:  ${kp.secretKey}`);
  });

// ─── broadcast ───
program
  .command('broadcast <file>')
  .description('Publish content via BROADCAST mode (symmetric key in URL fragment)')
  .requiredOption('-d, --domain <domain>', 'Your domain for DNS records')
  .option('-k, --key <hex>', 'Use existing symmetric key (64 hex chars)')
  .option('-p, --provider <name>', 'IPFS provider (pinata, mock)', 'pinata')
  .option('-o, --output <dir>', 'Output directory', '.')
  .action(async (file, opts) => {
    // 1. Generate or use provided symmetric key
    const keyHex = opts.key || generateSymmetricKey();
    console.log(`Symmetric key: ${keyHex}`);

    // 2. Read and encrypt file
    const plaintext = readFileSync(resolve(file));
    const encrypted = encrypt(plaintext, keyHex);
    const packed = packEncrypted(encrypted);
    console.log(`Encrypted ${plaintext.length} → ${packed.length} bytes`);

    // 3. Upload to IPFS
    let cid;
    try {
      const provider = createProvider(opts.provider);
      cid = await provider.upload(packed);
      console.log(`IPFS CID: ${cid}`);
    } catch (err) {
      console.error(`IPFS upload failed: ${err.message}`);
      process.exit(1);
    }

    // 4. Generate DKIM DNS record (encrypted CID)
    const zonefile = generateDKIMZonefile(opts.domain, cid, keyHex);
    const zonefilePath = join(opts.output, 'zonefile.txt');
    writeFileSync(zonefilePath, zonefile);

    const record = generateDKIMRecord(opts.domain, cid, keyHex);
    const dnsJson = join(opts.output, 'dns-record.json');
    writeFileSync(dnsJson, JSON.stringify(record, null, 2));

    // 5. Summary
    console.log('\n═══════════════════════════════════════════');
    console.log('  ShadowWeave BROADCAST publish complete');
    console.log('═══════════════════════════════════════════');
    console.log(`\n  Domain:    ${opts.domain}`);
    console.log(`  IPFS CID:  ${cid}`);
    console.log(`  DNS:       ${record.fullName} TXT`);
    console.log('\n  Add this TXT record to your DNS:');
    console.log(`  Subdomain: sw._domainkey`);
    console.log(`  Value:     ${record.value}`);
    console.log('\n  Share link (PUBLIC — key in URL):');
    console.log(`  shadow://${opts.domain}#${keyHex}`);
    console.log('\n  Share link (PRIVATE — key shared separately):');
    console.log(`  shadow://${opts.domain}`);
    console.log(`  Key: ${keyHex}`);
    console.log('═══════════════════════════════════════════\n');
  });

// ─── direct ───
program
  .command('direct <file>')
  .description('Send content to a specific recipient via DIRECT mode (ECDH)')
  .requiredOption('-r, --recipient <pubkey>', 'Recipient public key (hex)')
  .option('-p, --provider <name>', 'IPFS provider (pinata, mock)', 'pinata')
  .option('-o, --output <dir>', 'Output directory', '.')
  .action(async (file, opts) => {
    // 1. Load or generate keypair
    let kp = loadKeypair();
    if (!kp) {
      console.log('No keypair found. Generating...');
      kp = generateKeypair();
      saveKeypair(kp);
    }

    // 2. ECDH shared secret
    const encryptionKey = deriveSharedSecret(kp.secretKey, opts.recipient);
    const keyHex = encryptionKey.toString('hex');
    console.log(`ECDH shared secret derived`);

    // 3. Encrypt and upload
    const plaintext = readFileSync(resolve(file));
    const encrypted = encrypt(plaintext, encryptionKey);
    const packed = packEncrypted(encrypted);
    console.log(`Encrypted ${plaintext.length} → ${packed.length} bytes`);

    let cid;
    try {
      const provider = createProvider(opts.provider);
      cid = await provider.upload(packed);
      console.log(`IPFS CID: ${cid}`);
    } catch (err) {
      console.error(`IPFS upload failed: ${err.message}`);
      process.exit(1);
    }

    // 4. Encrypt CID for envelope
    const cidEncrypted = encrypt(Buffer.from(cid, 'utf-8'), encryptionKey);
    const cidPacked = packEncrypted(cidEncrypted);
    const cidBase32 = bufferToBase32(cidPacked);

    // 5. Compute BOB-ID
    const bobId = computeBobId(opts.recipient);
    console.log(`BOB-ID (today): ${bobId}`);

    // 6. Build subdomain labels
    const labels = [];
    for (let i = 0; i < cidBase32.length; i += 63) {
      labels.push(cidBase32.slice(i, i + 63));
    }
    labels.push(bobId);
    const subdomain = labels.join('.');

    console.log('\n═══════════════════════════════════════════');
    console.log('  ShadowWeave DIRECT send');
    console.log('═══════════════════════════════════════════');
    console.log(`\n  Recipient:   ${opts.recipient.slice(0, 16)}...`);
    console.log(`  BOB-ID:      ${bobId}`);
    console.log(`  IPFS CID:    ${cid}`);
    console.log(`  Your pubkey: ${kp.publicKey}`);
    console.log(`\n  Certificate domain:`);
    console.log(`  ${subdomain}.duckdns.org`);
    console.log('\n  Next: issue cert for this domain via acme.sh + DuckDNS');
    console.log('  The cert will appear in CT logs for recipient to find.');
    console.log('═══════════════════════════════════════════\n');

    // Write envelope info
    const envelope = { bobId, cid, subdomain, senderPubKey: kp.publicKey };
    writeFileSync(join(opts.output, 'envelope.json'), JSON.stringify(envelope, null, 2));
  });

// ─── Base32 helper ───
const B32 = 'abcdefghijklmnopqrstuvwxyz234567';
function bufferToBase32(buf) {
  let bits = 0, value = 0, out = '';
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += B32[(value >>> bits) & 31];
    }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}

program.parse();
