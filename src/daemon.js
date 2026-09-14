#!/usr/bin/env node

/**
 * ShadowWeave Bob Daemon — DIRECT mode receiver.
 *
 * Listens to Certstream (real-time CT log feed) for certificates
 * containing today's BOB-ID. When found, extracts encrypted CID,
 * decrypts content from IPFS, and notifies.
 *
 * Usage:
 *   node src/daemon.js --sender <pubkey_hex>
 *   node src/daemon.js --sender <pubkey_hex> --output ./received
 */

import { readFileSync, writeFileSync, mkdirSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { homedir } from 'node:os';
import { createHash, createHmac } from 'node:crypto';
import { Command } from 'commander';
import WebSocket from 'ws';
import nacl from 'tweetnacl';

import { deriveSharedSecret, decrypt, unpackEncrypted, computeBobId } from './crypto.js';

const KEYS_DIR = join(homedir(), '.shadowweave');

// ─── Base32 decode ───

const B32 = 'abcdefghijklmnopqrstuvwxyz234567';

function base32ToBuffer(str) {
  let bits = 0, value = 0;
  const out = [];
  for (const ch of str.toLowerCase()) {
    const idx = B32.indexOf(ch);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((value >>> bits) & 0xff);
    }
  }
  return Buffer.from(out);
}

// ─── Load keypair ───

function loadKeypair() {
  const path = join(KEYS_DIR, 'keypair.json');
  if (!existsSync(path)) {
    console.error('No keypair found. Run: shadowweave keygen');
    process.exit(1);
  }
  return JSON.parse(readFileSync(path, 'utf-8'));
}

// ─── IPFS fetch ───

async function fetchFromIPFS(cid) {
  const gateways = [
    `https://gateway.pinata.cloud/ipfs/${cid}`,
    `https://ipfs.io/ipfs/${cid}`,
    `https://dweb.link/ipfs/${cid}`,
    `https://cloudflare-ipfs.com/ipfs/${cid}`,
  ];
  for (const url of gateways) {
    try {
      const res = await fetch(url);
      if (res.ok) return Buffer.from(await res.arrayBuffer());
    } catch (e) { /* next */ }
  }
  throw new Error('Failed to fetch from all IPFS gateways');
}

// ─── Main daemon ───

const program = new Command();

program
  .name('shadowweave-daemon')
  .description('ShadowWeave Bob Daemon — listen for DIRECT messages')
  .requiredOption('-s, --sender <pubkey>', 'Sender public key (hex)')
  .option('-o, --output <dir>', 'Output directory for received files', './received')
  .option('--certstream <url>', 'Certstream WebSocket URL', 'wss://certstream.calidog.io')
  .action(async (opts) => {
    const kp = loadKeypair();
    const senderPubKey = opts.sender;

    // Derive ECDH shared secret
    const sharedSecret = deriveSharedSecret(kp.secretKey, senderPubKey);
    const keyHex = sharedSecret.toString('hex');

    // Compute today's BOB-ID
    const today = Math.floor(Date.now() / 86400000);
    const bobId = computeBobId(kp.publicKey, today);

    console.log('═══════════════════════════════════════════');
    console.log('  ShadowWeave Bob Daemon');
    console.log('═══════════════════════════════════════════');
    console.log(`  Your pubkey:  ${kp.publicKey.slice(0, 16)}...`);
    console.log(`  Sender:       ${senderPubKey.slice(0, 16)}...`);
    console.log(`  Today BOB-ID: ${bobId}`);
    console.log(`  Output:       ${opts.output}`);
    console.log(`  Certstream:   ${opts.certstream}`);
    console.log('═══════════════════════════════════════════');
    console.log('  Listening for messages...\n');

    // Ensure output directory
    if (!existsSync(opts.output)) mkdirSync(opts.output, { recursive: true });

    // Connect to Certstream
    let reconnectDelay = 1000;

    function connect() {
      const ws = new WebSocket(opts.certstream);

      ws.on('open', () => {
        console.log(`[${ts()}] Connected to Certstream`);
        reconnectDelay = 1000;
      });

      ws.on('message', async (raw) => {
        try {
          const msg = JSON.parse(raw);
          if (msg.message_type !== 'certificate_update') return;

          const domains = msg.data?.leaf_cert?.all_domains || [];

          for (const domain of domains) {
            // Check if any label matches today's BOB-ID
            const labels = domain.split('.');

            // BOB-ID is expected as the label before the TLD labels (e.g., before duckdns.org)
            // Structure: [cid2].[cid1].[bob-id].duckdns.org
            let bobIdLabel = null;
            let cidLabels = [];

            for (let i = 0; i < labels.length; i++) {
              if (labels[i] === bobId) {
                bobIdLabel = i;
                cidLabels = labels.slice(0, i);
                break;
              }
            }

            if (bobIdLabel === null) continue;

            // Found a match!
            console.log(`\n[${ts()}] === MESSAGE DETECTED ===`);
            console.log(`  Domain: ${domain}`);

            try {
              // Reconstruct encrypted CID from labels (reverse order)
              const encBase32 = cidLabels.reverse().join('');
              const encBuf = base32ToBuffer(encBase32);
              const { iv, ciphertext, authTag } = unpackEncrypted(encBuf);
              const cidBuf = decrypt(iv, ciphertext, authTag, sharedSecret);
              const cid = cidBuf.toString('utf-8');
              console.log(`  CID: ${cid}`);

              // Fetch and decrypt content
              console.log(`  Fetching from IPFS...`);
              const encryptedContent = await fetchFromIPFS(cid);
              const unpacked = unpackEncrypted(encryptedContent);
              const content = decrypt(unpacked.iv, unpacked.ciphertext, unpacked.authTag, sharedSecret);

              // Save to file
              const filename = `msg-${Date.now()}.html`;
              const filepath = join(opts.output, filename);
              writeFileSync(filepath, content);
              console.log(`  Saved: ${filepath}`);
              console.log(`  Size: ${content.length} bytes`);
              console.log(`  === MESSAGE RECEIVED ===\n`);
            } catch (err) {
              console.error(`  Decryption failed: ${err.message}`);
            }
          }
        } catch (e) {
          // Skip malformed messages
        }
      });

      ws.on('close', () => {
        console.log(`[${ts()}] Disconnected. Reconnecting in ${reconnectDelay / 1000}s...`);
        setTimeout(connect, reconnectDelay);
        reconnectDelay = Math.min(reconnectDelay * 2, 30000);
      });

      ws.on('error', (err) => {
        console.error(`[${ts()}] WebSocket error: ${err.message}`);
      });

      // Recalculate BOB-ID at midnight
      const msUntilMidnight = ((today + 1) * 86400000) - Date.now();
      setTimeout(() => {
        const newDay = Math.floor(Date.now() / 86400000);
        const newBobId = computeBobId(kp.publicKey, newDay);
        console.log(`[${ts()}] Day rolled over. New BOB-ID: ${newBobId}`);
        // Update the bobId reference — since JS closures capture by reference
        // we need to restart the connection
        ws.close();
      }, msUntilMidnight);
    }

    connect();
  });

function ts() {
  return new Date().toISOString().replace('T', ' ').slice(0, 19);
}

program.parse();
