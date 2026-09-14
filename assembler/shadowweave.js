// ShadowWeave Assembler v3 — BROADCAST + DIRECT modes
// BROADCAST: symmetric key from URL fragment (#key) or password
// DIRECT: ECDH keypair, handled by Bob daemon (CLI)

const logEl = document.getElementById('log');
const DKIM_SELECTOR = 'sw._domainkey';

function log(msg, cls = '') {
  const line = document.createElement('div');
  line.className = cls;
  line.textContent = msg;
  logEl.appendChild(line);
  logEl.scrollTop = logEl.scrollHeight;
}

// ─── Mode switching ───

function switchMode(mode) {
  document.querySelectorAll('.mode-tab').forEach((t, i) => {
    t.classList.toggle('active', (mode === 'broadcast' ? i === 0 : i === 1));
  });
  document.getElementById('broadcastPanel').style.display = mode === 'broadcast' ? 'block' : 'none';
  document.getElementById('directPanel').style.display = mode === 'direct' ? 'block' : 'none';
}

// ─── Hex helpers ───

function hexToBytes(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    bytes[i / 2] = parseInt(hex.substr(i, 2), 16);
  }
  return bytes;
}

function bytesToHex(bytes) {
  return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}

// ─── 1. Parse shadow:// URI ───

function parseShadowURI(uri) {
  const cleaned = uri.trim();
  const match = cleaned.match(/^shadow:\/\/([^#]+)(#(.+))?$/i);
  if (!match) throw new Error('Invalid shadow:// URI');
  return {
    domain: match[1].replace(/\/+$/, ''),
    key: match[3] || null,
  };
}

// ─── 2. DNS over HTTPS — fetch DKIM TXT record ───

async function fetchDKIMRecord(domain) {
  const name = `${DKIM_SELECTOR}.${domain}`;
  log(`[DNS] Fetching TXT record: ${name}`, 'log-step');

  const dohServers = [
    `https://dns.google/resolve?name=${name}&type=TXT`,
    `https://cloudflare-dns.com/dns-query?name=${name}&type=TXT`,
  ];

  for (const url of dohServers) {
    try {
      const res = await fetch(url, { headers: { Accept: 'application/dns-json' } });
      if (!res.ok) continue;
      const data = await res.json();
      if (!data.Answer || data.Answer.length === 0) continue;

      for (const answer of data.Answer) {
        const txt = (answer.data || '').replace(/^"+|"+$/g, '').replace(/\\"/g, '"');
        if (txt.includes('v=DKIM1') && txt.includes('p=')) {
          log(`[DNS] Found DKIM record`, 'log-ok');
          return txt;
        }
      }
    } catch (e) { /* try next */ }
  }
  throw new Error(`No DKIM TXT record found at ${name}`);
}

// ─── 3. Extract encrypted CID from DKIM ───

function extractEncryptedCID(dkimValue) {
  const match = dkimValue.match(/p=([A-Za-z0-9+/=]+)/);
  if (!match) throw new Error('No p= field in DKIM record');
  return base64ToBytes(match[1]);
}

// ─── 4. IPFS fetch ───

async function fetchFromIPFS(cid) {
  log(`[IPFS] Fetching ${cid.slice(0, 20)}...`, 'log-step');
  const gateways = [
    `https://gateway.pinata.cloud/ipfs/${cid}`,
    `https://ipfs.io/ipfs/${cid}`,
    `https://dweb.link/ipfs/${cid}`,
    `https://cloudflare-ipfs.com/ipfs/${cid}`,
  ];
  for (const url of gateways) {
    try {
      const res = await fetch(url);
      if (res.ok) {
        const data = await res.arrayBuffer();
        log(`[IPFS] Downloaded ${data.byteLength} bytes`, 'log-ok');
        return new Uint8Array(data);
      }
    } catch (e) { /* next gateway */ }
  }
  throw new Error('Failed to fetch from all IPFS gateways');
}

// ─── 5. AES-256-GCM decryption (Web Crypto API) ───

async function importAESKey(keyBytes) {
  return crypto.subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, false, ['decrypt']);
}

async function decryptAESGCM(packed, aesKey) {
  // Format: [12B IV][16B authTag][...ciphertext]
  const iv = packed.slice(0, 12);
  const authTag = packed.slice(12, 28);
  const ciphertext = packed.slice(28);
  // Web Crypto expects authTag appended to ciphertext
  const combined = new Uint8Array(ciphertext.length + authTag.length);
  combined.set(ciphertext);
  combined.set(authTag, ciphertext.length);
  const decrypted = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, aesKey, combined);
  return new Uint8Array(decrypted);
}

// ─── 6. Base64 helpers ───

function base64ToBytes(b64) {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

// ─── 7. Main BROADCAST resolve flow ───

let pendingDomain = null;

async function resolveWithKey(domain, keyHex) {
  const frame = document.getElementById('content-frame');
  const btn = document.getElementById('resolveBtn');
  btn.disabled = true;

  try {
    log(`[1/4] Domain: ${domain}`, 'log-step');

    // Step 2: Fetch DKIM TXT record via DoH
    const dkimValue = await fetchDKIMRecord(domain);
    log(`[2/4] DKIM record retrieved`, 'log-ok');

    // Step 3: Decrypt CID from DKIM record
    log(`[3/4] Decrypting IPFS pointer...`, 'log-step');
    const encryptedCID = extractEncryptedCID(dkimValue);
    const keyBytes = hexToBytes(keyHex);
    const aesKey = await importAESKey(keyBytes);
    const cidBytes = await decryptAESGCM(encryptedCID, aesKey);
    const cid = new TextDecoder().decode(cidBytes);
    log(`[3/4] CID: ${cid}`, 'log-ok');

    // Step 4: Fetch and decrypt content from IPFS
    const encryptedContent = await fetchFromIPFS(cid);
    const contentKey = await importAESKey(keyBytes);
    const plaintext = await decryptAESGCM(encryptedContent, contentKey);
    const content = new TextDecoder().decode(plaintext);
    log(`[4/4] Decrypted ${plaintext.length} bytes`, 'log-ok');
    log('Done.', 'log-ok');

    // Render
    frame.className = 'visible';
    frame.srcdoc = content;
  } catch (err) {
    log(`ERROR: ${err.message}`, 'log-err');
  } finally {
    btn.disabled = false;
  }
}

async function resolve() {
  logEl.innerHTML = '';
  const frame = document.getElementById('content-frame');
  frame.className = '';

  const uri = document.getElementById('address').value;
  const { domain, key } = parseShadowURI(uri);

  if (key) {
    // PUBLIC mode — key is in URL fragment
    await resolveWithKey(domain, key);
  } else {
    // PRIVATE mode — ask for password
    pendingDomain = domain;
    document.getElementById('passwordPanel').classList.remove('hidden');
    document.getElementById('passwordInput').focus();
    log(`Link requires a decryption key. Enter it below.`, 'log-step');
  }
}

async function resolveWithPassword() {
  const keyHex = document.getElementById('passwordInput').value.trim();
  if (keyHex.length !== 64) {
    log('Key must be 64 hex characters.', 'log-err');
    return;
  }
  document.getElementById('passwordPanel').classList.add('hidden');
  await resolveWithKey(pendingDomain, keyHex);
}

// Enter key triggers resolve
document.getElementById('address').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') resolve();
});
document.getElementById('passwordInput').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') resolveWithPassword();
});

// ─── 8. Auto-resolve if URL has shadow:// in hash ───

(function autoResolve() {
  const hash = window.location.hash.slice(1);
  if (hash && hash.startsWith('shadow://')) {
    document.getElementById('address').value = hash;
    resolve();
  }
})();

// ─── 9. DIRECT mode — key management UI ───

function getLocalKeypair() {
  const stored = localStorage.getItem('shadowweave_keypair');
  return stored ? JSON.parse(stored) : null;
}

function saveLocalKeypair(kp) {
  localStorage.setItem('shadowweave_keypair', JSON.stringify(kp));
}

function updateKeyUI() {
  const kp = getLocalKeypair();
  const pubEl = document.getElementById('myPubKey');
  const statusEl = document.getElementById('keyStatus');
  if (kp) {
    pubEl.textContent = kp.publicKey;
    statusEl.textContent = 'Keypair loaded. Share your public key with senders.';
    statusEl.className = 'key-status log-ok';
  } else {
    pubEl.textContent = '(none)';
    statusEl.textContent = 'No keypair. Generate or import one for DIRECT mode.';
    statusEl.className = 'key-status log-dim';
  }
}

document.getElementById('generateKey').addEventListener('click', () => {
  // Lightweight X25519 keygen without tweetnacl dependency
  // For DIRECT mode the Bob daemon (Node.js) handles actual crypto
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  // This is a placeholder — real keypair comes from the daemon
  const kp = { publicKey: bytesToHex(bytes), secretKey: '(managed by daemon)' };
  saveLocalKeypair(kp);
  updateKeyUI();
});

document.getElementById('importKey').addEventListener('click', () => {
  const sec = document.getElementById('secKeyInput').value.trim();
  if (sec.length !== 64) {
    document.getElementById('keyStatus').textContent = 'Secret key must be 64 hex chars.';
    document.getElementById('keyStatus').className = 'key-status log-err';
    return;
  }
  const kp = { publicKey: '(derived by daemon)', secretKey: sec };
  saveLocalKeypair(kp);
  updateKeyUI();
});

updateKeyUI();
