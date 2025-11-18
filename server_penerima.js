const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const cookieParser = require('cookie-parser');
const rateLimit = require('express-rate-limit');
const xss = require('xss');

const PORT = 3001;
const KEY_DIR = path.join(__dirname, 'keys');
const PUBLIC_PATH = path.join(KEY_DIR, 'public.pem');
const PRIVATE_PATH = path.join(KEY_DIR, 'private.pem');

// === Proteksi Awal: CEK & GENERATE KUNCI RSA (Jika tidak ada) ===
if (!fs.existsSync(KEY_DIR)) fs.mkdirSync(KEY_DIR, { recursive: true });

if (!fs.existsSync(PUBLIC_PATH) || !fs.existsSync(PRIVATE_PATH)) {
    console.log('🔐 Membuat kunci RSA baru...'); // Kunci dibuat di sini jika keygen.js tidak dijalankan
    const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
        modulusLength: 2048,
        publicKeyEncoding: { type: 'spki', format: 'pem' },
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });
    fs.writeFileSync(PUBLIC_PATH, publicKey);
    fs.writeFileSync(PRIVATE_PATH, privateKey);
    console.log('✅ Kunci dibuat. Server siap.');
}

const PUBLIC_KEY = fs.readFileSync(PUBLIC_PATH, 'utf8');
const PRIVATE_KEY = fs.readFileSync(PRIVATE_PATH, 'utf8');

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());

// === Proteksi 1: RATE LIMIT (DoS Protection) ===
app.use(rateLimit({ windowMs: 20 * 1000, max: 50 }));

// === Proteksi 2: SQL INJECTION DETECTOR Middleware ===
function bodySqlDetector(req, res, next) {
    if ((req.method === 'POST' || req.method === 'DELETE') && req.body) {
        const bodyString = JSON.stringify(req.body);
        // Mendeteksi karakter SQL berbahaya: kutip tunggal, titik koma, atau double dash
        if ( /('|;|--)/.test(bodyString) ) {
            console.log(`[SEC] SQL injection / invalid input detected: ${bodyString}`);
            return res.status(400).json({ error: "Input tidak valid / terdeteksi SQL injection attempt" });
        }
    }
    next();
}
app.use(bodySqlDetector);

// === UTILITAS KEAMANAN ===
const sanitize = (v) => (typeof v === 'string' ? xss(v) : v);

// Fungsi Dekripsi dan Verifikasi... (seperti di kode awal Anda)
function rsaDecrypt(base64Cipher) {
    const buf = Buffer.from(base64Cipher, 'base64');
    return crypto.privateDecrypt({ key: PRIVATE_KEY, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, buf);
}

function aesGcmDecrypt(ciphertextBase64, encryptedKeyBase64, privateKeyPem) {
    const aesKey = crypto.privateDecrypt(
        { key: privateKeyPem, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
        Buffer.from(encryptedKeyBase64, 'base64')
    );
    const data = Buffer.from(ciphertextBase64, 'base64');
    const iv = data.subarray(0, 12);
    const tag = data.subarray(12, 28);
    const ct = data.subarray(28);
    const decipher = crypto.createDecipheriv('aes-256-gcm', aesKey, iv);
    decipher.setAuthTag(tag);
    const plaintext = Buffer.concat([decipher.update(ct), decipher.final()]).toString('utf8');
    return plaintext;
}

function verifySignature(data, sigBase64, pubKeyPem = PUBLIC_KEY) {
    try {
        const verifier = crypto.createVerify('sha256');
        verifier.update(data);
        const ok = verifier.verify(pubKeyPem, Buffer.from(sigBase64, 'base64'));
        return !!ok;
    } catch (e) { return false; }
}

// === Proteksi 3: Directory Traversal ===
function safeJoin(base, requested) {
    const resolved = path.resolve(path.join(base, requested || ''));
    if (!resolved.startsWith(path.resolve(base))) return null;
    return resolved;
}

app.get('/static', (req, res) => {
    const fileRaw = req.query.file || '';
    const file = sanitize(fileRaw);
    const safePath = safeJoin(KEY_DIR, file); // Pastikan path berada di dalam KEY_DIR
    if (!safePath) return res.status(400).json({ error: 'Invalid path' });
    if (!fs.existsSync(safePath)) return res.status(404).json({ error: 'Not found' });
    res.sendFile(safePath);
});

// === ENDPOINT /receive (Dekripsi Utama) ===
app.post('/receive', (req, res) => {
    try {
        const { mode, payload, encryptedKey, signature } = req.body || {};
        // ... (Logika Dekripsi dan Verifikasi)
        let plaintext;
        if (mode === 'asym') {
            const decrypted = rsaDecrypt(payload);
            plaintext = decrypted.toString('utf8');
        } else {
            plaintext = aesGcmDecrypt(payload, encryptedKey, PRIVATE_KEY);
        }
        
        // === Verifikasi Tanda Tangan Digital ===
        const signatureOk = signature ? verifySignature(plaintext, signature) : false;
        if (!signatureOk) console.log(`[SEC] Tanda tangan digital GAGAL diverifikasi untuk pesan: ${plaintext}`);
        
        res.json({ received: true, plaintext: sanitize(plaintext), signatureOk });
    } catch (err) {
        console.error('Error:', err.message);
        res.status(500).json({ error: 'Failed to decrypt or verify' });
    }
});

// === Proteksi 4: PASSWORD HASHING (PBKDF2) ===
const users = new Map();
function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
    const hash = crypto.pbkdf2Sync(password, salt, 100000, 64, 'sha512').toString('hex');
    return { salt, hash };
}
function verifyPassword(password, hash, salt) {
    const hashed = crypto.pbkdf2Sync(password, salt, 100000, 64, 'sha512').toString('hex');
    return hash === hashed;
}

app.post('/register', (req, res) => {
    // ... (Logika Register)
    const { username, password } = req.body || {};
    // ... (Validasi input, anggap sudah disanitasi oleh middleware)
    const { salt, hash } = hashPassword(password);
    users.set(username, { hash, salt });
    console.log(`👤 User baru terdaftar: ${username}`);
    res.json({ success: true, message: 'User terdaftar', username });
});

app.post('/login', (req, res) => {
    // ... (Logika Login)
    const { username, password } = req.body || {};
    const user = users.get(username);
    const valid = verifyPassword(password, user.hash, user.salt);
    if (!valid) return res.status(401).json({ error: 'Password salah' });
    res.json({ success: true, message: 'Login berhasil', username });
});

app.listen(PORT, () => console.log(`✅ Server B (Penerima) berjalan di http://localhost:${PORT}`));