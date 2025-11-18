const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const axios = require('axios');
const cookieParser = require('cookie-parser');
const rateLimit = require('express-rate-limit');
const xss = require('xss');
const { body, validationResult } = require('express-validator');

const PORT = 3000;
const RECEIVER_URL = 'http://localhost:3001/receive';
const KEY_DIR = path.join(__dirname, 'keys');
const PUBLIC_PATH = path.join(KEY_DIR, 'public.pem');
const PRIVATE_PATH = path.join(KEY_DIR, 'private.pem');

// Pastikan Kunci Ada
if (!fs.existsSync(PUBLIC_PATH) || !fs.existsSync(PRIVATE_PATH)) {
    console.error('❌ Kunci belum dibuat. Jalankan keygen.js dulu.');
    process.exit(1);
}

const PUBLIC_KEY = fs.readFileSync(PUBLIC_PATH, 'utf8');
const PRIVATE_KEY = fs.readFileSync(PRIVATE_PATH, 'utf8');

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());

// === Proteksi 1: DoS Protection (Rate Limit) ===
app.use(rateLimit({
    windowMs: 20 * 1000, 
    max: 50,
    message: "⚠️ Terlalu banyak request, coba lagi nanti."
}));

// === Proteksi 2: Sanitasi Input (XSS) ===
const sanitize = (v) => (typeof v === 'string' ? xss(v) : v);

// === FUNGSI ENKRIPSI HIBRIDA & SIGNATURE ===
function aesGcmEncrypt(plaintext, publicKey) {
    const key = crypto.randomBytes(32); // AES Key
    const iv = crypto.randomBytes(12);  // Initialization Vector
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    const ct = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
    const tag = cipher.getAuthTag();

    const ciphertext = Buffer.concat([iv, tag, ct]).toString('base64');
    // RSA Key Wrapping untuk AES Key
    const encryptedKey = crypto.publicEncrypt(
        { key: publicKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
        key
    ).toString('base64');
    return { ciphertext, encryptedKey };
}

function signData(data) {
    const signer = crypto.createSign('sha256');
    signer.update(data);
    return signer.sign(PRIVATE_KEY, 'base64');
}

// === ENDPOINT AMBIL TOKEN CSRF ===
app.get('/csrf-token', (req, res) => {
    const token = crypto.randomBytes(24).toString('hex');
    res.cookie('XSRF-TOKEN', token, { httpOnly: false, sameSite: 'lax' });
    res.json({ csrfToken: token });
});

// === ENDPOINT /send ===
app.post(
    '/send',
    body('mode').isIn(['asym', 'sym']),
    body('message').isString().isLength({ min: 1 }),
    async (req, res) => {
        const errors = validationResult(req);
        if (!errors.isEmpty()) return res.status(400).json({ errors: errors.array() });

        // === Proteksi 3: VALIDASI CSRF TOKEN (Double Submit) ===
        const h = req.get('x-csrf-token');
        const c = req.cookies['XSRF-TOKEN'];
        if (!h || !c || h !== c) return res.status(403).json({ error: 'Invalid CSRF token' });

        const mode = sanitize(req.body.mode);
        const message = sanitize(req.body.message);
        const signature = signData(message); // Proteksi 4: Tanda Tangan Digital

        try {
            // ... (Logika Enkripsi dan Pengiriman Payload)
            let payload;
            if (mode === 'asym') {
                const encrypted = crypto.publicEncrypt(
                    { key: PUBLIC_KEY, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
                    Buffer.from(message)
                ).toString('base64');
                payload = { mode, payload: encrypted, signature };
            } else {
                const { ciphertext, encryptedKey } = aesGcmEncrypt(message, PUBLIC_KEY);
                payload = { mode, payload: ciphertext, encryptedKey, signature };
            }

            // Kirim ke server penerima (3001)
            const r = await axios.post(RECEIVER_URL, payload, { headers: { 'x-csrf-token': h } });
            res.json({ status: 'sent', response: r.data });
        } catch (err) {
            console.error('❌ Error:', err.message);
            res.status(500).json({ error: 'Failed to send message' });
        }
    }
);

app.listen(PORT, () => console.log(`✅ Server A (Pengirim) berjalan di http://localhost:${PORT}`));