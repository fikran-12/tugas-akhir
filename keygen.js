const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const KEY_DIR = path.join(__dirname, 'keys');
const PUBLIC_PATH = path.join(KEY_DIR, 'public.pem');
const PRIVATE_PATH = path.join(KEY_DIR, 'private.pem');

if (!fs.existsSync(KEY_DIR)) fs.mkdirSync(KEY_DIR, { recursive: true });

// Logika Pembuatan Kunci
if (!fs.existsSync(PUBLIC_PATH) || !fs.existsSync(PRIVATE_PATH)) {
    console.log('🔐 Membuat pasangan kunci RSA 2048-bit baru...');
    const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
        modulusLength: 2048,
        publicKeyEncoding: { type: 'spki', format: 'pem' },
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });
    fs.writeFileSync(PUBLIC_PATH, publicKey);
    fs.writeFileSync(PRIVATE_PATH, privateKey);
    console.log('✅ Kunci Publik dan Privat berhasil dibuat di folder keys/');
} else {
    console.log('✅ Kunci sudah ada dan siap digunakan.');
}