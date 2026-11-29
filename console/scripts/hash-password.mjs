// Prints a PBKDF2-SHA256 hash in the format the Worker checks:
//   pbkdf2$100000$<salt b64>$<hash b64>
// Usage: node scripts/hash-password.mjs <password>
// Store the output as a secret:  wrangler secret put ADMIN_HASH
import { webcrypto as c } from 'node:crypto';

const pass = process.argv[2];
if (!pass) { console.error('usage: node hash-password.mjs <password>'); process.exit(2); }
const salt = c.getRandomValues(new Uint8Array(16));
const key = await c.subtle.importKey('raw', new TextEncoder().encode(pass), 'PBKDF2', false, ['deriveBits']);
const bits = await c.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: 100000 }, key, 256);
const b64 = b => Buffer.from(b).toString('base64');
process.stdout.write(`pbkdf2$100000$${b64(salt)}$${b64(bits)}`);
