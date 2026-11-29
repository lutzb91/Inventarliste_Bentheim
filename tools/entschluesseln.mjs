#!/usr/bin/env node
// Holt die Inventarliste aus data.enc.json zurück ins Textformat.
//
//   node tools/entschluesseln.mjs > inventar.txt
//
// Das Passwort wird abgefragt oder aus der Umgebungsvariable INVENTAR_PASSWORT gelesen.
// Die Ausgabe ist Klartext: NIE committen (inventar*.txt ist in .gitignore).

import { readFileSync } from 'node:fs';
import { webcrypto as crypto } from 'node:crypto';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

async function askPassword(prompt) {
  if (process.env.INVENTAR_PASSWORT) return process.env.INVENTAR_PASSWORT;
  const rl = createInterface({ input: process.stdin, output: process.stderr, terminal: true });
  rl._writeToOutput = (s) => { if (s.includes(prompt)) rl.output.write(s); };
  const answer = await new Promise((r) => rl.question(prompt, r));
  rl.close();
  process.stderr.write('\n');
  return answer;
}

const enc = JSON.parse(readFileSync(path.join(ROOT, 'data.enc.json'), 'utf8'));
const password = await askPassword('Passwort: ');
const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
const key = await crypto.subtle.deriveKey(
  { name: 'PBKDF2', hash: 'SHA-256', salt: Buffer.from(enc.salt, 'base64'), iterations: enc.iter },
  base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);

let data;
try {
  const plain = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: Buffer.from(enc.iv, 'base64') }, key, Buffer.from(enc.ct, 'base64'));
  data = JSON.parse(new TextDecoder().decode(plain));
} catch {
  console.error('Falsches Passwort.');
  process.exit(1);
}

for (const it of data.items) {
  process.stdout.write(`${it.qty || 1}x ${it.name} (${it.box})\n`);
}
console.error(`${data.items.length} Gegenstände, Stand ${data.updated}`);
