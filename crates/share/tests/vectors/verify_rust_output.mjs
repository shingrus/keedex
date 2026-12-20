// Reads the JSON printed by `cargo run -p share --example emit` on stdin and checks it with the
// canonical protocol.mjs: JS must decrypt what Rust encrypted and derive the same id, read token
// and hash.
//
//   cargo run -q -p share --example emit | node crates/share/tests/vectors/verify_rust_output.mjs /path/to/1time.io
//
// The argument (or the environment variable ONETIME_REPO) is the root of a checkout of the 1time.io
// repository; there is no default. Its frontend/src/lib/protocol.mjs is only imported (read).
import assert from 'node:assert/strict';
import {existsSync} from 'node:fs';
import {join} from 'node:path';
import {pathToFileURL} from 'node:url';

const repoRoot = process.argv[2] ?? process.env.ONETIME_REPO;
if (!repoRoot) {
    console.error('usage: cargo run -q -p share --example emit | node verify_rust_output.mjs /path/to/1time.io\n(or set ONETIME_REPO to the root of a 1time.io checkout)');
    process.exit(2);
}
const protocolPath = join(repoRoot, 'frontend', 'src', 'lib', 'protocol.mjs');
if (!existsSync(protocolPath)) {
    console.error(`not a 1time.io checkout: ${protocolPath} does not exist`);
    process.exit(2);
}
const p = await import(pathToFileURL(protocolPath).href);

let input = '';
for await (const chunk of process.stdin) input += chunk;
const rows = JSON.parse(input);
const hex = (bytes) => Buffer.from(bytes).toString('hex');

for (const r of rows) {
    if (r.kind === 'short') {
        assert.equal(await p.decryptShortSecretMessage(r.encryptedMessage, r.token, r.passphrase), r.plaintext);
        const d = await p.deriveShortLink(r.token, r.passphrase);
        assert.equal(d.id, r.id);
        assert.equal(d.readToken, r.readToken);
        assert.equal(await p.hashReadToken(d.readToken), r.readTokenHash);
        assert.equal(p.getLinkFormat(r.token), 'short');
        assert.equal(p.isShortLinkInWindow(r.token, r.now), true);
        assert.equal(p.parseSecretLink(`https://1time.io/v/#${r.token}`).token, r.token);
    } else if (r.kind === 'short-bytes') {
        const plain = await p.decryptShortSecretBytes(Buffer.from(r.encryptedHex, 'hex'), r.token, r.passphrase);
        assert.equal(hex(plain), hex(Uint8Array.from({length: 256}, (_, i) => i)));
        const d = await p.deriveShortLink(r.token, r.passphrase);
        assert.equal(d.id, r.id);
        assert.equal(await p.hashReadToken(d.readToken), r.readTokenHash);
    } else if (r.kind === 'legacy') {
        assert.equal(await p.decryptSecretMessage(r.encryptedMessage, r.passphrase + r.randomKey), r.plaintext);
        assert.equal(await p.hashSecretKey(r.passphrase + r.randomKey), r.readToken);
        assert.equal(await p.hashReadToken(r.readToken), r.readTokenHash);
    } else {
        throw new Error(`unknown kind ${r.kind}`);
    }
}
console.log(`ok: JS decrypted and re-derived ${rows.length} secrets encrypted by Rust`);
