// Generates vectors.json by running the canonical 1time.io protocol.mjs under Node.
//
//   node crates/share/tests/vectors/make_vectors.mjs /path/to/1time.io > crates/share/tests/vectors/vectors.json
//
// The argument (or the environment variable ONETIME_REPO) is the root of a checkout of the 1time.io
// repository; there is no default. Its frontend/src/lib/protocol.mjs is only imported (read).
// Nothing is written next to it and no network is used. Everything in the output is deterministic:
// the same protocol.mjs gives the same file. The script also asserts that the JavaScript still reproduces the values printed in the
// 1time.io agent spec (V1 to V6 and the expiry example), so a drifted protocol.mjs is caught here.
import assert from 'node:assert/strict';
import {existsSync} from 'node:fs';
import {join} from 'node:path';
import {pathToFileURL} from 'node:url';

const repoRoot = process.argv[2] ?? process.env.ONETIME_REPO;
if (!repoRoot) {
    console.error('usage: node make_vectors.mjs /path/to/1time.io > vectors.json\n(or set ONETIME_REPO to the root of a 1time.io checkout)');
    process.exit(2);
}
const protocolPath = join(repoRoot, 'frontend', 'src', 'lib', 'protocol.mjs');
if (!existsSync(protocolPath)) {
    console.error(`not a 1time.io checkout: ${protocolPath} does not exist`);
    process.exit(2);
}
const p = await import(pathToFileURL(protocolPath).href);

const hex = (bytes) => Buffer.from(bytes).toString('hex');
const unhex = (h) => new Uint8Array(Buffer.from(h, 'hex'));

// protocol.mjs draws the IV from crypto.getRandomValues. Pin it for 12-byte requests only.
const realGetRandomValues = globalThis.crypto.getRandomValues.bind(globalThis.crypto);
async function withIv(ivHex, fn) {
    const iv = unhex(ivHex);
    Object.defineProperty(globalThis.crypto, 'getRandomValues', {
        configurable: true,
        value: (bytes) => (bytes.length === 12 ? (bytes.set(iv), bytes) : realGetRandomValues(bytes)),
    });
    try {
        return await fn();
    } finally {
        Object.defineProperty(globalThis.crypto, 'getRandomValues', {configurable: true, value: realGetRandomValues});
    }
}

const attempt = async (fn) => {
    try {
        return {ok: await fn()};
    } catch (e) {
        return {error: String(e.message ?? e)};
    }
};

const out = {};

// ---- 1. the spec vectors, asserted against the JS ------------------------------------------
const spec = {
    legacyKey: 'K7bQ2mXp9vRt4nLw8zYc',
    legacyReadToken: '5e6c13f429c1e6eb0c69bc2e67e98e7aa18db0a4bac73f943858694ac3fbe957',
    legacyReadTokenHash: '3bfecb0a1d1bc37a3e70eb843af6578ee1fa34c19fd059a89dfbdda4523bf396',
    legacyPassphraseReadToken: '236c0385cdff9e6707c0ab1d20f936c0e6ab75dc5ce09170ca528cd39cc3a10f',
    legacyPassphraseReadTokenHash: '323a850509f83d441ac10a8383cccbe356044213dd6439e9c7375eb788f35acc',
    legacyCryptedMessage: '9uCJlv0mLOve6cWh.-Z5xKVVauhg2NAM1n-AjlKZsT4m5sWjAYgKGql9AIl0',
    legacyPlaintext: 'hello from 1time',
    legacyFileBase64: 'uGUZGLv58lm1RelH+ZZA4pRL3caBNF/dcugFY6hiiHORfAi88QNuc90luBF+J3EGdFOWymIH6cMAK+qXiKakZvex55ygVWLjqazgBG2eCDYw2BDTSdA=',
    legacyLink: 'https://1time.io/v/#K7bQ2mXp9vRt4nLw8zYcAbCdEfGhIjKlMnOpQrStUv',
    token: 'AbCdEfGhIjKlMnOpQrStUvBa',
    id: 'Ba2PbF8oDTGswHDoAF9jkS-g',
    readToken: '93cd872a75f87f25e162e516b450e698381eb831ed5027f93069315c9baa2482',
    readTokenHash: 'b8c478e99ddd29ced34cdc4f0d9fc22a570d7b7f175a0551dbbccb217e0fa514',
    passphrase: 'correct horse',
    passphraseReadToken: 'd417b1252ce098160c2cb90034ee253172d9aae982dae4bd1664debb01928209',
    passphraseReadTokenHash: '4b7afc4fe8c3a13f8818291852b6a56598384e153afccd19154d037023006356',
    ivHex: '000102030405060708090a0b',
    secretMessage: 'AAECAwQFBgcICQoL.4tY_-7goDqcZGnxoiVqIFv2tEzF_2K8HFMJZvtfRLgc',
    passphraseSecretMessage: 'AAECAwQFBgcICQoL.MaZYxDpW9Mj_w9Ci3Xl_yap3h0DQKRZP1VoJA7QGZFI',
    expiry: {nowMs: 1796126400000, durationSeconds: 259200, code: 'PW'},
};

assert.equal(await p.hashSecretKey(spec.legacyKey), spec.legacyReadToken);
assert.equal(await p.hashReadToken(spec.legacyReadToken), spec.legacyReadTokenHash);
assert.equal(await p.hashSecretKey('correct horse' + spec.legacyKey), spec.legacyPassphraseReadToken);
assert.equal(await p.hashReadToken(spec.legacyPassphraseReadToken), spec.legacyPassphraseReadTokenHash);
assert.equal(await p.decryptSecretMessage(spec.legacyCryptedMessage, spec.legacyKey), spec.legacyPlaintext);
{
    const bytes = new Uint8Array(Buffer.from(spec.legacyFileBase64, 'base64'));
    const plain = await p.decryptSecretBytes(bytes, spec.legacyKey);
    const metaLen = new DataView(plain.buffer, plain.byteOffset).getUint32(0);
    assert.equal(new TextDecoder().decode(plain.subarray(4, 4 + metaLen)), '{"name":"hello.txt","type":"text/plain","size":5}');
    assert.equal(new TextDecoder().decode(plain.subarray(4 + metaLen)), 'hello');
    spec.legacyFilePlainHex = hex(plain);
}
{
    const d = await p.deriveShortLink(spec.token);
    assert.equal(d.id, spec.id);
    assert.equal(d.readToken, spec.readToken);
    assert.equal(await p.hashReadToken(d.readToken), spec.readTokenHash);
    const dp = await p.deriveShortLink(spec.token, spec.passphrase);
    assert.equal(dp.id, spec.id);
    assert.equal(dp.readToken, spec.passphraseReadToken);
    assert.equal(await p.hashReadToken(dp.readToken), spec.passphraseReadTokenHash);
    const a = await withIv(spec.ivHex, () => p.encryptShortSecretMessage('hello from 1time', spec.token));
    assert.equal(a.encryptedMessage, spec.secretMessage);
    const b = await withIv(spec.ivHex, () => p.encryptShortSecretMessage('hello from 1time', spec.token, spec.passphrase));
    assert.equal(b.encryptedMessage, spec.passphraseSecretMessage);
}
assert.equal(p.expiryCode(spec.expiry.nowMs, spec.expiry.durationSeconds), spec.expiry.code);
{
    const parsed = p.parseSecretLink(spec.legacyLink);
    assert.equal(parsed.randomKey, spec.legacyKey);
    assert.equal(parsed.id, 'AbCdEfGhIjKlMnOpQrStUv');
}
out.spec = spec;

// ---- 2. short-link derivation ---------------------------------------------------------------
const shortTokens = [
    spec.token,
    'A'.repeat(24),
    '-_-_-_-_-_-_-_-_-_-_-_Zz',
    'abcdefghijklmnopqrstuv-A',
    '01234567890123456789019z',
    'zzzzzzzzzzzzzzzzzzzzzz-0',
];
const passphrases = ['', 'correct horse', 'pässwörd ✓ 🔐', ' leading and trailing ', 'a'.repeat(300), 'x.y/z?w#v'];
out.derive_short = [];
for (const token of shortTokens) {
    for (const passphrase of passphrases) {
        const d = await p.deriveShortLink(token, passphrase);
        out.derive_short.push({token, passphrase, id: d.id, readToken: d.readToken, readTokenHash: await p.hashReadToken(d.readToken)});
    }
}

// ---- 3. legacy derivation -------------------------------------------------------------------
out.derive_legacy = [];
for (const randomKey of [spec.legacyKey, 'aaaaaaaaaaaaaaaaaaaa', '-_-_-_-_-_-_-_-_-_-_', '09AZaz09AZaz09AZaz-_']) {
    for (const passphrase of ['', 'correct horse', 'pässwörd ✓']) {
        const fullSecretKey = passphrase + randomKey;
        const readToken = await p.hashSecretKey(fullSecretKey);
        out.derive_legacy.push({randomKey, passphrase, readToken, readTokenHash: await p.hashReadToken(readToken)});
    }
}

// ---- 4. messages with a fixed IV (deterministic: Rust must reproduce them exactly) -----------
const plaintexts = [
    'hello from 1time',
    '',
    'x',
    'héllo 🔐 日本語',
    'line one\nline two\r\n\ttabbed',
    'p@ssw0rd/with+special=chars&more%20',
    'a'.repeat(10000),
    '{"user":"alice","password":"hunter2"}',
];
const ivs = ['000102030405060708090a0b', 'ffffffffffffffffffffffff', '000000000000000000000000', 'a1b2c3d4e5f60718293a4b5c'];
out.short_messages = [];
out.legacy_messages = [];
out.bytes = [];
let n = 0;
for (const plaintext of plaintexts) {
    const token = shortTokens[n % shortTokens.length];
    const passphrase = passphrases[n % passphrases.length];
    const ivHex = ivs[n % ivs.length];
    const sealed = await withIv(ivHex, () => p.encryptShortSecretMessage(plaintext, token, passphrase));
    out.short_messages.push({token, passphrase, plaintext, ivHex, id: sealed.id, encryptedMessage: sealed.encryptedMessage, readToken: sealed.hashedKey, readTokenHash: sealed.readTokenHash});

    const randomKey = out.derive_legacy[n % out.derive_legacy.length].randomKey;
    const fullSecretKey = passphrase + randomKey;
    const legacy = await withIv(ivHex, () => p.encryptSecretMessage(plaintext, fullSecretKey));
    out.legacy_messages.push({randomKey, passphrase, plaintext, ivHex, encryptedMessage: legacy.encryptedMessage, readToken: legacy.hashedKey, readTokenHash: legacy.readTokenHash});

    const bytes = new Uint8Array([...Buffer.from(plaintext, 'utf8'), 0, 255, 128]);
    const sealedBytes = await withIv(ivHex, () => p.encryptShortSecretBytes(bytes, token, passphrase));
    out.bytes.push({token, passphrase, plaintextHex: hex(bytes), ivHex, id: sealedBytes.id, encryptedHex: hex(sealedBytes.encryptedBytes), readTokenHash: sealedBytes.readTokenHash});
    n++;
}

// ---- 5. messages from the JS encrypt path with fixed tokens and IVs (Rust must decrypt them) ---
// These used to use random tokens and IVs, which made every regeneration change the file. The IV
// is part of the ciphertext, so Rust decrypts these exactly as it would a random one.
out.js_encrypted = [];
const fixedKeys = ['Qw3Er5Ty7Ui9Op1As2DfGh', 'Zx8Cv6Bn4Mm2Lk0Jh-_Gf1', 'a1B2c3D4e5F6g7H8i9J0kL', 'Pp-Oo_Ii9Uu8Yy7Tt6Rr5E', 'mN1bV2cX3zL4kJ5hG6fD7s', 'ZzZzZzZzZzZzZzZzZzZzZz'];
const jsIvs = ['0f1e2d3c4b5a69788796a5b4', 'c3d2e1f0a9b8c7d6e5f40312', '123456789abcdef012345678', '00ff00ff00ff00ff00ff00ff', 'dead00beef00dead00beef00', '7f7f7f7f7f7f7f7f7f7f7f7f', '010203040506070809101112', 'fedcba9876543210fedcba98', '9a8b7c6d5e4f30211203f4e5'];
for (let i = 0; i < 6; i++) {
    const token = fixedKeys[i] + p.expiryCode(Date.UTC(2026, 11, 20) + 3600 * (i + 1) * 1000, 0);
    const passphrase = passphrases[i];
    const plaintext = ['random one', 'ключ 🔑', '', 'a'.repeat(5000), 'tab\there', '"quoted" \\ back'][i];
    const sealed = await withIv(jsIvs[i], () => p.encryptShortSecretMessage(plaintext, token, passphrase));
    out.js_encrypted.push({kind: 'short', token, passphrase, plaintext, id: sealed.id, encryptedMessage: sealed.encryptedMessage, readToken: sealed.hashedKey});
}
for (let i = 0; i < 3; i++) {
    const randomKey = ['Rk4Jd8Fs2Ha6Gl0Pw9Xz', 'abcdefghijklmnopqrst', '-_09AZaz-_09AZaz-_09'][i];
    const passphrase = passphrases[i];
    const plaintext = ['legacy random', 'äöü', ''][i];
    const sealed = await withIv(jsIvs[6 + i], () => p.encryptSecretMessage(plaintext, passphrase + randomKey));
    out.js_encrypted.push({kind: 'legacy', randomKey, passphrase, plaintext, encryptedMessage: sealed.encryptedMessage, readToken: sealed.hashedKey});
}

// ---- 6. expiry codes and windows -------------------------------------------------------------
const dayMs = 86400000;
const times = [0, 1, dayMs - 1, dayMs, dayMs + 1, spec.expiry.nowMs, Date.UTC(2026, 11, 20, 12), 3967 * dayMs, 3968 * dayMs, 3968 * dayMs + 1, 3968 * 7 * dayMs + 123456];
const durations = [0, 1, 3600, 86400, 86401, 259200, 2592000];
out.expiry_codes = [];
for (const nowMs of times) {
    for (const durationSeconds of durations) {
        out.expiry_codes.push({nowMs, durationSeconds, code: p.expiryCode(nowMs, durationSeconds)});
    }
}
out.windows = [];
for (const nowMs of [spec.expiry.nowMs, Date.UTC(2026, 11, 20, 12), 3968 * 10 * dayMs - 1, 3968 * 10 * dayMs + 39 * dayMs, 0]) {
    const today = Math.floor(nowMs / dayMs);
    for (const delta of [-3, -2, -1, 0, 1, 10, 32, 33, 34, 35, 1000, 3966, 3967, 3968, 3969, 4000]) {
        if (today + delta < 0) continue; // the JS yields NaN for days before the epoch
        const code = p.expiryCode((today + delta) * dayMs, 0);
        const token = 'k'.repeat(22) + code;
        out.windows.push({nowMs, token, code, windowDays: 33, inWindow: p.isShortLinkInWindow(token, nowMs), inWindow10: p.isExpiryCodeInWindow(code, 10, nowMs)});
    }
}
for (const code of ['', 'A', 'AAA', 'A_', 'A-', '__', '!!', 'é', 'zz']) {
    out.windows.push({nowMs: spec.expiry.nowMs, token: 'k'.repeat(22) + code, code, windowDays: 33, inWindow: p.isShortLinkInWindow('k'.repeat(22) + code, spec.expiry.nowMs), inWindow10: p.isExpiryCodeInWindow(code, 10, spec.expiry.nowMs)});
}

// ---- 7. link formats and parsing -------------------------------------------------------------
const legacyToken = spec.legacyKey + 'AbCdEfGhIjKlMnOpQrStUv';
const formatInputs = [
    legacyToken, spec.token, spec.token.slice(0, 23), spec.token + 'A', 'k'.repeat(22) + 'A_', 'k'.repeat(22) + 'A-',
    'k'.repeat(23) + '!', '', 'k'.repeat(42), 'k'.repeat(41), 'k'.repeat(43), 'k'.repeat(41) + '=', 'k'.repeat(22) + 'zz', 'k'.repeat(22) + '__',
    'k'.repeat(22) + 'AA', 'k'.repeat(22) + '99', 'k'.repeat(22) + '-0', 'é'.repeat(24),
];
out.link_formats = formatInputs.map((token) => ({token, format: p.getLinkFormat(token)}));

const linkInputs = [
    `https://1time.io/v/#${spec.token}`,
    `https://1time.io/f/#${spec.token}`,
    `https://1time.io/v/#${legacyToken}`,
    `https://1time.io/v/${legacyToken}`,
    `https://1time.io/v/${legacyToken}/`,
    `https://1time.io/f/${spec.token}`,
    `https://1time.io/v/#`,
    `https://1time.io/v/`,
    `https://1time.io/`,
    `https://1time.io/x/#${spec.token}`,
    `https://1time.io/x/${spec.token}`,
    `https://1time.io/v/#${spec.token.slice(0, 20)}`,
    `https://1time.io/v/#${'k'.repeat(22)}A_`,
    `https://self.example:8443/v/#${spec.token}`,
    `HTTPS://Self.Example:443/v/#${spec.token}`,
    `http://127.0.0.1:8080/v/#${spec.token}`,
    `http://localhost/v/#${spec.token}`,
    `http://[::1]:3000/v/#${spec.token}`,
    `http://example.com/v/#${spec.token}`,
    `ftp://1time.io/v/#${spec.token}`,
    `https:///v/#${spec.token}`,
    `https://user:pw@1time.io/v/#${spec.token}`,
    `https://1time.io/v/?x=1#${spec.token}`,
    `https://1time.io/v/#${spec.token}?x=1`,
    `https://1time.io/v/#${spec.token}%20`,
    `https://1time.io/v/#${spec.token.slice(0, 22)}%42a`,
    `  https://1time.io/v/#${spec.token}  \n`,
    `/v/${legacyToken}`,
    `/f/${spec.token}/`,
    `/v/#${spec.token}`,
    `#${spec.token}`,
    `#${legacyToken}`,
    spec.token,
    legacyToken,
    `${spec.token} `,
    // everything JavaScript's trim() strips: BOM, no-break and ideographic space, line and paragraph separators
    `\uFEFFhttps://1time.io/v/#${spec.token}`,
    `\u00A0\u3000 https://1time.io/f/#${spec.token}\u2028\u2029`,
    `\u2003${spec.token}\uFEFF`,
    `\uFEFF#${spec.token}`,
    `\uFEFF/v/${legacyToken}\u00A0`,
    // U+0085 and U+200B are NOT trimmed by JavaScript, so the link stays invalid
    `\u0085${spec.token}`,
    `${spec.token}\u200B`,
    '#',
    '/v/',
    '',
    '   ',
    'not a link',
    'https://',
    'https://[',
    '://',
    'https://1time.io/v/#' + 'é'.repeat(24),
    'https://xn--bcher-kva.example/v/#' + spec.token,
    'https://bücher.example/v/#' + spec.token,
];
out.parse = [];
for (const input of linkInputs) {
    const r = await attempt(() => p.parseSecretLink(input));
    out.parse.push({input, fallback: null, ...r});
}
for (const [input, fallback] of [[spec.token, 'self.example'], [legacyToken, 'http://localhost:9000'], [spec.token, 'http://example.com'], [spec.token, ''], [`/v/${spec.token}`, 'https://other.example:8443/path']]) {
    const r = await attempt(() => p.parseSecretLink(input, fallback));
    out.parse.push({input, fallback, ...r});
}

const originInputs = ['1time.io', ' 1time.io ', 'HTTPS://1Time.IO', 'https://1time.io/path?q#f', 'https://example.com:443', 'https://example.com:8443', 'http://example.com:80', 'http://127.0.0.1:8080', 'http://127.0.0.1', 'http://127.0.0.2', 'http://localhost:3000', 'http://[::1]', 'http://[::1]:8080', 'http://0x7f.1', 'http://[::ffff:127.0.0.1]', 'localhost:8080', '127.0.0.1:8080', 'ftp://x.example', 'https://', '', '   ', 'a b', 'https://exa mple.com', 'https://bücher.example', 'https://example.com.', 'file:///etc/passwd', 'javascript://x', '\uFEFF1time.io', '\u3000self.example:8443\u00A0', '\u00851time.io'];
out.origins = [];
for (const input of originInputs) {
    out.origins.push({input, ...(await attempt(() => p.normalizeOrigin(input)))});
}

out.build_links = [];
for (const [origin, a, b] of [['https://1time.io', spec.legacyKey, 'AbCdEfGhIjKlMnOpQrStUv'], ['self.example:8443', 'k'.repeat(20), 'i'.repeat(22)], ['http://localhost:8080', spec.token, '']]) {
    out.build_links.push({origin, a, b, link: p.buildSecretLink(origin, a, b)});
}
out.api_urls = [['https://1time.io', 'saveSecret?src=dev'], ['https://1time.io', '/get'], ['self.example:8443', '///burn']].map(([origin, path]) => ({origin, path, url: p.buildApiUrl(origin, path)}));

// ---- 8. base64url ----------------------------------------------------------------------------
out.base64url = [];
for (const h of ['', '00', 'ff', 'fbff', 'fbfffe', '000102030405060708090a0b', 'f8f9fafbfcfdfeff', '00'.repeat(33)]) {
    out.base64url.push({hex: h, text: p.toBase64Url(unhex(h))});
}

process.stdout.write(JSON.stringify(out, null, 2) + '\n');
