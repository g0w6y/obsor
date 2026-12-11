'use strict';
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const keyderive = require('./keyderive');
const { makeGuard } = require('./guard');

const IDCHARS = 'abcdefghijklmnopqrstuvwxyz';

function randId(n = 8) {
  let s = '_';
  for (let i = 0; i < n; i++) s += IDCHARS[crypto.randomInt(IDCHARS.length)];
  return s;
}

function minify(source) {
  return source
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .split('\n')
    .map((l) => l.replace(/\/\/.*$/, '').trimEnd())
    .filter((l) => l.trim().length)
    .join('\n');
}

function compilePayload(source) {
  return Buffer.from(minify(source), 'utf8');
}

function protect(source, opts = {}) {
  const keyMode = opts.keyMode || 'pass';
  const passphrase = opts.passphrase;
  const guard = !!opts.guard;

  const secret = keyderive.resolveSecret(keyMode, passphrase);
  const salt = crypto.randomBytes(16);
  const key = keyderive.deriveKey(secret, salt);

  const payload = compilePayload(source);

  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([cipher.update(payload), cipher.final()]);
  const tag = cipher.getAuthTag();

  const ids = {};
  for (const k of ['secret', 'salt', 'nonce', 'tag', 'ct', 'key', 'pt', 'guard']) ids[k] = randId();

  const guardSrc = guard ? makeGuard(ids.guard) : '';

  const boot = `#!/usr/bin/env node
'use strict';
const crypto = require('crypto');
${keyderive.RUNTIME_KEYDERIVE}
${guardSrc}
const ${ids.salt} = Buffer.from('${salt.toString('base64')}', 'base64');
const ${ids.nonce} = Buffer.from('${iv.toString('base64')}', 'base64');
const ${ids.tag} = Buffer.from('${tag.toString('base64')}', 'base64');
const ${ids.ct} = Buffer.from('${ct.toString('base64')}', 'base64');
const ${ids.secret} = _obsorSecret(${JSON.stringify(keyMode)}, process.env.OBSOR_KEY, process.env.OBSOR_LICENSE);
const ${ids.key} = _obsorDerive(${ids.secret}, ${ids.salt});
let ${ids.pt};
try {
  const d = crypto.createDecipheriv('aes-256-gcm', ${ids.key}, ${ids.nonce});
  d.setAuthTag(${ids.tag});
  ${ids.pt} = Buffer.concat([d.update(${ids.ct}), d.final()]).toString('utf8');
} catch (e) { process.exit(1); }
new Function('require', 'module', '__filename', '__dirname', 'process', 'console', ${ids.pt})(
  require, module, __filename, __dirname, process, console);
`;
  return boot;
}

function protectFile(inPath, outPath, opts = {}) {
  const source = fs.readFileSync(inPath, 'utf8');
  const out = protect(source, opts);
  fs.mkdirSync(path.dirname(path.resolve(outPath)), { recursive: true });
  fs.writeFileSync(outPath, out, 'utf8');
}

module.exports = { protect, protectFile, compilePayload, minify };
