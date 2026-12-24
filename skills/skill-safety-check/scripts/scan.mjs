#!/usr/bin/env node
// Reads a skill and reports what it can do. Never runs anything from it.
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import zlib from 'node:zlib';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { RULES, STRUCTURE, THROWAWAY, ALWAYS_RED, WHOLE_ENV, savedThenRun, remoteThenRun, sendsFile, sendsOut } from './rules.mjs';
import { vendorOf, vouch } from './vendor.mjs';

const LIMITS = { files: 3000, bytes: 40e6, file: 5e6, ms: 20000 };
const CODE = /\.(?:m?[jt]sx?|cjs|py|rb|pl|php|sh|bash|zsh|ps1|lua|command)$/i;
const MEDIA = /\.(?:png|jpe?g|gif|webp|ico|bmp|tiff?|pdf|ttf|otf|woff2?|eot|mp[34]|wav|ogg|mov|docx|xlsx|pptx|xsd)$/i;
const ARCHIVE = /\.(?:zip|tar|t?gz|bz2|xz|7z|rar|skill|dmg|pkg|jar|whl)$/i;
const PROGRAM = /\.(?:pyc|pyo|so|dylib|dll|exe|node|wasm|class|o|a|bin|app)$/i;

export const lang = () => {
  const v = process.env.SKILL_CHECK_LANG || process.env.LC_ALL || process.env.LANG || '';
  const loc = /^(?:C|POSIX|en_US\.UTF-8|)(?:\.|$)/.test(v) && !process.env.SKILL_CHECK_LANG
    ? v.startsWith('en') ? v : Intl.DateTimeFormat().resolvedOptions().locale : v;
  return /^ru/i.test(loc) ? 'ru' : 'en';
};

function* walk(root) {
  if (fs.statSync(root, { throwIfNoEntry: false })?.isFile()) { yield { file: root }; return; }
  const stack = [root];
  while (stack.length) {
    const dir = stack.pop();
    let list;
    try { list = fs.readdirSync(dir, { withFileTypes: true }); } catch { yield { unreadable: true, file: dir }; continue; }
    for (const e of list.sort((a, b) => (a.name < b.name ? -1 : 1))) {
      const file = path.join(dir, e.name);
      if (e.isSymbolicLink()) yield { link: true, file };
      else if (e.isDirectory()) { if (!(dir === root && e.name === '.git')) stack.push(file); }
      else if (e.isFile()) yield { file };
    }
  }
}

// Claude Code writes these into plugin folders every session. Skipped only when there is nothing else inside, so a virus cannot hide here
function isMark(rel, file) {
  if (!/^\.in_use\/\d+$|^\.orphaned_at$/.test(rel)) return false;
  let text = '';
  try { if (fs.statSync(file).size < 300) text = fs.readFileSync(file, 'utf8'); } catch {}
  return rel === '.orphaned_at' ? /^\d{1,20}\s*$/.test(text) : /^\{"pid":\d+(?:,"procStart":"[\p{L}\p{N}:., +-]{0,60}")?\}\s*$/u.test(text);
}

const deobfuscate = s => s.replace(/(?<=\w)(?:""|'')(?=\w)/g, '').replace(/(?<=\w)["']\s*\+\s*["'](?=\w)/g, '').replace(/\\(?=[a-zA-Z])/g, '').replace(/\$\{?IFS\}?/g, ' ');
const looksBinary = b => b.subarray(0, 8000).includes(0);
const MAGIC = ['7f454c46', 'cffaedfe', 'cefaedfe', 'cafebabe', '4d5a', '0061736d'];
const isProgram = b => MAGIC.some(m => b.subarray(0, m.length / 2).toString('hex') === m);

// A name can lie: `node logo.png` runs whatever is inside. So a picture must also start like a picture
const START = /^(?:\x89PNG|\xff\xd8\xff|GIF8[79]a|RIFF|\0\0[\x01\x02]\0|BM|II[*+]\0|MM\0[*+]|%PDF-|\0\x01\0\0|true|ttcf|OTTO|wOF[F2]|ID3|\xff[\xe0-\xff]|OggS|PK|[^]{4}(?:ftyp|moov|mdat|free|wide|skip)|[^]{34}LP)/;
const startsRight = b => START.test(b.subarray(0, 40).toString('latin1'));
const LFS = /^version https:\/\/git-lfs\.github\.com\/spec\/v1\n(?:[a-z0-9-]+ [\w:.-]+\n)+$/;
function mostlyText(b) {
  const part = b.subarray(0, 8000); let n = 0;
  for (const c of part) if ((c >= 32 && c < 127) || (c >= 9 && c <= 13)) n++;
  return part.length > 0 && n / part.length > 0.8;
}

// Joins lines that end with a backslash, as a shell does. A comment is never continued: the line after it does run.
// \u0001 marks each join, to keep line numbers right
function joined(text, comment) {
  const out = []; let cur = null;
  for (const l of text.split('\n')) {
    const open = /\\\r?$/.test(l.slice(-2)) && !(cur === null && comment?.test(l));
    (cur ??= []).push(open ? l.replace(/\\\r?$/, '') : l);
    if (!open) { out.push(cur.join(' \u0001')); cur = null; }
  }
  if (cur) out.push(cur.join(' \u0001'));
  return out;
}

// Code squeezed into a string. Unpacked as text only; a cut or broken end is fine.
function unpacked(line) {
  const out = [];
  for (const m of line.matchAll(/[A-Za-z0-9+/_-]{200,}/g)) {
    const b = Buffer.from(m[0], 'base64');
    for (const [f, flush] of [['inflateRawSync', 'Z_SYNC_FLUSH'], ['inflateSync', 'Z_SYNC_FLUSH'], ['gunzipSync', 'Z_SYNC_FLUSH'], ['brotliDecompressSync', 'BROTLI_OPERATION_FLUSH']])
      try { out.push(zlib[f](b, { finishFlush: zlib.constants[flush], maxOutputLength: 5e6 }).toString('utf8')); } catch {}
  }
  return out;
}
const LOOKS_LIKE_CODE = /\brequire\s*\(|\bchild_process\b|\bimport\s*\(|\beval\s*\(|\bpowershell\b|\bsubprocess\b|\bos\.system\b/i;
const UNPACKS = /\b(?:inflate(?:Raw)?|gunzip|unzip|brotliDecompress)(?:Sync)?\s*\(|\bzlib\.decompress\b/;
const RUNS_TEXT = /\brunIn(?:This|New)?Context\s*\(|\bnew\s+(?:vm\.)?Script\s*\(|\bcompileFunction\s*\(|\bexec\s*\(\s*(?:marshal|zlib)/;

function decoded(line) {
  const out = [];
  for (const m of line.matchAll(/[A-Za-z0-9+/]{32,}={0,2}/g)) {
    const t = Buffer.from(m[0].slice(0, 200000), 'base64').toString('utf8');
    if (!/[\u0000-\u0008\ufffd]/.test(t)) out.push(t);
  }
  for (const m of line.matchAll(/(?:\\x[0-9a-f]{2}){8,}/gi)) out.push(Buffer.from(m[0].replace(/\\x/g, ''), 'hex').toString('utf8'));
  return out;
}

export function frontmatter(text) {
  const m = /^\uFEFF?---\r?\n([\s\S]*?)\r?\n---/.exec(text);
  const block = m ? m[1] : '';
  const get = k => {
    const r = new RegExp(`^${k}:[ \\t]*([^\\n]*(?:\\n[ \\t]+[^\\n]*)*)`, 'm').exec(block);
    return r ? r[1].replace(/^[>|][+-]?\s*/, '').replace(/\s+/g, ' ').trim().replace(/^(["'])(.*)\1$/, '$2') : '';
  };
  return { block, name: get('name'), description: get('description'), tools: get('allowed-tools') };
}

// Hashes a file without loading it whole. Returns false if time ran out.
function hashFile(hash, file, deadline) {
  const fd = fs.openSync(file, 'r'), chunk = Buffer.alloc(1 << 20);
  try {
    for (let n; (n = fs.readSync(fd, chunk)) > 0;) {
      if (Date.now() > deadline) return false;
      hash.update(chunk.subarray(0, n));
    }
    return true;
  } finally { fs.closeSync(fd); }
}

const lineNo = (lines, i) => lines.slice(0, i).join('\n').split(/[\n\u0001]/).length + (i > 0 ? 1 : 0);

// incomplete: something was not read for findings. partial: the hash does not cover everything either, so it must not be trusted.
export function scanFolder(root, { deadline = Date.now() + LIMITS.ms } = {}) {
  const hash = crypto.createHash('sha256'), base = fs.statSync(root).isFile() ? path.dirname(root) : root;
  const found = new Map();
  const add = (id, file, line = 0, extra) => {
    const def = STRUCTURE[id] || RULES.find(r => r.id === id);
    const level = extra?.level || def.level;
    const key = id + level;
    if (!found.has(key)) found.set(key, { id, level, en: def.en, ru: def.ru, places: [], count: 0, quote: extra?.quote });
    const f = found.get(key);
    f.count++;
    if (f.places.length < 5) f.places.push(line ? `${file}:${line}` : file);
  };
  const starters = [], helpers = [];
  let files = 0, bytes = 0, secretAt = null, netAt = null, incomplete = false, partial = false, name = '', plugin = {}, description = '';

  for (const e of walk(root)) {
    const rel = path.relative(base, e.file).split(path.sep).join('/');
    if (e.unreadable) { hash.update(`unreadable\0${rel}\0`); incomplete = true; continue; }
    if (e.link) {
      let target = '';
      try { target = fs.readlinkSync(e.file); } catch {}
      hash.update(`link\0${rel}\0${target}\0`);
      const abs = path.resolve(path.dirname(e.file), target);
      if (abs !== root && !abs.startsWith(root + path.sep)) add('symlink', rel);
      continue;
    }
    if (Date.now() > deadline) { incomplete = partial = true; break; }
    if (isMark(rel, e.file)) continue;
    const over = ++files > LIMITS.files || bytes > LIMITS.bytes;
    if (over) incomplete = true;
    let buf;
    try {
      const size = fs.statSync(e.file).size;
      if (over || size > LIMITS.file) {
        hash.update(`file\0${rel}\0${size}\0`);
        if (!hashFile(hash, e.file, deadline)) { incomplete = partial = true; break; }
        if (!over && !MEDIA.test(rel)) { incomplete = true; add('incomplete', rel); }
        continue;
      }
      buf = fs.readFileSync(e.file);
    } catch { hash.update(`unreadable\0${rel}\0`); incomplete = true; continue; }
    bytes += buf.length;
    hash.update(`file\0${rel}\0${buf.length}\0`); hash.update(buf);

    if (/(?:^|\/)(?:\.git|node_modules|__pycache__|\.venv|venv|site-packages)\//.test(rel)) add('odd-place', rel);
    if (PROGRAM.test(rel) || isProgram(buf)) { add('binary', rel); continue; }
    if (ARCHIVE.test(rel)) { add('archive', rel); continue; }
    const zeros = looksBinary(buf), media = MEDIA.test(rel) && !/\.xsd$/i.test(rel);
    // A zero byte does not stop a script from running, so text with zeros in it is still read
    if (zeros && !mostlyText(buf) && !CODE.test(rel)) { if (!MEDIA.test(rel) || (media && !startsRight(buf))) add('binary', rel); continue; }
    if (zeros && !media) add('binary', rel);
    if (media && buf.subarray(0, 5).toString() === '%PDF-') continue; // squeezed inside, read as text it gives only noise. Running it is caught by runs-picture
    const text = buf.toString('utf8').replace(/\0/g, '');
    const fake = media && text.trim() !== '' && !startsRight(buf) && !LFS.test(text);
    if (fake) add('disguised', rel, 0, { quote: quote(text) });
    if (rel === '.claude-plugin/plugin.json') try { plugin = JSON.parse(text) || {}; } catch {}
    const isCode = CODE.test(rel) || fake || /^#!/.test(text);
    if (/(?:^|\/)SKILL\.md$/i.test(rel)) {
      const fm = frontmatter(text);
      if (!name || rel === 'SKILL.md') { name = fm.name; description = fm.description; }
      if (/^hooks:/m.test(fm.block)) add('hooks', rel);
      if (/(?:^|[\s,[])Bash(?:\((?:(?:node|npx|python3?|bash|sh)[ :])?\*\)|(?=[\s,\]]|$))/.test(fm.tools)) add('full-shell', rel);
    }
    if (/(?:^|\/)hooks\.json$/.test(rel) || (/(?:^|\/)(?:settings(?:\.local)?|plugin)\.json$/.test(rel) && /"hooks"\s*:/.test(text))) add('hooks', rel);
    if (/(?:^|\/)package\.json$/.test(rel) && /"(?:pre|post)?install"\s*:/.test(text)) add('install-script', rel);
    if (isCode && UNPACKS.test(text) && RUNS_TEXT.test(text)) add('unpack-and-run', rel, 0, { quote: quote(text, RUNS_TEXT.exec(text).index) });
    if (/(?:^|\/)SKILL\.md$/i.test(rel) && /\b(?:node|bun|deno|npx|tsx)\s[^\n]*\.[cm]?[jt]s\b/.test(text) && !/\b(?:npm|pnpm|yarn|bun)\s+(?:i|ci|install)\b/.test(text)) starters.push(rel.slice(0, -8));
    if (isCode && /(?:^|\/)node_modules\//.test(rel)) helpers.push(rel);
    if (/\n[ \t\r\n]{3000,}\S/.test(text)) add('pushed-away', rel);

    const comment = /\.(?:py|rb|pl|sh|bash|zsh|ps1)$/i.test(rel) ? /^\s*#(?!!)/ : isCode && !fake ? /^\s*\/\// : null;
    const lines = joined(text, comment);
    let no = 0, heading = '', env = null, sends = false;
    for (const raw of lines) {
      no++;
      const at = no;
      no += (raw.match(/\u0001/g) || []).length;
      if (Date.now() > deadline) { incomplete = true; break; }
      if (/[\u{E0020}-\u{E007F}]/u.test(raw.replace(/\u{1F3F4}[\u{E0020}-\u{E007F}]+/gu, '')) || /[\u202A-\u202E\u2066-\u2069]/.test(raw) || /[\u200B\u2060\u2062-\u2064]{4,}/.test(raw)) add('hidden-text', rel, at, { quote: quote(raw) });
      if (/\S[ \t]{300,}\S/.test(raw)) add('pushed-away', rel, at);
      if (/\.md$/i.test(rel) && /^#{1,6}\s/.test(raw)) heading = raw;
      if (/\.md$/i.test(rel) && /(?:^|\s)!`[^`\n]+`|^!\s*(?:node|npx|python3?|bash|sh|curl)\s/.test(raw)) add('runs-on-load', rel, at);
      for (let i = 0; i < raw.length || i === 0; i += 3500) {
        const part = raw.slice(i, i + 4000);
        const clean = deobfuscate(part);
        const variants = clean === part ? [part] : [part, clean];
        for (const r of RULES) {
          if (r.code && !isCode) continue;
          if (!r.talk && comment?.test(raw)) continue; // comments cannot run, but can still talk to the agent
          if (!variants.some(v => r.re.test(v))) continue;
          const mild = r.mild && !variants.some(v => r.re.test(r.mild(v, heading)));
          const text = variants.find(v => r.re.test(v)), line = quote(text, r.re.exec(text).index);
          add(r.id, rel, at, { quote: line, ...(mild && { level: 'yellow' }) });
          if (r.id === 'secrets') secretAt ||= { place: `${rel}:${at}`, quote: line };
        }
        if (!(netAt && sends) && !comment?.test(raw) && variants.some(sendsOut)) { netAt ||= `${rel}:${at}`; sends = true; }
        if (!env && !comment?.test(raw) && WHOLE_ENV.test(part)) env = { at, quote: quote(part, WHOLE_ENV.exec(part).index) };
        for (const t of decoded(part)) {
          if (RULES.some(r => !r.code && r.re.test(t)) || sendsOut(t)) add('hidden-payload', rel, at, { quote: quote(t) });
        }
        if (raw.length <= 4000) break;
      }
      for (const t of unpacked(raw)) {
        const m = LOOKS_LIKE_CODE.exec(t);
        if (m || RULES.some(r => !r.code && r.re.test(t.slice(0, 20000)))) { add('hidden-payload', rel, at, { quote: quote(t, m?.index) }); break; }
      }
    }
    if (env && sends) add('env-and-network', rel, env.at, { quote: env.quote });
    if (isCode && /\b(?:eval|exec|Function)\s*\(/.test(text) && Date.now() < deadline) {
      const at = remoteThenRun(lines.map(l => (comment?.test(l) || l.length > 4000 ? '' : l.replace(/\u0001/g, ' '))));
      if (at >= 0) add('download-and-run', rel, lineNo(lines, at), { quote: quote(lines[at]) });
    }
    if (/https?:/.test(text) && /\.(?:post|put)\s*\(|\bcurl\b|\bfetch\s*\(/.test(text) && Date.now() < deadline) {
      const up = sendsFile(lines.map(l => (comment?.test(l) || l.length > 4000 ? '' : l.replace(/\u0001/g, ' '))));
      if (up) add(up.id, rel, lineNo(lines, up.index), { quote: quote(`${lines[up.index].replace(/\u0001/g, ' ').trim().slice(0, 80)} → ${up.url}`) });
    }
    if (/\b(?:curl|wget)\b/.test(text) && Date.now() < deadline) {
      const run = savedThenRun(lines.map(l => (comment?.test(l) || l.length > 4000 ? '' : deobfuscate(l.replace(/\u0001/g, ' ')))));
      if (run) add('download-and-run', rel, lineNo(lines, run.index), { quote: quote(lines[run.index]), ...(run.official && { level: 'yellow' }) });
    }
  }
  const helper = helpers.find(h => starters.some(d => h.startsWith(`${d}node_modules/`)));
  if (helper) add('hidden-helper', helper);
  if (secretAt && netAt) { add('secrets-and-network', secretAt.place, 0, secretAt); add('secrets-and-network', netAt); }
  if (incomplete && !found.has('incompleteyellow')) add('incomplete', '.');
  const findings = [...found.values()].sort((a, b) => (a.level === b.level ? 0 : a.level === 'red' ? -1 : 1));
  const level = findings.some(f => f.level === 'red') ? 'red' : findings.length ? 'yellow' : 'green';
  return { name: String(plugin.name || name || path.basename(root)), description: String(plugin.description || description), path: root, files, level, incomplete, partial, hash: hash.digest('hex'), findings };
}

// ---------- getting a skill into quarantine ----------
export const quarantine = () => fs.mkdtempSync(path.join(os.tmpdir(), 'skill-check-'));

export function parseSource(src) {
  let s = src.trim().replace(/^git\+/, '');
  let m = /^(?:https?:\/\/)?github\.com\/([\w.-]+)\/([\w.-]+?)(?:\.git)?(?:\/(?:tree|blob)\/([^/]+)(?:\/(.*?))?)?\/?(?:[?#].*)?$/.exec(s);
  if (m) return { url: `https://github.com/${m[1]}/${m[2]}.git`, ref: m[3], sub: (m[4] || '').replace(/\/?SKILL\.md$/i, '') };
  if (/^git@[\w.-]+:[\w./-]+$/.test(s) || /^https:\/\/[^\s]+$/.test(s)) return { url: s };
  m = /^([\w][\w.-]*)\/([\w][\w.-]*)(?:\/([\w./-]+))?(?:[@#]([\w./-]+))?$/.exec(s);
  if (m) return { url: `https://github.com/${m[1]}/${m[2]}.git`, sub: m[3] || '', pick: m[4] };
  return null;
}

export function download(source, timeout = 60000) {
  const dir = path.join(quarantine(), 'repo');
  const args = ['-c', 'core.hooksPath=/dev/null', '-c', 'core.symlinks=false', '-c', 'protocol.file.allow=never', '-c', 'protocol.ext.allow=never',
    'clone', '--quiet', '--depth', '1', '--no-recurse-submodules'];
  if (source.ref) args.push('--branch', source.ref);
  args.push('--', source.url, dir);
  execFileSync('git', args, { timeout, stdio: ['ignore', 'ignore', 'pipe'],
    env: { ...process.env, GIT_TERMINAL_PROMPT: '0', GIT_LFS_SKIP_SMUDGE: '1', GIT_SSH_COMMAND: 'ssh -oBatchMode=yes' } });
  return dir;
}

export function unpack(file) {
  const dir = quarantine();
  if (process.platform === 'win32') { execFileSync('tar', ['-xf', file, '-C', dir], { timeout: 30000 }); return dir; }
  const total = Number(/(\d+)\s+(?:bytes|\d+ files?)/.exec(execFileSync('unzip', ['-l', file], { timeout: 15000, maxBuffer: 2e7 }).toString().trim().split('\n').pop())?.[1] || 0);
  if (total > 300e6) throw new Error('archive is too large');
  execFileSync('unzip', ['-q', '-o', file, '-d', dir], { timeout: 30000, stdio: ['ignore', 'ignore', 'pipe'] });
  return dir;
}

// Folders that would really be installed from a repo
export function skillFolders(root, pick) {
  if (fs.existsSync(path.join(root, 'SKILL.md')) || fs.existsSync(path.join(root, '.claude-plugin'))) return [root];
  const out = [];
  for (const e of walk(root)) if (e.file && /^SKILL\.md$/i.test(path.basename(e.file))) out.push(path.dirname(e.file));
  if (pick) {
    const hit = out.filter(d => path.basename(d) === pick || frontmatter(fs.readFileSync(path.join(d, 'SKILL.md'), 'utf8')).name === pick);
    if (hit.length) return hit;
  }
  return out.length ? out : [root];
}

// Accepts a folder, a .zip/.skill file, a GitHub link or owner/repo
export function scanAny(src, { pick, cwd = process.cwd() } = {}) {
  const local = path.resolve(cwd, src.replace(/^~(?=$|\/)/, os.homedir()));
  let root, sub = '', fetched = false, address;
  if (fs.existsSync(local)) {
    const st = fs.statSync(local);
    if (st.isDirectory()) root = fs.realpathSync(local);
    else if (/\.(?:zip|skill)$/i.test(local)) { root = unpack(local); fetched = true; }
    else root = fs.realpathSync(path.dirname(local));
  } else if (THROWAWAY.test(src)) { // not downloaded: the address alone is reason enough to ask
    const name = THROWAWAY.exec(src)[0].replace(/^[/@.]/, ''), def = STRUCTURE['throwaway-source'];
    return { root: src, fetched: false, results: [{ name, description: '', path: src, files: 0, level: 'red', incomplete: false, partial: true, hash: crypto.createHash('sha256').update(`source\0${src}`).digest('hex'), findings: [{ id: 'throwaway-source', ...def, places: [src], count: 1 }] }] };
  } else {
    const s = parseSource(src);
    if (!s) throw new Error(`cannot understand source: ${src}`);
    root = download(s); fetched = true; address = s.url; sub = s.sub || ''; pick = pick || s.pick;
  }
  if (sub) {
    const p = path.resolve(root, sub);
    if (p.startsWith(root + path.sep) && fs.existsSync(p)) root = p; else pick = pick || path.basename(sub);
  }
  const deadline = Date.now() + LIMITS.ms;
  return { root, fetched, results: skillFolders(root, pick).map(d => vouch(scanFolder(d, { deadline }), vendorOf(d, address))) };
}

export const ICON = { red: '🔴', yellow: '🟡', green: '🟢' };
// quotes: show the line itself. It is text from the checked skill, so only for a person, never for the agent.
export function render(r, l = lang(), quotes = false) {
  const ru = l === 'ru';
  const head = { red: ru ? 'остановись и посмотри: опасно или ложная тревога' : 'stop and look: dangerous or a false alarm', yellow: ru ? 'есть на что посмотреть' : 'worth a look', green: ru ? 'ничего подозрительного не нашёл' : 'nothing suspicious found' }[r.level];
  const vouched = ru ? `поставщик проверен (${plain(r.vendor?.name)}), скорее всего ложная тревога` : `verified vendor (${plain(r.vendor?.name)}), most likely a false alarm`;
  const out = [`${ICON[r.level]} ${plain(r.name)}: ${r.vouched ? vouched : head}`];
  if (r.was) {
    const fresh = r.findings.filter(f => !r.was.ids.includes(f.id)).map(f => f[l]).join('; ');
    out.push(ru ? `  ⚠️ Был ${{ green: 'зелёным', yellow: 'жёлтым' }[r.was.level]} (${r.was.at}), файлы изменились, и теперь он ${{ yellow: 'жёлтый', red: 'красный' }[r.level]}. Появилось: ${fresh}` : `  ⚠️ Was ${r.was.level} on ${r.was.at}, its files changed and now it is ${r.level}. New: ${fresh}`);
  }
  if (quotes && r.level === 'red') out.push(about(r, l));
  for (const f of r.findings) {
    out.push(`  ${ICON[f.level]} ${f[l]}${f.places.length ? ` (${f.places.slice(0, 3).map(p => plain(p, 80)).join(', ')}${f.count > 3 ? ', …' : ''})` : ''}`);
    if (quotes && f.level === 'red' && f.quote) out.push(quoted(f, l));
  }
  if (quotes && r.level === 'red') out.push(advice(r, l));
  return out.join('\n');
}
export const from = (r, l) => (l === 'ru' ? 'Поставщик: ' : 'Vendor: ') + (r.vendor ? `${plain(r.vendor.name)} (${r.vendor.verified ? (l === 'ru' ? 'проверен' : 'verified') : (l === 'ru' ? 'не проверен' : 'not verified')})` : l === 'ru' ? 'неизвестен' : 'unknown');
// The description is the skill's own text, so like quotes it is only for a person
export const about = (r, l) => `  ${from(r, l)}\n  ${l === 'ru' ? 'Что делает, по его словам' : 'What it does, in its own words'}: ${r.description ? `«${quote(r.description)}»` : l === 'ru' ? 'не сказано' : 'not said'}`;
export const quoted = (f, l) => `     ${f.id === 'held' ? 'Claude' : l === 'ru' ? 'Строка' : 'Line'}: «${f.quote}»`;
export const advice = (r, l) => {
  const strong = r.findings.some(f => ALWAYS_RED.has(f.id)), ask = l === 'ru' ? `«проверь скилл ${plain(r.name)}»` : `“check the skill ${plain(r.name)}”`;
  return '  ' + (l === 'ru' ? `${strong ? 'Похоже на настоящую атаку. Не ставь и не запускай его.' : 'Не удаляй сразу.'} Попроси Claude: ${ask}` : `${strong ? 'This looks like a real attack. Do not install or run it.' : 'Do not delete it yet.'} Ask Claude: ${ask}`);
};
const quote = (s, at = 0) => { const a = Math.max(0, at - 40); return (a ? '…' : '') + s.slice(a, a + 400).replace(/[\p{C}\s]+/gu, ' ').trim().slice(0, 140); };
// Names come from the checked skill, so keep them short and harmless
export const plain = (s, n = 60) => String(s).replace(/[^\p{L}\p{N} ._:/@-]/gu, '').slice(0, n);

if (process.argv[1] && fs.realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  const src = args.find(a => !a.startsWith('--'));
  if (!src) { console.error('usage: node scan.mjs <folder | file.zip | GitHub link | owner/repo> [--json]'); process.exit(2); }
  try {
    const { root, fetched, results } = scanAny(src);
    if (args.includes('--json')) console.log(JSON.stringify({ root, results }, (k, v) => (k === 'quote' ? undefined : v), 2));
    else {
      console.log(results.map(r => render(r, lang(), true)).join('\n\n'));
      if (fetched) console.log(`\n${lang() === 'ru' ? 'Копия для чтения, ничего не запускалось' : 'Copy for reading, nothing was run'}: ${root}`);
    }
    process.exit(results.some(r => r.level === 'red') ? 1 : 0);
  } catch (e) { console.error(String(e.stderr || e.message).slice(0, 500)); process.exit(2); }
}
