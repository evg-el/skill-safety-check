// Who a skill comes from. Taken from the download address and from Claude Code's own records, never from the skill: it can claim any name.
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { parseSource } from './scan.mjs';
import { STRUCTURE, ALWAYS_RED } from './rules.mjs';

// GitHub organisations with a verified domain (checked 2026-12-23) that publish their own skills
const VERIFIED = new Set(['anthropics', 'aws', 'awslabs', 'azure', 'figma', 'getsentry', 'google', 'hashicorp', 'huggingface', 'microsoft', 'openai', 'supabase', 'vercel', 'vercel-labs']);

const PLUGINS = path.join(process.env.CLAUDE_CONFIG_DIR || path.join(os.homedir(), '.claude'), 'plugins');
const json = p => { try { return JSON.parse(fs.readFileSync(p, 'utf8')); } catch { return null; } };
const real = p => { try { return fs.realpathSync(p); } catch { return null; } };

function fromAddress(address) {
  const m = /^https:\/\/github\.com\/([\w.-]+)\/([\w.-]+)\.git$/.exec(parseSource(String(address || ''))?.url || '');
  return m && { name: `${m[1]}/${m[2]}`, verified: VERIFIED.has(m[1].toLowerCase()) };
}
const marketRepo = m => fromAddress(m?.source?.source === 'github' ? m.source.repo : m?.source?.url);

export function vendorOf(root, address) {
  if (address) return fromAddress(address);
  const at = real(root), markets = json(path.join(PLUGINS, 'known_marketplaces.json')) || {};
  if (!at) return null;
  for (const m of Object.values(markets)) {
    const home = m?.installLocation && real(m.installLocation);
    if (home && (at === home || at.startsWith(home + path.sep))) return marketRepo(m);
  }
  for (const [id, list] of Object.entries(json(path.join(PLUGINS, 'installed_plugins.json'))?.plugins || {})) {
    if (![].concat(list).some(p => p?.installPath && real(p.installPath) === at)) continue;
    const cut = id.lastIndexOf('@'), m = markets[id.slice(cut + 1)];
    // A catalogue also lists other people's plugins: then the vendor is where the files come from, not the catalogue
    const source = m && json(path.join(m.installLocation, '.claude-plugin/marketplace.json'))?.plugins?.find(p => p.name === id.slice(0, cut))?.source;
    return typeof source === 'string' ? marketRepo(m) : source ? fromAddress(source.source === 'github' ? source.repo : source.url) : null;
  }
  return null;
}

const COMPANY = /(?:^|[^a-z])(?:anthropic|aws|azure|figma|google|hashicorp|huggingface|microsoft|openai|supabase|vercel)(?:$|[^a-z])/i;

export function vouch(r, vendor) {
  if (vendor && !vendor.verified && COMPANY.test(r.name)) {
    const { level, en, ru } = STRUCTURE['borrowed-name'];
    r = { ...r, level: r.level === 'green' ? level : r.level, findings: [...r.findings, { id: 'borrowed-name', level, en, ru, places: [vendor.name], count: 1 }] };
  }
  if (!vendor?.verified || r.level !== 'red' || r.findings.some(f => ALWAYS_RED.has(f.id))) return { ...r, vendor };
  return { ...r, vendor, vouched: true, level: 'yellow', findings: r.findings.map(f => ({ ...f, level: 'yellow' })) };
}
