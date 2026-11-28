// Builds public/assets/catalog.json: every detection rule the engine has,
// read from the Go source (analysers) and internal/waf/rules.json.
import fs from 'node:fs';
import path from 'node:path';
const root = path.resolve(path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1')), '../..');
const out = new Map();
const sev = { Critical: 5, Error: 4, Warning: 3, Notice: 2 };
for (const f of fs.readdirSync(path.join(root, 'internal/detect'))) {
  if (!f.endsWith('.go') || f.endsWith('_test.go')) continue;
  const src = fs.readFileSync(path.join(root, 'internal/detect', f), 'utf8');
  for (const m of src.matchAll(/hs\.add\((\d+),\s*"([a-z-]+)",\s*(\w+),\s*(\d+),\s*"([^"]*)"/g)) {
    const id = Number(m[1]);
    if (!out.has(id)) out.set(id, { id, category: m[2], score: sev[m[3]] ?? 0, paranoia: Number(m[4]), name: m[5].replace(/\s+$/, '').replace(/ '$/, ''), source: 'internal/detect/' + f });
  }
}
for (const r of JSON.parse(fs.readFileSync(path.join(root, 'internal/waf/rules.json'), 'utf8'))) {
  out.set(r.id, { id: r.id, category: r.category, score: r.score || 5, paranoia: r.paranoia || 1, name: r.name, pattern: r.pattern, source: 'internal/waf/rules.json' });
}
const list = [...out.values()].sort((a, b) => a.id - b.id);
fs.writeFileSync(path.join(root, 'console/public/assets/catalog.json'), JSON.stringify(list, null, 1));
console.log(`catalog.json: ${list.length} rules`);
