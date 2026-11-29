// Refreshes stars and archive status in public/assets/resources.json from the
// GitHub API, so the Resources page never shows stale numbers.
// Usage: node scripts/resources.mjs   (set GITHUB_TOKEN to avoid the 60/hour limit)
import fs from 'node:fs';
const file = new URL('../public/assets/resources.json', import.meta.url);
const data = JSON.parse(fs.readFileSync(file, 'utf8'));
const headers = { 'user-agent': 'sentinel-resources', accept: 'application/vnd.github+json' };
if (process.env.GITHUB_TOKEN) headers.authorization = 'Bearer ' + process.env.GITHUB_TOKEN;
let n = 0;
for (const g of data.groups) {
  for (const it of g.items) {
    const r = await fetch('https://api.github.com/repos/' + it.repo, { headers });
    if (!r.ok) { console.warn('skip', it.repo, r.status); continue; }
    const j = await r.json();
    it.stars = j.stargazers_count;
    if (j.archived) it.archived = true; else delete it.archived;
    n++;
  }
}
data.checked = new Date().toISOString().slice(0, 10);
fs.writeFileSync(file, JSON.stringify(data, null, 2) + '\n');
console.log(`refreshed ${n} repositories`);
