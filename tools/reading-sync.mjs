/** Keep README citations rendered from the same JSON module as the page. */
import { readFileSync, writeFileSync } from 'node:fs';

const data = JSON.parse(readFileSync(new URL('../src/reading-data.json', import.meta.url), 'utf8'));
const markdown = Object.entries(data.papers).map(([key, paper]) => {
  const exhibitIds = Object.keys(data.exhibits).filter((id) =>
    data.exhibits[id].some((entry) => entry.paper === key),
  );
  const exhibits = exhibitIds.map((id) => data.labels[id] ?? id);
  const notes = exhibitIds.flatMap((id) =>
    data.exhibits[id].filter((entry) => entry.paper === key).map((entry) => `${data.labels[id] ?? id}: ${entry.why}`),
  );
  const label = paper.doi ? `doi:${paper.doi}` : 'Official source (no DOI)';
  const href = paper.doi ? `https://doi.org/${paper.doi}` : paper.url;
  return `- **${exhibits.join(', ')}.** ${paper.cite}. [${label}](${href}) — ${notes.join(' ')} (Catalog ${paper.library}; Crossref checked ${paper.checkedUtc.slice(0, 10)}.)`;
}).join('\n') + '\n';

const path = new URL('../README.md', import.meta.url);
const before = readFileSync(path, 'utf8');
const start = '<!-- BEGIN GENERATED FURTHER READING -->';
const end = '<!-- END GENERATED FURTHER READING -->';
if (!before.includes(start) || !before.includes(end)) throw new Error('Missing reading generation markers.');
const expected = `${start}\n\n${markdown}\n${end}`;
const after = before.slice(0, before.indexOf(start)) + expected + before.slice(before.indexOf(end) + end.length);
if (process.argv[2] === 'write') writeFileSync(path, after);
else if (before !== after) throw new Error('README reading is stale: node tools/reading-sync.mjs write');
console.log('Further reading README matches the authoritative data.');
