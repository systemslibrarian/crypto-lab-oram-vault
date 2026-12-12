/** Measure baseline initial assets separately from lazy Python/ORAM assets. */
import { gzipSync } from 'node:zlib';
import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { basename, join, relative, resolve } from 'node:path';
import { execFileSync } from 'node:child_process';

const root = resolve(new URL('..', import.meta.url).pathname);
const baselineRoot = resolve(process.argv[2] ?? '');
if (!process.argv[2] || !statSync(join(baselineRoot, 'dist')).isDirectory()) {
  throw new Error('Pass a built baseline checkout: node tools/measure-assets.mjs /path/to/baseline');
}

const list = (directory) => readdirSync(directory, { recursive: true, withFileTypes: true })
  .filter((entry) => entry.isFile())
  .map((entry) => join(entry.parentPath, entry.name));

function initialFiles(project) {
  const dist = join(project, 'dist');
  return [join(dist, 'index.html'), ...list(join(dist, 'assets')).filter((file) => /^index-.*\.(js|css)$/.test(basename(file)))];
}

function item(project, file) {
  const bytes = readFileSync(file);
  return { file: relative(join(project, 'dist'), file), raw: bytes.length, gzip: gzipSync(bytes).length };
}

function group(project, files) {
  const entries = files.map((file) => item(project, file));
  return {
    files: entries,
    raw: entries.reduce((sum, entry) => sum + entry.raw, 0),
    gzip: entries.reduce((sum, entry) => sum + entry.gzip, 0),
  };
}

const currentInitial = group(root, initialFiles(root));
const baselineInitial = group(baselineRoot, initialFiles(baselineRoot));
const deferredFiles = [
  ...list(join(root, 'dist/pyodide')),
  ...list(join(root, 'dist/assets')).filter((file) => /^(runtime|oram-worker)-.*\.js$/.test(basename(file))),
];
const evidence = {
  schema: 1,
  measuredUtc: new Date().toISOString(),
  baselineCommit: execFileSync('git', ['-C', baselineRoot, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim(),
  implementationCommit: execFileSync('git', ['-C', root, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim(),
  measurement: 'Raw file bytes and gzipSync bytes. Initial includes HTML and index JS/CSS; lazy Python and ORAM worker assets are separate.',
  baselineInitial,
  currentInitial,
  initialIncrease: {
    raw: currentInitial.raw - baselineInitial.raw,
    gzip: currentInitial.gzip - baselineInitial.gzip,
  },
  deferredRuntime: group(root, deferredFiles),
  pythonKit: item(root, join(root, 'dist/oram-vault-python-kit.zip')),
};

writeFileSync(join(root, 'docs/evidence/asset-sizes.json'), `${JSON.stringify(evidence, null, 2)}\n`);
console.log(JSON.stringify({ initialIncrease: evidence.initialIncrease, deferredRuntime: { raw: evidence.deferredRuntime.raw, gzip: evidence.deferredRuntime.gzip } }));
