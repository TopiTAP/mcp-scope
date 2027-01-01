import { spawnSync } from 'node:child_process';
import { readdirSync } from 'node:fs';
import { join, resolve } from 'node:path';

function collectTestFiles(dir) {
  const files = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const fullPath = join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...collectTestFiles(fullPath));
    } else if (entry.isFile() && /\.test\.m?js$/i.test(entry.name)) {
      files.push(fullPath);
    }
  }
  return files;
}

const testRoot = resolve(process.cwd(), 'dist-test', 'test');
const testFiles = collectTestFiles(testRoot);
if (testFiles.length === 0) {
  console.error(`No compiled test files found under ${testRoot}`);
  process.exit(1);
}

const coverage = process.argv.includes('--coverage');
if (coverage && Number(process.versions.node.split('.')[0]) < 22) {
  console.error('Coverage reporting requires Node.js 22 or newer; the test suite itself supports Node.js 20. Run npm run test:coverage with Node.js 22+.');
  process.exit(2);
}
const res = spawnSync(process.execPath, [
  ...(coverage ? ['--experimental-test-coverage'] : []),
  '--test',
  ...testFiles,
], {
  stdio: 'inherit',
});
process.exit(res.status ?? 1);
