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

const res = spawnSync(process.execPath, ['--test', ...testFiles], {
  stdio: 'inherit',
});
process.exit(res.status ?? 1);
