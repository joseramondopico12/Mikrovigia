'use strict';

const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

const rootDir = path.resolve(__dirname, '..');
const targetDirs = ['lib', 'public', 'test', 'scripts'];
const files = [path.join(rootDir, 'server.js')];

function collectJsFiles(dir) {
  if (!fs.existsSync(dir)) return;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === 'vendor' || entry.name === 'node_modules') continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      collectJsFiles(full);
    } else if (entry.isFile() && entry.name.endsWith('.js')) {
      files.push(full);
    }
  }
}

for (const d of targetDirs) {
  collectJsFiles(path.join(rootDir, d));
}

let errors = 0;
for (const file of files) {
  const rel = path.relative(rootDir, file).replace(/\\/g, '/');
  const isFrontendEsm = rel.startsWith('public/');
  const content = isFrontendEsm ? fs.readFileSync(file, 'utf8') : '';
  try {
    if (isFrontendEsm) {
      execFileSync(process.execPath, ['--input-type=module', '--check'], {
        input: content,
        stdio: ['pipe', 'pipe', 'pipe'],
      });
    } else {
      execFileSync(process.execPath, ['--check', file], { stdio: 'pipe' });
    }
  } catch (err) {
    errors += 1;
    console.error(`[LINT] Syntax error in ${rel}:\n${err.stderr?.toString() || err.message}`);
  }

  if (isFrontendEsm) {
    if (/\bwindow\.__[A-Za-z0-9_]+/.test(content)) {
      errors += 1;
      console.error(`[LINT] Forbidden window.__* coupling found in ${rel}`);
    }
    if (/\bwindow\.lookupMacVendor\b/.test(content)) {
      errors += 1;
      console.error(`[LINT] Invalid window.lookupMacVendor reference found in ${rel}`);
    }
    if (/\b(?:window\.)?(?:confirm|alert|prompt)\s*\(/.test(content)) {
      errors += 1;
      console.error(`[LINT] Native blocking dialog (confirm/alert/prompt) found in ${rel}`);
    }
    if (/\bstyle\s*=\s*["'`]/.test(content)) {
      errors += 1;
      console.error(`[LINT] Inline style attribute violates strict CSP in ${rel}`);
    }
  }
}

const eslintBin = path.join(rootDir, 'node_modules', '.bin', process.platform === 'win32' ? 'eslint.cmd' : 'eslint');
if (fs.existsSync(eslintBin) || process.env.RUN_ESLINT === 'true') {
  try {
    const cmd = fs.existsSync(eslintBin) ? eslintBin : 'npx';
    const args = fs.existsSync(eslintBin)
      ? ['--config', 'eslint.config.mjs', 'server.js', 'lib', 'scripts', 'test', 'public']
      : ['--yes', 'eslint@9.17.0', '--config', 'eslint.config.mjs', 'server.js', 'lib', 'scripts', 'test', 'public'];
    execFileSync(cmd, args, { cwd: rootDir, stdio: 'inherit' });
  } catch (err) {
    errors += 1;
    console.error(`[LINT] ESLint check failed: ${err.message}`);
  }
}

const indexHtmlPath = path.join(rootDir, 'public', 'index.html');
if (fs.existsSync(indexHtmlPath)) {
  const html = fs.readFileSync(indexHtmlPath, 'utf8');
  if (/\sstyle\s*=\s*["']/.test(html)) {
    errors += 1;
    console.error('[LINT] Inline style attribute violates strict CSP in public/index.html');
  }
  if (/\son(click|change|input|submit|load|error)\s*=\s*["']/i.test(html)) {
    errors += 1;
    console.error('[LINT] Inline event handler violates strict CSP in public/index.html');
  }
}

if (errors > 0) {
  console.error(`[LINT] Failed with ${errors} error(s).`);
  process.exit(1);
}

console.log(`[LINT] Passed (${files.length} JS files checked).`);
