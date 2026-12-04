#!/usr/bin/env node
import fs from 'fs';
import path from 'path';
import semver from 'semver';

const root = process.cwd();
const arg = process.argv[2];

if (!arg || arg === '-h' || arg === '--help') {
  console.log('Usage: npm run release:bump -- <patch|minor|major|X.Y.Z>');
  process.exit(arg ? 0 : 1);
}

const cargoPath = path.join(root, 'backend', 'sage-rust', 'Cargo.toml');
const pkgPath = path.join(root, 'frontend', 'package.json');
const formulaPath = path.join(root, 'backend', 'Formula', 'sage.rb');
const rootReadmePath = path.join(root, 'README.md');
const rustReadmePath = path.join(root, 'backend', 'sage-rust', 'README.md');
const changelogPath = path.join(root, 'CHANGELOG.md');

const cargoRaw = fs.readFileSync(cargoPath, 'utf-8');
const currentMatch = /^version\s*=\s*"([^"]+)"/m.exec(cargoRaw);
if (!currentMatch) {
  console.error('Could not find version in backend/sage-rust/Cargo.toml');
  process.exit(1);
}
const currentVersion = currentMatch[1];

let nextVersion;
if (arg === 'patch' || arg === 'minor' || arg === 'major') {
  nextVersion = semver.inc(currentVersion, arg);
} else {
  const cleaned = semver.valid(arg.replace(/^v/, ''));
  if (!cleaned) {
    console.error(`Invalid version or bump type: "${arg}". Use patch, minor, major, or X.Y.Z.`);
    process.exit(1);
  }
  nextVersion = cleaned;
}

if (!nextVersion) {
  console.error(`Failed to compute next version from "${currentVersion}"`);
  process.exit(1);
}

// 1. Update backend/sage-rust/Cargo.toml
fs.writeFileSync(
  cargoPath,
  cargoRaw.replace(/^version\s*=\s*"[^"]+"/m, `version = "${nextVersion}"`),
  'utf-8',
);

// 2. Update package.json
const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf-8'));
pkg.version = nextVersion;
fs.writeFileSync(pkgPath, `${JSON.stringify(pkg, null, 2)}\n`, 'utf-8');

// 3. Update Formula/sage.rb
if (fs.existsSync(formulaPath)) {
  let formula = fs.readFileSync(formulaPath, 'utf-8');
  formula = formula
    .replace(/version\s+"[^"]+"/, `version "${nextVersion}"`)
    .replace(/\/releases\/download\/v[^/]+\//g, `/releases/download/v${nextVersion}/`);
  fs.writeFileSync(formulaPath, formula, 'utf-8');
}

// 4. Update README tag references
for (const readme of [rootReadmePath, rustReadmePath]) {
  if (fs.existsSync(readme)) {
    let text = fs.readFileSync(readme, 'utf-8');
    text = text
      .replace(/musonzahw\/sage@v[0-9]+\.[0-9]+\.[0-9]+/g, `musonzahw/sage@v${nextVersion}`)
      .replace(/Install the CLI \(`v[0-9]+\.[0-9]+\.[0-9]+`\)/g, `Install the CLI (\`v${nextVersion}\`)`);
    fs.writeFileSync(readme, text, 'utf-8');
  }
}

// 5. Update CHANGELOG.md
if (fs.existsSync(changelogPath)) {
  const today = new Date().toISOString().slice(0, 10);
  const changelog = fs.readFileSync(changelogPath, 'utf-8');
  if (!changelog.includes(`## [${nextVersion}]`)) {
    const marker = '## [Unreleased]';
    const insertion = `${marker}\n\n## [${nextVersion}] - ${today}\n\n- Release v${nextVersion}\n`;
    const updatedChangelog = changelog.includes(marker)
      ? changelog.replace(marker, insertion)
      : `${insertion}\n${changelog}`;
    fs.writeFileSync(changelogPath, updatedChangelog, 'utf-8');
  }
}

console.log(`Bumped Sage version: ${currentVersion} -> ${nextVersion}`);
console.log('Next steps:');
console.log(`  git add -A`);
console.log(`  git commit -m "chore(release): v${nextVersion}"`);
console.log(`  git tag -a v${nextVersion} -m "Sage v${nextVersion}"`);
console.log(`  git push origin main --tags`);
