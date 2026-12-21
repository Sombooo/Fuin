#!/usr/bin/env node
'use strict';

/**
 * FUIN - Zero-Dependency SBOM Generator (CycloneDX 1.5 + SPDX 2.3)
 * Uses npm's built-in `npm sbom --omit=dev` command with strict format validation.
 *
 * Usage:
 *   node scripts/generate_sbom.js [outputDir]
 */

const { execFileSync } = require('child_process');
const fs = require('fs');
const path = require('path');

const ROOT_DIR = path.resolve(__dirname, '..');
const ALLOWED_FORMATS = new Set(['cyclonedx', 'spdx']);

function runNpmSbom(format) {
  if (!ALLOWED_FORMATS.has(format)) {
    throw new Error(`Unsupported SBOM format: ${format}`);
  }

  const args = ['sbom', `--sbom-format=${format}`, '--omit=dev'];
  const opts = {
    cwd: ROOT_DIR,
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
  };

  if (process.env.npm_execpath && process.env.npm_execpath.endsWith('.js')) {
    return execFileSync(process.execPath, [process.env.npm_execpath, ...args], opts);
  }
  if (process.platform === 'win32') {
    return execFileSync('cmd.exe', ['/d', '/s', '/c', 'npm', ...args], opts);
  }
  return execFileSync('npm', args, opts);
}

function generateSbomBundle(outputDir) {
  const targetDir = path.resolve(outputDir || path.join(ROOT_DIR, 'dist'));
  fs.mkdirSync(targetDir, { recursive: true });

  const cdxRaw = runNpmSbom('cyclonedx');
  const cdx = JSON.parse(cdxRaw);
  if (!cdx || cdx.bomFormat !== 'CycloneDX' || typeof cdx.specVersion !== 'string') {
    throw new Error('Generated CycloneDX SBOM failed schema check (missing bomFormat/specVersion)');
  }

  const spdxRaw = runNpmSbom('spdx');
  const spdx = JSON.parse(spdxRaw);
  if (!spdx || typeof spdx.spdxVersion !== 'string' || !spdx.spdxVersion.startsWith('SPDX-')) {
    throw new Error('Generated SPDX SBOM failed schema check (missing/invalid spdxVersion)');
  }

  const cdxPath = path.join(targetDir, 'fuin-sbom.cdx.json');
  const spdxPath = path.join(targetDir, 'fuin-sbom.spdx.json');

  fs.writeFileSync(cdxPath, JSON.stringify(cdx, null, 2) + '\n', 'utf8');
  fs.writeFileSync(spdxPath, JSON.stringify(spdx, null, 2) + '\n', 'utf8');

  const cdxCount = Array.isArray(cdx.components) ? cdx.components.length : 0;
  const spdxCount = Array.isArray(spdx.packages) ? spdx.packages.length : 0;

  return {
    cdxPath,
    cdxSpec: cdx.specVersion,
    cdxComponents: cdxCount,
    spdxPath,
    spdxVersion: spdx.spdxVersion,
    spdxPackages: spdxCount,
  };
}

if (require.main === module) {
  const outArg = process.argv[2];
  const res = generateSbomBundle(outArg);
  console.log(`✓ Generated CycloneDX ${res.cdxSpec} SBOM (${res.cdxComponents} components): ${res.cdxPath}`);
  console.log(`✓ Generated ${res.spdxVersion} SBOM (${res.spdxPackages} packages): ${res.spdxPath}`);
}

module.exports = { generateSbomBundle };
