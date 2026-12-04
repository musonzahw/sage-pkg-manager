import fs from 'fs';
import path from 'path';
import * as tar from 'tar';

export interface MirroredPackageVersion {
  name: string;
  version: string;
  storeDir: string;
  unpackedBytes: number;
  fileCount: number;
  tarballFilename: string;
  packageJson: Record<string, unknown>;
}

export interface RegistryMirrorStatus {
  enabled: boolean;
  mountPath: string;
  storeDir: string;
  packageCount: number;
  versionCount: number;
  totalBytes: number;
  startedAt?: string;
  packages: Array<{
    name: string;
    versions: string[];
    latest: string;
    totalBytes: number;
  }>;
}

let mirrorEnabled = true;
let mirrorStartedAt = new Date().toISOString();

function dirStats(dir: string): { bytes: number; files: number } {
  let bytes = 0;
  let files = 0;
  const walk = (cur: string) => {
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(cur, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      const abs = path.join(cur, entry.name);
      if (entry.isDirectory()) {
        walk(abs);
      } else if (entry.isFile()) {
        files += 1;
        try {
          bytes += fs.statSync(abs).size;
        } catch {
          // Ignore stat failures
        }
      }
    }
  };
  walk(dir);
  return { bytes, files };
}

export function scanStorePackages(storeDir: string): Map<string, MirroredPackageVersion[]> {
  const byName = new Map<string, MirroredPackageVersion[]>();
  if (!fs.existsSync(storeDir)) return byName;

  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(storeDir, { withFileTypes: true });
  } catch {
    return byName;
  }

  for (const entry of entries) {
    if (!entry.isDirectory()) continue;
    const pkgDir = path.join(storeDir, entry.name);
    const pkgJsonPath = path.join(pkgDir, 'package.json');
    if (!fs.existsSync(pkgJsonPath)) continue;

    try {
      const raw = JSON.parse(fs.readFileSync(pkgJsonPath, 'utf-8')) as Record<string, unknown>;
      const name = typeof raw.name === 'string' ? raw.name : '';
      const version = typeof raw.version === 'string' ? raw.version : '';
      if (!name || !version) continue;
      const stats = dirStats(pkgDir);
      const shortName = name.includes('/') ? name.split('/')[1] : name;
      const item: MirroredPackageVersion = {
        name,
        version,
        storeDir: pkgDir,
        unpackedBytes: stats.bytes,
        fileCount: stats.files,
        tarballFilename: `${shortName}-${version}.tgz`,
        packageJson: raw,
      };
      const list = byName.get(name) ?? [];
      if (!list.some((x) => x.version === version)) {
        list.push(item);
        byName.set(name, list);
      }
    } catch {
      // Skip malformed package manifests
    }
  }

  return byName;
}

export function setRegistryMirrorEnabled(enabled: boolean): void {
  mirrorEnabled = enabled;
  if (enabled) {
    mirrorStartedAt = new Date().toISOString();
  }
}

export function isRegistryMirrorEnabled(): boolean {
  return mirrorEnabled;
}

export function getRegistryMirrorStatus(storeDir: string): RegistryMirrorStatus {
  const scanned = scanStorePackages(storeDir);
  let versionCount = 0;
  let totalBytes = 0;
  const packages: RegistryMirrorStatus['packages'] = [];

  for (const [name, versions] of Array.from(scanned.entries()).sort((a, b) => a[0].localeCompare(b[0]))) {
    const sortedVers = versions.map((v) => v.version).sort();
    const pkgBytes = versions.reduce((acc, v) => acc + v.unpackedBytes, 0);
    versionCount += versions.length;
    totalBytes += pkgBytes;
    packages.push({
      name,
      versions: sortedVers,
      latest: sortedVers[sortedVers.length - 1] ?? '0.0.0',
      totalBytes: pkgBytes,
    });
  }

  return {
    enabled: mirrorEnabled,
    mountPath: '/registry-mirror',
    storeDir,
    packageCount: packages.length,
    versionCount,
    totalBytes,
    startedAt: mirrorEnabled ? mirrorStartedAt : undefined,
    packages,
  };
}

export function buildPackumentFromStore(
  storeDir: string,
  packageName: string,
  baseUrl: string,
): Record<string, unknown> | null {
  const scanned = scanStorePackages(storeDir);
  const versions = scanned.get(packageName);
  if (!versions || versions.length === 0) return null;

  const versionsMap: Record<string, unknown> = {};
  const sorted = [...versions].sort((a, b) => a.version.localeCompare(b.version));
  for (const v of sorted) {
    const encodedPkg = packageName.startsWith('@')
      ? `@${encodeURIComponent(packageName.slice(1).split('/')[0])}/${encodeURIComponent(packageName.split('/')[1] ?? '')}`
      : encodeURIComponent(packageName);
    versionsMap[v.version] = {
      ...v.packageJson,
      name: v.name,
      version: v.version,
      dist: {
        tarball: `${baseUrl.replace(/\/$/, '')}/${encodedPkg}/-/${v.tarballFilename}`,
        unpackedSize: v.unpackedBytes,
        fileCount: v.fileCount,
      },
    };
  }
  const latest = sorted[sorted.length - 1]?.version ?? '0.0.0';
  return {
    name: packageName,
    'dist-tags': { latest },
    versions: versionsMap,
  };
}

export async function createMirroredTarballBuffer(
  storeDir: string,
  packageName: string,
  tarballFile: string,
): Promise<Buffer | null> {
  const scanned = scanStorePackages(storeDir);
  const versions = scanned.get(packageName);
  if (!versions) return null;
  const match = versions.find((v) => v.tarballFilename === tarballFile);
  if (!match) return null;

  const tempTgz = path.join(storeDir, `.mirror-${Date.now()}-${Math.random().toString(36).slice(2, 6)}.tgz`);
  try {
    await tar.create(
      {
        gzip: true,
        file: tempTgz,
        cwd: match.storeDir,
        prefix: 'package',
      },
      ['.'],
    );
    return fs.readFileSync(tempTgz);
  } finally {
    try {
      fs.unlinkSync(tempTgz);
    } catch {
      // Ignore cleanup failures
    }
  }
}
