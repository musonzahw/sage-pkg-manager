import { spawn } from 'child_process';
import crypto from 'crypto';
import express from 'express';
import fs from 'fs';
import os from 'os';
import path from 'path';
import semver from 'semver';
import * as tar from 'tar';
import {
  ensureWorkspaceTests,
  getWorkspaceDir,
  getWorkspaceFiles,
  resolveSafeWorkspacePath,
  runWorkspaceTests,
} from './server-lib/testRunner.ts';
import { runWorkspaceFormat, runWorkspaceLint } from './server-lib/linter.ts';
import {
  addWorkspaceSubPackage,
  applyUnifiedPatchToDir,
  approveTrustedBuilds,
  auditPeerDependencies,
  checkOutdatedPackages,
  checkRegistryWhoami,
  clearRemoteCacheEntries,
  commitPatchWorkspace,
  createMonorepoProject,
  createPatchFileForPackage,
  dedupeLockfile,
  detectAndLoadWorkspaceLockfile,
  generateDefaultSageWorkspaceYaml,
  generateSarifReport,
  getRegistryAndAuthForPackage,
  getRemoteCacheArtifact,
  importExternalLockfile,
  listRemoteCacheEntries,
  loadSageWorkspaceConfig,
  loadWorkspaceCatalogs,
  loadWorkspaceNpmrc,
  packWorkspaceTarball,
  preparePatchWorkspace,
  publishWorkspacePackage,
  putRemoteCacheArtifact,
  releaseMonorepoWorkspaces,
  resolveCatalogRange,
  runCompatBenchmarks,
  runComplianceGate,
  runEphemeralDlx,
  runLicenseAndProvenancePolicyCheck,
  runPackageTrustedLifecycleHooks,
  runRecursiveWorkspaceScript,
  runSecurityAudit,
  runWorkspaceScriptSafe,
  saveSageWorkspaceYaml,
  saveWorkspaceNpmrc,
  seedMonorepoWorkspacesIfNeeded,
  shouldPublicHoist,
  summarizeLicensesAndSbom,
  toMaskedNpmrc,
  validateRegistryUrl,
  verifyFrozenLockfile,
  verifyLockfileProvenanceAndSignatures,
  type EnterpriseLockfile,
  type EnterprisePackageJson,
  type GateSeverityThreshold,
  type ImporterLock,
  type LockfileSourceMode,
  type ParsedNpmrc,
  type WorkspaceSubPackage,
} from './server-lib/enterprise.ts';
import { bundleProject, runTypeScriptFile } from './server-lib/runtime.ts';
import {
  listDevServers,
  removeDevServer,
  startDevServer,
  stopDevServer,
} from './server-lib/devManager.ts';
import {
  buildPackumentFromStore,
  createMirroredTarballBuffer,
  getRegistryMirrorStatus,
  isRegistryMirrorEnabled,
  setRegistryMirrorEnabled,
} from './server-lib/registryMirror.ts';

interface RegistryDist {
  tarball: string;
  shasum?: string;
  integrity?: string;
  unpackedSize?: number;
  attestations?: {
    url?: string;
    provenance?: {
      predicateType?: string;
    };
  };
  signatures?: Array<{ keyid?: string; sig?: string }>;
}

interface RegistryVersion {
  version: string;
  license?: string | { type?: string };
  scripts?: Record<string, string>;
  dependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
  peerDependencies?: Record<string, string>;
  peerDependenciesMeta?: Record<string, { optional?: boolean }>;
  bundledDependencies?: string[];
  bundleDependencies?: string[];
  os?: string[];
  cpu?: string[];
  bin?: string | Record<string, string>;
  dist: RegistryDist;
}

interface RegistryPackage {
  name: string;
  'dist-tags'?: Record<string, string>;
  versions?: Record<string, RegistryVersion>;
  time?: Record<string, string>;
}

type PackageJson = EnterprisePackageJson;

interface LockedPackage {
  name: string;
  version: string;
  tarball: string;
  integrity?: string;
  shasum?: string;
  license?: string;
  hasInstallScript?: boolean;
  hasProvenance?: boolean;
  attestationsUrl?: string;
  patched?: boolean;
  patchPath?: string;
  unpackedSize?: number;
  tarballSize?: number;
  fileCount?: number;
  cached?: boolean;
  bin?: Record<string, string>;
  dependencies: Record<string, string>;
  optionalDependencies?: Record<string, string>;
  peerDependencies?: Record<string, string>;
  resolvedDependencies?: Record<string, string>;
  resolvedOptionalDependencies?: Record<string, string>;
  resolvedPeerDependencies?: Record<string, string>;
  isDirect: boolean;
  isDev: boolean;
  isOptional?: boolean;
  isPeer?: boolean;
  isWorkspace?: boolean;
  isLocalLink?: boolean;
  sourceKind?: string;
  peerId?: string;
  workspacePath?: string;
}

interface CachedPackageMeta {
  name: string;
  version: string;
  tarballSize: number;
  unpackedSize: number;
  fileCount: number;
  integrity?: string;
  verified: boolean;
  license?: string;
  hasInstallScript?: boolean;
}

interface SymlinkEntry {
  linkPath: string;
  targetPath: string;
  kind: 'direct' | 'bin' | 'transitive';
  packageKey: string;
}

const NPM_REGISTRY = 'https://registry.npmjs.org';
const CACHE_TTL_MS = 10 * 60 * 1000;
const MAX_RESOLVED_PACKAGES = 5000;
const RESOLVE_CONCURRENCY = 24;
const FETCH_CONCURRENCY = 24;

const STORE_ROOT = path.join(os.tmpdir(), 'sage-store', 'v1');
const METADATA_CACHE_DIR = path.join(os.tmpdir(), 'sage-store', 'cache', 'metadata');
const WORKSPACES_ROOT = path.join(os.tmpdir(), 'sage-workspaces');

const registryCache = new Map<string, { data: RegistryPackage; fetchedAt: number }>();
const inflightRegistry = new Map<string, Promise<RegistryPackage>>();
const inflightTarballs = new Map<
  string,
  Promise<{
    tarballSize: number;
    unpackedSize: number;
    fileCount: number;
    source: 'reused' | 'downloaded';
    verified: boolean;
    license?: string;
    hasInstallScript?: boolean;
  }>
>();

function ensureStoreRoot(): string {
  fs.mkdirSync(STORE_ROOT, { recursive: true });
  return STORE_ROOT;
}

function getMetadataCachePath(cacheKey: string): string {
  fs.mkdirSync(METADATA_CACHE_DIR, { recursive: true });
  const digest = crypto.createHash('sha256').update(cacheKey).digest('hex').slice(0, 32);
  return path.join(METADATA_CACHE_DIR, `${digest}.json`);
}

function getPackageStoreDir(name: string, version: string): string {
  const safeId = `${name.replace(/\//g, '+')}@${version}`;
  return path.join(ensureStoreRoot(), safeId);
}

function countFilesAndBytes(dir: string): { fileCount: number; totalBytes: number } {
  if (!fs.existsSync(dir)) return { fileCount: 0, totalBytes: 0 };
  let fileCount = 0;
  let totalBytes = 0;

  const walk = (current: string) => {
    for (const entry of fs.readdirSync(current, { withFileTypes: true })) {
      if (entry.name === '.sage-meta.json') continue;
      const fullPath = path.join(current, entry.name);
      if (entry.isDirectory()) {
        walk(fullPath);
      } else if (entry.isFile()) {
        fileCount += 1;
        totalBytes += fs.statSync(fullPath).size;
      }
    }
  };

  walk(dir);
  return { fileCount, totalBytes };
}

function ensurePartialRoot(): string {
  const dir = path.join(ensureStoreRoot(), '.partial');
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

function getPartialPaths(name: string, version: string): { partPath: string; metaPath: string } {
  const safeId = `${name.replace(/\//g, '+')}@${version}`;
  const dir = ensurePartialRoot();
  return {
    partPath: path.join(dir, `${safeId}.tgz.part`),
    metaPath: path.join(dir, `${safeId}.tgz.part.json`),
  };
}

function cleanupPartial(partPath: string, metaPath: string): void {
  try {
    if (fs.existsSync(partPath)) fs.rmSync(partPath, { force: true });
    if (fs.existsSync(metaPath)) fs.rmSync(metaPath, { force: true });
  } catch {
    // Ignore cleanup errors
  }
}

function parseContentRangeTotal(headerVal: string | null): number | undefined {
  if (!headerVal) return undefined;
  const slashIdx = headerVal.indexOf('/');
  if (slashIdx === -1) return undefined;
  const totalPart = headerVal.slice(slashIdx + 1).trim();
  if (totalPart === '*') return undefined;
  const parsed = Number(totalPart);
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : undefined;
}

const MAX_NETWORK_RETRIES = 3;

async function fetchWithRetry(
  url: string,
  init: RequestInit,
  timeoutMs = 20000,
  maxRetries = MAX_NETWORK_RETRIES,
): Promise<Response> {
  let lastError: unknown;
  for (let retry = 0; retry <= maxRetries; retry += 1) {
    try {
      const resp = await fetch(url, {
        ...init,
        signal: AbortSignal.timeout(timeoutMs),
      });
      if ((resp.status === 429 || resp.status >= 500) && retry < maxRetries) {
        await new Promise((r) => setTimeout(r, 500 * 2 ** retry));
        continue;
      }
      return resp;
    } catch (err) {
      lastError = err;
      if (retry >= maxRetries) {
        throw err;
      }
      await new Promise((r) => setTimeout(r, 500 * 2 ** retry));
    }
  }
  throw lastError instanceof Error ? lastError : new Error(`Failed fetching ${url}`);
}

interface PartialMeta {
  url: string;
  etag?: string;
  totalBytes?: number;
}

async function downloadTarballResumableToFile(
  url: string,
  headers: Record<string, string>,
  partPath: string,
  metaPath: string,
): Promise<{
  filePath: string;
  sizeBytes: number;
  resumedFromBytes: number;
  downloadedNowBytes: number;
}> {
  fs.mkdirSync(path.dirname(partPath), { recursive: true });

  let meta: PartialMeta | undefined;
  if (fs.existsSync(metaPath)) {
    try {
      meta = JSON.parse(fs.readFileSync(metaPath, 'utf-8')) as PartialMeta;
      if (meta.url !== url) {
        cleanupPartial(partPath, metaPath);
        meta = undefined;
      }
    } catch {
      meta = undefined;
    }
  }

  const initialOffset = fs.existsSync(partPath) ? fs.statSync(partPath).size : 0;
  if (initialOffset > 0 && meta?.totalBytes === initialOffset) {
    return {
      filePath: partPath,
      sizeBytes: initialOffset,
      resumedFromBytes: initialOffset,
      downloadedNowBytes: 0,
    };
  }

  let downloadedNowBytes = 0;

  for (let retry = 0; retry <= MAX_NETWORK_RETRIES; retry += 1) {
    const offset = fs.existsSync(partPath) ? fs.statSync(partPath).size : 0;
    const reqHeaders: Record<string, string> = { ...headers };
    if (offset > 0) {
      reqHeaders.Range = `bytes=${offset}-`;
      if (meta?.etag) {
        reqHeaders['If-Range'] = meta.etag;
      }
    }

    let resp: Response;
    try {
      resp = await fetch(url, {
        headers: reqHeaders,
        signal: AbortSignal.timeout(30000),
      });
    } catch (err) {
      if (retry < MAX_NETWORK_RETRIES) {
        await new Promise((r) => setTimeout(r, 500 * 2 ** retry));
        continue;
      }
      throw new Error(
        `Network outage downloading ${url} (saved ${offset} partial bytes): ${
          err instanceof Error ? err.message : String(err)
        }`,
      );
    }

    if ((resp.status === 429 || resp.status >= 500) && retry < MAX_NETWORK_RETRIES) {
      await new Promise((r) => setTimeout(r, 500 * 2 ** retry));
      continue;
    }

    if (resp.status === 416) {
      const totalFromCr = parseContentRangeTotal(resp.headers.get('content-range'));
      if (totalFromCr !== undefined && totalFromCr === offset && offset > 0) {
        return {
          filePath: partPath,
          sizeBytes: offset,
          resumedFromBytes: initialOffset,
          downloadedNowBytes,
        };
      }
      cleanupPartial(partPath, metaPath);
      meta = undefined;
      if (retry < MAX_NETWORK_RETRIES) continue;
      throw new Error(`Tarball range request failed (416) for ${url}`);
    }

    if (!resp.ok) {
      throw new Error(`Tarball fetch failed (${resp.status}) for ${url}`);
    }

    const respEtag = resp.headers.get('etag') ?? meta?.etag;
    const appendMode = resp.status === 206 && offset > 0;
    const expectedTotal = appendMode
      ? parseContentRangeTotal(resp.headers.get('content-range'))
      : (() => {
          const cl = resp.headers.get('content-length');
          if (!cl) return meta?.totalBytes;
          const n = Number(cl);
          return Number.isFinite(n) ? n : meta?.totalBytes;
        })();

    meta = {
      url,
      etag: respEtag,
      totalBytes: expectedTotal ?? meta?.totalBytes,
    };
    fs.writeFileSync(metaPath, JSON.stringify(meta));

    if (!appendMode) {
      downloadedNowBytes = 0;
    }

    const fd = fs.openSync(partPath, appendMode ? 'a' : 'w');
    let streamErr: unknown = null;
    try {
      if (resp.body) {
        const reader = resp.body.getReader();
        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          if (value && value.byteLength > 0) {
            fs.writeSync(fd, value);
            downloadedNowBytes += value.byteLength;
          }
        }
      } else {
        const ab = Buffer.from(await resp.arrayBuffer());
        if (ab.byteLength > 0) {
          fs.writeSync(fd, ab);
          downloadedNowBytes += ab.byteLength;
        }
      }
    } catch (err) {
      streamErr = err;
    } finally {
      fs.closeSync(fd);
    }

    if (streamErr) {
      if (retry < MAX_NETWORK_RETRIES) {
        await new Promise((r) => setTimeout(r, 500 * 2 ** retry));
        continue;
      }
      const savedNow = fs.existsSync(partPath) ? fs.statSync(partPath).size : 0;
      throw new Error(
        `Connection interrupted downloading ${url} (${savedNow} bytes saved for resume): ${
          streamErr instanceof Error ? streamErr.message : String(streamErr)
        }`,
      );
    }

    const finalLen = fs.existsSync(partPath) ? fs.statSync(partPath).size : 0;
    if (expectedTotal !== undefined && finalLen < expectedTotal) {
      if (retry < MAX_NETWORK_RETRIES) {
        await new Promise((r) => setTimeout(r, 500 * 2 ** retry));
        continue;
      }
      throw new Error(
        `Incomplete tarball download for ${url} (${finalLen}/${expectedTotal} bytes saved)`,
      );
    }

    return {
      filePath: partPath,
      sizeBytes: finalLen,
      resumedFromBytes: appendMode ? initialOffset : 0,
      downloadedNowBytes,
    };
  }

  throw new Error(`Failed downloading ${url} after ${MAX_NETWORK_RETRIES} retries`);
}

async function computeFileDigests(filePath: string): Promise<{
  sha512B64: string;
  sha256B64: string;
  sha256Hex: string;
  sha1B64: string;
  sha1Hex: string;
}> {
  return await new Promise((resolve, reject) => {
    const h512 = crypto.createHash('sha512');
    const h256 = crypto.createHash('sha256');
    const h1 = crypto.createHash('sha1');
    const stream = fs.createReadStream(filePath);
    stream.on('data', (chunk) => {
      h512.update(chunk);
      h256.update(chunk);
      h1.update(chunk);
    });
    stream.on('error', reject);
    stream.on('end', () => {
      const sha256Buf = h256.digest();
      const sha1Buf = h1.digest();
      resolve({
        sha512B64: h512.digest('base64'),
        sha256B64: sha256Buf.toString('base64'),
        sha256Hex: sha256Buf.toString('hex'),
        sha1B64: sha1Buf.toString('base64'),
        sha1Hex: sha1Buf.toString('hex'),
      });
    });
  });
}

async function verifyTarballFileIntegrity(
  filePath: string,
  integrity?: string,
  shasum?: string,
): Promise<boolean> {
  if (!integrity && !shasum) return false;
  const digests = await computeFileDigests(filePath);

  if (integrity) {
    let verifiedAny = false;
    for (const token of integrity.trim().split(/\s+/)) {
      if (token.startsWith('sha512-')) {
        if (digests.sha512B64 !== token.slice('sha512-'.length)) {
          throw new Error('SHA-512 integrity check failed');
        }
        verifiedAny = true;
      } else if (token.startsWith('sha256-')) {
        if (digests.sha256B64 !== token.slice('sha256-'.length)) {
          throw new Error('SHA-256 integrity check failed');
        }
        verifiedAny = true;
      } else if (token.startsWith('sha1-')) {
        if (digests.sha1B64 !== token.slice('sha1-'.length)) {
          throw new Error('SHA-1 integrity check failed');
        }
        verifiedAny = true;
      }
    }
    if (verifiedAny) return true;
  }

  if (shasum) {
    if (digests.sha1Hex !== shasum.toLowerCase()) {
      throw new Error('SHA-1 shasum check failed');
    }
    return true;
  }

  return false;
}

function readStoreManifestExtras(pkgDir: string): { license?: string; hasInstallScript: boolean } {
  const pkgJsonPath = path.join(pkgDir, 'package.json');
  if (!fs.existsSync(pkgJsonPath)) {
    return { hasInstallScript: false };
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(pkgJsonPath, 'utf-8')) as {
      license?: string | { type?: string };
      scripts?: Record<string, string>;
    };
    const license =
      typeof parsed.license === 'string'
        ? parsed.license
        : typeof parsed.license === 'object' && parsed.license?.type
          ? parsed.license.type
          : undefined;
    const hasInstallScript = Boolean(
      parsed.scripts?.preinstall || parsed.scripts?.install || parsed.scripts?.postinstall,
    );
    return { license, hasInstallScript };
  } catch {
    return { hasInstallScript: false };
  }
}

async function fetchAndStorePackage(
  pkg: LockedPackage,
  npmrc?: ParsedNpmrc,
): Promise<{
  tarballSize: number;
  unpackedSize: number;
  fileCount: number;
  source: 'reused' | 'downloaded';
  verified: boolean;
  license?: string;
  hasInstallScript?: boolean;
  resumedFromBytes?: number;
}> {
  if (
    pkg.isWorkspace ||
    pkg.isLocalLink ||
    pkg.sourceKind === 'workspace' ||
    pkg.sourceKind === 'link' ||
    pkg.sourceKind === 'portal' ||
    pkg.sourceKind === 'file'
  ) {
    return {
      tarballSize: pkg.tarballSize ?? 0,
      unpackedSize: pkg.unpackedSize ?? 0,
      fileCount: pkg.fileCount ?? 0,
      source: 'reused',
      verified: true,
      license: pkg.license ?? 'MIT',
      hasInstallScript: Boolean(pkg.hasInstallScript),
    };
  }

  const pkgDir = getPackageStoreDir(pkg.name, pkg.version);
  const metaPath = path.join(pkgDir, '.sage-meta.json');

  if ((pkg.sourceKind === 'tarball' || pkg.sourceKind === 'git') && fs.existsSync(pkgDir)) {
    const { fileCount, totalBytes } = countFilesAndBytes(pkgDir);
    const extras = readStoreManifestExtras(pkgDir);
    return {
      tarballSize: pkg.tarballSize ?? 0,
      unpackedSize: totalBytes || pkg.unpackedSize || 0,
      fileCount,
      source: 'reused',
      verified: true,
      license: pkg.license ?? extras.license,
      hasInstallScript: Boolean(pkg.hasInstallScript || extras.hasInstallScript),
    };
  }

  if (fs.existsSync(metaPath)) {
    try {
      const cached = JSON.parse(fs.readFileSync(metaPath, 'utf-8')) as CachedPackageMeta;
      const extras =
        cached.license !== undefined
          ? { license: cached.license, hasInstallScript: Boolean(cached.hasInstallScript) }
          : readStoreManifestExtras(pkgDir);
      return {
        tarballSize: cached.tarballSize,
        unpackedSize: cached.unpackedSize,
        fileCount: cached.fileCount,
        source: 'reused',
        verified: cached.verified,
        license: extras.license,
        hasInstallScript: extras.hasInstallScript,
      };
    } catch {
      // Re-fetch if metadata is corrupted
    }
  }

  const key = `${pkg.name}@${pkg.version}`;
  const existingInflight = inflightTarballs.get(key);
  if (existingInflight) {
    return existingInflight;
  }

  const task = (async () => {
    const fetchHeaders: Record<string, string> = { 'User-Agent': 'sage-pm/0.1.0' };
    if (npmrc) {
      const { authToken } = getRegistryAndAuthForPackage(npmrc, pkg.name);
      if (authToken) {
        fetchHeaders.Authorization = `Bearer ${authToken}`;
      }
    }

    const { partPath, metaPath: partMetaPath } = getPartialPaths(pkg.name, pkg.version);
    let dl = await downloadTarballResumableToFile(pkg.tarball, fetchHeaders, partPath, partMetaPath);
    let verified = false;

    try {
      verified = await verifyTarballFileIntegrity(dl.filePath, pkg.integrity, pkg.shasum);
    } catch (err) {
      cleanupPartial(partPath, partMetaPath);
      if (dl.resumedFromBytes > 0) {
        // Retry once cleanly from byte 0 if resumed partial file failed checksum
        dl = await downloadTarballResumableToFile(pkg.tarball, fetchHeaders, partPath, partMetaPath);
        verified = await verifyTarballFileIntegrity(dl.filePath, pkg.integrity, pkg.shasum);
      } else {
        throw err;
      }
    }

    const tarballSize = dl.sizeBytes;
    const tmpDir = `${pkgDir}.tmp-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;

    try {
      fs.mkdirSync(tmpDir, { recursive: true });
      await tar.extract({
        file: dl.filePath,
        cwd: tmpDir,
        strip: 1,
        preservePaths: false,
        filter: (_entryPath, entry) =>
          entry.type !== 'SymbolicLink' && entry.type !== 'Link',
      });

      const { fileCount, totalBytes } = countFilesAndBytes(tmpDir);
      const unpackedSize = totalBytes || pkg.unpackedSize || tarballSize;
      const extras = readStoreManifestExtras(tmpDir);

      const meta: CachedPackageMeta = {
        name: pkg.name,
        version: pkg.version,
        tarballSize,
        unpackedSize,
        fileCount,
        integrity: pkg.integrity,
        verified,
        license: extras.license,
        hasInstallScript: extras.hasInstallScript,
      };
      fs.writeFileSync(path.join(tmpDir, '.sage-meta.json'), JSON.stringify(meta));

      if (fs.existsSync(pkgDir)) {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      } else {
        fs.renameSync(tmpDir, pkgDir);
      }

      cleanupPartial(partPath, partMetaPath);

      return {
        tarballSize,
        unpackedSize,
        fileCount,
        source: 'downloaded' as const,
        verified,
        license: extras.license,
        hasInstallScript: extras.hasInstallScript,
        resumedFromBytes: dl.resumedFromBytes,
      };
    } finally {
      if (fs.existsSync(tmpDir)) {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    }
  })();

  inflightTarballs.set(key, task);
  try {
    return await task;
  } finally {
    inflightTarballs.delete(key);
  }
}

function hardlinkDirectory(
  src: string,
  dst: string,
): { filesLinked: number; cowReflinks: number; hardlinks: number; copies: number; firstInode?: number } {
  fs.mkdirSync(dst, { recursive: true });
  let filesLinked = 0;
  let cowReflinks = 0;
  let hardlinks = 0;
  let copies = 0;
  let firstInode: number | undefined;

  for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
    if (entry.name === '.sage-meta.json') continue;
    const srcPath = path.join(src, entry.name);
    const dstPath = path.join(dst, entry.name);

    if (entry.isDirectory()) {
      const sub = hardlinkDirectory(srcPath, dstPath);
      filesLinked += sub.filesLinked;
      cowReflinks += sub.cowReflinks;
      hardlinks += sub.hardlinks;
      copies += sub.copies;
      if (firstInode === undefined && sub.firstInode !== undefined) {
        firstInode = sub.firstInode;
      }
    } else if (entry.isFile()) {
      if (fs.existsSync(dstPath)) {
        fs.rmSync(dstPath, { force: true });
      }
      try {
        fs.copyFileSync(srcPath, dstPath, fs.constants.COPYFILE_FICLONE_FORCE);
        cowReflinks += 1;
      } catch {
        try {
          fs.linkSync(srcPath, dstPath);
          hardlinks += 1;
        } catch {
          fs.copyFileSync(srcPath, dstPath);
          copies += 1;
        }
      }
      if (firstInode === undefined) {
        try {
          firstInode = fs.statSync(dstPath).ino;
        } catch {
          // Ignore stat error
        }
      }
      filesLinked += 1;
    }
  }

  return { filesLinked, cowReflinks, hardlinks, copies, firstInode };
}

function createSymlinkSafe(target: string, linkPath: string, type: 'dir' | 'file' = 'dir'): boolean {
  try {
    const parent = path.dirname(linkPath);
    fs.mkdirSync(parent, { recursive: true });
    if (fs.existsSync(linkPath)) {
      return false;
    }
    try {
      const stat = fs.lstatSync(linkPath);
      if (stat.isSymbolicLink()) return false;
    } catch {
      // Does not exist, proceed
    }
    const relTarget = path.relative(parent, target);
    fs.symlinkSync(relTarget, linkPath, type);
    return true;
  } catch {
    return false;
  }
}

function matchesPlatformList(list: string[] | undefined, current: string): boolean {
  if (!list || list.length === 0) return true;
  const blocked = list.some((entry) => entry.startsWith('!') && entry.slice(1) === current);
  if (blocked) return false;
  const positives = list.filter((entry) => !entry.startsWith('!'));
  if (positives.length === 0) return true;
  return positives.includes(current);
}

function isPlatformCompatible(osList?: string[], cpuList?: string[]): boolean {
  return (
    matchesPlatformList(osList, process.platform) &&
    matchesPlatformList(cpuList, process.arch)
  );
}

function extractBinMap(
  pkgName: string,
  binField: string | Record<string, string> | undefined,
): Record<string, string> | undefined {
  if (!binField) return undefined;
  if (typeof binField === 'string') {
    const shortName = pkgName.includes('/') ? pkgName.split('/')[1] : pkgName;
    return { [shortName]: binField };
  }
  if (typeof binField === 'object' && Object.keys(binField).length > 0) {
    return binField;
  }
  return undefined;
}

function encodePackageName(name: string): string {
  if (name.startsWith('@')) {
    return name.replace('/', '%2f');
  }
  return encodeURIComponent(name);
}

function isBareProtocolOrPathSpec(trimmed: string): boolean {
  return (
    trimmed.startsWith('./') ||
    trimmed.startsWith('../') ||
    trimmed.startsWith('/') ||
    trimmed.startsWith('file:') ||
    trimmed.startsWith('link:') ||
    trimmed.startsWith('portal:') ||
    trimmed.startsWith('patch:') ||
    trimmed.startsWith('github:') ||
    trimmed.startsWith('gitlab:') ||
    trimmed.startsWith('bitbucket:') ||
    trimmed.startsWith('git+') ||
    trimmed.startsWith('ssh://') ||
    trimmed.startsWith('git://') ||
    trimmed.startsWith('https://') ||
    trimmed.startsWith('http://') ||
    trimmed.endsWith('.tgz') ||
    trimmed.endsWith('.tar.gz')
  );
}

function parsePackageSpec(spec: string): { name: string; range: string | null } {
  const trimmed = spec.trim();
  if (isBareProtocolOrPathSpec(trimmed)) {
    return { name: '', range: trimmed };
  }
  if (trimmed.startsWith('@')) {
    const slashIdx = trimmed.indexOf('/');
    if (slashIdx !== -1) {
      const atIdx = trimmed.indexOf('@', slashIdx + 1);
      if (atIdx !== -1) {
        return {
          name: trimmed.slice(0, atIdx),
          range: trimmed.slice(atIdx + 1) || null,
        };
      }
    }
    return { name: trimmed, range: null };
  }

  const atIdx = trimmed.indexOf('@');
  if (atIdx !== -1) {
    return {
      name: trimmed.slice(0, atIdx),
      range: trimmed.slice(atIdx + 1) || null,
    };
  }
  return { name: trimmed, range: null };
}

function resolveNpmAlias(name: string, range: string): { realName: string; realRange: string } {
  if (range.startsWith('npm:')) {
    const parsed = parsePackageSpec(range.slice(4));
    return {
      realName: parsed.name || name,
      realRange: parsed.range ?? '*',
    };
  }
  return { realName: name, realRange: range };
}

function parsePatchProtocol(
  declaredName: string,
  spec: string,
): { innerName: string; innerRange: string; patchPath: string } | null {
  const trimmed = spec.trim();
  if (!trimmed.startsWith('patch:')) return null;
  const body = trimmed.slice('patch:'.length);
  const hashIdx = body.lastIndexOf('#');
  if (hashIdx === -1) return null;
  const left = body.slice(0, hashIdx).trim();
  const patchPath = body.slice(hashIdx + 1).trim();
  if (!left || !patchPath || patchPath.startsWith('builtin<')) return null;

  let innerName = declaredName;
  let innerRange = left;
  if (left.startsWith('@')) {
    const slashIdx = left.indexOf('/');
    const atIdx = slashIdx !== -1 ? left.indexOf('@', slashIdx + 1) : -1;
    if (atIdx !== -1) {
      innerName = left.slice(0, atIdx) || declaredName;
      innerRange = left.slice(atIdx + 1) || '*';
    }
  } else {
    const atIdx = left.indexOf('@');
    if (atIdx !== -1) {
      innerName = left.slice(0, atIdx) || declaredName;
      innerRange = left.slice(atIdx + 1) || '*';
    }
  }
  if (innerRange.startsWith('npm:')) {
    const aliased = resolveNpmAlias(innerName, innerRange);
    innerName = aliased.realName;
    innerRange = aliased.realRange;
  }
  return { innerName, innerRange, patchPath };
}

function formatRecordedRange(declaredName: string, realName: string, finalRange: string): string {
  if (declaredName !== realName && !finalRange.startsWith('npm:')) {
    return `npm:${realName}@${finalRange}`;
  }
  return finalRange;
}

function isSafeGitSegment(seg: string): boolean {
  return (
    seg.length > 0 &&
    !seg.startsWith('.') &&
    !seg.startsWith('-') &&
    !seg.includes('..') &&
    !seg.includes('?') &&
    !seg.includes('&') &&
    !seg.includes('\\') &&
    /^[A-Za-z0-9._/-]+$/.test(seg)
  );
}

function isGitVcsSpec(spec: string): boolean {
  const s = spec.trim();
  return (
    s.startsWith('github:') ||
    s.startsWith('gitlab:') ||
    s.startsWith('bitbucket:') ||
    s.startsWith('git+https://') ||
    s.startsWith('git+http://') ||
    s.startsWith('git+ssh://') ||
    s.startsWith('git+file://') ||
    s.startsWith('ssh://') ||
    s.startsWith('git://') ||
    (s.startsWith('https://') && (s.includes('.git') || s.includes('github.com/')))
  );
}

function normalizeGitCloneUrl(rawUrl: string, workspaceDir?: string): string {
  const trimmed = rawUrl.trim();
  if (trimmed.startsWith('-')) {
    throw new Error(`Unsafe git specifier: ${trimmed}`);
  }
  if (trimmed.startsWith('github:')) {
    const slug = trimmed.slice('github:'.length).replace(/\.git$/, '').replace(/^\/+|\/+$/g, '');
    if (!isSafeGitSegment(slug)) throw new Error(`Invalid github spec: ${trimmed}`);
    return `https://github.com/${slug}.git`;
  }
  if (trimmed.startsWith('gitlab:')) {
    const slug = trimmed.slice('gitlab:'.length).replace(/\.git$/, '').replace(/^\/+|\/+$/g, '');
    if (!isSafeGitSegment(slug)) throw new Error(`Invalid gitlab spec: ${trimmed}`);
    return `https://gitlab.com/${slug}.git`;
  }
  if (trimmed.startsWith('bitbucket:')) {
    const slug = trimmed.slice('bitbucket:'.length).replace(/\.git$/, '').replace(/^\/+|\/+$/g, '');
    if (!isSafeGitSegment(slug)) throw new Error(`Invalid bitbucket spec: ${trimmed}`);
    return `https://bitbucket.org/${slug}.git`;
  }
  if (trimmed.startsWith('git+file://') || trimmed.startsWith('file://')) {
    if (!workspaceDir) {
      throw new Error('Local git+file:// dependencies require an active workspace root');
    }
    const rawLocal = trimmed.replace(/^git\+/, '').replace(/^file:\/\//, '');
    const wsRoot = path.resolve(workspaceDir);
    const relCandidate =
      path.isAbsolute(rawLocal) && rawLocal.startsWith(wsRoot + path.sep)
        ? path.relative(wsRoot, rawLocal)
        : rawLocal;
    const safeLocal = resolveSafeWorkspacePath(workspaceDir, relCandidate);
    return safeLocal;
  }
  const stripped = trimmed.startsWith('git+') ? trimmed.slice(4) : trimmed;
  if (stripped.startsWith('https://') || stripped.startsWith('http://')) {
    return validateRegistryUrl(stripped);
  }
  if (stripped.startsWith('ssh://') || stripped.startsWith('git://')) {
    const parsed = new URL(stripped);
    const host = parsed.hostname.toLowerCase();
    if (
      host === 'localhost' ||
      host === '127.0.0.1' ||
      host === '::1' ||
      host === '169.254.169.254' ||
      host.startsWith('10.') ||
      host.startsWith('192.168.') ||
      host.endsWith('.local') ||
      host.endsWith('.internal')
    ) {
      throw new Error(`Blocked private or loopback git host: ${host}`);
    }
    return stripped;
  }
  throw new Error(`Unsupported git dependency scheme: ${rawUrl}`);
}

async function runGitCommand(args: string[], cwd?: string): Promise<void> {
  await new Promise<void>((resolve, reject) => {
    const child = spawn('git', args, {
      cwd,
      shell: false,
      timeout: 30000,
      env: {
        ...process.env,
        GIT_TERMINAL_PROMPT: '0',
      },
    });
    let stderr = '';
    child.stderr?.on('data', (c: Buffer) => {
      if (stderr.length < 4096) stderr += c.toString('utf-8');
    });
    child.on('error', reject);
    child.on('close', (code) => {
      if (code === 0) resolve();
      else reject(new Error(stderr.trim() || `git ${args[0]} exited with code ${code}`));
    });
  });
}

async function cloneGitSpecToTempDir(
  spec: string,
  workspaceDir?: string,
): Promise<{ dir: string; cleanUrl: string }> {
  const hashIdx = spec.indexOf('#');
  const rawUrl = hashIdx !== -1 ? spec.slice(0, hashIdx).trim() : spec.trim();
  const gitRef = hashIdx !== -1 && spec.slice(hashIdx + 1).trim() ? spec.slice(hashIdx + 1).trim() : null;
  if (gitRef && !isSafeGitSegment(gitRef)) {
    throw new Error(`Unsafe git ref specifier "${gitRef}"`);
  }
  const cleanUrl = normalizeGitCloneUrl(rawUrl, workspaceDir);
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sage-git-'));
  try {
    await runGitCommand(['clone', '--depth', '1', '--', cleanUrl, tmpDir]);
    if (gitRef) {
      try {
        await runGitCommand(['fetch', '--depth', '1', 'origin', '--', gitRef], tmpDir);
      } catch {
        // Ref may already exist in shallow clone
      }
      await runGitCommand(['checkout', gitRef], tmpDir);
    }
    return { dir: tmpDir, cleanUrl };
  } catch (err) {
    fs.rmSync(tmpDir, { recursive: true, force: true });
    throw err;
  }
}

async function readManifestFromTgzFile(
  tgzPath: string,
): Promise<Partial<RegistryVersion> & { name?: string; version?: string; license?: string }> {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sage-tgz-meta-'));
  try {
    await tar.extract({
      file: tgzPath,
      cwd: tmpDir,
      strip: 1,
      preservePaths: false,
      filter: (p, entry) =>
        entry.type !== 'SymbolicLink' &&
        entry.type !== 'Link' &&
        (p === 'package.json' || p.endsWith('/package.json')),
    });
    const pkgPath = path.join(tmpDir, 'package.json');
    if (!fs.existsSync(pkgPath)) return {};
    return JSON.parse(fs.readFileSync(pkgPath, 'utf-8')) as Partial<RegistryVersion> & {
      name?: string;
      version?: string;
      license?: string;
    };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

function resolveLocalSpecPath(workspaceDir: string, spec: string): string {
  const rel = spec
    .trim()
    .replace(/^(file:|link:|portal:)/, '')
    .trim();
  return resolveSafeWorkspacePath(workspaceDir, rel || '.');
}

function githubArchiveUrl(spec: string): string | null {
  const s = spec.trim();
  const hashIdx = s.indexOf('#');
  const base = hashIdx !== -1 ? s.slice(0, hashIdx).trim() : s;
  const gitRef = hashIdx !== -1 && s.slice(hashIdx + 1).trim() ? s.slice(hashIdx + 1).trim() : 'HEAD';
  if (!isSafeGitSegment(gitRef)) return null;

  let ownerRepo = '';
  if (base.startsWith('github:')) {
    ownerRepo = base.slice('github:'.length);
  } else if (base.startsWith('git+https://github.com/')) {
    ownerRepo = base.slice('git+https://github.com/'.length);
  } else if (base.startsWith('https://github.com/')) {
    ownerRepo = base.slice('https://github.com/'.length);
  } else if (base.startsWith('git+ssh://git@github.com/')) {
    ownerRepo = base.slice('git+ssh://git@github.com/'.length);
  } else if (base.startsWith('git+ssh://git@github.com:')) {
    ownerRepo = base.slice('git+ssh://git@github.com:'.length);
  } else if (base.startsWith('ssh://git@github.com/')) {
    ownerRepo = base.slice('ssh://git@github.com/'.length);
  } else if (base.startsWith('git://github.com/')) {
    ownerRepo = base.slice('git://github.com/'.length);
  } else {
    return null;
  }

  ownerRepo = ownerRepo.replace(/\.git$/, '').replace(/^\/+|\/+$/g, '');
  const parts = ownerRepo.split('/');
  if (
    parts.length !== 2 ||
    !parts[0] ||
    !parts[1] ||
    !isSafeGitSegment(parts[0]) ||
    !isSafeGitSegment(parts[1])
  ) {
    return null;
  }
  return `https://codeload.github.com/${parts[0]}/${parts[1]}/tar.gz/${encodeURIComponent(gitRef)}`;
}

function extractLicenseString(lic?: string | { type?: string }): string | undefined {
  if (!lic) return undefined;
  if (typeof lic === 'string') return lic;
  if (typeof lic === 'object' && typeof lic.type === 'string') return lic.type;
  return undefined;
}

function applyDependencyOverride(
  pkgJson: PackageJson,
  parentName: string | undefined,
  depName: string,
  depRange: string,
): string {
  const overrides = pkgJson.overrides ?? {};
  const resolutions = pkgJson.resolutions ?? {};
  if (parentName) {
    const scopedKey = `${parentName}>${depName}`;
    if (overrides[scopedKey]) return overrides[scopedKey];
    if (resolutions[scopedKey]) return resolutions[scopedKey];
  }
  if (overrides[depName]) return overrides[depName];
  if (resolutions[depName]) return resolutions[depName];
  return depRange;
}

async function fetchRegistryPackage(
  name: string,
  counters: { requests: number },
  npmrc?: ParsedNpmrc,
  requireFullMetadata = false,
): Promise<RegistryPackage> {
  const { registryUrl, authToken } = npmrc
    ? getRegistryAndAuthForPackage(npmrc, name)
    : { registryUrl: NPM_REGISTRY, authToken: undefined };
  const cacheKey = `${registryUrl}::${requireFullMetadata ? 'full::' : ''}${name}`;

  const cached = registryCache.get(cacheKey);
  if (cached && Date.now() - cached.fetchedAt < CACHE_TTL_MS) {
    return cached.data;
  }

  const existing = inflightRegistry.get(cacheKey);
  if (existing) {
    return existing;
  }

  const promise = (async () => {
    const diskCachePath = getMetadataCachePath(cacheKey);
    let diskEntry: { etag?: string; fetchedAt?: number; data?: RegistryPackage } | null = null;
    if (fs.existsSync(diskCachePath)) {
      try {
        diskEntry = JSON.parse(fs.readFileSync(diskCachePath, 'utf-8')) as {
          etag?: string;
          fetchedAt?: number;
          data?: RegistryPackage;
        };
        if (
          diskEntry.data &&
          diskEntry.fetchedAt &&
          Date.now() - diskEntry.fetchedAt < 60_000
        ) {
          registryCache.set(cacheKey, { data: diskEntry.data, fetchedAt: Date.now() });
          return diskEntry.data;
        }
      } catch {
        diskEntry = null;
      }
    }

    counters.requests += 1;
    const url = `${registryUrl}/${encodePackageName(name)}`;
    const headers: Record<string, string> = {
      Accept: requireFullMetadata
        ? 'application/json'
        : 'application/vnd.npm.install-v1+json, application/json',
      'User-Agent': 'sage-pm/0.1.0',
    };
    if (authToken) {
      headers.Authorization = `Bearer ${authToken}`;
    }
    if (diskEntry?.etag && diskEntry.data) {
      headers['If-None-Match'] = diskEntry.etag;
    }

    const response = await fetchWithRetry(url, { headers }, 15000);

    if (response.status === 304 && diskEntry?.data) {
      try {
        fs.writeFileSync(
          diskCachePath,
          JSON.stringify({ etag: diskEntry.etag, fetchedAt: Date.now(), data: diskEntry.data }),
          'utf-8',
        );
      } catch {
        // Ignore disk cache write errors
      }
      registryCache.set(cacheKey, { data: diskEntry.data, fetchedAt: Date.now() });
      return diskEntry.data;
    }

    if (!response.ok) {
      throw new Error(`Registry returned ${response.status} for package "${name}"`);
    }

    const etag = response.headers.get('etag') ?? undefined;
    const data = (await response.json()) as RegistryPackage;
    registryCache.set(cacheKey, { data, fetchedAt: Date.now() });
    try {
      fs.writeFileSync(
        diskCachePath,
        JSON.stringify({ etag, fetchedAt: Date.now(), data }),
        'utf-8',
      );
    } catch {
      // Ignore disk cache write errors
    }
    return data;
  })();

  inflightRegistry.set(cacheKey, promise);
  try {
    return await promise;
  } finally {
    inflightRegistry.delete(cacheKey);
  }
}

function isVersionOlderThanCooldown(
  timeMap: Record<string, string> | undefined,
  version: string,
  minimumReleaseAgeMinutes: number,
): boolean {
  if (!minimumReleaseAgeMinutes || minimumReleaseAgeMinutes <= 0 || !timeMap) {
    return true;
  }
  const iso = timeMap[version];
  if (!iso) return true;
  const publishedMs = Date.parse(iso);
  if (!Number.isFinite(publishedMs)) return true;
  return Date.now() - publishedMs >= minimumReleaseAgeMinutes * 60_000;
}

function pickBestVersion(
  meta: RegistryPackage,
  range: string,
  minimumReleaseAgeMinutes = 0,
): string {
  const allVersions = Object.keys(meta.versions ?? {});
  const versions =
    minimumReleaseAgeMinutes > 0
      ? allVersions.filter((v) =>
          isVersionOlderThanCooldown(meta.time, v, minimumReleaseAgeMinutes),
        )
      : allVersions;
  const trimmed = (range ?? '').trim();
  const normalizedRange =
    !trimmed || trimmed === 'latest' || trimmed === '*' ? '*' : trimmed;

  if (meta['dist-tags'] && meta['dist-tags'][trimmed]) {
    const taggedVer = meta['dist-tags'][trimmed];
    if (isVersionOlderThanCooldown(meta.time, taggedVer, minimumReleaseAgeMinutes)) {
      return taggedVer;
    }
    if (trimmed !== 'latest') {
      throw new Error(
        `${meta.name}@${taggedVer} (${trimmed}) violates minimumReleaseAge cooldown (${minimumReleaseAgeMinutes} min)`,
      );
    }
  }

  const validRange = semver.validRange(normalizedRange, { loose: true });
  if (validRange) {
    const match = semver.maxSatisfying(versions, validRange, { loose: true });
    if (match) {
      return match;
    }
    if (minimumReleaseAgeMinutes > 0 && semver.maxSatisfying(allVersions, validRange, { loose: true })) {
      throw new Error(
        `No version matching ${meta.name}@${range} satisfies minimumReleaseAge (${minimumReleaseAgeMinutes} min cooldown)`,
      );
    }
    throw new Error(`No matching version found for ${meta.name}@${range}`);
  }

  if (
    meta['dist-tags']?.latest &&
    meta.versions?.[meta['dist-tags'].latest] &&
    isVersionOlderThanCooldown(meta.time, meta['dist-tags'].latest, minimumReleaseAgeMinutes)
  ) {
    return meta['dist-tags'].latest;
  }

  const sorted = versions
    .filter((v) => semver.valid(v, { loose: true }))
    .sort((a, b) => semver.rcompare(a, b, { loose: true }));
  if (sorted.length > 0) {
    return sorted[0];
  }

  throw new Error(`No matching version found for ${meta.name}@${range}`);
}

function peerIdMatchScore(
  peerId: string | undefined,
  contextDeps?: Record<string, string>,
): number {
  if (!peerId) return 0;
  if (!contextDeps || Object.keys(contextDeps).length === 0) return -1;
  let score = 0;
  for (const part of peerId.split(',')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const parsed = parsePackageSpec(trimmed);
    if (!parsed.range) continue;
    const ctxRange = contextDeps[parsed.name];
    if (ctxRange !== undefined) {
      if (ctxRange.replace(/\s+/g, '') === parsed.range) {
        score += 10;
      } else {
        score -= 20;
      }
    }
  }
  return score;
}

function findMatchingLockedPackage(
  packages: Record<string, LockedPackage>,
  name: string,
  range: string,
  contextDeps?: Record<string, string>,
): { key: string; pkg: LockedPackage } | null {
  const { realName, realRange } = resolveNpmAlias(name, range);
  if (realRange.startsWith('workspace:')) {
    const ws = Object.entries(packages).find(([, p]) => p.name === realName && p.isWorkspace);
    if (ws) return { key: ws[0], pkg: ws[1] };
  }
  const ghUrl = githubArchiveUrl(realRange);
  if (ghUrl) {
    const ghMatch = Object.entries(packages).find(
      ([, p]) => p.name === realName && p.tarball === ghUrl,
    );
    if (ghMatch) return { key: ghMatch[0], pkg: ghMatch[1] };
  }
  const candidates = Object.entries(packages).filter(([, p]) => p.name === realName);
  if (candidates.length === 0) return null;

  const sortCandidates = (list: Array<[string, LockedPackage]>) =>
    list.sort((a, b) => {
      const scoreDiff =
        peerIdMatchScore(b[1].peerId, contextDeps) - peerIdMatchScore(a[1].peerId, contextDeps);
      if (scoreDiff !== 0) return scoreDiff;
      return semver.rcompare(a[1].version, b[1].version, { loose: true });
    });

  const validRange = semver.validRange(realRange === 'latest' ? '*' : realRange, { loose: true });
  if (validRange) {
    const matching = candidates.filter(([, p]) =>
      semver.satisfies(p.version, validRange, { loose: true }),
    );
    if (matching.length > 0) {
      sortCandidates(matching);
      return { key: matching[0][0], pkg: matching[0][1] };
    }
  }

  sortCandidates(candidates);
  return { key: candidates[0][0], pkg: candidates[0][1] };
}

function serializePeerScope(scope: Record<string, string>): string {
  const entries = Object.entries(scope).sort(([a], [b]) => a.localeCompare(b));
  return entries.map(([k, v]) => `${k}=${v}`).join(';');
}

function resolveExactOrFallback(
  packages: Record<string, LockedPackage>,
  exactKey: string | undefined,
  depName: string,
  depRange: string,
  contextDeps?: Record<string, string>,
): { key: string; pkg: LockedPackage } | null {
  if (exactKey && packages[exactKey]) {
    return { key: exactKey, pkg: packages[exactKey] };
  }
  return findMatchingLockedPackage(packages, depName, depRange, contextDeps);
}

function findReusableLockedNode(
  priorLock: EnterpriseLockfile | undefined,
  item: {
    name: string;
    range: string;
    isDirect: boolean;
    peerScope: Record<string, string>;
  },
  pkgJson: PackageJson,
): { key: string; pkg: LockedPackage } | null {
  if (!priorLock?.packages) return null;
  if (
    item.range.startsWith('workspace:') ||
    item.range.startsWith('http') ||
    Boolean(githubArchiveUrl(item.range))
  ) {
    return null;
  }

  // If package.json has overrides/resolutions targeting this dep, ensure candidate matches override range
  const validRange = semver.validRange(
    item.range === 'latest' || item.range === '*' ? '*' : item.range,
    { loose: true },
  );
  if (!validRange) return null;

  // Prefer exact root edge if unchanged direct spec matches
  if (item.isDirect && priorLock.rootDependencies?.[item.name] === item.range) {
    const exactRootKey =
      priorLock.resolvedRootDependencies?.[item.name] ??
      priorLock.importers?.['.']?.resolvedDependencies?.[item.name];
    if (exactRootKey && priorLock.packages[exactRootKey]) {
      const cand = priorLock.packages[exactRootKey];
      if (!cand.isWorkspace && semver.satisfies(cand.version, validRange, { loose: true })) {
        return { key: exactRootKey, pkg: cand };
      }
    }
  }

  // Match nodes whose version satisfies the requested SemVer range & compatible peerId
  const candidates = Object.entries(priorLock.packages)
    .filter(
      ([, p]) =>
        !p.isWorkspace &&
        p.name === item.name &&
        p.tarball &&
        semver.satisfies(p.version, validRange, { loose: true }),
    )
    .sort((a, b) => {
      const scoreDiff =
        peerIdMatchScore(b[1].peerId, item.peerScope) -
        peerIdMatchScore(a[1].peerId, item.peerScope);
      if (scoreDiff !== 0) return scoreDiff;
      return semver.rcompare(a[1].version, b[1].version, { loose: true });
    });

  for (const [k, cand] of candidates) {
    // Check peerId compatibility
    if (cand.peerId) {
      let conflict = false;
      for (const part of cand.peerId.split(',')) {
        const parsed = parsePackageSpec(part.trim());
        if (parsed.range && item.peerScope[parsed.name]) {
          if (item.peerScope[parsed.name].replace(/\s+/g, '') !== parsed.range) {
            conflict = true;
            break;
          }
        }
      }
      if (conflict) continue;
    }

    // Check overrides didn't alter any declared child dependency
    let overrideChanged = false;
    for (const [depName, depRange] of Object.entries(cand.dependencies ?? {})) {
      const { realName, realRange } = resolveNpmAlias(depName, depRange);
      const eff = applyDependencyOverride(pkgJson, cand.name, realName, realRange);
      if (eff !== realRange) {
        overrideChanged = true;
        break;
      }
    }
    if (overrideChanged) continue;

    return { key: k, pkg: cand };
  }

  return null;
}

async function resolveAndFetchWorkspace(
  pkgJson: PackageJson,
  initialRequests: number,
  onProgress?: (event: Record<string, unknown>) => void,
  options?: {
    offline?: boolean;
    prod?: boolean;
    shamefullyHoist?: boolean;
    refresh?: boolean;
    lockfileMode?: LockfileSourceMode;
    externalLockfileRaw?: string;
    existingLockfile?: EnterpriseLockfile;
  },
) {
  const offlineMode = Boolean(options?.offline);
  const prodMode = Boolean(options?.prod);
  const hoistFlag = Boolean(options?.shamefullyHoist);
  const refreshMode = Boolean(options?.refresh);
  const counters = { requests: initialRequests };
  const warnings: string[] = [];
  const packages: Record<string, LockedPackage> = {};
  let skippedOptionalCount = 0;
  let reusedFromLockfileCount = 0;

  const workspaceDir = getWorkspaceDir(WORKSPACES_ROOT, pkgJson.name || 'sage-app');
  const npmrc = loadWorkspaceNpmrc(workspaceDir);
  const workspaceSubs = seedMonorepoWorkspacesIfNeeded(workspaceDir, pkgJson);
  const workspaceYamlState = loadSageWorkspaceConfig(workspaceDir, pkgJson);
  const autoInstallPeers = workspaceYamlState.exists
    ? workspaceYamlState.config.autoInstallPeers
    : true;
  const strictPeerDependencies = workspaceYamlState.exists
    ? workspaceYamlState.config.strictPeerDependencies
    : false;
  const minimumReleaseAge = workspaceYamlState.exists
    ? workspaceYamlState.config.minimumReleaseAge
    : 0;
  const effectivePkgJson: PackageJson = workspaceYamlState.exists
    ? {
        ...pkgJson,
        overrides: {
          ...workspaceYamlState.config.overrides,
          ...(pkgJson.overrides ?? {}),
        },
      }
    : pkgJson;
  const catalogs = loadWorkspaceCatalogs(workspaceDir, effectivePkgJson);
  const workspaceMap = new Map<string, WorkspaceSubPackage>();
  for (const sub of workspaceSubs) {
    workspaceMap.set(sub.name, sub);
  }

  const detectedPrior = detectAndLoadWorkspaceLockfile(workspaceDir, effectivePkgJson, {
    sessionLockfile: options?.existingLockfile,
    mode: options?.lockfileMode ?? 'auto',
    externalLockfileRaw: options?.externalLockfileRaw,
  });
  const priorLockfile = detectedPrior.lockfile;
  const lockfileSource = detectedPrior.source;

  const directDeps = new Map<string, { range: string; isDev: boolean; isOptional?: boolean }>();
  for (const [name, range] of Object.entries(pkgJson.dependencies ?? {})) {
    directDeps.set(name, { range: resolveCatalogRange(name, range, catalogs), isDev: false });
  }
  if (!prodMode) {
    for (const [name, range] of Object.entries(pkgJson.devDependencies ?? {})) {
      if (!directDeps.has(name)) {
        directDeps.set(name, { range: resolveCatalogRange(name, range, catalogs), isDev: true });
      }
    }
  }
  for (const [name, range] of Object.entries(pkgJson.optionalDependencies ?? {})) {
    if (!directDeps.has(name)) {
      directDeps.set(name, {
        range: resolveCatalogRange(name, range, catalogs),
        isDev: false,
        isOptional: true,
      });
    }
  }

  const rootPeerScope: Record<string, string> = {};
  for (const [name, info] of directDeps.entries()) {
    const { realName, realRange } = resolveNpmAlias(name, info.range);
    rootPeerScope[realName] = applyDependencyOverride(effectivePkgJson, undefined, realName, realRange);
  }

  interface QueueTask {
    name: string;
    range: string;
    isDirect: boolean;
    isDev: boolean;
    isOptional: boolean;
    isPeer: boolean;
    parentName?: string;
    peerScope: Record<string, string>;
  }

  const queue: QueueTask[] = [];
  for (const [name, info] of directDeps.entries()) {
    const { realName, realRange } = resolveNpmAlias(name, info.range);
    queue.push({
      name: realName,
      range: applyDependencyOverride(effectivePkgJson, undefined, realName, realRange),
      isDirect: true,
      isDev: info.isDev,
      isOptional: Boolean(info.isOptional),
      isPeer: false,
      peerScope: { ...rootPeerScope },
    });
  }

  const importers: Record<string, ImporterLock> = {
    '.': {
      ...(Object.keys(pkgJson.dependencies ?? {}).length > 0
        ? { dependencies: { ...pkgJson.dependencies } }
        : {}),
      ...(!prodMode && Object.keys(pkgJson.devDependencies ?? {}).length > 0
        ? { devDependencies: { ...pkgJson.devDependencies } }
        : {}),
      ...(Object.keys(pkgJson.optionalDependencies ?? {}).length > 0
        ? { optionalDependencies: { ...pkgJson.optionalDependencies } }
        : {}),
    },
  };

  // Also include every monorepo workspace package and its dependencies
  for (const sub of workspaceSubs) {
    importers[sub.relPath] = {
      ...(Object.keys(sub.dependencies ?? {}).length > 0
        ? { dependencies: { ...sub.dependencies } }
        : {}),
      ...(!prodMode && Object.keys(sub.devDependencies ?? {}).length > 0
        ? { devDependencies: { ...sub.devDependencies } }
        : {}),
    };
    const wsPeerScope: Record<string, string> = { ...rootPeerScope };
    for (const [depName, rawDepRange] of Object.entries({
      ...sub.dependencies,
      ...(!prodMode ? sub.devDependencies : {}),
    })) {
      const depRange = resolveCatalogRange(depName, rawDepRange, catalogs);
      const { realName, realRange } = resolveNpmAlias(depName, depRange);
      wsPeerScope[realName] = applyDependencyOverride(effectivePkgJson, sub.name, realName, realRange);
    }

    const wsKey = `${sub.name}@${sub.version}`;
    if (!packages[wsKey]) {
      packages[wsKey] = {
        name: sub.name,
        version: sub.version,
        tarball: `workspace:${sub.relPath}`,
        license: 'MIT',
        sourceKind: 'workspace',
        unpackedSize: 0,
        dependencies: sub.dependencies,
        isDirect: directDeps.has(sub.name),
        isDev: false,
        isWorkspace: true,
        workspacePath: sub.relPath,
      };
      for (const [depName, rawDepRange] of Object.entries({
        ...sub.dependencies,
        ...(!prodMode ? sub.devDependencies : {}),
      })) {
        const depRange = resolveCatalogRange(depName, rawDepRange, catalogs);
        const { realName, realRange } = resolveNpmAlias(depName, depRange);
        queue.push({
          name: realName,
          range: applyDependencyOverride(effectivePkgJson, sub.name, realName, realRange),
          isDirect: false,
          isDev: !sub.dependencies[depName],
          isOptional: false,
          isPeer: false,
          parentName: sub.name,
          peerScope: { ...wsPeerScope },
        });
      }
    }
  }

  const visitedSpecs = new Set<string>();

  onProgress?.({
    phase: 'resolving',
    message: offlineMode
      ? `Loading dependency graph from ${lockfileSource} (offline mode)...`
      : priorLockfile && !refreshMode
        ? `Incremental resolution (${lockfileSource} + registry)...`
        : 'Resolving SemVer dependency graph (24-way concurrent)...',
    resolvedCount: Object.keys(packages).length,
    totalToFetch: 0,
    completedFetch: 0,
    reusedCount: 0,
    downloadedCount: 0,
    downloadedBytes: 0,
    totalUnpackedBytes: 0,
    filesLinked: 0,
    symlinksCreated: 0,
  });

  if (offlineMode) {
    if (!priorLockfile || Object.keys(priorLockfile.packages ?? {}).length === 0) {
      throw new Error(
        `Offline mode requires ${lockfileSource} on disk or in session. Run sage install online first.`,
      );
    }

    const requiredEntries: Array<[string, string]> = [
      ...Object.entries(pkgJson.dependencies ?? {}),
      ...(!prodMode ? Object.entries(pkgJson.devDependencies ?? {}) : []),
    ];
    for (const [depName, depRange] of requiredEntries) {
      if (depRange.startsWith('workspace:') && workspaceMap.has(depName)) continue;
      const resolvedKey =
        priorLockfile.resolvedRootDependencies?.[depName] ??
        priorLockfile.importers?.['.']?.resolvedDependencies?.[depName];
      const lockedMatch =
        (resolvedKey && priorLockfile.packages[resolvedKey]) ||
        Object.values(priorLockfile.packages).find((p) => p.name === depName);
      if (!lockedMatch) {
        throw new Error(
          `Offline cache miss: ${depName}@${depRange} is not present in ${lockfileSource} or ~/.sage/store/v1.`,
        );
      }
      const isNonRegistrySpec =
        depRange.startsWith('http') ||
        depRange.startsWith('workspace:') ||
        depRange.startsWith('file:') ||
        depRange.startsWith('link:') ||
        depRange.startsWith('portal:') ||
        depRange.startsWith('patch:') ||
        depRange.startsWith('npm:') ||
        isGitVcsSpec(depRange);
      if (
        !isNonRegistrySpec &&
        !semver.satisfies(lockedMatch.version, depRange, { includePrerelease: true })
      ) {
        throw new Error(
          `Offline cache miss: locked ${depName}@${lockedMatch.version} does not satisfy "${depRange}".`,
        );
      }
    }

    for (const [key, pkg] of Object.entries(priorLockfile.packages)) {
      if (prodMode && pkg.isDev && !pkg.isDirect) continue;
      if (prodMode && pkgJson.devDependencies?.[pkg.name] && !pkgJson.dependencies?.[pkg.name]) continue;
      const isLocalSource =
        pkg.isWorkspace ||
        pkg.isLocalLink ||
        pkg.sourceKind === 'workspace' ||
        pkg.sourceKind === 'link' ||
        pkg.sourceKind === 'portal' ||
        pkg.sourceKind === 'file';
      if (!isLocalSource) {
        const storeDir = getPackageStoreDir(pkg.name, pkg.version);
        if (!fs.existsSync(storeDir)) {
          throw new Error(`Offline cache miss: ${key} is not in ~/.sage/store/v1`);
        }
      }
      packages[key] = { ...pkg };
    }
    queue.length = 0;
  }

  const inlinePatches: Record<string, string> = {};

  // Phase 1: Lockfile-first incremental reuse + high-concurrency frontier wave SemVer resolution
  while (queue.length > 0) {
    if (Object.keys(packages).length >= MAX_RESOLVED_PACKAGES) {
      warnings.push(
        `Resolution reached safety limit of ${MAX_RESOLVED_PACKAGES} packages.`,
      );
      break;
    }

    const wave: QueueTask[] = [];
    const batch = queue.splice(0, RESOLVE_CONCURRENCY);
    for (const item of batch) {
      // Unwrap Yarn patch: protocol (e.g. patch:zod@^3.23.0#./patches/zod.patch)
      if (item.range.startsWith('patch:')) {
        const parsedPatch = parsePatchProtocol(item.name, item.range);
        if (parsedPatch) {
          inlinePatches[parsedPatch.innerName] = parsedPatch.patchPath;
          queue.push({
            ...item,
            name: parsedPatch.innerName,
            range: parsedPatch.innerRange,
          });
          continue;
        }
      }

      // Handle local workspace:* / workspace:^ / workspace:~ protocol without registry calls
      if (item.range.startsWith('workspace:')) {
        const localWs = workspaceMap.get(item.name);
        if (localWs) {
          const wsKey = `${localWs.name}@${localWs.version}`;
          if (packages[wsKey] && item.isDirect) {
            packages[wsKey].isDirect = true;
          }
          continue;
        }
      }

      // Handle local file:/link:/portal: directories & local .tgz tarballs
      if (
        item.range.startsWith('file:') ||
        item.range.startsWith('link:') ||
        item.range.startsWith('portal:') ||
        item.range.startsWith('./') ||
        item.range.startsWith('../') ||
        item.range.endsWith('.tgz')
      ) {
        const specKey = `${item.name}@@${item.range}`;
        if (visitedSpecs.has(specKey)) continue;
        visitedSpecs.add(specKey);

        try {
          const absTarget = resolveLocalSpecPath(workspaceDir, item.range);
          const relTarget = path.relative(workspaceDir, absTarget) || '.';
          const isPortal = item.range.startsWith('portal:');
          const isLink = item.range.startsWith('link:');

          if (fs.existsSync(absTarget) && fs.statSync(absTarget).isDirectory()) {
            const manifestPath = path.join(absTarget, 'package.json');
            const parsed = fs.existsSync(manifestPath)
              ? (JSON.parse(fs.readFileSync(manifestPath, 'utf-8')) as Partial<RegistryVersion> & {
                  name?: string;
                  version?: string;
                  license?: string;
                })
              : {};
            const pkgName = item.name || parsed.name || path.basename(absTarget);
            const resolvedVer = parsed.version || '0.0.0';
            const key = `${pkgName}@${resolvedVer}`;
            if (!packages[key]) {
              const deps: Record<string, string> = {};
              const childPeerScope: Record<string, string> = { ...item.peerScope };
              for (const [depName, depRange] of Object.entries(parsed.dependencies ?? {})) {
                const { realName, realRange } = resolveNpmAlias(depName, depRange);
                const eff = applyDependencyOverride(effectivePkgJson, pkgName, realName, realRange);
                deps[depName] = formatRecordedRange(depName, realName, eff);
                childPeerScope[realName] = eff;
                queue.push({
                  name: realName,
                  range: eff,
                  isDirect: false,
                  isDev: item.isDev,
                  isOptional: item.isOptional,
                  isPeer: false,
                  parentName: pkgName,
                  peerScope: { ...childPeerScope },
                });
              }
              const optDeps: Record<string, string> = {};
              for (const [optName, optRange] of Object.entries(parsed.optionalDependencies ?? {})) {
                const { realName, realRange } = resolveNpmAlias(optName, optRange);
                optDeps[optName] = formatRecordedRange(optName, realName, realRange);
                queue.push({
                  name: realName,
                  range: realRange,
                  isDirect: false,
                  isDev: item.isDev,
                  isOptional: true,
                  isPeer: false,
                  parentName: pkgName,
                  peerScope: { ...childPeerScope },
                });
              }
              if (isPortal || autoInstallPeers) {
                for (const [peerName, peerRange] of Object.entries(parsed.peerDependencies ?? {})) {
                  const { realName, realRange } = resolveNpmAlias(peerName, peerRange);
                  const scopedRange = item.peerScope[realName] ?? realRange;
                  if (autoInstallPeers || item.peerScope[realName] !== undefined) {
                    queue.push({
                      name: realName,
                      range: scopedRange,
                      isDirect: false,
                      isDev: item.isDev,
                      isOptional: false,
                      isPeer: true,
                      parentName: pkgName,
                      peerScope: { ...childPeerScope },
                    });
                  }
                }
              }
              const { fileCount, totalBytes } = countFilesAndBytes(absTarget);
              packages[key] = {
                name: pkgName,
                version: resolvedVer,
                tarball: item.range,
                license: extractLicenseString(parsed.license),
                sourceKind: isPortal ? 'portal' : isLink ? 'link' : 'file',
                isLocalLink: isPortal || isLink,
                workspacePath: relTarget,
                patchPath: inlinePatches[pkgName],
                hasInstallScript: Boolean(
                  parsed.scripts?.preinstall ||
                    parsed.scripts?.install ||
                    parsed.scripts?.postinstall ||
                    fs.existsSync(path.join(absTarget, 'binding.gyp')),
                ),
                unpackedSize: totalBytes,
                fileCount,
                cached: true,
                bin: extractBinMap(pkgName, parsed.bin),
                dependencies: deps,
                optionalDependencies: Object.keys(optDeps).length > 0 ? optDeps : undefined,
                peerDependencies: parsed.peerDependencies,
                isDirect: item.isDirect,
                isDev: item.isDev,
                isOptional: item.isOptional,
                isPeer: item.isPeer,
              };
            }
          } else if (fs.existsSync(absTarget) && fs.statSync(absTarget).isFile()) {
            const digests = await computeFileDigests(absTarget);
            const sha512 = `sha512-${digests.sha512B64}`;
            const parsed = await readManifestFromTgzFile(absTarget);
            const pkgName = item.name || parsed.name || path.basename(absTarget, '.tgz');
            const resolvedVer = parsed.version || '0.0.0';
            const pkgDir = getPackageStoreDir(pkgName, resolvedVer);
            if (!fs.existsSync(pkgDir)) {
              fs.mkdirSync(pkgDir, { recursive: true });
              await tar.extract({
                file: absTarget,
                cwd: pkgDir,
                strip: 1,
                preservePaths: false,
                filter: (_p, entry) => entry.type !== 'SymbolicLink' && entry.type !== 'Link',
              });
            }
            const key = `${pkgName}@${resolvedVer}`;
            if (!packages[key]) {
              const { fileCount, totalBytes } = countFilesAndBytes(pkgDir);
              const deps: Record<string, string> = {};
              const childPeerScope: Record<string, string> = { ...item.peerScope };
              for (const [depName, depRange] of Object.entries(parsed.dependencies ?? {})) {
                const { realName, realRange } = resolveNpmAlias(depName, depRange);
                const eff = applyDependencyOverride(effectivePkgJson, pkgName, realName, realRange);
                deps[depName] = formatRecordedRange(depName, realName, eff);
                childPeerScope[realName] = eff;
                queue.push({
                  name: realName,
                  range: eff,
                  isDirect: false,
                  isDev: item.isDev,
                  isOptional: item.isOptional,
                  isPeer: false,
                  parentName: pkgName,
                  peerScope: { ...childPeerScope },
                });
              }
              packages[key] = {
                name: pkgName,
                version: resolvedVer,
                tarball: item.range.startsWith('file:') ? item.range : `file:${relTarget}`,
                integrity: sha512,
                license: extractLicenseString(parsed.license),
                sourceKind: 'tarball',
                patchPath: inlinePatches[pkgName],
                hasInstallScript: Boolean(
                  parsed.scripts?.preinstall ||
                    parsed.scripts?.install ||
                    parsed.scripts?.postinstall ||
                    fs.existsSync(path.join(pkgDir, 'binding.gyp')),
                ),
                tarballSize: fs.statSync(absTarget).size,
                unpackedSize: totalBytes,
                fileCount,
                cached: true,
                bin: extractBinMap(pkgName, parsed.bin),
                dependencies: deps,
                optionalDependencies: parsed.optionalDependencies,
                peerDependencies: parsed.peerDependencies,
                isDirect: item.isDirect,
                isDev: item.isDev,
                isOptional: item.isOptional,
                isPeer: item.isPeer,
              };
            }
          } else if (!item.isOptional) {
            warnings.push(`Local dependency path "${relTarget}" for ${item.name} does not exist`);
          }
        } catch (err) {
          if (!item.isOptional) {
            warnings.push(
              `Failed resolving local dependency ${item.name}@${item.range}: ${err instanceof Error ? err.message : String(err)}`,
            );
          }
        }
        continue;
      }

      // Handle GitHub tarballs + arbitrary non-GitHub git remotes (gitlab:, bitbucket:, git+https://, git+ssh://, git+file://)
      const ghUrl = githubArchiveUrl(item.range);
      if (ghUrl || isGitVcsSpec(item.range)) {
        const specKey = `${item.name}@@${item.range}`;
        if (!visitedSpecs.has(specKey)) {
          visitedSpecs.add(specKey);
          try {
            if (ghUrl) {
              const { partPath, metaPath } = getPartialPaths(item.name, 'git-pending');
              const dl = await downloadTarballResumableToFile(
                ghUrl,
                { 'User-Agent': 'sage-pm/0.1.0' },
                partPath,
                metaPath,
              );
              const digests = await computeFileDigests(dl.filePath);
              const sha512 = `sha512-${digests.sha512B64}`;
              const shortHash = digests.sha256Hex.slice(0, 8);
              const tmpExtract = path.join(
                ensureStoreRoot(),
                `.git-inspect-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
              );
              fs.mkdirSync(tmpExtract, { recursive: true });
              try {
                await tar.extract({
                  file: dl.filePath,
                  cwd: tmpExtract,
                  strip: 1,
                  preservePaths: false,
                  filter: (_p, entry) => entry.type !== 'SymbolicLink' && entry.type !== 'Link',
                });
                const pkgPath = path.join(tmpExtract, 'package.json');
                const parsed = fs.existsSync(pkgPath)
                  ? (JSON.parse(fs.readFileSync(pkgPath, 'utf-8')) as Partial<RegistryVersion> & {
                      name?: string;
                      version?: string;
                      license?: string;
                    })
                  : {};
                const resolvedVer = `${parsed.version || '0.0.0'}+git.${shortHash}`;
                const pkgDir = getPackageStoreDir(item.name, resolvedVer);
                if (!fs.existsSync(pkgDir)) {
                  fs.renameSync(tmpExtract, pkgDir);
                }
                cleanupPartial(partPath, metaPath);
                const { fileCount, totalBytes } = countFilesAndBytes(pkgDir);
                const deps: Record<string, string> = {};
                for (const [depName, depRange] of Object.entries(parsed.dependencies ?? {})) {
                  const { realName, realRange } = resolveNpmAlias(depName, depRange);
                  const eff = applyDependencyOverride(effectivePkgJson, item.name, realName, realRange);
                  deps[depName] = formatRecordedRange(depName, realName, eff);
                  queue.push({
                    name: realName,
                    range: eff,
                    isDirect: false,
                    isDev: item.isDev,
                    isOptional: item.isOptional,
                    isPeer: false,
                    parentName: item.name,
                    peerScope: { ...item.peerScope },
                  });
                }
                packages[`${item.name}@${resolvedVer}`] = {
                  name: item.name,
                  version: resolvedVer,
                  tarball: ghUrl,
                  integrity: sha512,
                  license: extractLicenseString(parsed.license),
                  sourceKind: 'git',
                  patchPath: inlinePatches[item.name],
                  hasInstallScript: Boolean(
                    parsed.scripts?.preinstall ||
                      parsed.scripts?.install ||
                      parsed.scripts?.postinstall ||
                      parsed.scripts?.prepare ||
                      fs.existsSync(path.join(pkgDir, 'binding.gyp')),
                  ),
                  tarballSize: dl.sizeBytes,
                  unpackedSize: totalBytes,
                  fileCount,
                  cached: true,
                  bin: extractBinMap(item.name, parsed.bin),
                  dependencies: deps,
                  isDirect: item.isDirect,
                  isDev: item.isDev,
                  isOptional: item.isOptional,
                };
              } finally {
                if (fs.existsSync(tmpExtract)) {
                  fs.rmSync(tmpExtract, { recursive: true, force: true });
                }
              }
            } else {
              const cloned = await cloneGitSpecToTempDir(item.range, workspaceDir);
              const tgzTmp = path.join(os.tmpdir(), `sage-git-${Date.now()}-${Math.random().toString(36).slice(2, 6)}.tgz`);
              try {
                const pkgPath = path.join(cloned.dir, 'package.json');
                const parsed = fs.existsSync(pkgPath)
                  ? (JSON.parse(fs.readFileSync(pkgPath, 'utf-8')) as Partial<RegistryVersion> & {
                      name?: string;
                      version?: string;
                      license?: string;
                    })
                  : {};
                await tar.create({ gzip: true, file: tgzTmp, cwd: cloned.dir }, ['.']);
                const digests = await computeFileDigests(tgzTmp);
                const sha512 = `sha512-${digests.sha512B64}`;
                const shortHash = digests.sha256Hex.slice(0, 8);
                const pkgName = item.name || parsed.name || 'git-package';
                const resolvedVer = `${parsed.version || '0.0.0'}+git.${shortHash}`;
                const pkgDir = getPackageStoreDir(pkgName, resolvedVer);
                if (!fs.existsSync(pkgDir)) {
                  fs.mkdirSync(pkgDir, { recursive: true });
                  await tar.extract({
                    file: tgzTmp,
                    cwd: pkgDir,
                    preservePaths: false,
                    filter: (p, entry) =>
                      !p.startsWith('.git/') &&
                      p !== '.git' &&
                      entry.type !== 'SymbolicLink' &&
                      entry.type !== 'Link',
                  });
                }
                const { fileCount, totalBytes } = countFilesAndBytes(pkgDir);
                const deps: Record<string, string> = {};
                for (const [depName, depRange] of Object.entries(parsed.dependencies ?? {})) {
                  const { realName, realRange } = resolveNpmAlias(depName, depRange);
                  const eff = applyDependencyOverride(effectivePkgJson, pkgName, realName, realRange);
                  deps[depName] = formatRecordedRange(depName, realName, eff);
                  queue.push({
                    name: realName,
                    range: eff,
                    isDirect: false,
                    isDev: item.isDev,
                    isOptional: item.isOptional,
                    isPeer: false,
                    parentName: pkgName,
                    peerScope: { ...item.peerScope },
                  });
                }
                packages[`${pkgName}@${resolvedVer}`] = {
                  name: pkgName,
                  version: resolvedVer,
                  tarball: item.range,
                  integrity: sha512,
                  license: extractLicenseString(parsed.license),
                  sourceKind: 'git',
                  patchPath: inlinePatches[pkgName],
                  hasInstallScript: Boolean(
                    parsed.scripts?.preinstall ||
                      parsed.scripts?.install ||
                      parsed.scripts?.postinstall ||
                      parsed.scripts?.prepare ||
                      fs.existsSync(path.join(pkgDir, 'binding.gyp')),
                  ),
                  tarballSize: fs.statSync(tgzTmp).size,
                  unpackedSize: totalBytes,
                  fileCount,
                  cached: true,
                  bin: extractBinMap(pkgName, parsed.bin),
                  dependencies: deps,
                  isDirect: item.isDirect,
                  isDev: item.isDev,
                  isOptional: item.isOptional,
                };
              } finally {
                fs.rmSync(cloned.dir, { recursive: true, force: true });
                fs.rmSync(tgzTmp, { force: true });
              }
            }
          } catch (err) {
            if (!item.isOptional) {
              warnings.push(
                `Failed resolving git dependency ${item.name || item.range}: ${err instanceof Error ? err.message : String(err)}`,
              );
            }
          }
        }
        continue;
      }

      const specKey = `${item.name}@@${item.range}@@${item.isDev ? 'd' : 'p'}@@${serializePeerScope(item.peerScope)}`;
      if (visitedSpecs.has(specKey)) {
        continue;
      }
      visitedSpecs.add(specKey);

      // Try incremental lockfile reuse BEFORE making registry HTTP requests
      if (!refreshMode && priorLockfile) {
        const reusable = findReusableLockedNode(priorLockfile, item, pkgJson);
        if (reusable) {
          reusedFromLockfileCount += 1;
          if (!packages[reusable.key]) {
            packages[reusable.key] = {
              ...reusable.pkg,
              dependencies: { ...(reusable.pkg.dependencies ?? {}) },
              optionalDependencies: reusable.pkg.optionalDependencies
                ? { ...reusable.pkg.optionalDependencies }
                : undefined,
              peerDependencies: reusable.pkg.peerDependencies
                ? { ...reusable.pkg.peerDependencies }
                : undefined,
              isDirect: item.isDirect,
              isDev: item.isDev,
              isOptional: item.isOptional,
              isPeer: item.isPeer,
            };

            const childPeerScope: Record<string, string> = { ...item.peerScope };
            for (const [depName, depRange] of Object.entries(reusable.pkg.dependencies ?? {})) {
              const { realName, realRange } = resolveNpmAlias(depName, depRange);
              childPeerScope[realName] = realRange;
              queue.push({
                name: realName,
                range: realRange,
                isDirect: false,
                isDev: item.isDev,
                isOptional: false,
                isPeer: false,
                parentName: reusable.pkg.name,
                peerScope: { ...childPeerScope },
              });
            }
            for (const [peerName, peerRange] of Object.entries(reusable.pkg.peerDependencies ?? {})) {
              const { realName, realRange } = resolveNpmAlias(peerName, peerRange);
              const scopedRange = item.peerScope[realName] ?? realRange;
              childPeerScope[realName] = scopedRange;
              queue.push({
                name: realName,
                range: scopedRange,
                isDirect: false,
                isDev: item.isDev,
                isOptional: false,
                isPeer: true,
                parentName: reusable.pkg.name,
                peerScope: { ...childPeerScope },
              });
            }
            for (const [optName, optRange] of Object.entries(reusable.pkg.optionalDependencies ?? {})) {
              const { realName, realRange } = resolveNpmAlias(optName, optRange);
              queue.push({
                name: realName,
                range: realRange,
                isDirect: false,
                isDev: item.isDev,
                isOptional: true,
                isPeer: false,
                parentName: reusable.pkg.name,
                peerScope: { ...childPeerScope },
              });
            }
          } else {
            const existingPkg = packages[reusable.key];
            if (item.isDirect) {
              existingPkg.isDirect = true;
              existingPkg.isDev = item.isDev;
            } else if (!item.isDev && existingPkg.isDev) {
              existingPkg.isDev = false;
            }
            if (!item.isOptional) existingPkg.isOptional = false;
          }
          continue;
        }
      }

      wave.push(item);
    }

    if (wave.length === 0) continue;

    const metas = await Promise.all(
      wave.map(async (item) => {
        try {
          const meta = await fetchRegistryPackage(
            item.name,
            counters,
            npmrc,
            minimumReleaseAge > 0,
          );
          return { item, meta, error: null as string | null };
        } catch (err) {
          return {
            item,
            meta: null,
            error: err instanceof Error ? err.message : String(err),
          };
        }
      }),
    );

    for (const { item, meta, error } of metas) {
      if (error || !meta) {
        if (item.isOptional) {
          skippedOptionalCount += 1;
        } else {
          warnings.push(error ?? `Failed to fetch ${item.name}`);
        }
        continue;
      }

      let best: string;
      try {
        best = pickBestVersion(meta, item.range, minimumReleaseAge);
      } catch (err) {
        if (item.isOptional) {
          skippedOptionalCount += 1;
        } else {
          warnings.push(err instanceof Error ? err.message : String(err));
        }
        continue;
      }

      const baseKey = `${item.name}@${best}`;
      const verMeta = meta.versions?.[best];
      if (!verMeta) {
        if (!item.isOptional) {
          warnings.push(`Missing version metadata for ${baseKey}`);
        }
        continue;
      }

      if (item.isOptional && !isPlatformCompatible(verMeta.os, verMeta.cpu)) {
        skippedOptionalCount += 1;
        continue;
      }

      const bundledSet = new Set([
        ...(verMeta.bundledDependencies ?? []),
        ...(verMeta.bundleDependencies ?? []),
      ]);
      const peerDeps: Record<string, string> = {};
      const peerCtxParts: string[] = [];
      for (const [peerName, peerRange] of Object.entries(verMeta.peerDependencies ?? {})) {
        const isOptionalPeer = Boolean(verMeta.peerDependenciesMeta?.[peerName]?.optional);
        const { realName, realRange } = resolveNpmAlias(peerName, peerRange);
        const hasConsumerPeer = item.peerScope[realName] !== undefined;
        if (!isOptionalPeer || hasConsumerPeer) {
          const scopedRange = item.peerScope[realName] ?? realRange;
          const effectiveRange = applyDependencyOverride(
            effectivePkgJson,
            item.name,
            realName,
            scopedRange,
          );
          peerDeps[peerName] = formatRecordedRange(peerName, realName, effectiveRange);
          if (hasConsumerPeer) {
            peerCtxParts.push(`${realName}@${effectiveRange.replace(/\s+/g, '')}`);
          }
        }
      }
      peerCtxParts.sort();
      const peerId = peerCtxParts.length > 0 ? peerCtxParts.join(',') : undefined;

      const existingMatch = Object.entries(packages).find(
        ([, p]) =>
          p.name === item.name &&
          p.version === best &&
          (p.peerId ?? '') === (peerId ?? ''),
      );

      if (existingMatch) {
        const [, existingPkg] = existingMatch;
        if (item.isDirect) {
          existingPkg.isDirect = true;
          existingPkg.isDev = item.isDev;
        } else if (!item.isDev && existingPkg.isDev) {
          existingPkg.isDev = false;
        }
        if (!item.isOptional) {
          existingPkg.isOptional = false;
        }
        continue;
      }

      const key = packages[baseKey]
        ? `${baseKey}(${peerId ?? 'default'})`
        : baseKey;

      const childPeerScope: Record<string, string> = { ...item.peerScope };
      const deps: Record<string, string> = {};
      for (const [depName, depRange] of Object.entries(verMeta.dependencies ?? {})) {
        const { realName, realRange } = resolveNpmAlias(depName, depRange);
        const effectiveRange = applyDependencyOverride(effectivePkgJson, item.name, realName, realRange);
        deps[depName] = formatRecordedRange(depName, realName, effectiveRange);
        childPeerScope[realName] = effectiveRange;
      }

      for (const [peerName, effectiveRecorded] of Object.entries(peerDeps)) {
        const { realName, realRange } = resolveNpmAlias(peerName, effectiveRecorded);
        childPeerScope[realName] = realRange;
        if (bundledSet.has(peerName) || bundledSet.has(realName)) continue;
        if (autoInstallPeers || item.peerScope[realName] !== undefined) {
          queue.push({
            name: realName,
            range: realRange,
            isDirect: false,
            isDev: item.isDev,
            isOptional: false,
            isPeer: true,
            parentName: item.name,
            peerScope: { ...childPeerScope },
          });
        }
      }

      for (const [depName, depRange] of Object.entries(verMeta.dependencies ?? {})) {
        const { realName, realRange } = resolveNpmAlias(depName, depRange);
        if (bundledSet.has(depName) || bundledSet.has(realName)) continue;
        const effectiveRange = applyDependencyOverride(effectivePkgJson, item.name, realName, realRange);
        queue.push({
          name: realName,
          range: effectiveRange,
          isDirect: false,
          isDev: item.isDev,
          isOptional: false,
          isPeer: false,
          parentName: item.name,
          peerScope: { ...childPeerScope },
        });
      }

      const optDeps: Record<string, string> = {};
      for (const [optName, optRange] of Object.entries(verMeta.optionalDependencies ?? {})) {
        const { realName, realRange } = resolveNpmAlias(optName, optRange);
        optDeps[optName] = formatRecordedRange(optName, realName, realRange);
        if (bundledSet.has(optName) || bundledSet.has(realName)) continue;
        queue.push({
          name: realName,
          range: realRange,
          isDirect: false,
          isDev: item.isDev,
          isOptional: true,
          isPeer: false,
          parentName: item.name,
          peerScope: { ...childPeerScope },
        });
      }

      const hasInstallScript = Boolean(
        verMeta.scripts?.preinstall || verMeta.scripts?.install || verMeta.scripts?.postinstall,
      );
      const hasProvenance = Boolean(
        verMeta.dist.attestations?.url ||
          verMeta.dist.attestations?.provenance ||
          (verMeta.dist.signatures && verMeta.dist.signatures.length > 0),
      );

      packages[key] = {
        name: item.name,
        version: best,
        tarball: verMeta.dist.tarball,
        integrity: verMeta.dist.integrity,
        shasum: verMeta.dist.shasum,
        license: extractLicenseString(verMeta.license),
        sourceKind: 'registry',
        peerId,
        patchPath: inlinePatches[key] ?? inlinePatches[baseKey] ?? inlinePatches[item.name],
        hasInstallScript,
        hasProvenance,
        attestationsUrl: verMeta.dist.attestations?.url,
        unpackedSize: verMeta.dist.unpackedSize,
        bin: extractBinMap(item.name, verMeta.bin),
        dependencies: deps,
        optionalDependencies: Object.keys(optDeps).length > 0 ? optDeps : undefined,
        peerDependencies: Object.keys(peerDeps).length > 0 ? peerDeps : undefined,
        isDirect: item.isDirect,
        isDev: item.isDev,
        isOptional: item.isOptional,
        isPeer: item.isPeer,
      };
    }

    onProgress?.({
      phase: 'resolving',
      message: `Resolved ${Object.keys(packages).length} packages...`,
      resolvedCount: Object.keys(packages).length,
      totalToFetch: Object.keys(packages).length,
      completedFetch: 0,
      reusedCount: 0,
      downloadedCount: 0,
      downloadedBytes: 0,
      totalUnpackedBytes: 0,
      filesLinked: 0,
      symlinksCreated: 0,
      currentPackage: wave[wave.length - 1]?.name,
    });
  }

  // Phase 2: 24-way concurrent in-memory tarball download, SHA-512 verify & store extract
  const sortedKeys = Object.keys(packages).sort();
  const totalToFetch = sortedKeys.length;
  let completedFetch = 0;
  let reusedCount = 0;
  let downloadedCount = 0;
  let downloadedBytes = 0;
  let totalUnpackedBytes = 0;
  let totalStoreFiles = 0;

  if (totalToFetch > 0) {
    onProgress?.({
      phase: 'fetching',
      message: `Fetching & verifying ${totalToFetch} tarballs (24x concurrent)...`,
      resolvedCount: totalToFetch,
      totalToFetch,
      completedFetch: 0,
      reusedCount: 0,
      downloadedCount: 0,
      downloadedBytes: 0,
      totalUnpackedBytes: 0,
      filesLinked: 0,
      symlinksCreated: 0,
    });

    let cursor = 0;
    const worker = async () => {
      while (cursor < sortedKeys.length) {
        const key = sortedKeys[cursor++];
        const pkg = packages[key];
        try {
          const result = await fetchAndStorePackage(pkg, npmrc);
          pkg.tarballSize = result.tarballSize;
          pkg.unpackedSize = result.unpackedSize;
          pkg.fileCount = result.fileCount;
          pkg.cached = result.source === 'reused';
          if (result.license && !pkg.license) {
            pkg.license = result.license;
          }
          if (result.hasInstallScript) {
            pkg.hasInstallScript = true;
          }

          completedFetch += 1;
          if (result.source === 'reused') {
            reusedCount += 1;
          } else {
            downloadedCount += 1;
            downloadedBytes += result.tarballSize;
          }
          totalUnpackedBytes += result.unpackedSize;
          totalStoreFiles += result.fileCount;

          onProgress?.({
            phase: 'fetching',
            message: `${
              result.source === 'reused'
                ? 'Reused'
                : result.resumedFromBytes && result.resumedFromBytes > 0
                  ? 'Resumed & downloaded'
                  : 'Downloaded'
            } ${key}`,
            resolvedCount: totalToFetch,
            totalToFetch,
            completedFetch,
            reusedCount,
            downloadedCount,
            downloadedBytes,
            totalUnpackedBytes,
            filesLinked: totalStoreFiles,
            symlinksCreated: 0,
            currentPackage: key,
            item: {
              key,
              name: pkg.name,
              version: pkg.version,
              tarballSize: result.tarballSize,
              unpackedSize: result.unpackedSize,
              fileCount: result.fileCount,
              source: result.source,
              verified: result.verified,
              resumedFromBytes: result.resumedFromBytes,
            },
          });
        } catch (err) {
          completedFetch += 1;
          if (!pkg.isOptional) {
            warnings.push(
              `Failed fetching ${key}: ${err instanceof Error ? err.message : String(err)}`,
            );
          } else {
            skippedOptionalCount += 1;
          }
        }
      }
    };

    await Promise.all(
      Array.from({ length: Math.min(FETCH_CONCURRENCY, sortedKeys.length) }, () => worker()),
    );
  }

  // Phase 3: Compute v2 exact node-key edges & materialize CoW reflinks / hardlinks & symlinks
  const resolvedRootDependencies: Record<string, string> = {};
  let exactEdgeCount = 0;

  for (const [name, info] of directDeps.entries()) {
    const match = resolveExactOrFallback(
      packages,
      priorLockfile?.resolvedRootDependencies?.[name],
      name,
      info.range,
      rootPeerScope,
    );
    if (match) {
      resolvedRootDependencies[name] = match.key;
      exactEdgeCount += 1;
    }
  }

  for (const imp of Object.values(importers)) {
    const impResolved: Record<string, string> = {};
    const impDeps = {
      ...(imp.dependencies ?? {}),
      ...(imp.devDependencies ?? {}),
      ...(imp.optionalDependencies ?? {}),
    };
    for (const [depName, depRange] of Object.entries(impDeps)) {
      const m = findMatchingLockedPackage(packages, depName, depRange, impDeps);
      if (m) {
        impResolved[depName] = m.key;
        exactEdgeCount += 1;
      }
    }
    if (Object.keys(impResolved).length > 0) {
      imp.resolvedDependencies = impResolved;
    }
  }

  for (const key of sortedKeys) {
    const pkg = packages[key];
    const ctx = {
      ...pkg.dependencies,
      ...(pkg.optionalDependencies ?? {}),
      ...(pkg.peerDependencies ?? {}),
    };
    const rDeps: Record<string, string> = {};
    for (const [depName, depRange] of Object.entries(pkg.dependencies ?? {})) {
      const m = resolveExactOrFallback(packages, pkg.resolvedDependencies?.[depName], depName, depRange, ctx);
      if (m) {
        rDeps[depName] = m.key;
        exactEdgeCount += 1;
      }
    }
    if (Object.keys(rDeps).length > 0) pkg.resolvedDependencies = rDeps;

    if (pkg.optionalDependencies) {
      const rOpt: Record<string, string> = {};
      for (const [depName, depRange] of Object.entries(pkg.optionalDependencies)) {
        const m = resolveExactOrFallback(
          packages,
          pkg.resolvedOptionalDependencies?.[depName],
          depName,
          depRange,
          ctx,
        );
        if (m) {
          rOpt[depName] = m.key;
          exactEdgeCount += 1;
        }
      }
      if (Object.keys(rOpt).length > 0) pkg.resolvedOptionalDependencies = rOpt;
    }

    if (pkg.peerDependencies) {
      const rPeer: Record<string, string> = {};
      for (const [depName, depRange] of Object.entries(pkg.peerDependencies)) {
        const m = resolveExactOrFallback(
          packages,
          pkg.resolvedPeerDependencies?.[depName],
          depName,
          depRange,
          ctx,
        );
        if (m) {
          rPeer[depName] = m.key;
          exactEdgeCount += 1;
        }
      }
      if (Object.keys(rPeer).length > 0) pkg.resolvedPeerDependencies = rPeer;
    }
  }

  const nmDir = path.join(workspaceDir, 'node_modules');
  const sageDir = path.join(nmDir, '.sage');
  const binDir = path.join(nmDir, '.bin');

  fs.mkdirSync(workspaceDir, { recursive: true });
  fs.writeFileSync(
    path.join(workspaceDir, 'package.json'),
    JSON.stringify(pkgJson, null, 2),
    'utf-8',
  );

  if (fs.existsSync(nmDir)) {
    fs.rmSync(nmDir, { recursive: true, force: true });
  }
  for (const sub of workspaceSubs) {
    const subNm = path.join(workspaceDir, sub.relPath, 'node_modules');
    if (fs.existsSync(subNm)) {
      fs.rmSync(subNm, { recursive: true, force: true });
    }
  }
  fs.mkdirSync(sageDir, { recursive: true });
  fs.mkdirSync(binDir, { recursive: true });

  let totalFilesLinked = 0;
  let totalCowReflinks = 0;
  let totalHardlinks = 0;
  let totalCopies = 0;
  let symlinksCreated = 0;
  let binsLinked = 0;
  const inodeMap = new Map<string, number | undefined>();
  const symlinkEntries: SymlinkEntry[] = [];

  let patchedCount = 0;
  const trustedSet = new Set([
    ...(pkgJson.trustedDependencies ?? []),
    ...(workspaceYamlState.exists ? workspaceYamlState.config.onlyBuiltDependencies : []),
  ]);
  if (workspaceYamlState.exists) {
    for (const blocked of workspaceYamlState.config.neverBuiltDependencies) {
      trustedSet.delete(blocked);
    }
  }
  const effectivePatches: Record<string, string> = {
    ...(workspaceYamlState.exists ? workspaceYamlState.config.patchedDependencies : {}),
    ...(pkgJson.patchedDependencies ?? {}),
  };
  const pendingLifecycle: Array<{ key: string; pkg: LockedPackage; targetPkgDir: string }> = [];
  const ignoredBuilds: string[] = [];
  const lifecycleLogs: Array<{ packageKey: string; script: string; exitCode: number; output: string }> = [];

  for (const key of sortedKeys) {
    const pkg = packages[key];
    if (pkg.isWorkspace) continue;
    const safeKey = key.replace(/\//g, '+');
    const targetPkgDir = path.join(sageDir, safeKey, 'node_modules', pkg.name);
    if (pkg.isLocalLink || pkg.sourceKind === 'link' || pkg.sourceKind === 'portal' || pkg.sourceKind === 'file') {
      if (pkg.workspacePath) {
        try {
          const absSrc = resolveSafeWorkspacePath(workspaceDir, pkg.workspacePath);
          if (pkg.sourceKind === 'file') {
            const { filesLinked, cowReflinks, hardlinks, copies, firstInode } = hardlinkDirectory(
              absSrc,
              targetPkgDir,
            );
            totalFilesLinked += filesLinked;
            totalCowReflinks += cowReflinks;
            totalHardlinks += hardlinks;
            totalCopies += copies;
            inodeMap.set(key, firstInode);
          } else {
            if (createSymlinkSafe(absSrc, targetPkgDir, 'dir')) {
              symlinksCreated += 1;
            }
          }
        } catch {
          // Ignore invalid local link path
        }
      }
    } else {
      const storeDir = getPackageStoreDir(pkg.name, pkg.version);
      if (!fs.existsSync(storeDir)) continue;
      const { filesLinked, cowReflinks, hardlinks, copies, firstInode } = hardlinkDirectory(
        storeDir,
        targetPkgDir,
      );
      totalFilesLinked += filesLinked;
      totalCowReflinks += cowReflinks;
      totalHardlinks += hardlinks;
      totalCopies += copies;
      inodeMap.set(key, firstInode);
    }

    // Apply patchedDependencies or inline Yarn patch: copy-on-write without touching global store
    const patchRel =
      pkg.patchPath ??
      inlinePatches[key] ??
      inlinePatches[`${pkg.name}@${pkg.version}`] ??
      inlinePatches[pkg.name] ??
      effectivePatches[key] ??
      effectivePatches[`${pkg.name}@${pkg.version}`] ??
      effectivePatches[pkg.name];
    if (patchRel && !pkg.isLocalLink) {
      try {
        const absPatch = resolveSafeWorkspacePath(workspaceDir, patchRel);
        if (fs.existsSync(absPatch)) {
          const patchText = fs.readFileSync(absPatch, 'utf-8');
          const applied = applyUnifiedPatchToDir(targetPkgDir, patchText);
          if (applied > 0) {
            pkg.patched = true;
            pkg.patchPath = patchRel;
            patchedCount += 1;
          }
        } else {
          warnings.push(`Patch file "${patchRel}" for ${key} not found in workspace`);
        }
      } catch (err) {
        warnings.push(
          `Failed applying patch for ${key}: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
    }

    const hasGyp = fs.existsSync(path.join(targetPkgDir, 'binding.gyp'));
    if (hasGyp) pkg.hasInstallScript = true;
    if (pkg.hasInstallScript || hasGyp) {
      if (trustedSet.has(pkg.name)) {
        pendingLifecycle.push({ key, pkg, targetPkgDir });
      } else if (!ignoredBuilds.includes(pkg.name)) {
        ignoredBuilds.push(pkg.name);
      }
    }
  }

  const getPkgTargetDir = (key: string, pkg: LockedPackage): string => {
    if (pkg.isWorkspace && pkg.workspacePath) {
      return path.join(workspaceDir, pkg.workspacePath);
    }
    const safeKey = key.replace(/\//g, '+');
    return path.join(sageDir, safeKey, 'node_modules', pkg.name);
  };

  // Transitive symlinks inside each isolated .sage/<id>/node_modules/ (using exact node-key edges first)
  for (const key of sortedKeys) {
    const pkg = packages[key];
    const safeKey = key.replace(/\//g, '+');
    const isolatedNm = pkg.isWorkspace && pkg.workspacePath
      ? path.join(workspaceDir, pkg.workspacePath, 'node_modules')
      : path.join(sageDir, safeKey, 'node_modules');
    const wsSubMatch = pkg.isWorkspace
      ? workspaceSubs.find((s) => s.name === pkg.name)
      : undefined;
    const allSubDeps = {
      ...pkg.dependencies,
      ...(!prodMode && wsSubMatch ? wsSubMatch.devDependencies : {}),
      ...(pkg.optionalDependencies ?? {}),
      ...(pkg.peerDependencies ?? {}),
    };
    const exactEdges = {
      ...(pkg.resolvedPeerDependencies ?? {}),
      ...(pkg.resolvedOptionalDependencies ?? {}),
      ...(pkg.resolvedDependencies ?? {}),
    };
    for (const [depName, depRange] of Object.entries(allSubDeps)) {
      const match = resolveExactOrFallback(packages, exactEdges[depName], depName, depRange, allSubDeps);
      if (!match) continue;
      const srcDir = getPkgTargetDir(match.key, match.pkg);
      const linkPath = path.join(isolatedNm, depName);
      if (createSymlinkSafe(srcDir, linkPath, 'dir')) {
        symlinksCreated += 1;
        if (symlinkEntries.length < 150) {
          symlinkEntries.push({
            linkPath: path.relative(workspaceDir, linkPath),
            targetPath: path.relative(path.dirname(linkPath), srcDir),
            kind: 'transitive',
            packageKey: match.key,
          });
        }
      }
    }
  }

  // Link all workspace subpackages + top-level direct symlinks + .bin executables
  for (const sub of workspaceSubs) {
    const srcDir = path.join(workspaceDir, sub.relPath);
    const dstLink = path.join(nmDir, sub.name);
    if (createSymlinkSafe(srcDir, dstLink, 'dir')) {
      symlinksCreated += 1;
      symlinkEntries.unshift({
        linkPath: path.relative(workspaceDir, dstLink),
        targetPath: path.relative(path.dirname(dstLink), srcDir),
        kind: 'direct',
        packageKey: `${sub.name}@${sub.version}`,
      });
    }
  }

  for (const [name, info] of directDeps.entries()) {
    const match = resolveExactOrFallback(
      packages,
      resolvedRootDependencies[name],
      name,
      info.range,
      rootPeerScope,
    );
    if (!match) continue;
    const srcDir = getPkgTargetDir(match.key, match.pkg);
    const dstLink = path.join(nmDir, name);
    if (createSymlinkSafe(srcDir, dstLink, 'dir')) {
      symlinksCreated += 1;
      symlinkEntries.unshift({
        linkPath: path.relative(workspaceDir, dstLink),
        targetPath: path.relative(path.dirname(dstLink), srcDir),
        kind: 'direct',
        packageKey: match.key,
      });
    }

    if (match.pkg.bin) {
      for (const [binName, relBin] of Object.entries(match.pkg.bin)) {
        const binTarget = path.join(srcDir, relBin);
        const binLink = path.join(binDir, binName);
        if (fs.existsSync(binTarget) && createSymlinkSafe(binTarget, binLink, 'file')) {
          try {
            fs.chmodSync(binTarget, 0o755);
          } catch {
            // Ignore chmod error
          }
          binsLinked += 1;
          symlinkEntries.unshift({
            linkPath: path.relative(workspaceDir, binLink),
            targetPath: path.relative(path.dirname(binLink), binTarget),
            kind: 'bin',
            packageKey: match.key,
          });
        }
      }
    }
  }

  // Public hoisting for --shamefully-hoist, sage-workspace.yaml, or .npmrc
  const effectiveHoist =
    hoistFlag ||
    npmrc.shamefullyHoist ||
    (workspaceYamlState.exists && workspaceYamlState.config.shamefullyHoist);
  const mergedNpmrcHoist: ParsedNpmrc =
    workspaceYamlState.exists && workspaceYamlState.config.publicHoistPattern.length > 0
      ? {
          ...npmrc,
          publicHoistPatterns: [
            ...npmrc.publicHoistPatterns,
            ...workspaceYamlState.config.publicHoistPattern,
          ],
        }
      : npmrc;
  if (effectiveHoist || mergedNpmrcHoist.publicHoistPatterns.length > 0) {
    for (const key of sortedKeys) {
      const pkg = packages[key];
      if (pkg.isWorkspace) continue;
      if (!effectiveHoist && !shouldPublicHoist(mergedNpmrcHoist, pkg.name)) continue;
      const srcDir = getPkgTargetDir(key, pkg);
      const dstLink = path.join(nmDir, pkg.name);
      if (createSymlinkSafe(srcDir, dstLink, 'dir')) {
        symlinksCreated += 1;
        if (symlinkEntries.length < 150) {
          symlinkEntries.push({
            linkPath: path.relative(workspaceDir, dstLink),
            targetPath: path.relative(path.dirname(dstLink), srcDir),
            kind: 'direct',
            packageKey: key,
          });
        }
      }
      if (pkg.bin) {
        for (const [binName, relBin] of Object.entries(pkg.bin)) {
          const binTarget = path.join(srcDir, relBin);
          const binLink = path.join(binDir, binName);
          if (fs.existsSync(binTarget) && createSymlinkSafe(binTarget, binLink, 'file')) {
            try {
              fs.chmodSync(binTarget, 0o755);
            } catch {
              // Ignore chmod error
            }
            binsLinked += 1;
          }
        }
      }
    }
  }

  // Execute trusted lifecycle scripts (including binding.gyp & git prepare) AFTER transitive links exist
  for (const item of pendingLifecycle) {
    const targetPkgJsonPath = path.join(item.targetPkgDir, 'package.json');
    if (!fs.existsSync(targetPkgJsonPath)) continue;
    try {
      const hookResults = await runPackageTrustedLifecycleHooks(item.targetPkgDir, binDir, {
        name: item.pkg.name,
        version: item.pkg.version,
        sourceKind: item.pkg.sourceKind,
        initCwd: workspaceDir,
      });
      for (const hr of hookResults) {
        lifecycleLogs.push({
          packageKey: item.key,
          script: hr.script,
          exitCode: hr.exitCode,
          output: hr.output,
        });
      }
    } catch {
      // Ignore malformed sub-manifest
    }
  }

  if (ignoredBuilds.length > 0) {
    warnings.push(
      `Ignored build scripts for ${ignoredBuilds.length} untrusted package(s): ${ignoredBuilds.join(', ')}. Run "sage approve-builds --all" to trust.`,
    );
  }

  onProgress?.({
    phase: 'linking',
    message: `Linked ${symlinksCreated} pnpm symlinks & ${totalFilesLinked} store files (${totalCowReflinks} CoW, ${totalHardlinks} hardlinks)`,
    resolvedCount: totalToFetch,
    totalToFetch,
    completedFetch,
    reusedCount,
    downloadedCount,
    downloadedBytes,
    totalUnpackedBytes,
    filesLinked: totalFilesLinked,
    cowReflinks: totalCowReflinks,
    hardlinks: totalHardlinks,
    copies: totalCopies,
    symlinksCreated,
  });

  const sortedPackages: Record<string, LockedPackage> = {};
  for (const key of sortedKeys) {
    sortedPackages[key] = packages[key];
  }

  const rootDependencies: Record<string, string> = {};
  for (const [name, info] of directDeps.entries()) {
    rootDependencies[name] = info.range;
  }

  const lockfile: EnterpriseLockfile = {
    lockfileVersion: 2,
    rootDependencies,
    resolvedRootDependencies,
    importers,
    overrides: { ...(effectivePkgJson.overrides ?? {}), ...(pkgJson.resolutions ?? {}) },
    packages: sortedPackages,
  };

  const peerAudit = auditPeerDependencies(lockfile);
  if (!peerAudit.ok) {
    const peerSummary = peerAudit.conflicts
      .slice(0, 5)
      .map(
        (c) =>
          `${c.requester} requires peer ${c.peerName}@${c.requiredRange} (${c.status === 'missing' ? 'missing' : `found ${c.installedVersion}`})`,
      )
      .join('; ');
    if (strictPeerDependencies) {
      throw new Error(
        `strictPeerDependencies failed (${peerAudit.conflictCount} conflict(s)): ${peerSummary}`,
      );
    }
    warnings.push(`Peer dependency warning (${peerAudit.conflictCount}): ${peerSummary}`);
  }

  fs.writeFileSync(
    path.join(workspaceDir, 'sage.lock'),
    JSON.stringify(lockfile, null, 2),
    'utf-8',
  );

  const storeEntries = Object.entries(sortedPackages)
    .filter(([, pkg]) => !pkg.isWorkspace)
    .map(([key, pkg]) => {
      const storeSafeId = `${pkg.name.replace(/\//g, '+')}@${pkg.version}`;
      const safeKey = key.replace(/\//g, '+');
      return {
        key,
        storePath: `~/.sage/store/v1/${storeSafeId}`,
        linkPath: `node_modules/.sage/${safeKey}/node_modules/${pkg.name}`,
        tarballSize: pkg.tarballSize ?? 0,
        unpackedSize: pkg.unpackedSize ?? 0,
        fileCount: pkg.fileCount ?? 0,
        cached: Boolean(pkg.cached),
        inode: inodeMap.get(key),
        integrity: pkg.integrity,
      };
    });

  const directCount = Object.values(sortedPackages).filter((p) => p.isDirect).length;
  const peerCount = Object.values(sortedPackages).filter((p) => p.isPeer).length;
  const optionalCount = Object.values(sortedPackages).filter((p) => p.isOptional).length;
  const workspaceCount = Object.values(sortedPackages).filter((p) => p.isWorkspace).length;
  const lifecycleScriptsCount = Object.values(sortedPackages).filter((p) => p.hasInstallScript).length;
  const provenanceCount = Object.values(sortedPackages).filter((p) => p.hasProvenance).length;
  const totalPackages = Object.keys(sortedPackages).length;
  const diskSavedBytes = totalUnpackedBytes;

  return {
    lockfile,
    lockfileSource,
    storeEntries,
    symlinkEntries,
    workspaces: workspaceSubs,
    workspaceYaml: workspaceYamlState,
    npmrc: toMaskedNpmrc(npmrc),
    offlineMode,
    prodMode,
    shamefullyHoist: effectiveHoist,
    ignoredBuilds,
    lifecycleLogs,
    stats: {
      totalPackages,
      directCount,
      transitiveCount: Math.max(0, totalPackages - directCount),
      peerCount,
      optionalCount,
      skippedOptionalCount,
      workspaceCount,
      lifecycleScriptsCount,
      patchedCount,
      provenanceCount,
      reusedCount,
      reusedFromLockfileCount,
      exactEdgeCount,
      downloadedCount,
      downloadedBytes,
      totalUnpackedBytes,
      diskSavedBytes,
      totalFilesLinked,
      cowReflinks: totalCowReflinks,
      hardlinks: totalHardlinks,
      copies: totalCopies,
      symlinksCreated,
      binsLinked,
      registryRequests: counters.requests,
    },
    warnings,
  };
}

async function prepareUpdatedPackageJson(body: {
  packageJson?: PackageJson;
  add?: Array<{ spec: string; dev?: boolean }>;
  remove?: string[];
  filter?: string;
  offline?: boolean;
}): Promise<{ pkgJson: PackageJson; initialRequests: number }> {
  const pkgJson: PackageJson = {
    name: body.packageJson?.name || 'my-sage-app',
    version: body.packageJson?.version || '0.1.0',
    description: body.packageJson?.description,
    license: body.packageJson?.license || 'MIT',
    files: body.packageJson?.files,
    scripts: body.packageJson?.scripts ?? {
      dev: 'node index.js',
    },
    dependencies: { ...(body.packageJson?.dependencies ?? {}) },
    devDependencies: { ...(body.packageJson?.devDependencies ?? {}) },
    optionalDependencies: body.packageJson?.optionalDependencies,
    overrides: body.packageJson?.overrides,
    resolutions: body.packageJson?.resolutions,
    workspaces: body.packageJson?.workspaces,
    catalog: body.packageJson?.catalog,
    catalogs: body.packageJson?.catalogs,
    trustedDependencies: body.packageJson?.trustedDependencies,
    patchedDependencies: body.packageJson?.patchedDependencies,
    licensePolicy: body.packageJson?.licensePolicy,
  };

  const counters = { requests: 0 };
  const workspaceDir = getWorkspaceDir(WORKSPACES_ROOT, pkgJson.name);
  const npmrc = loadWorkspaceNpmrc(workspaceDir);
  const workspaceYamlState = loadSageWorkspaceConfig(workspaceDir, pkgJson);
  const subs = seedMonorepoWorkspacesIfNeeded(workspaceDir, pkgJson);

  const filterPattern = typeof body.filter === 'string' ? body.filter.trim() : '';
  const resolvedAdds: Array<{ name: string; range: string; dev?: boolean }> = [];

  if (Array.isArray(body.add)) {
    await Promise.all(
      body.add.map(async (item) => {
        const parsed = parsePackageSpec(item.spec);
        let name = parsed.name;
        let range = parsed.range;
        if (!name && !range) return;

        if (!name && range) {
          if (range.startsWith('patch:')) {
            const pInfo = parsePatchProtocol('', range);
            if (!pInfo || !pInfo.innerName) {
              throw new Error(`Patch spec "${range}" must identify a package (e.g. patch:pkg@1.0.0#./fix.patch)`);
            }
            name = pInfo.innerName;
          } else if (
            range.startsWith('file:') ||
            range.startsWith('link:') ||
            range.startsWith('portal:') ||
            range.startsWith('./') ||
            range.startsWith('../') ||
            range.endsWith('.tgz') ||
            range.endsWith('.tar.gz')
          ) {
            const absTarget = resolveLocalSpecPath(workspaceDir, range);
            if (fs.existsSync(absTarget) && fs.statSync(absTarget).isFile()) {
              const tgzMeta = await readManifestFromTgzFile(absTarget);
              name = tgzMeta.name || path.basename(absTarget).replace(/\.(tgz|tar\.gz)$/, '');
              const relTgz = path.relative(workspaceDir, absTarget) || path.basename(absTarget);
              range = range.startsWith('file:') ? range : `file:${relTgz}`;
            } else if (fs.existsSync(absTarget) && fs.statSync(absTarget).isDirectory()) {
              const dirPkgPath = path.join(absTarget, 'package.json');
              if (fs.existsSync(dirPkgPath)) {
                const dirPkg = JSON.parse(fs.readFileSync(dirPkgPath, 'utf-8')) as { name?: string };
                name = dirPkg.name || path.basename(absTarget);
              } else {
                name = path.basename(absTarget);
              }
              if (!range.startsWith('file:') && !range.startsWith('link:') && !range.startsWith('portal:')) {
                range = `file:${path.relative(workspaceDir, absTarget) || '.'}`;
              }
            } else {
              throw new Error(`Local package target "${range}" not found in workspace`);
            }
          } else if (isGitVcsSpec(range)) {
            const cloned = await cloneGitSpecToTempDir(range, workspaceDir);
            try {
              const gitPkgPath = path.join(cloned.dir, 'package.json');
              if (fs.existsSync(gitPkgPath)) {
                const gitPkg = JSON.parse(fs.readFileSync(gitPkgPath, 'utf-8')) as { name?: string };
                name = gitPkg.name || 'git-dependency';
              } else {
                name = 'git-dependency';
              }
            } finally {
              fs.rmSync(cloned.dir, { recursive: true, force: true });
            }
          }
        }

        if (!name) return;
        if (
          range &&
          (range.startsWith('workspace:') ||
            range.startsWith('file:') ||
            range.startsWith('link:') ||
            range.startsWith('portal:') ||
            range.startsWith('patch:') ||
            range.startsWith('npm:') ||
            isGitVcsSpec(range) ||
            Boolean(githubArchiveUrl(range)))
        ) {
          resolvedAdds.push({ name, range, dev: item.dev });
          return;
        }
        const localWs = subs.find((s) => s.name === name);
        if (localWs && !range) {
          const proto = workspaceYamlState.config.saveWorkspaceProtocol;
          const savedRange =
            proto === false
              ? `^${localWs.version}`
              : proto === 'strict'
                ? `workspace:^${localWs.version}`
                : 'workspace:*';
          resolvedAdds.push({ name, range: savedRange, dev: item.dev });
          return;
        }
        const minAge = workspaceYamlState.exists ? workspaceYamlState.config.minimumReleaseAge : 0;
        const meta = await fetchRegistryPackage(name, counters, npmrc, minAge > 0);
        const resolvedRange = range ?? `^${pickBestVersion(meta, 'latest', minAge)}`;
        resolvedAdds.push({ name, range: resolvedRange, dev: item.dev });
      }),
    );
  }

  if (filterPattern) {
    const needle = filterPattern.replace(/\*/g, '').toLowerCase();
    const matched = subs.filter(
      (s) =>
        s.name.toLowerCase().includes(needle) ||
        s.relPath.toLowerCase().includes(needle),
    );
    if (matched.length === 0) {
      throw new Error(`No workspace matching filter "${filterPattern}"`);
    }
    for (const sub of matched) {
      const subDir = resolveSafeWorkspacePath(workspaceDir, sub.relPath);
      const subPkgPath = path.join(subDir, 'package.json');
      const subPkg = JSON.parse(fs.readFileSync(subPkgPath, 'utf-8')) as PackageJson;
      subPkg.dependencies = subPkg.dependencies ?? {};
      subPkg.devDependencies = subPkg.devDependencies ?? {};

      for (const item of resolvedAdds) {
        if (item.dev) subPkg.devDependencies[item.name] = item.range;
        else subPkg.dependencies[item.name] = item.range;
      }
      if (Array.isArray(body.remove)) {
        for (const rem of body.remove) {
          delete subPkg.dependencies[rem];
          delete subPkg.devDependencies[rem];
          if (subPkg.optionalDependencies) {
            delete subPkg.optionalDependencies[rem];
          }
        }
      }
      fs.writeFileSync(subPkgPath, JSON.stringify(subPkg, null, 2), 'utf-8');
    }
    return { pkgJson, initialRequests: counters.requests };
  }

  for (const item of resolvedAdds) {
    if (item.dev) {
      pkgJson.devDependencies[item.name] = item.range;
    } else {
      pkgJson.dependencies[item.name] = item.range;
    }
  }

  if (Array.isArray(body.remove)) {
    for (const name of body.remove) {
      delete pkgJson.dependencies[name];
      delete pkgJson.devDependencies[name];
    }
  }

  return { pkgJson, initialRequests: counters.requests };
}

function collectRustFiles(baseDir: string, currentDir = baseDir): Array<{
  path: string;
  language: string;
  content: string;
  lines: number;
}> {
  if (!fs.existsSync(currentDir)) {
    return [];
  }

  const entries = fs.readdirSync(currentDir, { withFileTypes: true });
  const files: Array<{
    path: string;
    language: string;
    content: string;
    lines: number;
  }> = [];

  for (const entry of entries) {
    const fullPath = path.join(currentDir, entry.name);
    if (entry.isDirectory()) {
      files.push(...collectRustFiles(baseDir, fullPath));
    } else if (entry.isFile()) {
      const relPath = path.relative(baseDir, fullPath).replace(/\\/g, '/');
      const content = fs.readFileSync(fullPath, 'utf-8');
      const ext = path.extname(entry.name);
      const language =
        ext === '.rs'
          ? 'rust'
          : ext === '.toml'
            ? 'toml'
            : ext === '.md'
              ? 'markdown'
              : 'text';
      files.push({
        path: relPath,
        language,
        content,
        lines: content.split('\n').length,
      });
    }
  }

  return files.sort((a, b) => {
    const priority = (p: string) => {
      if (p === 'Cargo.toml') return '0';
      if (p === 'README.md') return '1';
      if (p === 'src/main.rs') return '2';
      if (p === 'src/cli.rs') return '3';
      return `4_${p}`;
    };
    return priority(a.path).localeCompare(priority(b.path));
  });
}

async function startServer() {
  ensureStoreRoot();
  const app = express();
  app.use(express.json({ limit: '4mb' }));

  app.get('/api/sage/search', async (req, res) => {
    const query = String(req.query.q ?? '').trim();
    if (!query) {
      res.json({ results: [] });
      return;
    }

    try {
      const url = `${NPM_REGISTRY}/-/v1/search?text=${encodeURIComponent(query)}&size=10`;
      const response = await fetch(url, {
        headers: { 'User-Agent': 'sage-pm/0.1.0' },
        signal: AbortSignal.timeout(8000),
      });
      if (!response.ok) {
        res.status(response.status).json({ error: `Registry search failed (${response.status})` });
        return;
      }

      const payload = (await response.json()) as {
        objects?: Array<{
          package?: {
            name: string;
            version: string;
            description?: string;
            date?: string;
            publisher?: { username?: string };
          };
          score?: { final?: number };
        }>;
      };

      const results = (payload.objects ?? []).map((obj) => ({
        name: obj.package?.name ?? '',
        version: obj.package?.version ?? '',
        description: obj.package?.description ?? '',
        publisher: obj.package?.publisher?.username ?? undefined,
        date: obj.package?.date ?? undefined,
        score: obj.score?.final ?? undefined,
      }));

      res.json({ results });
    } catch (err) {
      res.status(502).json({
        error: err instanceof Error ? err.message : 'Failed to reach npm registry',
      });
    }
  });

  app.post('/api/sage/resolve', async (req, res) => {
    const started = performance.now();
    try {
      const { pkgJson, initialRequests } = await prepareUpdatedPackageJson(req.body);
      const validLockModes: LockfileSourceMode[] = ['auto', 'sage', 'pnpm-lock', 'package-lock', 'yarn-lock', 'bun-lock'];
      const lockfileMode = validLockModes.includes(req.body?.lockfileMode)
        ? (req.body.lockfileMode as LockfileSourceMode)
        : 'auto';
      const resolved = await resolveAndFetchWorkspace(pkgJson, initialRequests, undefined, {
        offline: Boolean(req.body?.offline),
        prod: Boolean(req.body?.prod),
        shamefullyHoist: Boolean(req.body?.shamefullyHoist),
        refresh: Boolean(req.body?.refresh),
        lockfileMode,
        externalLockfileRaw:
          typeof req.body?.externalLockfileRaw === 'string' ? req.body.externalLockfileRaw : undefined,
        existingLockfile: req.body?.lockfile,
      });
      const durationMs = Math.round(performance.now() - started);

      res.json({
        packageJson: pkgJson,
        lockfile: resolved.lockfile,
        lockfileSource: resolved.lockfileSource,
        storeEntries: resolved.storeEntries,
        symlinkEntries: resolved.symlinkEntries,
        workspaces: resolved.workspaces,
        npmrc: resolved.npmrc,
        offlineMode: resolved.offlineMode,
        prodMode: resolved.prodMode,
        shamefullyHoist: resolved.shamefullyHoist,
        ignoredBuilds: resolved.ignoredBuilds,
        lifecycleLogs: resolved.lifecycleLogs,
        durationMs,
        stats: resolved.stats,
        warnings: resolved.warnings,
      });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Resolution error',
      });
    }
  });

  app.post('/api/sage/install-stream', async (req, res) => {
    const started = performance.now();
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders();

    const sendEvent = (eventName: string, data: unknown) => {
      if (res.writableEnded) return;
      res.write(`event: ${eventName}\ndata: ${JSON.stringify(data)}\n\n`);
    };

    try {
      const { pkgJson, initialRequests } = await prepareUpdatedPackageJson(req.body);
      const validLockModes: LockfileSourceMode[] = ['auto', 'sage', 'pnpm-lock', 'package-lock', 'yarn-lock', 'bun-lock'];
      const lockfileMode = validLockModes.includes(req.body?.lockfileMode)
        ? (req.body.lockfileMode as LockfileSourceMode)
        : 'auto';
      const resolved = await resolveAndFetchWorkspace(
        pkgJson,
        initialRequests,
        (progress) => {
          sendEvent('progress', progress);
        },
        {
          offline: Boolean(req.body?.offline),
          prod: Boolean(req.body?.prod),
          shamefullyHoist: Boolean(req.body?.shamefullyHoist),
          refresh: Boolean(req.body?.refresh),
          lockfileMode,
          externalLockfileRaw:
            typeof req.body?.externalLockfileRaw === 'string' ? req.body.externalLockfileRaw : undefined,
          existingLockfile: req.body?.lockfile,
        },
      );
      const durationMs = Math.round(performance.now() - started);

      sendEvent('complete', {
        packageJson: pkgJson,
        lockfile: resolved.lockfile,
        lockfileSource: resolved.lockfileSource,
        storeEntries: resolved.storeEntries,
        symlinkEntries: resolved.symlinkEntries,
        workspaces: resolved.workspaces,
        npmrc: resolved.npmrc,
        offlineMode: resolved.offlineMode,
        prodMode: resolved.prodMode,
        shamefullyHoist: resolved.shamefullyHoist,
        ignoredBuilds: resolved.ignoredBuilds,
        lifecycleLogs: resolved.lifecycleLogs,
        durationMs,
        stats: resolved.stats,
        warnings: resolved.warnings,
      });
      res.end();
    } catch (err) {
      sendEvent('error', {
        error: err instanceof Error ? err.message : 'Install failed',
      });
      res.end();
    }
  });

  app.post('/api/sage/audit', async (req, res) => {
    try {
      const pkgJson = req.body?.packageJson as PackageJson;
      const lockfile = req.body?.lockfile as EnterpriseLockfile;
      if (!pkgJson || !lockfile) {
        res.status(400).json({ error: 'packageJson and lockfile are required for security audit' });
        return;
      }
      const report = await runSecurityAudit(pkgJson, lockfile);
      res.json(report);
    } catch (err) {
      res.status(502).json({
        error: err instanceof Error ? err.message : 'Security audit failed',
      });
    }
  });

  app.post('/api/sage/outdated', async (req, res) => {
    try {
      const pkgJson = req.body?.packageJson as PackageJson;
      const lockfile = req.body?.lockfile as EnterpriseLockfile;
      if (!pkgJson || !lockfile) {
        res.status(400).json({ error: 'packageJson and lockfile are required' });
        return;
      }
      const workspaceDir = getWorkspaceDir(WORKSPACES_ROOT, pkgJson.name || 'sage-app');
      const npmrc = loadWorkspaceNpmrc(workspaceDir);
      const items = await checkOutdatedPackages(pkgJson, lockfile, npmrc);
      res.json({ items });
    } catch (err) {
      res.status(502).json({
        error: err instanceof Error ? err.message : 'Outdated check failed',
      });
    }
  });

  app.post('/api/sage/sbom', (req, res) => {
    try {
      const pkgJson = req.body?.packageJson as PackageJson;
      const lockfile = req.body?.lockfile as EnterpriseLockfile;
      if (!pkgJson || !lockfile) {
        res.status(400).json({ error: 'packageJson and lockfile are required' });
        return;
      }
      const result = summarizeLicensesAndSbom(pkgJson, lockfile);
      res.json(result);
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Failed to generate SBOM',
      });
    }
  });

  app.post('/api/sage/ci-check', (req, res) => {
    try {
      const pkgJson = req.body?.packageJson as PackageJson;
      const lockfile = req.body?.lockfile as EnterpriseLockfile | undefined;
      if (!pkgJson) {
        res.status(400).json({ error: 'packageJson is required' });
        return;
      }
      const validLockModes: LockfileSourceMode[] = ['auto', 'sage', 'pnpm-lock', 'package-lock', 'yarn-lock', 'bun-lock'];
      const lockfileMode = validLockModes.includes(req.body?.lockfileMode)
        ? (req.body.lockfileMode as LockfileSourceMode)
        : 'auto';
      const workspaceDir = getWorkspaceDir(WORKSPACES_ROOT, pkgJson.name || 'sage-app');
      const detected = detectAndLoadWorkspaceLockfile(workspaceDir, pkgJson, {
        sessionLockfile: lockfile,
        mode: lockfileMode,
        externalLockfileRaw:
          typeof req.body?.externalLockfileRaw === 'string' ? req.body.externalLockfileRaw : undefined,
      });
      const verification = verifyFrozenLockfile(pkgJson, detected.lockfile);
      res.json({ ...verification, lockfileSource: detected.source });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'CI lockfile check failed',
      });
    }
  });

  app.post('/api/sage/compliance-gate', async (req, res) => {
    try {
      const pkgJson = req.body?.packageJson as PackageJson;
      const lockfile = req.body?.lockfile as EnterpriseLockfile | undefined;
      if (!pkgJson) {
        res.status(400).json({ error: 'packageJson is required' });
        return;
      }
      const validLockModes: LockfileSourceMode[] = ['auto', 'sage', 'pnpm-lock', 'package-lock', 'yarn-lock', 'bun-lock'];
      const lockfileMode = validLockModes.includes(req.body?.lockfileMode)
        ? (req.body.lockfileMode as LockfileSourceMode)
        : 'auto';
      const validSeverities: GateSeverityThreshold[] = ['critical', 'high', 'moderate', 'low'];
      const failOnSeverity = validSeverities.includes(req.body?.failOnSeverity)
        ? (req.body.failOnSeverity as GateSeverityThreshold)
        : 'high';
      const denyLicenses = Array.isArray(req.body?.denyLicenses)
        ? req.body.denyLicenses.map(String)
        : undefined;
      const workspaceDir = getWorkspaceDir(WORKSPACES_ROOT, pkgJson.name || 'sage-app');
      const npmrc = loadWorkspaceNpmrc(workspaceDir);
      const report = await runComplianceGate(workspaceDir, pkgJson, npmrc, {
        lockfile,
        lockfileMode,
        externalLockfileRaw:
          typeof req.body?.externalLockfileRaw === 'string' ? req.body.externalLockfileRaw : undefined,
        denyLicenses,
        failOnSeverity,
        requireProvenance: Boolean(req.body?.requireProvenance),
        offline: Boolean(req.body?.offline),
      });
      res.json(report);
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Compliance gate check failed',
      });
    }
  });

  app.post('/api/sage/compat-bench', async (req, res) => {
    try {
      const compareTools = Boolean(req.body?.compareTools);
      const report = await runCompatBenchmarks({ compareTools });
      res.json(report);
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Benchmark suite failed',
      });
    }
  });

  app.post('/api/sage/run-script', async (req, res) => {
    try {
      const pkgJson = req.body?.packageJson as PackageJson;
      const scriptName = String(req.body?.scriptName ?? '').trim();
      const extraArgs = Array.isArray(req.body?.extraArgs)
        ? req.body.extraArgs.map((a: unknown) => String(a))
        : [];
      if (!pkgJson || !scriptName) {
        res.status(400).json({ error: 'packageJson and scriptName are required' });
        return;
      }
      const workspaceDir = getWorkspaceDir(WORKSPACES_ROOT, pkgJson.name || 'sage-app');
      fs.mkdirSync(workspaceDir, { recursive: true });
      const result = await runWorkspaceScriptSafe(workspaceDir, pkgJson, scriptName, extraArgs);
      res.json(result);
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Script execution failed',
      });
    }
  });

  app.get('/api/sage/npmrc', (req, res) => {
    try {
      const project = String(req.query.project ?? 'sage-starter');
      const workspaceDir = getWorkspaceDir(WORKSPACES_ROOT, project);
      const parsed = loadWorkspaceNpmrc(workspaceDir);
      res.json(toMaskedNpmrc(parsed));
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Failed reading .npmrc',
      });
    }
  });

  app.put('/api/sage/npmrc', (req, res) => {
    try {
      const project = String(req.body?.project ?? 'sage-starter');
      const rawText = String(req.body?.rawText ?? '');
      const workspaceDir = getWorkspaceDir(WORKSPACES_ROOT, project);
      const summary = saveWorkspaceNpmrc(workspaceDir, rawText);
      res.json(summary);
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Invalid .npmrc configuration',
      });
    }
  });

  app.get('/api/sage/workspace-yaml', (req, res) => {
    try {
      const project = String(req.query.project ?? 'sage-starter');
      const workspaceDir = getWorkspaceDir(WORKSPACES_ROOT, project);
      let pkgJson: PackageJson | undefined;
      const pkgPath = path.join(workspaceDir, 'package.json');
      if (fs.existsSync(pkgPath)) {
        try {
          pkgJson = JSON.parse(fs.readFileSync(pkgPath, 'utf-8')) as PackageJson;
        } catch {
          // Ignore malformed package.json
        }
      }
      res.json(loadSageWorkspaceConfig(workspaceDir, pkgJson));
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Failed reading sage-workspace.yaml',
      });
    }
  });

  app.put('/api/sage/workspace-yaml', (req, res) => {
    try {
      const project = String(req.body?.project ?? 'sage-starter');
      const rawText = String(req.body?.rawText ?? '');
      const workspaceDir = getWorkspaceDir(WORKSPACES_ROOT, project);
      const saved = saveSageWorkspaceYaml(workspaceDir, rawText);
      res.json(saved);
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Invalid sage-workspace.yaml',
      });
    }
  });

  app.post('/api/sage/workspace-yaml/init', (req, res) => {
    try {
      const pkgJson = req.body?.packageJson as PackageJson | undefined;
      const project = String(req.body?.project ?? pkgJson?.name ?? 'sage-starter');
      const workspaceDir = getWorkspaceDir(WORKSPACES_ROOT, project);
      const template = generateDefaultSageWorkspaceYaml(pkgJson);
      const saved = saveSageWorkspaceYaml(workspaceDir, template);
      res.json(saved);
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Failed initializing sage-workspace.yaml',
      });
    }
  });

  app.post('/api/sage/workspaces', (req, res) => {
    try {
      const pkgJson = req.body?.packageJson as PackageJson;
      const subName = String(req.body?.name ?? '').trim();
      const relDir = String(req.body?.relPath ?? '').trim();
      if (!pkgJson || !subName || !relDir) {
        res.status(400).json({ error: 'packageJson, name, and relPath are required' });
        return;
      }
      const workspaceDir = getWorkspaceDir(WORKSPACES_ROOT, pkgJson.name || 'sage-app');
      const absDir = resolveSafeWorkspacePath(workspaceDir, relDir);
      fs.mkdirSync(absDir, { recursive: true });
      fs.writeFileSync(
        path.join(absDir, 'package.json'),
        JSON.stringify(
          {
            name: subName,
            version: '1.0.0',
            main: 'index.js',
            license: 'MIT',
            scripts: {
              build: `node -e "console.log('Built ${subName.replace(/[^a-zA-Z0-9@/_-]/g, '')}')"`,
            },
            dependencies: req.body?.dependencies ?? {},
          },
          null,
          2,
        ),
        'utf-8',
      );
      if (!fs.existsSync(path.join(absDir, 'index.js'))) {
        fs.writeFileSync(
          path.join(absDir, 'index.js'),
          `exports.name = ${JSON.stringify(subName)};\n`,
          'utf-8',
        );
      }
      const updated = seedMonorepoWorkspacesIfNeeded(workspaceDir, pkgJson);
      res.json({ workspaces: updated });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Failed creating workspace subpackage',
      });
    }
  });

  app.post('/api/sage/run-recursive', async (req, res) => {
    try {
      const pkgJson = req.body?.packageJson as PackageJson;
      const scriptName = String(req.body?.scriptName ?? 'build').trim();
      const filter = typeof req.body?.filter === 'string' ? req.body.filter : undefined;
      const parallel = Boolean(req.body?.parallel);
      const cache = Boolean(req.body?.cache);
      const remoteCache = Boolean(req.body?.remoteCache);
      const since = typeof req.body?.since === 'string' && req.body.since.trim()
        ? req.body.since.trim()
        : undefined;
      if (!pkgJson || !scriptName) {
        res.status(400).json({ error: 'packageJson and scriptName are required' });
        return;
      }
      const workspaceDir = getWorkspaceDir(WORKSPACES_ROOT, pkgJson.name || 'sage-app');
      const result = await runRecursiveWorkspaceScript(workspaceDir, pkgJson, scriptName, filter, {
        parallel,
        cache,
        remoteCache,
        since,
      });
      res.json(result);
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Recursive workspace execution failed',
      });
    }
  });

  app.post('/api/sage/exec-ts', async (req, res) => {
    try {
      const pkgJson = (req.body?.packageJson as PackageJson) ?? {
        name: 'sage-starter',
        version: '0.1.0',
        dependencies: {},
        devDependencies: {},
      };
      const file = String(req.body?.file ?? '').trim();
      const args = Array.isArray(req.body?.args) ? req.body.args.map(String) : [];
      if (!file) {
        res.status(400).json({ error: 'Entry file path is required (e.g. src/math.ts).' });
        return;
      }
      const workspaceDir = getWorkspaceDir(WORKSPACES_ROOT, pkgJson.name || 'sage-starter');
      const result = await runTypeScriptFile(workspaceDir, pkgJson, file, args);
      res.json(result);
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'TypeScript execution failed',
      });
    }
  });

  app.post('/api/sage/bundle', async (req, res) => {
    try {
      const pkgJson = (req.body?.packageJson as PackageJson) ?? {
        name: 'sage-starter',
        version: '0.1.0',
        dependencies: {},
        devDependencies: {},
      };
      const entry = typeof req.body?.entry === 'string' ? req.body.entry.trim() : undefined;
      const outdir = typeof req.body?.outdir === 'string' && req.body.outdir.trim()
        ? req.body.outdir.trim()
        : 'dist';
      const minify = req.body?.minify !== false;
      const sourcemap = req.body?.sourcemap !== false;
      const format = req.body?.format === 'cjs' || req.body?.format === 'iife' ? req.body.format : 'esm';
      const workspaceDir = getWorkspaceDir(WORKSPACES_ROOT, pkgJson.name || 'sage-starter');
      const result = await bundleProject(workspaceDir, pkgJson, {
        entry,
        outdir,
        minify,
        sourcemap,
        format,
      });
      res.json(result);
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Project bundling failed',
      });
    }
  });

  app.post('/api/sage/create-monorepo', (req, res) => {
    try {
      const name = String(req.body?.name ?? 'acme-monorepo').trim();
      const result = createMonorepoProject(WORKSPACES_ROOT, name);
      res.json(result);
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Failed creating monorepo scaffold',
      });
    }
  });

  app.post('/api/sage/workspace/add', (req, res) => {
    try {
      const pkgJson = req.body?.packageJson as PackageJson;
      const relPath = String(req.body?.relPath ?? '').trim();
      const name = typeof req.body?.name === 'string' ? req.body.name.trim() : undefined;
      const kind = req.body?.kind === 'app' || req.body?.kind === 'lib' ? req.body.kind : undefined;
      if (!pkgJson || !relPath) {
        res.status(400).json({ error: 'packageJson and relPath are required' });
        return;
      }
      const workspaceDir = getWorkspaceDir(WORKSPACES_ROOT, pkgJson.name || 'sage-starter');
      const result = addWorkspaceSubPackage(workspaceDir, pkgJson, relPath, { name, kind });
      res.json({
        ...result,
        workspaces: seedMonorepoWorkspacesIfNeeded(workspaceDir, result.rootPackageJson),
      });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Failed adding workspace sub-package',
      });
    }
  });

  app.get('/api/sage/remote-cache', (_req, res) => {
    try {
      const entries = listRemoteCacheEntries();
      const totalBytes = entries.reduce((acc, e) => acc + e.sizeBytes, 0);
      res.json({ entries, totalBytes });
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Failed listing remote cache',
      });
    }
  });

  app.get('/api/sage/remote-cache/:hash', (req, res) => {
    const artifact = getRemoteCacheArtifact(req.params.hash);
    if (!artifact) {
      res.status(404).json({ error: 'Remote cache miss' });
      return;
    }
    res.json(artifact);
  });

  app.put('/api/sage/remote-cache/:hash', (req, res) => {
    try {
      const body = req.body;
      if (!body || !body.row) {
        res.status(400).json({ error: 'Missing cache row payload' });
        return;
      }
      const stored = putRemoteCacheArtifact({
        hash: req.params.hash,
        workspaceName: String(body.workspaceName ?? body.row.workspaceName ?? 'unknown'),
        scriptName: String(body.scriptName ?? 'build'),
        command: String(body.command ?? 'build'),
        row: body.row,
      });
      res.json(stored);
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Failed storing remote cache artifact',
      });
    }
  });

  app.delete('/api/sage/remote-cache', (_req, res) => {
    try {
      const removed = clearRemoteCacheEntries();
      res.json({ removed });
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Failed clearing remote cache',
      });
    }
  });

  app.get('/api/sage/dev-servers', (_req, res) => {
    res.json({ servers: listDevServers() });
  });

  app.post('/api/sage/dev-servers/start', async (req, res) => {
    try {
      const pkgJson = req.body?.packageJson as PackageJson;
      const scriptName = String(req.body?.scriptName ?? 'dev').trim();
      const port = req.body?.port !== undefined ? Number(req.body.port) : 5173;
      const extraArgs = Array.isArray(req.body?.extraArgs) ? req.body.extraArgs.map(String) : [];
      if (!pkgJson) {
        res.status(400).json({ error: 'packageJson is required' });
        return;
      }
      const workspaceDir = getWorkspaceDir(WORKSPACES_ROOT, pkgJson.name || 'sage-starter');
      const server = await startDevServer(workspaceDir, pkgJson, {
        scriptName,
        port,
        extraArgs,
      });
      res.json({ server, servers: listDevServers() });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Failed starting dev server',
      });
    }
  });

  app.post('/api/sage/dev-servers/:id/stop', (req, res) => {
    try {
      const server = stopDevServer(req.params.id);
      res.json({ server, servers: listDevServers() });
    } catch (err) {
      res.status(404).json({
        error: err instanceof Error ? err.message : 'Dev server not found',
      });
    }
  });

  app.delete('/api/sage/dev-servers/:id', (req, res) => {
    removeDevServer(req.params.id);
    res.json({ servers: listDevServers() });
  });

  app.get('/api/sage/registry-mirror/status', (_req, res) => {
    res.json(getRegistryMirrorStatus(ensureStoreRoot()));
  });

  app.post('/api/sage/registry-mirror/toggle', (req, res) => {
    const enabled = typeof req.body?.enabled === 'boolean'
      ? req.body.enabled
      : !isRegistryMirrorEnabled();
    setRegistryMirrorEnabled(enabled);
    res.json(getRegistryMirrorStatus(ensureStoreRoot()));
  });

  app.post('/api/sage/import-lockfile', (req, res) => {
    try {
      const content = String(req.body?.content ?? '');
      const basePkg = req.body?.packageJson as PackageJson | undefined;
      const format = req.body?.format as 'package-lock' | 'pnpm-lock' | 'yarn-lock' | 'bun-lock' | undefined;
      const result = importExternalLockfile(content, basePkg, format);
      const workspaceDir = getWorkspaceDir(WORKSPACES_ROOT, result.packageJson.name || 'sage-app');
      fs.mkdirSync(workspaceDir, { recursive: true });
      fs.writeFileSync(
        path.join(workspaceDir, 'sage.lock'),
        JSON.stringify(result.lockfile, null, 2),
        'utf-8',
      );
      res.json(result);
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Failed importing lockfile',
      });
    }
  });

  app.post('/api/sage/dlx', async (req, res) => {
    try {
      const spec = String(req.body?.spec ?? '').trim();
      const cliArgs = Array.isArray(req.body?.args) ? req.body.args.map(String) : [];
      const project = String(req.body?.project ?? 'sage-starter');
      if (!spec) {
        res.status(400).json({ error: 'Package spec is required (e.g., cowsay)' });
        return;
      }
      const workspaceDir = getWorkspaceDir(WORKSPACES_ROOT, project);
      const npmrc = loadWorkspaceNpmrc(workspaceDir);
      const dlxRoot = path.join(os.tmpdir(), 'sage-dlx');

      const dlxResult = await runEphemeralDlx(dlxRoot, spec, cliArgs, async (targetSpec, destRoot) => {
        const { name, range } = parsePackageSpec(targetSpec);
        const counters = { requests: 0 };
        const meta = await fetchRegistryPackage(name, counters, npmrc);
        const ver = pickBestVersion(meta, range ?? 'latest');
        const verMeta = meta.versions?.[ver];
        if (!verMeta) {
          throw new Error(`Version ${ver} not found for ${name}`);
        }
        const safeId = `${name.replace(/\//g, '+')}@${ver}`;
        const pkgDir = path.join(destRoot, safeId);
        const binMap = extractBinMap(name, verMeta.bin);

        if (!fs.existsSync(pkgDir)) {
          const storeDir = getPackageStoreDir(name, ver);
          if (!fs.existsSync(path.join(storeDir, '.sage-meta.json'))) {
            await fetchAndStorePackage(
              {
                name,
                version: ver,
                tarball: verMeta.dist.tarball,
                integrity: verMeta.dist.integrity,
                shasum: verMeta.dist.shasum,
                dependencies: verMeta.dependencies ?? {},
                bin: binMap,
                isDirect: true,
                isDev: false,
              },
              npmrc,
            );
          }
          hardlinkDirectory(storeDir, pkgDir);
        }

        // Link dependencies needed by ephemeral bin inside pkgDir/node_modules
        const subDeps = verMeta.dependencies ?? {};
        if (Object.keys(subDeps).length > 0) {
          const tempPkg: PackageJson = {
            name: `dlx-${safeId}`,
            version: '0.0.0',
            dependencies: subDeps,
            devDependencies: {},
          };
          const resolvedSub = await resolveAndFetchWorkspace(tempPkg, 0);
          const subNm = path.join(pkgDir, 'node_modules');
          for (const [depName] of Object.entries(subDeps)) {
            const matched = Object.values(resolvedSub.lockfile.packages).find(
              (p) => p.name === depName,
            );
            if (matched) {
              const depSafeId = `${matched.name.replace(/\//g, '+')}@${matched.version}`;
              const dlxSubSrc = path.join(
                getWorkspaceDir(WORKSPACES_ROOT, tempPkg.name),
                'node_modules',
                '.sage',
                depSafeId,
                'node_modules',
                matched.name,
              );
              createSymlinkSafe(dlxSubSrc, path.join(subNm, matched.name), 'dir');
            }
          }
        }

        return { name, version: ver, pkgDir, bin: binMap };
      });

      res.json(dlxResult);
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'dlx execution failed',
      });
    }
  });

  app.post('/api/sage/pack', (req, res) => {
    try {
      const pkgJson = req.body?.packageJson as PackageJson;
      if (!pkgJson) {
        res.status(400).json({ error: 'packageJson is required' });
        return;
      }
      const workspaceDir = getWorkspaceDir(WORKSPACES_ROOT, pkgJson.name || 'sage-app');
      const packed = packWorkspaceTarball(workspaceDir, pkgJson);
      res.json({
        filename: packed.filename,
        tarballSize: packed.tarballSize,
        unpackedSize: packed.unpackedSize,
        fileCount: packed.fileCount,
        integrity: packed.integrity,
        shasum: packed.shasum,
        files: packed.files,
      });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Pack failed',
      });
    }
  });

  app.get('/api/sage/pack-download', (req, res) => {
    try {
      const project = String(req.query.project ?? 'sage-starter');
      const filename = path.basename(String(req.query.file ?? ''));
      if (!filename.endsWith('.tgz')) {
        res.status(400).json({ error: 'Invalid tarball filename' });
        return;
      }
      const workspaceDir = getWorkspaceDir(WORKSPACES_ROOT, project);
      const absTarget = resolveSafeWorkspacePath(workspaceDir, filename);
      if (!fs.existsSync(absTarget)) {
        res.status(404).json({ error: 'Tarball not found' });
        return;
      }
      res.setHeader('Content-Type', 'application/gzip');
      res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
      res.send(fs.readFileSync(absTarget));
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Download failed',
      });
    }
  });

  app.post('/api/sage/publish', async (req, res) => {
    try {
      const pkgJson = req.body?.packageJson as PackageJson;
      if (!pkgJson) {
        res.status(400).json({ error: 'packageJson is required' });
        return;
      }
      const workspaceDir = getWorkspaceDir(WORKSPACES_ROOT, pkgJson.name || 'sage-app');
      const npmrc = loadWorkspaceNpmrc(workspaceDir);
      const result = await publishWorkspacePackage(workspaceDir, pkgJson, npmrc, {
        tag: typeof req.body?.tag === 'string' ? req.body.tag : 'latest',
        dryRun: req.body?.dryRun !== false,
        otp: typeof req.body?.otp === 'string' ? req.body.otp : undefined,
      });
      res.json(result);
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Publish failed',
      });
    }
  });

  app.get('/api/sage/whoami', async (req, res) => {
    try {
      const project = String(req.query.project ?? 'sage-starter');
      const registry = typeof req.query.registry === 'string' ? req.query.registry : undefined;
      const workspaceDir = getWorkspaceDir(WORKSPACES_ROOT, project);
      const npmrc = loadWorkspaceNpmrc(workspaceDir);
      const info = await checkRegistryWhoami(npmrc, registry);
      res.json(info);
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Whoami check failed',
      });
    }
  });

  app.post('/api/sage/approve-builds', async (req, res) => {
    try {
      const pkgJson = req.body?.packageJson as PackageJson;
      const lockfile = req.body?.lockfile as EnterpriseLockfile;
      const packages = Array.isArray(req.body?.packages) ? req.body.packages.map(String) : [];
      const approveAll = Boolean(req.body?.all);
      if (!pkgJson || !lockfile) {
        res.status(400).json({ error: 'packageJson and lockfile are required' });
        return;
      }
      const workspaceDir = getWorkspaceDir(WORKSPACES_ROOT, pkgJson.name || 'sage-app');
      const report = await approveTrustedBuilds(workspaceDir, pkgJson, lockfile, packages, approveAll);
      res.json(report);
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Approve builds failed',
      });
    }
  });

  app.post('/api/sage/patch-prepare', (req, res) => {
    try {
      const pkgJson = req.body?.packageJson as PackageJson;
      const pkgKey = String(req.body?.pkgKey ?? '').trim();
      if (!pkgJson || !pkgKey) {
        res.status(400).json({ error: 'packageJson and pkgKey are required' });
        return;
      }
      const atIdx = pkgKey.lastIndexOf('@');
      if (atIdx <= 0) {
        res.status(400).json({ error: 'pkgKey must be in name@version format' });
        return;
      }
      const name = pkgKey.slice(0, atIdx);
      const version = pkgKey.slice(atIdx + 1);
      const workspaceDir = getWorkspaceDir(WORKSPACES_ROOT, pkgJson.name || 'sage-app');
      const storeDir = getPackageStoreDir(name, version);
      const prepared = preparePatchWorkspace(workspaceDir, pkgKey, storeDir);
      res.json(prepared);
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Patch prepare failed',
      });
    }
  });

  app.post('/api/sage/patch-commit', (req, res) => {
    try {
      const pkgJson = req.body?.packageJson as PackageJson;
      const editPath = String(req.body?.editPath ?? '').trim();
      if (!pkgJson || !editPath) {
        res.status(400).json({ error: 'packageJson and editPath are required' });
        return;
      }
      const workspaceDir = getWorkspaceDir(WORKSPACES_ROOT, pkgJson.name || 'sage-app');
      const committed = commitPatchWorkspace(workspaceDir, pkgJson, editPath);
      res.json(committed);
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Patch commit failed',
      });
    }
  });

  app.post('/api/sage/patch', (req, res) => {
    try {
      const pkgJson = req.body?.packageJson as PackageJson;
      const pkgKey = String(req.body?.pkgKey ?? '').trim();
      const relFile = String(req.body?.relFile ?? 'package.json').trim();
      const findText = String(req.body?.findText ?? '');
      const replaceText = String(req.body?.replaceText ?? '');
      const rawPatchText = typeof req.body?.patchText === 'string' ? req.body.patchText : null;

      if (!pkgJson || !pkgKey) {
        res.status(400).json({ error: 'packageJson and pkgKey are required' });
        return;
      }
      const workspaceDir = getWorkspaceDir(WORKSPACES_ROOT, pkgJson.name || 'sage-app');

      let patchRelPath: string;
      let patchContent: string;

      if (rawPatchText && rawPatchText.trim()) {
        const safeFileName = `${pkgKey.replace(/\//g, '+')}.patch`;
        patchRelPath = path.join('patches', safeFileName);
        const absPatch = resolveSafeWorkspacePath(workspaceDir, patchRelPath);
        fs.mkdirSync(path.dirname(absPatch), { recursive: true });
        patchContent = rawPatchText;
        fs.writeFileSync(absPatch, patchContent, 'utf-8');
      } else {
        const atIdx = pkgKey.lastIndexOf('@');
        if (atIdx <= 0) {
          res.status(400).json({ error: 'pkgKey must be in name@version format' });
          return;
        }
        const name = pkgKey.slice(0, atIdx);
        const version = pkgKey.slice(atIdx + 1);
        const storeDir = getPackageStoreDir(name, version);
        if (!fs.existsSync(storeDir)) {
          res.status(400).json({ error: `Package ${pkgKey} is not in ~/.sage/store/v1 yet` });
          return;
        }
        const created = createPatchFileForPackage(
          workspaceDir,
          storeDir,
          pkgKey,
          relFile,
          findText,
          replaceText,
        );
        patchRelPath = created.patchRelPath;
        patchContent = created.patchContent;
      }

      const updatedPackageJson: PackageJson = {
        ...pkgJson,
        patchedDependencies: {
          ...(pkgJson.patchedDependencies ?? {}),
          [pkgKey]: patchRelPath,
        },
      };

      res.json({
        patchRelPath,
        patchContent,
        packageJson: updatedPackageJson,
      });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Patch creation failed',
      });
    }
  });

  app.post('/api/sage/policy-check', (req, res) => {
    try {
      const pkgJson = req.body?.packageJson as PackageJson;
      const lockfile = req.body?.lockfile as EnterpriseLockfile;
      const rawDeny = Array.isArray(req.body?.deny)
        ? req.body.deny
        : Array.isArray(req.body?.policy?.deny)
          ? req.body.policy.deny
          : undefined;
      const deny = rawDeny ? rawDeny.map(String) : undefined;
      if (!pkgJson || !lockfile) {
        res.status(400).json({ error: 'packageJson and lockfile are required' });
        return;
      }
      const report = runLicenseAndProvenancePolicyCheck(pkgJson, lockfile, deny);
      res.json(report);
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Policy check failed',
      });
    }
  });

  app.post('/api/sage/verify-provenance', async (req, res) => {
    try {
      const pkgJson = req.body?.packageJson as PackageJson | undefined;
      const lockfile = req.body?.lockfile as EnterpriseLockfile | undefined;
      if (!lockfile) {
        res.status(400).json({ error: 'lockfile is required' });
        return;
      }
      const workspaceDir = getWorkspaceDir(WORKSPACES_ROOT, pkgJson?.name || 'sage-app');
      const npmrc = loadWorkspaceNpmrc(workspaceDir);
      const report = await verifyLockfileProvenanceAndSignatures(
        lockfile,
        npmrc,
        typeof req.body?.limit === 'number' ? Math.min(24, Math.max(1, req.body.limit)) : 12,
      );
      res.json(report);
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Provenance verification failed',
      });
    }
  });

  app.post('/api/sage/sarif', async (req, res) => {
    try {
      const pkgJson = req.body?.packageJson as PackageJson;
      const lockfile = req.body?.lockfile as EnterpriseLockfile;
      if (!pkgJson || !lockfile) {
        res.status(400).json({ error: 'packageJson and lockfile are required' });
        return;
      }
      const auditReport = await runSecurityAudit(pkgJson, lockfile);
      const policyReport = runLicenseAndProvenancePolicyCheck(pkgJson, lockfile);
      const sarif = generateSarifReport(pkgJson, auditReport, policyReport);
      res.json({ sarif });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'SARIF generation failed',
      });
    }
  });

  app.post('/api/sage/peer-audit', (req, res) => {
    try {
      const lockfile = req.body?.lockfile as EnterpriseLockfile;
      if (!lockfile) {
        res.status(400).json({ error: 'lockfile is required' });
        return;
      }
      res.json(auditPeerDependencies(lockfile));
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Peer dependency audit failed',
      });
    }
  });

  app.post('/api/sage/dedupe', (req, res) => {
    try {
      const pkgJson = req.body?.packageJson as PackageJson;
      const lockfile = req.body?.lockfile as EnterpriseLockfile;
      if (!pkgJson || !lockfile) {
        res.status(400).json({ error: 'packageJson and lockfile are required' });
        return;
      }
      const report = dedupeLockfile(pkgJson, lockfile);
      const workspaceDir = getWorkspaceDir(WORKSPACES_ROOT, pkgJson.name || 'sage-app');
      fs.mkdirSync(workspaceDir, { recursive: true });
      fs.writeFileSync(
        path.join(workspaceDir, 'sage.lock'),
        JSON.stringify(report.lockfile, null, 2),
        'utf-8',
      );
      res.json(report);
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Lockfile deduplication failed',
      });
    }
  });

  app.post('/api/sage/release-monorepo', async (req, res) => {
    try {
      const pkgJson = req.body?.packageJson as PackageJson;
      if (!pkgJson) {
        res.status(400).json({ error: 'packageJson is required' });
        return;
      }
      const bump =
        req.body?.bump === 'minor' || req.body?.bump === 'major' ? req.body.bump : 'patch';
      const tag = typeof req.body?.tag === 'string' ? req.body.tag : 'latest';
      const dryRun = req.body?.dryRun !== false;
      const workspaceDir = getWorkspaceDir(WORKSPACES_ROOT, pkgJson.name || 'sage-app');
      const npmrc = loadWorkspaceNpmrc(workspaceDir);
      const report = await releaseMonorepoWorkspaces(workspaceDir, pkgJson, npmrc, {
        bump,
        tag,
        dryRun,
      });
      res.json(report);
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Monorepo release failed',
      });
    }
  });

  app.get('/api/sage/store-status', (_req, res) => {
    const root = ensureStoreRoot();
    let packageCount = 0;
    let totalBytes = 0;
    for (const entry of fs.readdirSync(root, { withFileTypes: true })) {
      if (entry.isDirectory() && !entry.name.includes('.tmp-')) {
        totalBytes += countFilesAndBytes(path.join(root, entry.name)).totalBytes;
        if (!entry.name.startsWith('.')) {
          packageCount += 1;
        }
      }
    }
    res.json({
      storePath: '~/.sage/store/v1',
      packageCount,
      totalBytes,
    });
  });

  app.post('/api/sage/store-prune', (_req, res) => {
    const root = ensureStoreRoot();
    let removed = 0;
    for (const entry of fs.readdirSync(root, { withFileTypes: true })) {
      const fullPath = path.join(root, entry.name);
      fs.rmSync(fullPath, { recursive: true, force: true });
      if (entry.isDirectory() && !entry.name.includes('.tmp-') && !entry.name.startsWith('.')) {
        removed += 1;
      }
    }
    res.json({ removed });
  });

  app.post('/api/sage/store-gc', (_req, res) => {
    const root = ensureStoreRoot();
    const referenced = new Set<string>();
    if (fs.existsSync(WORKSPACES_ROOT)) {
      for (const wsEntry of fs.readdirSync(WORKSPACES_ROOT, { withFileTypes: true })) {
        if (!wsEntry.isDirectory()) continue;
        const lockPath = path.join(WORKSPACES_ROOT, wsEntry.name, 'sage.lock');
        if (!fs.existsSync(lockPath)) continue;
        try {
          const parsed = JSON.parse(fs.readFileSync(lockPath, 'utf-8')) as EnterpriseLockfile;
          for (const pkg of Object.values(parsed.packages ?? {})) {
            if (!pkg.isWorkspace && pkg.name && pkg.version) {
              referenced.add(`${pkg.name.replace(/\//g, '+')}@${pkg.version}`);
            }
          }
        } catch {
          // Skip malformed lockfile
        }
      }
    }

    let removed = 0;
    let freedBytes = 0;
    let kept = 0;
    for (const entry of fs.readdirSync(root, { withFileTypes: true })) {
      if (!entry.isDirectory() || entry.name.startsWith('.') || entry.name.includes('.tmp-')) {
        continue;
      }
      if (referenced.has(entry.name)) {
        kept += 1;
        continue;
      }
      const fullPath = path.join(root, entry.name);
      freedBytes += countFilesAndBytes(fullPath).totalBytes;
      fs.rmSync(fullPath, { recursive: true, force: true });
      removed += 1;
    }

    res.json({ removed, freedBytes, kept });
  });

  app.get('/api/sage/rust-files', (_req, res) => {
    const rustRoot = path.join(process.cwd(), 'backend', 'sage-rust');
    const files = collectRustFiles(rustRoot);
    res.json({ files });
  });

  app.get('/api/sage/test-files', (req, res) => {
    try {
      const project = String(req.query.project ?? 'sage-starter');
      const workspaceDir = getWorkspaceDir(WORKSPACES_ROOT, project);
      let deps: Record<string, string> = {};
      let devDeps: Record<string, string> = {};
      const pkgPath = path.join(workspaceDir, 'package.json');
      if (fs.existsSync(pkgPath)) {
        try {
          const parsed = JSON.parse(fs.readFileSync(pkgPath, 'utf-8')) as Partial<PackageJson>;
          deps = parsed.dependencies ?? {};
          devDeps = parsed.devDependencies ?? {};
        } catch {
          // Ignore malformed package.json
        }
      }
      const files = ensureWorkspaceTests(workspaceDir, deps, devDeps);
      res.json({ files });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Failed to list workspace test files',
      });
    }
  });

  app.put('/api/sage/test-files', (req, res) => {
    try {
      const project = String(req.body?.project ?? 'sage-starter');
      const relPath = String(req.body?.path ?? '');
      const content = String(req.body?.content ?? '');
      const workspaceDir = getWorkspaceDir(WORKSPACES_ROOT, project);
      const absTarget = resolveSafeWorkspacePath(workspaceDir, relPath);
      fs.mkdirSync(path.dirname(absTarget), { recursive: true });
      fs.writeFileSync(absTarget, content, 'utf-8');
      res.json({ files: getWorkspaceFiles(workspaceDir) });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Failed to save workspace file',
      });
    }
  });

  app.delete('/api/sage/test-files', (req, res) => {
    try {
      const project = String(req.body?.project ?? 'sage-starter');
      const relPath = String(req.body?.path ?? '');
      const workspaceDir = getWorkspaceDir(WORKSPACES_ROOT, project);
      const absTarget = resolveSafeWorkspacePath(workspaceDir, relPath);
      if (fs.existsSync(absTarget)) {
        fs.rmSync(absTarget, { force: true });
      }
      res.json({ files: getWorkspaceFiles(workspaceDir) });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Failed to delete workspace file',
      });
    }
  });

  app.post('/api/sage/test-stream', async (req, res) => {
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders();

    const sendEvent = (eventName: string, data: unknown) => {
      if (res.writableEnded) return;
      res.write(`event: ${eventName}\ndata: ${JSON.stringify(data)}\n\n`);
    };

    try {
      const project = String(req.body?.project ?? 'sage-starter');
      const filter = typeof req.body?.filter === 'string' ? req.body.filter : '';
      const bail = Boolean(req.body?.bail);
      const timeoutMs = Number(req.body?.timeoutMs) || 5000;
      const workspaceDir = getWorkspaceDir(WORKSPACES_ROOT, project);

      let deps: Record<string, string> = req.body?.dependencies ?? {};
      let devDeps: Record<string, string> = req.body?.devDependencies ?? {};
      const pkgPath = path.join(workspaceDir, 'package.json');
      if (fs.existsSync(pkgPath) && Object.keys(deps).length === 0) {
        try {
          const parsed = JSON.parse(fs.readFileSync(pkgPath, 'utf-8')) as Partial<PackageJson>;
          deps = parsed.dependencies ?? deps;
          devDeps = parsed.devDependencies ?? devDeps;
        } catch {
          // Ignore malformed package.json
        }
      }

      ensureWorkspaceTests(workspaceDir, deps, devDeps);

      const summary = await runWorkspaceTests(workspaceDir, project, {
        filter,
        bail,
        timeoutMs,
        onEvent: (ev) => {
          if (ev.type === 'complete') {
            sendEvent('complete', ev.summary);
          } else {
            sendEvent('progress', ev);
          }
        },
      });

      if (!res.writableEnded) {
        sendEvent('done', summary);
        res.end();
      }
    } catch (err) {
      sendEvent('error', {
        error: err instanceof Error ? err.message : 'Test run failed',
      });
      res.end();
    }
  });

  app.post('/api/sage/lint', (req, res) => {
    try {
      const project = String(req.body?.project ?? 'sage-starter');
      const paths = Array.isArray(req.body?.paths)
        ? req.body.paths.map((p: unknown) => String(p)).filter(Boolean)
        : undefined;
      const fix = Boolean(req.body?.fix);
      const maxWarningsRaw = req.body?.maxWarnings;
      const maxWarnings =
        typeof maxWarningsRaw === 'number' && Number.isFinite(maxWarningsRaw)
          ? maxWarningsRaw
          : undefined;

      const workspaceDir = getWorkspaceDir(WORKSPACES_ROOT, project);
      const pkgBody = req.body?.packageJson as Partial<PackageJson> | undefined;
      let deps: Record<string, string> = pkgBody?.dependencies ?? req.body?.dependencies ?? {};
      let devDeps: Record<string, string> =
        pkgBody?.devDependencies ?? req.body?.devDependencies ?? {};
      const pkgPath = path.join(workspaceDir, 'package.json');

      if (fs.existsSync(pkgPath) && Object.keys(deps).length === 0) {
        try {
          const parsed = JSON.parse(fs.readFileSync(pkgPath, 'utf-8')) as Partial<PackageJson>;
          deps = parsed.dependencies ?? deps;
          devDeps = parsed.devDependencies ?? devDeps;
        } catch {
          // Ignore malformed package.json
        }
      }

      ensureWorkspaceTests(workspaceDir, deps, devDeps);
      if (pkgBody && !fs.existsSync(pkgPath)) {
        fs.writeFileSync(pkgPath, `${JSON.stringify(pkgBody, null, 2)}\n`, 'utf-8');
      }

      const report = runWorkspaceLint(workspaceDir, { paths, fix });
      const maxWarningsExceeded =
        maxWarnings !== undefined ? report.warnings > maxWarnings : false;
      res.json({
        ...report,
        maxWarningsExceeded,
        ok: report.errors === 0 && !maxWarningsExceeded,
      });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Lint run failed',
      });
    }
  });

  app.post('/api/sage/fmt', (req, res) => {
    try {
      const project = String(req.body?.project ?? 'sage-starter');
      const paths = Array.isArray(req.body?.paths)
        ? req.body.paths.map((p: unknown) => String(p)).filter(Boolean)
        : undefined;
      const check = Boolean(req.body?.check);

      const workspaceDir = getWorkspaceDir(WORKSPACES_ROOT, project);
      const pkgBody = req.body?.packageJson as Partial<PackageJson> | undefined;
      let deps: Record<string, string> = pkgBody?.dependencies ?? req.body?.dependencies ?? {};
      let devDeps: Record<string, string> =
        pkgBody?.devDependencies ?? req.body?.devDependencies ?? {};
      const pkgPath = path.join(workspaceDir, 'package.json');

      if (fs.existsSync(pkgPath) && Object.keys(deps).length === 0) {
        try {
          const parsed = JSON.parse(fs.readFileSync(pkgPath, 'utf-8')) as Partial<PackageJson>;
          deps = parsed.dependencies ?? deps;
          devDeps = parsed.devDependencies ?? devDeps;
        } catch {
          // Ignore malformed package.json
        }
      }

      ensureWorkspaceTests(workspaceDir, deps, devDeps);
      if (pkgBody && !fs.existsSync(pkgPath)) {
        fs.writeFileSync(pkgPath, `${JSON.stringify(pkgBody, null, 2)}\n`, 'utf-8');
      }

      const report = runWorkspaceFormat(workspaceDir, { paths, check });
      res.json(report);
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Format run failed',
      });
    }
  });

  app.get('/api/sage/download-bundle', (_req, res) => {
    const rustRoot = path.join(process.cwd(), 'backend', 'sage-rust');
    if (!fs.existsSync(rustRoot)) {
      res.status(404).json({ error: 'backend/sage-rust directory not found' });
      return;
    }

    try {
      const chunks = Array.from(
        tar.createSync(
          {
            gzip: true,
            cwd: rustRoot,
            prefix: 'sage-rust',
          },
          ['.'],
        ),
      );
      const cargoTomlPath = path.join(rustRoot, 'Cargo.toml');
      let crateVersion = '0.1.0';
      if (fs.existsSync(cargoTomlPath)) {
        const match = /^version\s*=\s*"([^"]+)"/m.exec(fs.readFileSync(cargoTomlPath, 'utf-8'));
        if (match?.[1]) crateVersion = match[1];
      }
      const archiveBuffer = Buffer.concat(chunks);
      res.setHeader('Content-Type', 'application/gzip');
      res.setHeader(
        'Content-Disposition',
        `attachment; filename="sage-rust-${crateVersion}.tar.gz"`,
      );
      res.send(archiveBuffer);
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Failed to package sage-rust archive',
      });
    }
  });

  app.get('/registry-mirror/@:scope/:name/-/:file', async (req, res) => {
    if (!isRegistryMirrorEnabled()) {
      res.status(503).json({ error: 'Offline registry mirror is stopped. Enable it via `sage registry serve`.' });
      return;
    }
    const pkgName = `@${req.params.scope}/${req.params.name}`;
    const buf = await createMirroredTarballBuffer(ensureStoreRoot(), pkgName, req.params.file);
    if (!buf) {
      res.status(404).json({ error: `Tarball not cached in store for ${pkgName}` });
      return;
    }
    res.setHeader('Content-Type', 'application/gzip');
    res.send(buf);
  });

  app.get('/registry-mirror/:name/-/:file', async (req, res) => {
    if (!isRegistryMirrorEnabled()) {
      res.status(503).json({ error: 'Offline registry mirror is stopped. Enable it via `sage registry serve`.' });
      return;
    }
    const buf = await createMirroredTarballBuffer(ensureStoreRoot(), req.params.name, req.params.file);
    if (!buf) {
      res.status(404).json({ error: `Tarball not cached in store for ${req.params.name}` });
      return;
    }
    res.setHeader('Content-Type', 'application/gzip');
    res.send(buf);
  });

  app.get('/registry-mirror/@:scope/:name', (req, res) => {
    if (!isRegistryMirrorEnabled()) {
      res.status(503).json({ error: 'Offline registry mirror is stopped. Enable it via `sage registry serve`.' });
      return;
    }
    const pkgName = `@${req.params.scope}/${req.params.name}`;
    const proto = req.headers['x-forwarded-proto'] || req.protocol || 'http';
    const host = req.headers.host || 'localhost:3000';
    const packument = buildPackumentFromStore(
      ensureStoreRoot(),
      pkgName,
      `${proto}://${host}/registry-mirror`,
    );
    if (!packument) {
      res.status(404).json({ error: `Package "${pkgName}" is not present in ~/.sage/store/v1` });
      return;
    }
    res.json(packument);
  });

  app.get('/registry-mirror/:name', (req, res) => {
    if (!isRegistryMirrorEnabled()) {
      res.status(503).json({ error: 'Offline registry mirror is stopped. Enable it via `sage registry serve`.' });
      return;
    }
    const proto = req.headers['x-forwarded-proto'] || req.protocol || 'http';
    const host = req.headers.host || 'localhost:3000';
    const packument = buildPackumentFromStore(
      ensureStoreRoot(),
      req.params.name,
      `${proto}://${host}/registry-mirror`,
    );
    if (!packument) {
      res.status(404).json({ error: `Package "${req.params.name}" is not present in ~/.sage/store/v1` });
      return;
    }
    res.json(packument);
  });

  const isProd = process.env.NODE_ENV === 'production';
  if (!isProd) {
    app.get('/@vite/client', (_req, res) => {
      res.type('application/javascript').send(`
const noop = () => {};
export class ErrorOverlay extends HTMLElement {}
export function createHotContext() {
  return {
    accept: noop,
    acceptExports: noop,
    dispose: noop,
    prune: noop,
    decline: noop,
    invalidate: noop,
    on: noop,
    off: noop,
    send: noop,
    data: {},
  };
}
export function injectQuery(url) {
  return url;
}
const sheetsMap = new Map();
export function updateStyle(id, content) {
  if (typeof document === 'undefined') return;
  let style = sheetsMap.get(id);
  if (!style) {
    style = document.createElement('style');
    style.setAttribute('type', 'text/css');
    style.setAttribute('data-vite-dev-id', id);
    style.textContent = content;
    document.head.appendChild(style);
    sheetsMap.set(id, style);
  } else if (style.textContent !== content) {
    style.textContent = content;
  }
}
export function removeStyle(id) {
  const style = sheetsMap.get(id);
  if (style) {
    style.remove();
    sheetsMap.delete(id);
  }
}
`);
    });

    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        hmr: false,
        ws: false,
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.join(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('/{*path}', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  const PORT = 3000;
  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Sage server listening on http://localhost:${PORT}`);
  });
}

startServer();
