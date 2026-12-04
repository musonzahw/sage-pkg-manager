import type { LockedPackage, PackageJson, SageLock } from '../types/sage';

export function formatBytes(bytes: number | undefined): string {
  if (!bytes || bytes <= 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} kB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function findMatchingLocked(
  lock: SageLock,
  name: string,
  _range?: string,
  exactKey?: string,
): { key: string; pkg: LockedPackage } | null {
  if (exactKey && lock.packages[exactKey]) {
    return { key: exactKey, pkg: lock.packages[exactKey] };
  }
  const candidates = Object.entries(lock.packages).filter(([, p]) => p.name === name);
  if (candidates.length === 0) return null;
  // Prefer highest version by simple semver tuple compare
  candidates.sort((a, b) => compareVersions(b[1].version, a[1].version));
  return { key: candidates[0][0], pkg: candidates[0][1] };
}

function compareVersions(a: string, b: string): number {
  const pa = a.split(/[.-]/).map((x) => Number(x));
  const pb = b.split(/[.-]/).map((x) => Number(x));
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const na = Number.isFinite(pa[i]) ? pa[i] : 0;
    const nb = Number.isFinite(pb[i]) ? pb[i] : 0;
    if (na !== nb) return na - nb;
  }
  return a.localeCompare(b);
}

export function buildAsciiTree(pkgJson: PackageJson, lock: SageLock): string[] {
  const lines: string[] = [`${pkgJson.name}@${pkgJson.version}`];
  const roots = [
    ...Object.entries(pkgJson.dependencies).map(([name, range]) => ({
      name,
      range,
      dev: false,
    })),
    ...Object.entries(pkgJson.devDependencies).map(([name, range]) => ({
      name,
      range,
      dev: true,
    })),
  ];

  if (roots.length === 0) {
    lines.push('└── (no dependencies)');
    return lines;
  }

  const renderNode = (
    name: string,
    range: string,
    prefix: string,
    isLast: boolean,
    seen: Set<string>,
    devSuffix = '',
    exactKey?: string,
  ) => {
    const branch = isLast ? '└── ' : '├── ';
    const match = findMatchingLocked(lock, name, range, exactKey);
    if (!match) {
      lines.push(`${prefix}${branch}${name}@${range} (unresolved)${devSuffix}`);
      return;
    }

    if (seen.has(match.key)) {
      lines.push(`${prefix}${branch}${match.key} (deduped)${devSuffix}`);
      return;
    }

    lines.push(`${prefix}${branch}${match.key}${devSuffix}`);
    const nextSeen = new Set(seen);
    nextSeen.add(match.key);

    const deps = Object.entries(match.pkg.dependencies);
    const childPrefix = `${prefix}${isLast ? '    ' : '│   '}`;
    deps.forEach(([depName, depRange], idx) => {
      const childExact = match.pkg.resolvedDependencies?.[depName];
      renderNode(depName, depRange, childPrefix, idx === deps.length - 1, nextSeen, '', childExact);
    });
  };

  roots.forEach((root, idx) => {
    const devSuffix = root.dev ? ' [dev]' : '';
    const exactRootKey = lock.resolvedRootDependencies?.[root.name];
    renderNode(root.name, root.range, '', idx === roots.length - 1, new Set(), devSuffix, exactRootKey);
  });

  return lines;
}

export function findWhyPaths(
  pkgJson: PackageJson,
  lock: SageLock,
  targetName: string,
): string[][] {
  const paths: string[][] = [];
  const roots = [
    ...Object.entries(pkgJson.dependencies),
    ...Object.entries(pkgJson.devDependencies),
  ];

  const dfs = (currentKey: string, path: string[], visited: Set<string>) => {
    if (paths.length >= 16) return;
    if (visited.has(currentKey)) return;
    const nextVisited = new Set(visited);
    nextVisited.add(currentKey);

    const pkg = lock.packages[currentKey];
    if (!pkg) return;

    const edges: Array<{ depName: string; depRange: string; exactKey?: string }> = [
      ...Object.entries(pkg.dependencies).map(([depName, depRange]) => ({
        depName,
        depRange,
        exactKey: pkg.resolvedDependencies?.[depName],
      })),
      ...Object.entries(pkg.peerDependencies ?? {}).map(([depName, depRange]) => ({
        depName,
        depRange,
        exactKey: pkg.resolvedPeerDependencies?.[depName],
      })),
      ...Object.entries(pkg.optionalDependencies ?? {}).map(([depName, depRange]) => ({
        depName,
        depRange,
        exactKey: pkg.resolvedOptionalDependencies?.[depName],
      })),
    ];

    for (const edge of edges) {
      const match = findMatchingLocked(lock, edge.depName, edge.depRange, edge.exactKey);
      if (!match) continue;
      const nextPath = [...path, match.key];
      if (edge.depName === targetName) {
        paths.push(nextPath);
      } else {
        dfs(match.key, nextPath, nextVisited);
      }
    }
  };

  for (const [rootName, rootRange] of roots) {
    const exactRootKey = lock.resolvedRootDependencies?.[rootName];
    const match = findMatchingLocked(lock, rootName, rootRange, exactRootKey);
    if (!match) continue;
    if (rootName === targetName) {
      paths.push([`${pkgJson.name}@${pkgJson.version}`, match.key]);
    } else {
      dfs(match.key, [`${pkgJson.name}@${pkgJson.version}`, match.key], new Set());
    }
  }

  return paths;
}
