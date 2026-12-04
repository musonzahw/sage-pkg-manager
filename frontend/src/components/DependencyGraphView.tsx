import React, { useMemo, useState } from 'react';
import { Search, ChevronRight, ChevronDown, GitBranch } from 'lucide-react';
import type { LockedPackage, PackageJson, ResolveResponse } from '../types/sage';
import { findMatchingLocked, findWhyPaths, formatBytes } from '../lib/format';

interface DependencyGraphViewProps {
  packageJson: PackageJson;
  resolved: ResolveResponse | null;
  loading: boolean;
}

type KindFilter = 'all' | 'direct' | 'transitive' | 'peer' | 'optional' | 'dev';
type ViewMode = 'table' | 'tree' | 'treemap';

interface TreemapTile {
  key: string;
  pkg: LockedPackage;
  bytes: number;
  pct: number;
  x: number;
  y: number;
  w: number;
  h: number;
  fill: string;
  stroke: string;
  textFill: string;
}

const TREEMAP_PALETTE_DIRECT = {
  fill: '#047857',
  stroke: '#065f46',
  text: '#ffffff',
};
const TREEMAP_PALETTE_DEV = {
  fill: '#0f766e',
  stroke: '#115e59',
  text: '#ffffff',
};
const TREEMAP_PALETTE_TRANSITIVE = [
  { fill: '#d1fae5', stroke: '#a7f3d0', text: '#064e3b' },
  { fill: '#e2e8f0', stroke: '#cbd5e1', text: '#0f172a' },
  { fill: '#ecfdf5', stroke: '#a7f3d0', text: '#065f46' },
  { fill: '#f1f5f9', stroke: '#cbd5e1', text: '#1e293b' },
];

function computeSliceTreemap(
  items: Array<{ key: string; pkg: LockedPackage; bytes: number }>,
  totalBytes: number,
  width: number,
  height: number,
): TreemapTile[] {
  if (items.length === 0 || totalBytes <= 0) return [];
  const tiles: TreemapTile[] = [];

  const layout = (
    slice: Array<{ key: string; pkg: LockedPackage; bytes: number }>,
    x: number,
    y: number,
    w: number,
    h: number,
    idxOffset: number,
  ) => {
    if (slice.length === 0 || w <= 1 || h <= 1) return;
    if (slice.length === 1) {
      const item = slice[0];
      const palette = item.pkg.isDirect
        ? item.pkg.isDev
          ? TREEMAP_PALETTE_DEV
          : TREEMAP_PALETTE_DIRECT
        : TREEMAP_PALETTE_TRANSITIVE[idxOffset % TREEMAP_PALETTE_TRANSITIVE.length];
      tiles.push({
        key: item.key,
        pkg: item.pkg,
        bytes: item.bytes,
        pct: totalBytes > 0 ? (item.bytes / totalBytes) * 100 : 0,
        x,
        y,
        w,
        h,
        fill: palette.fill,
        stroke: palette.stroke,
        textFill: palette.text,
      });
      return;
    }

    const sliceTotal = slice.reduce((acc, s) => acc + s.bytes, 0);
    if (sliceTotal <= 0) return;

    let acc = 0;
    let splitIdx = 1;
    const half = sliceTotal / 2;
    for (let i = 0; i < slice.length - 1; i += 1) {
      acc += slice[i].bytes;
      splitIdx = i + 1;
      if (acc >= half) break;
    }

    const ratio = acc / sliceTotal;
    const left = slice.slice(0, splitIdx);
    const right = slice.slice(splitIdx);

    if (w >= h) {
      const wLeft = w * ratio;
      layout(left, x, y, wLeft, h, idxOffset);
      layout(right, x + wLeft, y, w - wLeft, h, idxOffset + splitIdx);
    } else {
      const hTop = h * ratio;
      layout(left, x, y, w, hTop, idxOffset);
      layout(right, x, y + hTop, w, h - hTop, idxOffset + splitIdx);
    }
  };

  layout(items, 0, 0, width, height, 0);
  return tiles;
}

export function DependencyGraphView({
  packageJson,
  resolved,
  loading,
}: DependencyGraphViewProps) {
  const [filter, setFilter] = useState<KindFilter>('all');
  const [viewMode, setViewMode] = useState<ViewMode>('table');
  const [search, setSearch] = useState('');
  const [selectedKey, setSelectedKey] = useState<string | null>(null);
  const [expandedNodes, setExpandedNodes] = useState<Record<string, boolean>>({});
  const [hoveredKey, setHoveredKey] = useState<string | null>(null);

  const packages = useMemo(() => {
    if (!resolved) return [];
    return Object.entries(resolved.lockfile.packages).map(([key, pkg]) => ({
      key,
      pkg,
    }));
  }, [resolved]);

  const filteredPackages = useMemo(() => {
    const q = search.trim().toLowerCase();
    return packages.filter(({ pkg }) => {
      if (filter === 'direct' && !pkg.isDirect) return false;
      if (filter === 'transitive' && pkg.isDirect) return false;
      if (filter === 'peer' && !pkg.isPeer) return false;
      if (filter === 'optional' && !pkg.isOptional) return false;
      if (filter === 'dev' && !pkg.isDev) return false;
      if (q && !pkg.name.toLowerCase().includes(q) && !pkg.version.includes(q)) {
        return false;
      }
      return true;
    });
  }, [packages, filter, search]);

  const sizeMetrics = useMemo(() => {
    if (!resolved || packages.length === 0) {
      return {
        totalUnpacked: 0,
        totalTarball: 0,
        duplicateNames: 0,
        largest: null as { key: string; pkg: LockedPackage; bytes: number } | null,
        tiles: [] as TreemapTile[],
        heavyChains: [] as Array<{
          key: string;
          name: string;
          version: string;
          isDev: boolean;
          chainBytes: number;
          packageCount: number;
          pctOfTotal: number;
        }>,
      };
    }

    const totalUnpacked = packages.reduce(
      (acc, { pkg }) => acc + Math.max(pkg.unpackedSize ?? 0, 1024),
      0,
    );
    const totalTarball = packages.reduce((acc, { pkg }) => acc + (pkg.tarballSize ?? 0), 0);

    const byNameCount = new Map<string, Set<string>>();
    for (const { pkg } of packages) {
      const vers = byNameCount.get(pkg.name) ?? new Set<string>();
      vers.add(pkg.version);
      byNameCount.set(pkg.name, vers);
    }
    const duplicateNames = Array.from(byNameCount.values()).filter((s) => s.size > 1).length;

    const sortedItems = filteredPackages
      .map(({ key, pkg }) => ({
        key,
        pkg,
        bytes: Math.max(pkg.unpackedSize ?? 0, 1024),
      }))
      .sort((a, b) => b.bytes - a.bytes);

    const filteredBytes = sortedItems.reduce((acc, item) => acc + item.bytes, 0);
    const tiles = computeSliceTreemap(sortedItems.slice(0, 60), filteredBytes, 1000, 360);

    const rootEntries = [
      ...Object.entries(packageJson.dependencies).map(([name, range]) => ({
        name,
        range,
        isDev: false,
      })),
      ...Object.entries(packageJson.devDependencies).map(([name, range]) => ({
        name,
        range,
        isDev: true,
      })),
    ];

    const heavyChains = rootEntries
      .map((rootDep) => {
        const rootMatch = findMatchingLocked(
          resolved.lockfile,
          rootDep.name,
          rootDep.range,
          resolved.lockfile.resolvedRootDependencies?.[rootDep.name],
        );
        if (!rootMatch) return null;

        const seen = new Set<string>();
        const queue: Array<{ key: string; pkg: LockedPackage }> = [rootMatch];
        let chainBytes = 0;

        while (queue.length > 0) {
          const cur = queue.shift()!;
          if (seen.has(cur.key)) continue;
          seen.add(cur.key);
          chainBytes += Math.max(cur.pkg.unpackedSize ?? 0, 1024);

          const edgeGroups: Array<[Record<string, string> | undefined, Record<string, string> | undefined]> = [
            [cur.pkg.dependencies, cur.pkg.resolvedDependencies],
            [cur.pkg.optionalDependencies, cur.pkg.resolvedOptionalDependencies],
            [cur.pkg.peerDependencies, cur.pkg.resolvedPeerDependencies],
          ];
          for (const [declared, exact] of edgeGroups) {
            for (const [depName, depRange] of Object.entries(declared ?? {})) {
              const next = findMatchingLocked(resolved.lockfile, depName, depRange, exact?.[depName]);
              if (next && !seen.has(next.key)) {
                queue.push(next);
              }
            }
          }
        }

        return {
          key: rootMatch.key,
          name: rootMatch.pkg.name,
          version: rootMatch.pkg.version,
          isDev: rootDep.isDev,
          chainBytes,
          packageCount: seen.size,
          pctOfTotal: totalUnpacked > 0 ? Math.min(100, (chainBytes / totalUnpacked) * 100) : 0,
        };
      })
      .filter((x): x is NonNullable<typeof x> => x !== null)
      .sort((a, b) => b.chainBytes - a.chainBytes)
      .slice(0, 8);

    return {
      totalUnpacked,
      totalTarball,
      duplicateNames,
      largest: sortedItems[0] ?? null,
      tiles,
      heavyChains,
    };
  }, [packages, filteredPackages, packageJson, resolved]);

  const selectedPkg: { key: string; pkg: LockedPackage } | null = useMemo(() => {
    if (!resolved || !selectedKey) return null;
    const pkg = resolved.lockfile.packages[selectedKey];
    return pkg ? { key: selectedKey, pkg } : null;
  }, [resolved, selectedKey]);

  const whyPaths = useMemo(() => {
    if (!resolved || !selectedPkg) return [];
    return findWhyPaths(packageJson, resolved.lockfile, selectedPkg.pkg.name);
  }, [packageJson, resolved, selectedPkg]);

  const hoveredTile = useMemo(() => {
    if (!hoveredKey) return null;
    return sizeMetrics.tiles.find((t) => t.key === hoveredKey) ?? null;
  }, [hoveredKey, sizeMetrics.tiles]);

  const toggleNode = (nodeId: string) => {
    setExpandedNodes((prev) => ({
      ...prev,
      [nodeId]: prev[nodeId] === undefined ? false : !prev[nodeId],
    }));
  };

  if (loading && !resolved) {
    return (
      <div className="rounded-lg border border-slate-200 bg-white p-6 space-y-3">
        {[1, 2, 3, 4, 5].map((i) => (
          <div key={i} className="h-10 rounded bg-slate-100 animate-pulse" />
        ))}
      </div>
    );
  }

  if (!resolved || packages.length === 0) {
    return (
      <div className="rounded-lg border border-slate-200 bg-white p-10 text-center">
        <GitBranch className="mx-auto h-6 w-6 text-slate-400" />
        <p className="mt-2 text-sm font-medium text-slate-900">No resolved packages</p>
        <p className="mt-1 text-xs text-slate-500">
          Add a dependency from the CLI Workbench to inspect the resolved SemVer graph.
        </p>
      </div>
    );
  }

  const rootDeps = [
    ...Object.entries(packageJson.dependencies).map(([name, range]) => ({
      name,
      range,
      isDev: false,
    })),
    ...Object.entries(packageJson.devDependencies).map(([name, range]) => ({
      name,
      range,
      isDev: true,
    })),
  ];

  const renderTreeBranch = (
    name: string,
    range: string,
    depth: number,
    pathPrefix: string,
    ancestors: Set<string>,
    exactKey?: string,
  ): React.ReactNode => {
    const match = findMatchingLocked(resolved.lockfile, name, range, exactKey);
    if (!match) return null;

    const nodeId = `${pathPrefix}/${match.key}`;
    const childMap = new Map<string, { name: string; range: string; exactKey?: string }>();
    for (const [depName, depRange] of Object.entries(match.pkg.dependencies)) {
      childMap.set(depName, {
        name: depName,
        range: depRange,
        exactKey: match.pkg.resolvedDependencies?.[depName],
      });
    }
    for (const [depName, depRange] of Object.entries(match.pkg.peerDependencies ?? {})) {
      if (!childMap.has(depName)) {
        childMap.set(depName, {
          name: depName,
          range: depRange,
          exactKey: match.pkg.resolvedPeerDependencies?.[depName],
        });
      }
    }
    for (const [depName, depRange] of Object.entries(match.pkg.optionalDependencies ?? {})) {
      if (!childMap.has(depName)) {
        childMap.set(depName, {
          name: depName,
          range: depRange,
          exactKey: match.pkg.resolvedOptionalDependencies?.[depName],
        });
      }
    }
    const childEntries = Array.from(childMap.values());
    const hasChildren = childEntries.length > 0 && !ancestors.has(match.key);
    const isExpanded = expandedNodes[nodeId] ?? depth < 1;
    const isSelected = selectedKey === match.key;

    const nextAncestors = new Set(ancestors);
    nextAncestors.add(match.key);

    return (
      <div key={nodeId} className="select-none">
        <div
          className={`flex items-center justify-between gap-3 rounded-md px-2.5 py-1.5 text-sm transition-colors ${
            isSelected ? 'bg-emerald-50 text-emerald-900' : 'hover:bg-slate-50 text-slate-800'
          }`}
          style={{ paddingLeft: `${depth * 20 + 10}px` }}
        >
          <div className="flex items-center gap-1.5 min-w-0">
            {hasChildren ? (
              <button
                type="button"
                onClick={() => toggleNode(nodeId)}
                aria-label={isExpanded ? 'Collapse branch' : 'Expand branch'}
                className="p-0.5 text-slate-400 hover:text-slate-700"
              >
                {isExpanded ? (
                  <ChevronDown className="h-3.5 w-3.5" />
                ) : (
                  <ChevronRight className="h-3.5 w-3.5" />
                )}
              </button>
            ) : (
              <span className="w-4.5 inline-block" />
            )}
            <button
              type="button"
              onClick={() => setSelectedKey(match.key)}
              className="text-left font-mono text-xs font-medium truncate hover:underline"
            >
              {match.key}
            </button>
            <span className="text-slate-400 text-xs" aria-hidden="true">·</span>
            <span className="font-mono text-[11px] text-slate-500">req {range}</span>
          </div>
          <span className="font-mono text-xs text-slate-500 tabular-nums shrink-0">
            {formatBytes(match.pkg.unpackedSize)}
          </span>
        </div>
        {hasChildren && isExpanded && (
          <div>
            {childEntries.map((child) =>
              renderTreeBranch(
                child.name,
                child.range,
                depth + 1,
                nodeId,
                nextAncestors,
                child.exactKey,
              ),
            )}
          </div>
        )}
      </div>
    );
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-lg border border-slate-200 bg-white p-3">
        <div className="flex flex-wrap items-center gap-3">
          <div className="relative w-64">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter resolved packages..."
              aria-label="Filter resolved packages"
              className="w-full rounded-md border border-slate-200 bg-slate-50 py-1.5 pl-8 pr-3 text-xs text-slate-900 placeholder:text-slate-400 focus:border-emerald-600 focus:bg-white focus:outline-none"
            />
          </div>

          <div className="flex items-center gap-1 p-0.5 bg-slate-100 rounded-md">
            {(
              [
                { id: 'all', label: 'All' },
                { id: 'direct', label: 'Direct' },
                { id: 'transitive', label: 'Transitive' },
                { id: 'peer', label: 'Peer' },
                { id: 'optional', label: 'Optional' },
                { id: 'dev', label: 'Dev' },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setFilter(tab.id)}
                className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                  filter === tab.id
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>
        </div>

        <div className="flex items-center gap-3">
          <span className="font-mono text-[11px] text-slate-500 tabular-nums hidden sm:inline">
            lockfile v{resolved.lockfile.lockfileVersion ?? 2} ·{' '}
            {resolved.stats.exactEdgeCount ?? 0} exact edges
          </span>
          <div className="flex items-center gap-1 p-0.5 bg-slate-100 rounded-md">
            <button
              type="button"
              onClick={() => setViewMode('table')}
              className={`px-3 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                viewMode === 'table'
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              Package Table
            </button>
            <button
              type="button"
              onClick={() => setViewMode('tree')}
              className={`px-3 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                viewMode === 'tree'
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              Hierarchy Tree
            </button>
            <button
              type="button"
              onClick={() => setViewMode('treemap')}
              className={`px-3 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                viewMode === 'treemap'
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              Size Treemap
            </button>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <div className={selectedPkg ? 'xl:col-span-8' : 'xl:col-span-12'}>
          {viewMode === 'table' && (
            <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
              <div className="overflow-x-auto">
                <table className="w-full text-left text-sm">
                  <thead className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-500">
                    <tr>
                      <th className="px-4 py-2.5">Package</th>
                      <th className="px-4 py-2.5">Version</th>
                      <th className="px-4 py-2.5">Scope</th>
                      <th className="px-4 py-2.5 text-right">Files</th>
                      <th className="px-4 py-2.5 text-right">Tarball</th>
                      <th className="px-4 py-2.5 text-right">Unpacked</th>
                      <th className="px-4 py-2.5">Integrity</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {filteredPackages.map(({ key, pkg }) => {
                      const active = selectedKey === key;
                      return (
                        <tr
                          key={key}
                          onClick={() => setSelectedKey(key)}
                          className={`cursor-pointer transition-colors ${
                            active ? 'bg-emerald-50/70' : 'hover:bg-slate-50'
                          }`}
                        >
                          <td className="px-4 py-2.5 font-medium text-slate-900">{pkg.name}</td>
                          <td className="px-4 py-2.5 font-mono text-xs text-emerald-700 tabular-nums">
                            {pkg.version}
                          </td>
                          <td className="px-4 py-2.5 text-xs text-slate-600">
                            {pkg.isDirect
                              ? pkg.isDev
                                ? 'Direct dev'
                                : 'Direct'
                              : pkg.isPeer
                                ? 'Peer'
                                : pkg.isOptional
                                  ? 'Optional'
                                  : 'Transitive'}
                          </td>
                          <td className="px-4 py-2.5 text-right font-mono text-xs text-slate-600 tabular-nums">
                            {pkg.fileCount ?? '—'}
                          </td>
                          <td className="px-4 py-2.5 text-right font-mono text-xs text-slate-600 tabular-nums">
                            {pkg.tarballSize ? formatBytes(pkg.tarballSize) : '—'}
                          </td>
                          <td className="px-4 py-2.5 text-right font-mono text-xs text-slate-600 tabular-nums">
                            {formatBytes(pkg.unpackedSize)}
                          </td>
                          <td className="px-4 py-2.5 font-mono text-[11px] text-slate-500 truncate max-w-[160px]">
                            {pkg.integrity ? `${pkg.integrity.slice(0, 22)}…` : pkg.shasum ?? '—'}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {viewMode === 'tree' && (
            <div className="rounded-lg border border-slate-200 bg-white p-4 space-y-1">
              <div className="px-2.5 py-1.5 font-mono text-xs font-semibold text-slate-900">
                {packageJson.name}@{packageJson.version}
              </div>
              {rootDeps.map((dep) =>
                renderTreeBranch(
                  dep.name,
                  dep.range,
                  0,
                  'root',
                  new Set(),
                  resolved.lockfile.resolvedRootDependencies?.[dep.name],
                ),
              )}
            </div>
          )}

          {viewMode === 'treemap' && (
            <div className="space-y-4">
              <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
                <div className="grid grid-cols-2 sm:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-slate-200 border-b border-slate-200">
                  <div className="px-4 py-3">
                    <div className="text-xs text-slate-500">Total Unpacked Size</div>
                    <div className="mt-1 font-mono text-base font-semibold text-slate-900 tabular-nums">
                      {formatBytes(sizeMetrics.totalUnpacked)}
                    </div>
                  </div>
                  <div className="px-4 py-3">
                    <div className="text-xs text-slate-500">Download Tarballs</div>
                    <div className="mt-1 font-mono text-base font-semibold text-slate-900 tabular-nums">
                      {sizeMetrics.totalTarball > 0 ? formatBytes(sizeMetrics.totalTarball) : '—'}
                    </div>
                  </div>
                  <div className="px-4 py-3">
                    <div className="text-xs text-slate-500">Largest Package</div>
                    <div className="mt-1 font-mono text-sm font-semibold text-emerald-700 truncate tabular-nums">
                      {sizeMetrics.largest
                        ? `${sizeMetrics.largest.pkg.name} · ${formatBytes(sizeMetrics.largest.bytes)}`
                        : '—'}
                    </div>
                  </div>
                  <div className="px-4 py-3">
                    <div className="text-xs text-slate-500">Duplicate Versions</div>
                    <div className="mt-1 font-mono text-base font-semibold text-slate-900 tabular-nums">
                      {sizeMetrics.duplicateNames}
                    </div>
                  </div>
                </div>

                <div className="p-4 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <span className="font-medium text-slate-700">
                      Proportional Unpacked Size Treemap (top {sizeMetrics.tiles.length} packages — click a tile to trace)
                    </span>
                    <span className="font-mono text-slate-500 tabular-nums">
                      {hoveredTile
                        ? `${hoveredTile.pkg.name}@${hoveredTile.pkg.version} · ${formatBytes(hoveredTile.bytes)} (${hoveredTile.pct.toFixed(1)}%)`
                        : 'Direct (emerald) · Dev direct (teal) · Transitive (slate/mint)'}
                    </span>
                  </div>

                  {sizeMetrics.tiles.length === 0 ? (
                    <div className="py-12 text-center text-xs text-slate-500">
                      No packages match the current filter.
                    </div>
                  ) : (
                    <svg
                      viewBox="0 0 1000 360"
                      className="w-full h-auto rounded-md border border-slate-200 bg-slate-50"
                      role="img"
                      aria-label="Dependency unpacked size treemap"
                    >
                      {sizeMetrics.tiles.map((tile) => {
                        const isSelected = selectedKey === tile.key;
                        const isHovered = hoveredKey === tile.key;
                        const showName = tile.w >= 72 && tile.h >= 34;
                        const showSize = tile.w >= 72 && tile.h >= 54;
                        return (
                          <g
                            key={tile.key}
                            onClick={() => setSelectedKey(tile.key)}
                            onMouseEnter={() => setHoveredKey(tile.key)}
                            onMouseLeave={() => setHoveredKey(null)}
                            className="cursor-pointer"
                          >
                            <rect
                              x={tile.x + 1}
                              y={tile.y + 1}
                              width={Math.max(1, tile.w - 2)}
                              height={Math.max(1, tile.h - 2)}
                              rx={3}
                              fill={tile.fill}
                              stroke={isSelected ? '#0f172a' : isHovered ? '#059669' : tile.stroke}
                              strokeWidth={isSelected ? 2.5 : isHovered ? 2 : 1}
                              opacity={isHovered && !isSelected ? 0.9 : 1}
                            >
                              <title>
                                {`${tile.pkg.name}@${tile.pkg.version} — ${formatBytes(tile.bytes)} (${tile.pct.toFixed(1)}%)`}
                              </title>
                            </rect>
                            {showName && (
                              <text
                                x={tile.x + 8}
                                y={tile.y + 20}
                                fill={tile.textFill}
                                fontSize={12}
                                fontWeight={600}
                                fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
                              >
                                {tile.pkg.name.length > Math.floor((tile.w - 14) / 7.2)
                                  ? `${tile.pkg.name.slice(0, Math.max(4, Math.floor((tile.w - 14) / 7.2) - 1))}…`
                                  : tile.pkg.name}
                              </text>
                            )}
                            {showSize && (
                              <text
                                x={tile.x + 8}
                                y={tile.y + 37}
                                fill={tile.textFill}
                                fontSize={11}
                                opacity={0.85}
                                fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
                              >
                                {`${formatBytes(tile.bytes)} · ${tile.pct.toFixed(1)}%`}
                              </text>
                            )}
                          </g>
                        );
                      })}
                    </svg>
                  )}
                </div>
              </div>

              <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
                <div className="flex items-center justify-between border-b border-slate-200 px-4 py-3">
                  <div>
                    <h3 className="text-sm font-semibold text-slate-900">
                      Heaviest Direct Dependency Chains
                    </h3>
                    <p className="text-xs text-slate-500">
                      Cumulative unpacked footprint including all transitive sub-dependencies per root import
                    </p>
                  </div>
                  <span className="font-mono text-xs text-slate-500 tabular-nums">
                    Top {sizeMetrics.heavyChains.length} chains
                  </span>
                </div>

                {sizeMetrics.heavyChains.length === 0 ? (
                  <div className="p-6 text-center text-xs text-slate-500">
                    No direct dependency chains resolved yet.
                  </div>
                ) : (
                  <div className="divide-y divide-slate-100">
                    {sizeMetrics.heavyChains.map((chain) => {
                      const active = selectedKey === chain.key;
                      return (
                        <button
                          key={chain.key}
                          type="button"
                          onClick={() => setSelectedKey(chain.key)}
                          className={`w-full text-left px-4 py-3 transition-colors space-y-1.5 ${
                            active ? 'bg-emerald-50/70' : 'hover:bg-slate-50'
                          }`}
                        >
                          <div className="flex items-center justify-between gap-4 text-xs">
                            <div className="flex items-center gap-2 min-w-0">
                              <span className="font-mono font-semibold text-slate-900 truncate">
                                {chain.name}
                              </span>
                              <span className="text-slate-400" aria-hidden="true">·</span>
                              <span className="font-mono text-emerald-700 tabular-nums">
                                v{chain.version}
                              </span>
                              <span className="text-slate-400" aria-hidden="true">·</span>
                              <span className="text-slate-500 tabular-nums">
                                {chain.packageCount} pkg{chain.packageCount === 1 ? '' : 's'}
                              </span>
                              {chain.isDev && (
                                <>
                                  <span className="text-slate-400" aria-hidden="true">·</span>
                                  <span className="text-slate-500">dev</span>
                                </>
                              )}
                            </div>
                            <span className="font-mono text-slate-700 tabular-nums shrink-0">
                              {formatBytes(chain.chainBytes)} ({chain.pctOfTotal.toFixed(1)}%)
                            </span>
                          </div>
                          <svg viewBox="0 0 100 4" preserveAspectRatio="none" className="w-full h-1.5 rounded bg-slate-100">
                            <rect
                              x={0}
                              y={0}
                              width={Math.max(1, Math.min(100, chain.pctOfTotal))}
                              height={4}
                              rx={2}
                              fill={chain.isDev ? '#0f766e' : '#047857'}
                            />
                          </svg>
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>
            </div>
          )}
        </div>

        {selectedPkg && (
          <div className="xl:col-span-4 rounded-lg border border-slate-200 bg-white p-4 space-y-4">
            <div className="flex items-start justify-between gap-2 border-b border-slate-200 pb-3">
              <div>
                <h3 className="text-sm font-semibold text-slate-900">{selectedPkg.pkg.name}</h3>
                <p className="mt-0.5 text-xs text-slate-500">
                  v{selectedPkg.pkg.version} · {formatBytes(selectedPkg.pkg.tarballSize)} tgz ·{' '}
                  {formatBytes(selectedPkg.pkg.unpackedSize)} unpacked ·{' '}
                  {selectedPkg.pkg.fileCount ?? 0} files
                </p>
                {selectedPkg.pkg.peerId && (
                  <p className="mt-1 font-mono text-[11px] text-emerald-700 break-all">
                    peer context: {selectedPkg.pkg.peerId}
                  </p>
                )}
              </div>
              <button
                type="button"
                onClick={() => setSelectedKey(null)}
                className="text-xs text-slate-500 hover:text-slate-900"
              >
                Close
              </button>
            </div>

            <div>
              <div className="text-xs font-medium text-slate-700 mb-1.5">
                Why installed (sage why {selectedPkg.pkg.name})
              </div>
              {whyPaths.length === 0 ? (
                <p className="text-xs text-slate-500">Root dependency</p>
              ) : (
                <div className="space-y-1.5">
                  {whyPaths.map((path, idx) => (
                    <div
                      key={idx}
                      className="rounded border border-slate-200 bg-slate-50 px-2.5 py-1.5 font-mono text-[11px] text-slate-700 break-all"
                    >
                      {path.join(' -> ')}
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div>
              <div className="text-xs font-medium text-slate-700 mb-1">
                Sub-dependencies &amp; Exact v2 Edges
              </div>
              {Object.keys(selectedPkg.pkg.dependencies).length === 0 ? (
                <p className="text-xs text-slate-500">Zero runtime dependencies</p>
              ) : (
                <div className="divide-y divide-slate-100 border border-slate-200 rounded-md">
                  {Object.entries(selectedPkg.pkg.dependencies).map(([depName, depRange]) => {
                    const exactTarget = selectedPkg.pkg.resolvedDependencies?.[depName];
                    return (
                      <div
                        key={depName}
                        className="px-2.5 py-1.5 font-mono text-xs space-y-0.5"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-slate-800">{depName}</span>
                          <span className="text-slate-500">{depRange}</span>
                        </div>
                        {exactTarget && (
                          <div className="text-[11px] text-emerald-700 truncate">
                            → {exactTarget}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </div>

            <div className="space-y-2 pt-2 border-t border-slate-200">
              <div>
                <div className="text-xs font-medium text-slate-700">Lockfile Node Key</div>
                <div className="mt-0.5 font-mono text-[11px] text-slate-600 break-all">
                  {selectedPkg.key}
                </div>
              </div>
              <div>
                <div className="text-xs font-medium text-slate-700">Tarball URL</div>
                <div className="mt-0.5 font-mono text-[11px] text-slate-500 break-all">
                  {selectedPkg.pkg.tarball}
                </div>
              </div>
              {selectedPkg.pkg.integrity && (
                <div>
                  <div className="text-xs font-medium text-slate-700">Integrity Digest</div>
                  <div className="mt-0.5 font-mono text-[11px] text-slate-500 break-all">
                    {selectedPkg.pkg.integrity}
                  </div>
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
