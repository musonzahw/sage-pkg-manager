import React, { useCallback, useEffect, useState } from 'react';
import {
  ShieldCheck,
  ShieldAlert,
  ArrowUpCircle,
  GitFork,
  FileCode2,
  Play,
  Download,
  RefreshCw,
  Plus,
  Trash2,
  CheckCircle2,
  AlertTriangle,
  Lock,
  Package,
  Terminal,
  Upload,
  Wrench,
  Activity,
  XCircle,
} from 'lucide-react';
import type {
  CompatBenchReport,
  ComplianceGateReport,
  DedupeReport,
  DlxResult,
  GateSeverityThreshold,
  ImportLockfileResult,
  LockfileSourceMode,
  MaskedNpmrcSummary,
  MonorepoReleaseReport,
  OutdatedPackageItem,
  PackageJson,
  PackResult,
  PeerAuditReport,
  PolicyCheckReport,
  ProvenanceVerifyReport,
  PublishResult,
  RecursiveScriptResult,
  RegistryMirrorStatus,
  RemoteCacheEntry,
  ResolveResponse,
  SageLock,
  ScriptStepResult,
  SecurityAuditReport,
  WorkspaceSubPackage,
} from '../types/sage';
import { formatBytes } from '../lib/format';

type EnterpriseTab = 'audit' | 'bench' | 'outdated' | 'workspaces' | 'npmrc' | 'release';

interface EnterpriseViewProps {
  packageJson: PackageJson;
  resolved: ResolveResponse | null;
  loading: boolean;
  onApplyManifest: (
    updated: PackageJson,
    commandLabel?: string,
    opts?: {
      offline?: boolean;
      prod?: boolean;
      refresh?: boolean;
      lockfileMode?: LockfileSourceMode;
      lockfile?: SageLock;
    },
  ) => Promise<void>;
  onUpdateLockfile?: (lock: SageLock) => void;
  onImportComplete: (imported: ImportLockfileResult) => void;
  onLogCommand: (
    command: string,
    status: 'success' | 'error' | 'info',
    output: string[],
    durationMs?: number,
  ) => void;
}

export function EnterpriseView({
  packageJson,
  resolved,
  loading,
  onApplyManifest,
  onUpdateLockfile,
  onImportComplete,
  onLogCommand,
}: EnterpriseViewProps) {
  const [tab, setTab] = useState<EnterpriseTab>('audit');

  // Security Audit, Compliance Gate & Policy state
  const [auditing, setAuditing] = useState(false);
  const [auditReport, setAuditReport] = useState<SecurityAuditReport | null>(null);
  const [auditError, setAuditError] = useState<string | null>(null);
  const [sbomLoading, setSbomLoading] = useState(false);
  const [licenseCounts, setLicenseCounts] = useState<Record<string, number> | null>(null);
  const [sbomPayload, setSbomPayload] = useState<Record<string, unknown> | null>(null);
  const [denyLicensesInput, setDenyLicensesInput] = useState(
    (packageJson.licensePolicy?.deny ?? ['GPL-2.0', 'GPL-3.0', 'AGPL-3.0']).join(', '),
  );
  const [policyChecking, setPolicyChecking] = useState(false);
  const [policyReport, setPolicyReport] = useState<PolicyCheckReport | null>(null);
  const [verifyingProvenance, setVerifyingProvenance] = useState(false);
  const [provenanceReport, setProvenanceReport] = useState<ProvenanceVerifyReport | null>(null);
  const [sarifLoading, setSarifLoading] = useState(false);
  const [gateLockMode, setGateLockMode] = useState<LockfileSourceMode>('auto');
  const [gateSeverity, setGateSeverity] = useState<GateSeverityThreshold>('high');
  const [gateRequireProvenance, setGateRequireProvenance] = useState(false);
  const [showGatePaste, setShowGatePaste] = useState(false);
  const [gatePasteRaw, setGatePasteRaw] = useState('');
  const [gateRunning, setGateRunning] = useState(false);
  const [gateReport, setGateReport] = useState<ComplianceGateReport | null>(null);

  // E2E Compat & Benchmark Suite state
  const [benchCompareTools, setBenchCompareTools] = useState(true);
  const [benchRunning, setBenchRunning] = useState(false);
  const [benchReport, setBenchReport] = useState<CompatBenchReport | null>(null);
  const [benchError, setBenchError] = useState<string | null>(null);

  // Outdated, Peer Audit, Dedupe, Overrides & Patches state
  const [checkingOutdated, setCheckingOutdated] = useState(false);
  const [outdatedItems, setOutdatedItems] = useState<OutdatedPackageItem[] | null>(null);
  const [outdatedError, setOutdatedError] = useState<string | null>(null);
  const [peerAuditing, setPeerAuditing] = useState(false);
  const [peerAuditReport, setPeerAuditReport] = useState<PeerAuditReport | null>(null);
  const [deduping, setDeduping] = useState(false);
  const [dedupeReport, setDedupeReport] = useState<DedupeReport | null>(null);
  const [overridePkg, setOverridePkg] = useState('');
  const [overrideRange, setOverrideRange] = useState('');
  const [patchPkgKey, setPatchPkgKey] = useState('');
  const [patchRelFile, setPatchRelFile] = useState('package.json');
  const [patchFind, setPatchFind] = useState('');
  const [patchReplace, setPatchReplace] = useState('');
  const [patching, setPatching] = useState(false);
  const [patchError, setPatchError] = useState<string | null>(null);
  const [patchSuccess, setPatchSuccess] = useState<string | null>(null);

  // Workspaces, Catalogs & Topological Runner state
  const [newWsName, setNewWsName] = useState('@acme/shared');
  const [newWsPath, setNewWsPath] = useState('packages/shared');
  const [catalogPkg, setCatalogPkg] = useState('chalk');
  const [catalogRange, setCatalogRange] = useState('^5.3.0');
  const [creatingWs, setCreatingWs] = useState(false);
  const [wsError, setWsError] = useState<string | null>(null);
  const [localWorkspaces, setLocalWorkspaces] = useState<WorkspaceSubPackage[]>([]);
  const [runningScript, setRunningScript] = useState<string | null>(null);
  const [scriptResult, setScriptResult] = useState<{
    scriptName: string;
    executedSteps: ScriptStepResult[];
  } | null>(null);
  const [scriptError, setScriptError] = useState<string | null>(null);
  const [recursiveScript, setRecursiveScript] = useState('build');
  const [recursiveFilter, setRecursiveFilter] = useState('');
  const [recursiveSince, setRecursiveSince] = useState('');
  const [recursiveParallel, setRecursiveParallel] = useState(true);
  const [recursiveRemoteCache, setRecursiveRemoteCache] = useState(true);
  const [runningRecursive, setRunningRecursive] = useState(false);
  const [recursiveResult, setRecursiveResult] = useState<RecursiveScriptResult | null>(null);
  const [monorepoName, setMonorepoName] = useState('acme-platform');
  const [creatingMonorepo, setCreatingMonorepo] = useState(false);
  const [newWsKind, setNewWsKind] = useState<'lib' | 'app'>('lib');
  const [remoteCacheEntries, setRemoteCacheEntries] = useState<RemoteCacheEntry[]>([]);
  const [remoteCacheBytes, setRemoteCacheBytes] = useState(0);
  const [loadingRemoteCache, setLoadingRemoteCache] = useState(false);

  // .npmrc, Offline Mirror & CI Policy state
  const [npmrcText, setNpmrcText] = useState(
    'registry=https://registry.npmjs.org\nstrict-ssl=true\n# @acme:registry=https://npm.pkg.github.com\n# //npm.pkg.github.com/:_authToken=${NODE_AUTH_TOKEN}\n',
  );
  const [npmrcSummary, setNpmrcSummary] = useState<MaskedNpmrcSummary | null>(null);
  const [npmrcSaving, setNpmrcSaving] = useState(false);
  const [npmrcMessage, setNpmrcMessage] = useState<string | null>(null);
  const [npmrcError, setNpmrcError] = useState<string | null>(null);
  const [ciChecking, setCiChecking] = useState(false);
  const [ciLockfileMode, setCiLockfileMode] = useState<LockfileSourceMode>('auto');
  const [ciResult, setCiResult] = useState<{
    ok: boolean;
    lockfileSource?: string;
    driftReasons: string[];
  } | null>(null);
  const [mirrorStatus, setMirrorStatus] = useState<RegistryMirrorStatus | null>(null);
  const [togglingMirror, setTogglingMirror] = useState(false);

  // Release, Monorepo Publish, dlx & Lockfile Import state
  const [dlxSpec, setDlxSpec] = useState('semver@7.6.3');
  const [dlxArgsText, setDlxArgsText] = useState('-r ^7.0.0 7.6.3');
  const [dlxRunning, setDlxRunning] = useState(false);
  const [dlxResult, setDlxResult] = useState<DlxResult | null>(null);
  const [dlxError, setDlxError] = useState<string | null>(null);
  const [packing, setPacking] = useState(false);
  const [packResult, setPackResult] = useState<PackResult | null>(null);
  const [publishTag, setPublishTag] = useState('latest');
  const [publishing, setPublishing] = useState(false);
  const [publishResult, setPublishResult] = useState<PublishResult | null>(null);
  const [publishError, setPublishError] = useState<string | null>(null);
  const [releaseBump, setReleaseBump] = useState<'patch' | 'minor' | 'major'>('patch');
  const [releasingMonorepo, setReleasingMonorepo] = useState(false);
  const [monorepoReleaseReport, setMonorepoReleaseReport] = useState<MonorepoReleaseReport | null>(null);
  const [importText, setImportText] = useState('');
  const [importing, setImporting] = useState(false);
  const [importError, setImportError] = useState<string | null>(null);
  const [importSuccess, setImportSuccess] = useState<string | null>(null);

  useEffect(() => {
    if (resolved?.workspaces) {
      setLocalWorkspaces(resolved.workspaces);
    }
    if (resolved?.npmrc) {
      setNpmrcSummary(resolved.npmrc);
      if (resolved.npmrc.rawTextMasked) {
        setNpmrcText(resolved.npmrc.rawTextMasked);
      }
    }
    if (resolved && !patchPkgKey) {
      const firstKey = Object.keys(resolved.lockfile.packages).find(
        (k) => !resolved.lockfile.packages[k].isWorkspace,
      );
      if (firstKey) setPatchPkgKey(firstKey);
    }
  }, [resolved, patchPkgKey]);

  const loadNpmrc = useCallback(async () => {
    try {
      const res = await fetch(
        `/api/sage/npmrc?project=${encodeURIComponent(packageJson.name || 'sage-starter')}`,
      );
      const data = (await res.json()) as MaskedNpmrcSummary;
      if (res.ok) {
        setNpmrcSummary(data);
        if (data.rawTextMasked) {
          setNpmrcText(data.rawTextMasked);
        }
      }
    } catch {
      // Ignore initial load errors
    }
  }, [packageJson.name]);

  const loadRemoteCache = useCallback(async () => {
    setLoadingRemoteCache(true);
    try {
      const res = await fetch('/api/sage/remote-cache');
      if (res.ok) {
        const data = (await res.json()) as {
          entries?: RemoteCacheEntry[];
          totalBytes?: number;
        };
        setRemoteCacheEntries(data.entries ?? []);
        setRemoteCacheBytes(data.totalBytes ?? 0);
      }
    } catch {
      // Ignore load error
    } finally {
      setLoadingRemoteCache(false);
    }
  }, []);

  const loadMirrorStatus = useCallback(async () => {
    try {
      const res = await fetch('/api/sage/registry-mirror/status');
      if (res.ok) {
        setMirrorStatus((await res.json()) as RegistryMirrorStatus);
      }
    } catch {
      // Ignore load error
    }
  }, []);

  useEffect(() => {
    loadNpmrc();
    loadRemoteCache();
    loadMirrorStatus();
  }, [loadNpmrc, loadRemoteCache, loadMirrorStatus]);

  const handleRunAudit = async () => {
    if (!resolved?.lockfile) {
      setAuditError('Run "sage install" first to generate sage.lock before auditing.');
      return;
    }
    setAuditing(true);
    setAuditError(null);
    const started = performance.now();
    try {
      const res = await fetch('/api/sage/audit', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ packageJson, lockfile: resolved.lockfile }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Audit failed');
      const report = data as SecurityAuditReport;
      setAuditReport(report);

      const sbomRes = await fetch('/api/sage/sbom', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ packageJson, lockfile: resolved.lockfile }),
      });
      if (sbomRes.ok) {
        const sbomData = await sbomRes.json();
        setLicenseCounts(sbomData.licenseCounts ?? null);
        setSbomPayload(sbomData.sbom ?? null);
      }

      const durationMs = Math.round(performance.now() - started);
      onLogCommand(
        'sage audit',
        report.totalVulnerabilities > 0 ? 'error' : 'success',
        [
          `Audited ${report.totalPackages} packages in ${durationMs}ms.`,
          `Found ${report.totalVulnerabilities} vulnerabilities (${report.counts.critical} critical, ${report.counts.high} high, ${report.counts.moderate} moderate, ${report.counts.low} low).`,
          ...report.advisories.map(
            (a) =>
              `• [${a.severity.toUpperCase()}] ${a.package}@${a.installedVersion}: ${a.title} (patched: ${a.patchedVersions})`,
          ),
        ],
        durationMs,
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Security audit error';
      setAuditError(msg);
      onLogCommand('sage audit', 'error', [`error: ${msg}`]);
    } finally {
      setAuditing(false);
    }
  };

  const handleRunPolicyCheck = async () => {
    if (!resolved?.lockfile) return;
    setPolicyChecking(true);
    try {
      const deny = denyLicensesInput
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await fetch('/api/sage/policy-check', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ packageJson, lockfile: resolved.lockfile, deny }),
      });
      const data = (await res.json()) as PolicyCheckReport & { error?: string };
      if (!res.ok) throw new Error(data.error || 'Policy check failed');
      setPolicyReport(data);
      onLogCommand(
        `sage licenses --deny ${deny.join(',')}`,
        data.ok ? 'success' : 'error',
        data.ok
          ? [
              `License policy passed (${data.totalPackages} packages checked, ${data.provenanceVerifiedCount} provenance, ${data.integrityVerifiedCount} integrity digests).`,
            ]
          : [
              'License policy violations detected:',
              ...data.violations.map((v) => `• ${v.packageKey} (${v.license}): ${v.reason}`),
            ],
      );
    } catch (err) {
      setAuditError(err instanceof Error ? err.message : 'Policy check failed');
    } finally {
      setPolicyChecking(false);
    }
  };

  const handleApplyAuditOverrides = async () => {
    if (!auditReport || Object.keys(auditReport.suggestedOverrides).length === 0) return;
    const updated: PackageJson = {
      ...packageJson,
      overrides: {
        ...(packageJson.overrides ?? {}),
        ...auditReport.suggestedOverrides,
      },
    };
    await onApplyManifest(updated, 'sage audit --fix');
  };

  const handleGenerateSbom = async () => {
    if (!resolved?.lockfile) return;
    setSbomLoading(true);
    try {
      const res = await fetch('/api/sage/sbom', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ packageJson, lockfile: resolved.lockfile }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'SBOM export failed');
      setLicenseCounts(data.licenseCounts ?? null);
      setSbomPayload(data.sbom ?? null);

      const blob = new Blob([JSON.stringify(data.sbom, null, 2)], {
        type: 'application/json',
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${packageJson.name}-cyclonedx-sbom.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      setAuditError(err instanceof Error ? err.message : 'SBOM export failed');
    } finally {
      setSbomLoading(false);
    }
  };

  const handleVerifyProvenance = async () => {
    if (!resolved?.lockfile) return;
    setVerifyingProvenance(true);
    setAuditError(null);
    const started = performance.now();
    try {
      const res = await fetch('/api/sage/verify-provenance', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ packageJson, lockfile: resolved.lockfile, limit: 12 }),
      });
      const data = (await res.json()) as ProvenanceVerifyReport & { error?: string };
      if (!res.ok) throw new Error(data.error || 'Provenance verification failed');
      setProvenanceReport(data);
      const durationMs = Math.round(performance.now() - started);
      onLogCommand(
        'sage verify-provenance',
        data.verifiedCount > 0 || data.signatureVerifiedCount > 0 ? 'success' : 'info',
        [
          `Checked ${data.totalPackages} packages in ${durationMs}ms: ${data.verifiedCount} SLSA Sigstore verified, ${data.signatureVerifiedCount} ECDSA registry signatures.`,
          ...data.items
            .slice(0, 8)
            .map(
              (item) =>
                `• ${item.packageKey} [${item.status}]${item.rekorLogIndex ? ` Rekor #${item.rekorLogIndex}` : ''}${item.signatureKeyId ? ` key=${item.signatureKeyId}` : ''} — ${item.detail}`,
            ),
        ],
        durationMs,
      );
    } catch (err) {
      setAuditError(err instanceof Error ? err.message : 'Provenance verification failed');
    } finally {
      setVerifyingProvenance(false);
    }
  };

  const handleExportSarif = async () => {
    if (!resolved?.lockfile) return;
    setSarifLoading(true);
    setAuditError(null);
    try {
      const res = await fetch('/api/sage/sarif', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ packageJson, lockfile: resolved.lockfile }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'SARIF export failed');
      const blob = new Blob([JSON.stringify(data.sarif, null, 2)], {
        type: 'application/sarif+json',
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${packageJson.name || 'sage-app'}.sarif.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      const resultsCount = Array.isArray(data.sarif?.runs?.[0]?.results)
        ? data.sarif.runs[0].results.length
        : 0;
      onLogCommand('sage sarif', 'success', [
        `Exported SARIF v2.1.0 security report with ${resultsCount} findings.`,
      ]);
    } catch (err) {
      setAuditError(err instanceof Error ? err.message : 'SARIF export failed');
    } finally {
      setSarifLoading(false);
    }
  };

  const downloadJsonObject = (filename: string, mimeType: string, payload: unknown) => {
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const handleRunComplianceGate = async () => {
    setGateRunning(true);
    setAuditError(null);
    const started = performance.now();
    try {
      const denyLicenses = denyLicensesInput
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const useSessionLockfile =
        !gatePasteRaw.trim() && (gateLockMode === 'auto' || gateLockMode === 'sage');
      const res = await fetch('/api/sage/compliance-gate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          packageJson,
          lockfile: useSessionLockfile ? resolved?.lockfile : undefined,
          lockfileMode: gateLockMode,
          externalLockfileRaw: gatePasteRaw.trim() || undefined,
          denyLicenses,
          failOnSeverity: gateSeverity,
          requireProvenance: gateRequireProvenance,
        }),
      });
      const data = (await res.json()) as ComplianceGateReport & { error?: string };
      if (!res.ok) throw new Error(data.error || 'Compliance gate failed');
      setGateReport(data);
      if (data.audit) setAuditReport(data.audit);
      if (data.provenance) setProvenanceReport(data.provenance);
      if (data.licenseCounts) setLicenseCounts(data.licenseCounts);
      if (data.sbom) setSbomPayload(data.sbom);
      const durationMs = Math.round(performance.now() - started);
      onLogCommand(
        `sage gate --lockfile ${gateLockMode} --fail-on ${gateSeverity}${gateRequireProvenance ? ' --require-provenance' : ''}`,
        data.ok ? 'success' : 'error',
        [
          `Compliance Gate: ${data.ok ? 'PASSED' : 'BLOCKED'} (${data.lockfileSource} · ${data.totalPackages} packages)`,
          ...data.gates.map((g) => `  ${g.passed ? '[PASS]' : '[FAIL]'} ${g.label} — ${g.detail}`),
        ],
        durationMs,
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Compliance gate failed';
      setAuditError(msg);
    } finally {
      setGateRunning(false);
    }
  };

  const handleRunBenchmarks = async () => {
    setBenchRunning(true);
    setBenchError(null);
    const started = performance.now();
    try {
      const res = await fetch('/api/sage/compat-bench', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ compareTools: benchCompareTools }),
      });
      const data = (await res.json()) as CompatBenchReport & { error?: string };
      if (!res.ok) throw new Error(data.error || 'Benchmark suite failed');
      setBenchReport(data);
      const durationMs = Math.round(performance.now() - started);
      onLogCommand(
        `sage bench${benchCompareTools ? ' --compare' : ''}`,
        data.allPassed ? 'success' : 'error',
        [
          `Compat & Benchmarks: ${data.passedCount}/${data.totalScenarios} passed · cold ${data.totalColdMs}ms · warm ${data.totalWarmMs}ms`,
          ...data.scenarios.map(
            (s) => `  ${s.passed ? '[PASS]' : '[FAIL]'} ${s.title} (${s.coldMs}ms -> ${s.warmMs}ms)`,
          ),
        ],
        durationMs,
      );
    } catch (err) {
      setBenchError(err instanceof Error ? err.message : 'Benchmark suite failed');
    } finally {
      setBenchRunning(false);
    }
  };

  const handleCheckOutdated = async () => {
    if (!resolved?.lockfile) {
      setOutdatedError('Run "sage install" first before checking outdated packages.');
      return;
    }
    setCheckingOutdated(true);
    setOutdatedError(null);
    const started = performance.now();
    try {
      const res = await fetch('/api/sage/outdated', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ packageJson, lockfile: resolved.lockfile }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Outdated check failed');
      const items = (data.items ?? []) as OutdatedPackageItem[];
      setOutdatedItems(items);
      const durationMs = Math.round(performance.now() - started);
      onLogCommand(
        'sage outdated',
        'info',
        items.length === 0
          ? ['All direct dependencies are up to date.']
          : items.map(
              (item) =>
                `• ${item.name} (${item.section}): current ${item.current} -> wanted ${item.wanted} / latest ${item.latest} [${item.updateType}]`,
            ),
        durationMs,
      );
    } catch (err) {
      setOutdatedError(err instanceof Error ? err.message : 'Outdated check failed');
    } finally {
      setCheckingOutdated(false);
    }
  };

  const handleUpgradeSingle = async (item: OutdatedPackageItem) => {
    const updated: PackageJson = {
      ...packageJson,
      dependencies: { ...packageJson.dependencies },
      devDependencies: { ...packageJson.devDependencies },
    };
    const nextRange = `^${item.latest}`;
    if (item.section === 'devDependencies') {
      updated.devDependencies[item.name] = nextRange;
    } else {
      updated.dependencies[item.name] = nextRange;
    }
    await onApplyManifest(updated, `sage update ${item.name}@${nextRange}`);
  };

  const handleUpdateAll = async () => {
    if (!outdatedItems) return;
    const updatable = outdatedItems.filter((i) => i.updateType !== 'up-to-date');
    if (updatable.length === 0) return;
    const updated: PackageJson = {
      ...packageJson,
      dependencies: { ...packageJson.dependencies },
      devDependencies: { ...packageJson.devDependencies },
    };
    for (const item of updatable) {
      const nextRange = `^${item.wanted !== 'missing' ? item.wanted : item.latest}`;
      if (item.section === 'devDependencies') {
        updated.devDependencies[item.name] = nextRange;
      } else {
        updated.dependencies[item.name] = nextRange;
      }
    }
    await onApplyManifest(updated, 'sage update');
  };

  const handleAddOverride = async (e: React.FormEvent) => {
    e.preventDefault();
    const pkg = overridePkg.trim();
    const rng = overrideRange.trim();
    if (!pkg || !rng) return;
    const updated: PackageJson = {
      ...packageJson,
      overrides: {
        ...(packageJson.overrides ?? {}),
        [pkg]: rng,
      },
    };
    setOverridePkg('');
    setOverrideRange('');
    await onApplyManifest(updated, `sage install (override ${pkg}=${rng})`);
  };

  const handleRemoveOverride = async (key: string) => {
    const next = { ...(packageJson.overrides ?? {}) };
    delete next[key];
    const updated: PackageJson = {
      ...packageJson,
      overrides: Object.keys(next).length > 0 ? next : undefined,
    };
    await onApplyManifest(updated, `sage install (remove override ${key})`);
  };

  const handleRunPeerAudit = async () => {
    if (!resolved?.lockfile) return;
    setPeerAuditing(true);
    setOutdatedError(null);
    try {
      const res = await fetch('/api/sage/peer-audit', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ lockfile: resolved.lockfile }),
      });
      const data = (await res.json()) as PeerAuditReport & { error?: string };
      if (!res.ok) throw new Error(data.error || 'Peer audit failed');
      setPeerAuditReport(data);
      onLogCommand(
        'sage peer-audit',
        data.ok ? 'success' : 'error',
        data.ok
          ? [`Peer dependency graph verified cleanly across ${data.totalChecks} peer declarations.`]
          : [
              `Found ${data.conflictCount} peer dependency conflicts:`,
              ...data.conflicts.map(
                (c) =>
                  `• ${c.requester} requires ${c.peerName}@${c.requiredRange} (${c.installedVersion ?? 'missing'})`,
              ),
            ],
      );
    } catch (err) {
      setOutdatedError(err instanceof Error ? err.message : 'Peer audit failed');
    } finally {
      setPeerAuditing(false);
    }
  };

  const handleRunDedupe = async () => {
    if (!resolved?.lockfile) return;
    setDeduping(true);
    setOutdatedError(null);
    try {
      const res = await fetch('/api/sage/dedupe', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ packageJson, lockfile: resolved.lockfile }),
      });
      const data = (await res.json()) as DedupeReport & { error?: string };
      if (!res.ok) throw new Error(data.error || 'Lockfile dedupe failed');
      setDedupeReport(data);
      if (data.consolidatedCount > 0 && data.lockfile) {
        onUpdateLockfile?.(data.lockfile);
      }
      onLogCommand(
        'sage dedupe',
        'success',
        data.consolidatedCount === 0
          ? ['sage.lock is already deduplicated (0 duplicate SemVer entries).']
          : [
              `Consolidated ${data.consolidatedCount} duplicate SemVer entries (saved ${formatBytes(data.savedBytes)}):`,
              ...data.removedKeys.map((k) => `• Removed duplicate ${k}`),
            ],
      );
    } catch (err) {
      setOutdatedError(err instanceof Error ? err.message : 'Lockfile dedupe failed');
    } finally {
      setDeduping(false);
    }
  };

  const handleToggleTrusted = async (pkgName: string) => {
    const current = new Set(packageJson.trustedDependencies ?? []);
    if (current.has(pkgName)) current.delete(pkgName);
    else current.add(pkgName);
    const updated: PackageJson = {
      ...packageJson,
      trustedDependencies: Array.from(current),
    };
    await onApplyManifest(updated, `sage install (trustedDependencies update)`);
  };

  const handleCreatePatch = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!patchPkgKey.trim() || !patchRelFile.trim() || !patchFind) return;
    setPatching(true);
    setPatchError(null);
    setPatchSuccess(null);
    try {
      const res = await fetch('/api/sage/patch', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          packageJson,
          pkgKey: patchPkgKey.trim(),
          relFile: patchRelFile.trim(),
          findText: patchFind,
          replaceText: patchReplace,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Patch creation failed');
      setPatchSuccess(`Created ${data.patchRelPath} and applying patch to node_modules...`);
      await onApplyManifest(data.packageJson as PackageJson, `sage patch ${patchPkgKey}`);
    } catch (err) {
      setPatchError(err instanceof Error ? err.message : 'Patch creation failed');
    } finally {
      setPatching(false);
    }
  };

  const handleRemovePatch = async (pkgKey: string) => {
    const next = { ...(packageJson.patchedDependencies ?? {}) };
    delete next[pkgKey];
    await onApplyManifest(
      {
        ...packageJson,
        patchedDependencies: Object.keys(next).length > 0 ? next : undefined,
      },
      `sage install (remove patch ${pkgKey})`,
    );
  };

  const handleCreateFullMonorepo = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!monorepoName.trim()) return;
    setCreatingMonorepo(true);
    setWsError(null);
    try {
      const res = await fetch('/api/sage/create-monorepo', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: monorepoName.trim() }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed scaffolding monorepo');
      setLocalWorkspaces(data.workspaces ?? []);
      await onApplyManifest(data.packageJson, `sage create monorepo ${data.name}`);
    } catch (err) {
      setWsError(err instanceof Error ? err.message : 'Monorepo creation error');
    } finally {
      setCreatingMonorepo(false);
    }
  };

  const handleCreateWorkspacePkg = async (e: React.FormEvent) => {
    e.preventDefault();
    const subName = newWsName.trim();
    const relPath = newWsPath.trim();
    if (!relPath) return;
    setCreatingWs(true);
    setWsError(null);
    try {
      const res = await fetch('/api/sage/workspace/add', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          packageJson,
          relPath,
          name: subName || undefined,
          kind: newWsKind,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to add workspace package');
      setLocalWorkspaces(data.workspaces ?? []);
      await onApplyManifest(
        data.rootPackageJson ?? packageJson,
        `sage workspace add ${relPath}`,
      );
    } catch (err) {
      setWsError(err instanceof Error ? err.message : 'Workspace creation error');
    } finally {
      setCreatingWs(false);
    }
  };

  const handleAddCatalogEntry = async (e: React.FormEvent) => {
    e.preventDefault();
    const pkg = catalogPkg.trim();
    const rng = catalogRange.trim();
    if (!pkg || !rng) return;
    const updated: PackageJson = {
      ...packageJson,
      catalog: {
        ...(packageJson.catalog ?? {}),
        [pkg]: rng,
      },
      dependencies: {
        ...packageJson.dependencies,
        [pkg]: 'catalog:',
      },
    };
    await onApplyManifest(updated, `sage install (catalog:${pkg}=${rng})`);
  };

  const handleRemoveCatalogEntry = async (pkgName: string) => {
    const nextCatalog = { ...(packageJson.catalog ?? {}) };
    delete nextCatalog[pkgName];
    const updated: PackageJson = {
      ...packageJson,
      catalog: Object.keys(nextCatalog).length > 0 ? nextCatalog : undefined,
    };
    await onApplyManifest(updated, `sage install (remove catalog ${pkgName})`);
  };

  const handleRunScript = async (scriptName: string) => {
    setRunningScript(scriptName);
    setScriptError(null);
    try {
      const res = await fetch('/api/sage/run-script', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ packageJson, scriptName }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Script failed');
      setScriptResult(data);
      const anyFail = (data.executedSteps as ScriptStepResult[]).some((s) => s.exitCode !== 0);
      const outputLines: string[] = [];
      for (const step of data.executedSteps as ScriptStepResult[]) {
        outputLines.push(`> ${step.name}: ${step.command} (exit ${step.exitCode}, ${step.durationMs}ms)`);
        if (step.stdout) outputLines.push(step.stdout);
        if (step.stderr) outputLines.push(step.stderr);
      }
      onLogCommand(`sage run ${scriptName}`, anyFail ? 'error' : 'success', outputLines);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Script execution failed';
      setScriptError(msg);
      onLogCommand(`sage run ${scriptName}`, 'error', [`error: ${msg}`]);
    } finally {
      setRunningScript(null);
    }
  };

  const handleRunRecursive = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!recursiveScript.trim()) return;
    setRunningRecursive(true);
    setWsError(null);
    try {
      const res = await fetch('/api/sage/run-recursive', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          packageJson,
          scriptName: recursiveScript.trim(),
          filter: recursiveFilter.trim() || undefined,
          parallel: recursiveParallel,
          cache: recursiveRemoteCache,
          remoteCache: recursiveRemoteCache,
          since: recursiveSince.trim() || undefined,
        }),
      });
      const data = (await res.json()) as RecursiveScriptResult & { error?: string };
      if (!res.ok) throw new Error(data.error || 'Topological run failed');
      setRecursiveResult(data);
      await loadRemoteCache();
      const lines = [
        `Topological order: ${data.executionOrder.join(' -> ') || 'none'}${data.since ? ` (--since ${data.since})` : ''}`,
        ...data.results.flatMap((r) =>
          r.skipped
            ? [`• [${r.workspaceName}] skipped (${r.skipReason ?? `no "${data.scriptName}" script`})`]
            : r.steps.map(
                (s) =>
                  `• [${r.workspaceName}] ${s.name}: exit ${s.exitCode} (${s.durationMs}ms)${r.cached ? ` [${r.cacheSource ?? 'local'} cache hit]` : ''}${s.stdout ? ` -> ${s.stdout}` : ''}`,
              ),
        ),
      ];
      onLogCommand(
        `sage run -r${recursiveParallel ? ' --parallel' : ''}${recursiveRemoteCache ? ' --remote-cache' : ''}${recursiveSince.trim() ? ` --since ${recursiveSince.trim()}` : ''}${recursiveFilter.trim() ? ` --filter ${recursiveFilter.trim()}` : ''} ${recursiveScript.trim()}`,
        'success',
        lines,
      );
    } catch (err) {
      setWsError(err instanceof Error ? err.message : 'Topological run failed');
    } finally {
      setRunningRecursive(false);
    }
  };

  const handleClearRemoteCache = async () => {
    try {
      const res = await fetch('/api/sage/remote-cache', { method: 'DELETE' });
      if (res.ok) {
        await loadRemoteCache();
      }
    } catch {
      // Ignore clear error
    }
  };

  const handleToggleMirror = async () => {
    setTogglingMirror(true);
    try {
      const res = await fetch('/api/sage/registry-mirror/toggle', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: !mirrorStatus?.enabled }),
      });
      if (res.ok) {
        setMirrorStatus((await res.json()) as RegistryMirrorStatus);
      }
    } catch {
      // Ignore toggle error
    } finally {
      setTogglingMirror(false);
    }
  };

  const handleSaveNpmrc = async (reinstallAfter = false) => {
    setNpmrcSaving(true);
    setNpmrcError(null);
    setNpmrcMessage(null);
    try {
      const res = await fetch('/api/sage/npmrc', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          project: packageJson.name || 'sage-starter',
          rawText: npmrcText,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Invalid .npmrc configuration');
      const summary = data as MaskedNpmrcSummary;
      setNpmrcSummary(summary);
      setNpmrcText(summary.rawTextMasked);
      setNpmrcMessage('Saved .npmrc configuration with masked token storage.');
      if (reinstallAfter) {
        await onApplyManifest(packageJson, 'sage install (.npmrc applied)');
      }
    } catch (err) {
      setNpmrcError(err instanceof Error ? err.message : 'Failed saving .npmrc');
    } finally {
      setNpmrcSaving(false);
    }
  };

  const handleCiCheck = async () => {
    setCiChecking(true);
    try {
      const res = await fetch('/api/sage/ci-check', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          packageJson,
          lockfile:
            ciLockfileMode === 'auto' || ciLockfileMode === 'sage'
              ? resolved?.lockfile
              : undefined,
          lockfileMode: ciLockfileMode,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'CI check failed');
      setCiResult(data);
      onLogCommand(
        `sage ci --lockfile ${ciLockfileMode}`,
        data.ok ? 'success' : 'error',
        data.ok
          ? [
              `Frozen lockfile verification passed (${data.lockfileSource ?? 'sage.lock'}): package.json matches exact lockfile edges.`,
            ]
          : ['Frozen lockfile drift detected:', ...(data.driftReasons ?? [])],
      );
    } catch (err) {
      setCiResult({
        ok: false,
        driftReasons: [err instanceof Error ? err.message : 'CI check failed'],
      });
    } finally {
      setCiChecking(false);
    }
  };

  const handleRunDlx = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!dlxSpec.trim()) return;
    setDlxRunning(true);
    setDlxError(null);
    try {
      const args = dlxArgsText.trim() ? dlxArgsText.trim().split(/\s+/) : [];
      const res = await fetch('/api/sage/dlx', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          spec: dlxSpec.trim(),
          args,
          project: packageJson.name,
        }),
      });
      const data = (await res.json()) as DlxResult & { error?: string };
      if (!res.ok) throw new Error(data.error || 'dlx failed');
      setDlxResult(data);
      onLogCommand(
        data.command,
        data.exitCode === 0 ? 'success' : 'error',
        [
          `Executed ${data.packageName}@${data.version} (bin: ${data.binName}) in ${data.durationMs}ms`,
          ...(data.stdout ? [data.stdout] : []),
          ...(data.stderr ? [data.stderr] : []),
        ],
        data.durationMs,
      );
    } catch (err) {
      setDlxError(err instanceof Error ? err.message : 'dlx failed');
    } finally {
      setDlxRunning(false);
    }
  };

  const handlePack = async () => {
    setPacking(true);
    setPublishError(null);
    try {
      const res = await fetch('/api/sage/pack', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ packageJson }),
      });
      const data = (await res.json()) as PackResult & { error?: string };
      if (!res.ok) throw new Error(data.error || 'Pack failed');
      setPackResult(data);
      onLogCommand('sage pack', 'success', [
        `Packed ${data.filename} (${formatBytes(data.tarballSize)} tgz / ${formatBytes(data.unpackedSize)} unpacked, ${data.fileCount} files)`,
        `Integrity: ${data.integrity}`,
      ]);
    } catch (err) {
      setPublishError(err instanceof Error ? err.message : 'Pack failed');
    } finally {
      setPacking(false);
    }
  };

  const handlePublish = async (dryRun: boolean) => {
    setPublishing(true);
    setPublishError(null);
    try {
      const res = await fetch('/api/sage/publish', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ packageJson, tag: publishTag.trim() || 'latest', dryRun }),
      });
      const data = (await res.json()) as PublishResult & { error?: string };
      if (!res.ok) throw new Error(data.error || 'Publish failed');
      setPublishResult(data);
      onLogCommand(
        `sage publish --tag ${data.tag}${data.dryRun ? ' --dry-run' : ''}`,
        'success',
        [data.message, `Integrity: ${data.integrity}`],
      );
    } catch (err) {
      setPublishError(err instanceof Error ? err.message : 'Publish failed');
    } finally {
      setPublishing(false);
    }
  };

  const handleMonorepoRelease = async (dryRun: boolean) => {
    setReleasingMonorepo(true);
    setPublishError(null);
    try {
      const res = await fetch('/api/sage/release-monorepo', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          packageJson,
          bump: releaseBump,
          tag: publishTag.trim() || 'latest',
          dryRun,
        }),
      });
      const data = (await res.json()) as MonorepoReleaseReport & { error?: string };
      if (!res.ok) throw new Error(data.error || 'Monorepo release failed');
      setMonorepoReleaseReport(data);
      onLogCommand(
        `sage publish -r --bump ${data.bump}${data.dryRun ? '' : ' --live'}`,
        'success',
        [
          `Topological release order: ${data.executionOrder.join(' -> ')}`,
          ...data.steps.map(
            (s) =>
              `• ${s.name} ${s.previousVersion} -> ${s.nextVersion} (${s.filename}, ${formatBytes(s.tarballSize)}): ${s.message}`,
          ),
        ],
      );
    } catch (err) {
      setPublishError(err instanceof Error ? err.message : 'Monorepo release failed');
    } finally {
      setReleasingMonorepo(false);
    }
  };

  const handleImportLockfile = async () => {
    if (!importText.trim()) return;
    setImporting(true);
    setImportError(null);
    setImportSuccess(null);
    try {
      const res = await fetch('/api/sage/import-lockfile', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          content: importText,
          packageJson,
        }),
      });
      const data = (await res.json()) as ImportLockfileResult & { error?: string };
      if (!res.ok) throw new Error(data.error || 'Import failed');
      onImportComplete(data);
      setImportSuccess(
        `Imported ${data.importedCount} packages from ${data.detectedFormat} into sage.lock.`,
      );
      onLogCommand(`sage import (${data.detectedFormat})`, 'success', [
        `Converted ${data.importedCount} locked packages into sage.lock.`,
      ]);
    } catch (err) {
      setImportError(err instanceof Error ? err.message : 'Import failed');
    } finally {
      setImporting(false);
    }
  };

  const installScriptPackages = resolved
    ? Object.values(resolved.lockfile.packages).filter((p) => p.hasInstallScript)
    : [];

  const activeOverrides = {
    ...(packageJson.overrides ?? {}),
    ...(packageJson.resolutions ?? {}),
  };

  const activePatches = packageJson.patchedDependencies ?? {};
  const scriptsEntries = Object.entries(packageJson.scripts ?? {});
  const lockedKeys = resolved
    ? Object.keys(resolved.lockfile.packages).filter((k) => !resolved.lockfile.packages[k].isWorkspace)
    : [];

  return (
    <div className="space-y-6">
      {/* Segmented Sub-Tab Header */}
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-200 pb-4">
        <div>
          <h1 className="text-lg font-semibold text-slate-900">Enterprise &amp; Security Controls</h1>
          <p className="text-xs text-slate-500">
            Audits, SBOM, license gates, dependency patching, topological monorepo runs, dlx, pack/publish &amp; lockfile migration
          </p>
        </div>

        <div className="inline-flex flex-wrap items-center gap-1 rounded-md bg-slate-100 p-1">
          {[
            { id: 'audit' as const, label: 'Security, Gate & SBOM', icon: ShieldCheck },
            { id: 'bench' as const, label: 'Compat & Benchmarks', icon: Activity },
            { id: 'outdated' as const, label: 'Outdated, Overrides & Patches', icon: ArrowUpCircle },
            { id: 'workspaces' as const, label: 'Workspaces & Scripts', icon: GitFork },
            { id: 'npmrc' as const, label: '.npmrc, Offline & CI', icon: Lock },
            { id: 'release' as const, label: 'dlx, Pack & Import', icon: Package },
          ].map((item) => {
            const Icon = item.icon;
            const active = tab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setTab(item.id)}
                className={`inline-flex items-center gap-1.5 rounded px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                  active
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                <Icon className="h-3.5 w-3.5" />
                {item.label}
              </button>
            );
          })}
        </div>
      </div>

      {/* TAB 1: SECURITY AUDIT, LICENSE POLICY, PROVENANCE & SBOM */}
      {tab === 'audit' && (
        <div className="space-y-6">
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-200 bg-white px-4 py-3">
            <div className="text-xs text-slate-600">
              Queries the live npm Bulk Advisory Registry for all{' '}
              <span className="font-semibold text-slate-900 tabular-nums">
                {resolved ? Object.keys(resolved.lockfile.packages).length : 0}
              </span>{' '}
              locked packages, checks provenance attestations &amp; license gates, and exports CycloneDX 1.5 SBOM.
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                disabled={auditing || loading || !resolved}
                onClick={handleRunAudit}
                className="inline-flex items-center gap-1.5 rounded-md bg-emerald-700 px-3.5 py-2 text-xs font-medium text-white hover:bg-emerald-800 disabled:opacity-40 transition-colors whitespace-nowrap shrink-0"
              >
                <ShieldCheck className="h-3.5 w-3.5" />
                {auditing ? 'Auditing...' : 'Run Security Audit'}
              </button>
              {auditReport && Object.keys(auditReport.suggestedOverrides).length > 0 && (
                <button
                  type="button"
                  disabled={loading}
                  onClick={handleApplyAuditOverrides}
                  className="inline-flex items-center gap-1.5 rounded-md border border-amber-300 bg-amber-50 px-3 py-2 text-xs font-medium text-amber-800 hover:bg-amber-100 disabled:opacity-40 transition-colors whitespace-nowrap shrink-0"
                >
                  <ShieldAlert className="h-3.5 w-3.5" />
                  Apply Patch Overrides ({Object.keys(auditReport.suggestedOverrides).length})
                </button>
              )}
              <button
                type="button"
                disabled={sbomLoading || !resolved}
                onClick={handleGenerateSbom}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:border-slate-300 hover:text-slate-900 disabled:opacity-40 transition-colors whitespace-nowrap shrink-0"
              >
                <Download className="h-3.5 w-3.5" />
                Export CycloneDX SBOM
              </button>
              <button
                type="button"
                disabled={sarifLoading || !resolved}
                onClick={handleExportSarif}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:border-slate-300 hover:text-slate-900 disabled:opacity-40 transition-colors whitespace-nowrap shrink-0"
              >
                <Download className="h-3.5 w-3.5" />
                {sarifLoading ? 'Exporting...' : 'Export SARIF 2.1.0'}
              </button>
            </div>
          </div>

          {auditError && (
            <div className="rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-xs text-red-800">
              {auditError}
            </div>
          )}

          {/* Zero-Config Supply-Chain Compliance Gate (sage gate) */}
          <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-4 py-3">
              <div>
                <h2 className="text-sm font-semibold text-slate-900">
                  Zero-Config Supply-Chain Compliance Gate (sage gate)
                </h2>
                <p className="text-xs text-slate-500">
                  Evaluates frozen lockfile parity (sage.lock / pnpm-lock.yaml / package-lock.json / yarn.lock / bun.lock), default-deny install scripts, SPDX policy, ECDSA + Sigstore provenance, and advisories
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <select
                  value={gateLockMode}
                  onChange={(e) => setGateLockMode(e.target.value as LockfileSourceMode)}
                  aria-label="Compliance gate lockfile format"
                  className="rounded-md border border-slate-200 bg-slate-50 px-2.5 py-1.5 font-mono text-xs text-slate-900"
                >
                  <option value="auto">lockfile: auto</option>
                  <option value="sage">sage.lock</option>
                  <option value="pnpm-lock">pnpm-lock.yaml</option>
                  <option value="package-lock">package-lock.json</option>
                  <option value="yarn-lock">yarn.lock</option>
                  <option value="bun-lock">bun.lock</option>
                </select>
                <select
                  value={gateSeverity}
                  onChange={(e) => setGateSeverity(e.target.value as GateSeverityThreshold)}
                  aria-label="Failure severity threshold"
                  className="rounded-md border border-slate-200 bg-slate-50 px-2.5 py-1.5 font-mono text-xs text-slate-900"
                >
                  <option value="critical">fail &gt;= critical</option>
                  <option value="high">fail &gt;= high</option>
                  <option value="moderate">fail &gt;= moderate</option>
                  <option value="low">fail &gt;= low</option>
                </select>
                <label className="inline-flex items-center gap-1.5 text-xs text-slate-700 cursor-pointer px-2">
                  <input
                    type="checkbox"
                    checked={gateRequireProvenance}
                    onChange={(e) => setGateRequireProvenance(e.target.checked)}
                    className="rounded border-slate-300 text-emerald-700 focus:ring-emerald-600"
                  />
                  Require Provenance
                </label>
                <button
                  type="button"
                  onClick={() => setShowGatePaste((prev) => !prev)}
                  className="rounded-md border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:border-slate-300 whitespace-nowrap"
                >
                  {showGatePaste ? 'Hide External Lockfile' : 'Paste External Lockfile'}
                </button>
                <button
                  type="button"
                  disabled={gateRunning || (!resolved && !gatePasteRaw.trim())}
                  onClick={handleRunComplianceGate}
                  className="inline-flex items-center gap-1.5 rounded-md bg-emerald-700 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-emerald-800 disabled:opacity-40 whitespace-nowrap shrink-0"
                >
                  <ShieldCheck className="h-3.5 w-3.5" />
                  {gateRunning ? 'Evaluating Gate...' : 'Run Compliance Gate'}
                </button>
              </div>
            </div>

            {showGatePaste && (
              <div className="p-4 border-b border-slate-200 bg-slate-50 space-y-2">
                <div className="text-xs text-slate-600">
                  Optionally paste raw <span className="font-mono">pnpm-lock.yaml</span>, <span className="font-mono">package-lock.json</span>, <span className="font-mono">yarn.lock</span>, or <span className="font-mono">bun.lock</span> to audit &amp; gate without migrating first:
                </div>
                <textarea
                  value={gatePasteRaw}
                  onChange={(e) => setGatePasteRaw(e.target.value)}
                  rows={5}
                  spellCheck={false}
                  placeholder="Paste pnpm-lock.yaml, package-lock.json, yarn.lock, or bun.lock..."
                  aria-label="External lockfile payload for compliance gate"
                  className="w-full rounded-md border border-slate-200 bg-slate-950 p-3 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-emerald-600 focus:outline-none"
                />
              </div>
            )}

            {gateReport && (
              <div className="space-y-0">
                <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 bg-slate-50 px-4 py-2.5 text-xs">
                  <div className="flex items-center gap-2.5">
                    {gateReport.ok ? (
                      <CheckCircle2 className="h-4 w-4 text-emerald-700 shrink-0" />
                    ) : (
                      <XCircle className="h-4 w-4 text-red-700 shrink-0" />
                    )}
                    <span className={`font-semibold ${gateReport.ok ? 'text-emerald-800' : 'text-red-800'}`}>
                      {gateReport.ok ? 'COMPLIANCE GATE PASSED' : 'COMPLIANCE GATE BLOCKED'}
                    </span>
                    <span className="text-slate-400">·</span>
                    <span className="font-mono text-slate-600">
                      source: {gateReport.lockfileSource} · {gateReport.totalPackages} pkgs
                    </span>
                  </div>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() =>
                        downloadJsonObject(
                          `${packageJson.name}-gate-sbom.json`,
                          'application/json',
                          gateReport.sbom,
                        )
                      }
                      className="inline-flex items-center gap-1 rounded border border-slate-200 bg-white px-2.5 py-1 font-medium text-slate-700 hover:border-emerald-600"
                    >
                      <Download className="h-3 w-3" />
                      Gate SBOM
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        downloadJsonObject(
                          `${packageJson.name}-gate.sarif.json`,
                          'application/sarif+json',
                          gateReport.sarif,
                        )
                      }
                      className="inline-flex items-center gap-1 rounded border border-slate-200 bg-white px-2.5 py-1 font-medium text-slate-700 hover:border-emerald-600"
                    >
                      <Download className="h-3 w-3" />
                      Gate SARIF
                    </button>
                  </div>
                </div>
                <div className="divide-y divide-slate-100">
                  {gateReport.gates.map((g) => (
                    <div key={g.id} className="flex items-center justify-between gap-4 px-4 py-2.5 text-xs">
                      <div className="flex items-center gap-2.5 min-w-0">
                        {g.passed ? (
                          <CheckCircle2 className="h-4 w-4 text-emerald-700 shrink-0" />
                        ) : (
                          <AlertTriangle className="h-4 w-4 text-red-700 shrink-0" />
                        )}
                        <div className="min-w-0">
                          <div className="font-medium text-slate-900">{g.label}</div>
                          <div className="text-slate-500 truncate">{g.detail}</div>
                        </div>
                      </div>
                      <span
                        className={`font-mono font-semibold shrink-0 ${
                          g.passed ? 'text-emerald-700' : 'text-red-700'
                        }`}
                      >
                        {g.passed ? 'PASS' : `${g.findingsCount} FAIL`}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>

          {/* 4-Col Severity Strip */}
          <div className="grid grid-cols-2 lg:grid-cols-4 border border-slate-200 bg-white rounded-lg divide-y lg:divide-y-0 lg:divide-x divide-slate-200">
            {[
              { label: 'Critical', value: auditReport?.counts.critical ?? 0, warnColor: 'text-red-700' },
              { label: 'High', value: auditReport?.counts.high ?? 0, warnColor: 'text-orange-700' },
              { label: 'Moderate', value: auditReport?.counts.moderate ?? 0, warnColor: 'text-amber-700' },
              { label: 'Low', value: auditReport?.counts.low ?? 0, warnColor: 'text-slate-700' },
            ].map((stat) => (
              <div key={stat.label} className="p-4">
                <div className="text-xs font-medium text-slate-500">{stat.label}</div>
                <div
                  className={`mt-1 text-2xl font-semibold tabular-nums ${
                    stat.value > 0 ? stat.warnColor : 'text-slate-900'
                  }`}
                >
                  {stat.value}
                </div>
              </div>
            ))}
          </div>

          {/* License & Provenance Policy Gate */}
          <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-4 py-3">
              <div>
                <h2 className="text-sm font-semibold text-slate-900">
                  License Policy &amp; Provenance Gate
                </h2>
                <p className="text-xs text-slate-500">
                  Enforce SPDX deny lists and verify npm registry provenance signatures &amp; SRI digests
                </p>
              </div>
              <div className="flex items-center gap-2">
                <input
                  type="text"
                  value={denyLicensesInput}
                  onChange={(e) => setDenyLicensesInput(e.target.value)}
                  placeholder="GPL-3.0, AGPL-3.0"
                  aria-label="Denied licenses list"
                  className="w-48 rounded-md border border-slate-200 bg-slate-50 px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-emerald-600 focus:bg-white focus:outline-none"
                />
                <button
                  type="button"
                  disabled={policyChecking || !resolved}
                  onClick={handleRunPolicyCheck}
                  className="rounded-md bg-emerald-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-800 disabled:opacity-40 whitespace-nowrap shrink-0"
                >
                  {policyChecking ? 'Checking...' : 'Check Policy'}
                </button>
              </div>
            </div>

            {policyReport && (
              <div className="p-4 space-y-3 text-xs">
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                  <div className="rounded border border-slate-200 p-3">
                    <div className="text-slate-500">Policy Status</div>
                    <div
                      className={`mt-0.5 font-semibold ${
                        policyReport.ok ? 'text-emerald-700' : 'text-red-700'
                      }`}
                    >
                      {policyReport.ok
                        ? 'Compliant (0 violations)'
                        : `${policyReport.violations.length} violations`}
                    </div>
                  </div>
                  <div className="rounded border border-slate-200 p-3">
                    <div className="text-slate-500">Registry Provenance Signatures</div>
                    <div className="mt-0.5 font-mono font-semibold text-slate-900 tabular-nums">
                      {policyReport.provenanceVerifiedCount}/{policyReport.totalPackages} packages
                    </div>
                  </div>
                  <div className="rounded border border-slate-200 p-3">
                    <div className="text-slate-500">SHA-512 / SHA-1 Integrity</div>
                    <div className="mt-0.5 font-mono font-semibold text-slate-900 tabular-nums">
                      {policyReport.integrityVerifiedCount}/{policyReport.totalPackages} packages
                    </div>
                  </div>
                </div>
                {policyReport.violations.length > 0 && (
                  <div className="rounded border border-red-200 bg-red-50 p-3 space-y-1 text-red-900 font-mono">
                    {policyReport.violations.map((v) => (
                      <div key={v.packageKey}>
                        • {v.packageKey} [{v.license}]: {v.reason}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>

          {/* Cryptographic Sigstore Provenance & ECDSA Signature Verification */}
          <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-4 py-3">
              <div>
                <h2 className="text-sm font-semibold text-slate-900">
                  Cryptographic Sigstore Provenance &amp; ECDSA Signature Verification
                </h2>
                <p className="text-xs text-slate-500">
                  Decodes DSSE SLSA envelopes, validates Rekor transparency log entries &amp; registry ECDSA key signatures
                </p>
              </div>
              <button
                type="button"
                disabled={verifyingProvenance || !resolved}
                onClick={handleVerifyProvenance}
                className="inline-flex items-center gap-1.5 rounded-md bg-emerald-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-800 disabled:opacity-40 whitespace-nowrap shrink-0"
              >
                <ShieldCheck className="h-3.5 w-3.5" />
                {verifyingProvenance ? 'Verifying Sigstore...' : 'Verify Sigstore Provenance'}
              </button>
            </div>

            {!provenanceReport ? (
              <div className="p-6 text-center text-xs text-slate-500">
                Run provenance verification to inspect Rekor log indices, SLSA builder IDs, and registry ECDSA signatures.
              </div>
            ) : (
              <div className="space-y-0">
                <div className="grid grid-cols-3 border-b border-slate-200 divide-x divide-slate-200 text-xs bg-slate-50">
                  <div className="px-4 py-2.5">
                    <span className="text-slate-500">SLSA Sigstore Verified:</span>{' '}
                    <span className="font-mono font-semibold text-emerald-700 tabular-nums">
                      {provenanceReport.verifiedCount}/{provenanceReport.totalPackages}
                    </span>
                  </div>
                  <div className="px-4 py-2.5">
                    <span className="text-slate-500">Registry ECDSA Signatures:</span>{' '}
                    <span className="font-mono font-semibold text-slate-900 tabular-nums">
                      {provenanceReport.signatureVerifiedCount}/{provenanceReport.totalPackages}
                    </span>
                  </div>
                  <div className="px-4 py-2.5">
                    <span className="text-slate-500">Unverified:</span>{' '}
                    <span className="font-mono font-semibold text-slate-700 tabular-nums">
                      {provenanceReport.unverifiedCount}
                    </span>
                  </div>
                </div>
                <div className="overflow-x-auto max-h-72 overflow-y-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-slate-200 bg-slate-50 font-medium text-slate-500">
                      <tr>
                        <th className="px-4 py-2">Package</th>
                        <th className="px-4 py-2">Status</th>
                        <th className="px-4 py-2">Rekor / Signature Key</th>
                        <th className="px-4 py-2">Detail</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {provenanceReport.items.map((item) => (
                        <tr key={item.packageKey} className="hover:bg-slate-50">
                          <td className="px-4 py-2 font-mono text-slate-900 whitespace-nowrap">
                            {item.packageKey}
                          </td>
                          <td className="px-4 py-2 font-mono uppercase font-semibold">
                            <span
                              className={
                                item.status === 'verified'
                                  ? 'text-emerald-700'
                                  : item.status === 'partial'
                                    ? 'text-amber-700'
                                    : 'text-slate-500'
                              }
                            >
                              {item.status}
                            </span>
                          </td>
                          <td className="px-4 py-2 font-mono text-slate-600">
                            {item.rekorLogIndex ? `Rekor #${item.rekorLogIndex}` : 'No Rekor'} ·{' '}
                            {item.signatureKeyId ?? 'no-key'}
                          </td>
                          <td className="px-4 py-2 text-slate-600">{item.detail}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </div>

          {/* Advisories Table */}
          <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
            <div className="flex items-center justify-between border-b border-slate-200 px-4 py-3">
              <h2 className="text-sm font-semibold text-slate-900">Advisory Findings</h2>
              <span className="text-xs text-slate-500 tabular-nums">
                {auditReport
                  ? `${auditReport.totalVulnerabilities} advisories`
                  : 'Click Run Security Audit'}
              </span>
            </div>

            {!auditReport ? (
              <div className="p-8 text-center text-xs text-slate-500">
                No security scan has been run for this session yet.
              </div>
            ) : auditReport.advisories.length === 0 ? (
              <div className="p-8 flex flex-col items-center justify-center gap-2 text-center">
                <CheckCircle2 className="h-6 w-6 text-emerald-700" />
                <div className="text-sm font-medium text-slate-900">
                  Zero known vulnerabilities across {auditReport.totalPackages} packages
                </div>
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-200 bg-slate-50 font-medium text-slate-500">
                    <tr>
                      <th className="px-4 py-2.5">Severity</th>
                      <th className="px-4 py-2.5">Package</th>
                      <th className="px-4 py-2.5">Advisory</th>
                      <th className="px-4 py-2.5">Dependency Path</th>
                      <th className="px-4 py-2.5">Patched</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {auditReport.advisories.map((adv) => (
                      <tr key={`${adv.id}-${adv.package}`} className="hover:bg-slate-50">
                        <td className="px-4 py-2.5 font-mono uppercase font-semibold">
                          <span
                            className={
                              adv.severity === 'critical'
                                ? 'text-red-700'
                                : adv.severity === 'high'
                                  ? 'text-orange-700'
                                  : adv.severity === 'moderate'
                                    ? 'text-amber-700'
                                    : 'text-slate-600'
                            }
                          >
                            {adv.severity}
                          </span>
                        </td>
                        <td className="px-4 py-2.5 font-mono text-slate-900 whitespace-nowrap">
                          {adv.package}@{adv.installedVersion}
                        </td>
                        <td className="px-4 py-2.5 text-slate-700">{adv.title}</td>
                        <td className="px-4 py-2.5 font-mono text-slate-500">
                          {adv.viaPaths[0] ? adv.viaPaths[0].join(' > ') : adv.package}
                        </td>
                        <td className="px-4 py-2.5 font-mono text-emerald-700 whitespace-nowrap">
                          {adv.patchedVersions}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {/* License Inventory */}
          {licenseCounts && (
            <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
              <div className="flex items-center justify-between border-b border-slate-200 px-4 py-3">
                <h2 className="text-sm font-semibold text-slate-900">License Inventory</h2>
                <span className="text-xs text-slate-500 tabular-nums">
                  {sbomPayload ? 'CycloneDX 1.5 ready' : ''}
                </span>
              </div>
              <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-6 divide-x divide-y divide-slate-100">
                {Object.entries(licenseCounts)
                  .sort((a, b) => b[1] - a[1])
                  .map(([lic, count]) => (
                    <div key={lic} className="p-3">
                      <div className="font-mono text-xs font-medium text-slate-900 truncate">{lic}</div>
                      <div className="mt-0.5 text-xs text-slate-500 tabular-nums">{count} pkgs</div>
                    </div>
                  ))}
              </div>
            </div>
          )}
        </div>
      )}

      {/* TAB 1B: E2E COMPATIBILITY SUITE & BENCHMARKS */}
      {tab === 'bench' && (
        <div className="space-y-6">
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-200 bg-white px-4 py-3">
            <div>
              <h2 className="text-sm font-semibold text-slate-900">
                Real E2E Compatibility &amp; Performance Benchmarks (sage bench)
              </h2>
              <p className="text-xs text-slate-500">
                Runs 12 E2E scenarios across Vite+React, Next.js peer splits, streaming .tgz + CoW/hardlinks, Turborepo cache, pnpm v9 / npm v3 / Yarn Berry v4 / bun.lock JSONC lockfiles, native addon default-deny, SARIF 2.1.0, and live cold/warm host .tgz comparisons
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-3">
              <label className="inline-flex items-center gap-1.5 text-xs text-slate-700 cursor-pointer">
                <input
                  type="checkbox"
                  checked={benchCompareTools}
                  onChange={(e) => setBenchCompareTools(e.target.checked)}
                  className="rounded border-slate-300 text-emerald-700 focus:ring-emerald-600"
                />
                Compare vs. host npm / bun / pnpm
              </label>
              <button
                type="button"
                disabled={benchRunning}
                onClick={handleRunBenchmarks}
                className="inline-flex items-center gap-1.5 rounded-md bg-emerald-700 px-3.5 py-2 text-xs font-medium text-white hover:bg-emerald-800 disabled:opacity-40 whitespace-nowrap shrink-0"
              >
                <Play className="h-3.5 w-3.5" />
                {benchRunning ? 'Running Suite...' : 'Run Compat & Benchmarks'}
              </button>
            </div>
          </div>

          {benchError && (
            <div className="rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-xs text-red-800">
              {benchError}
            </div>
          )}

          {!benchReport ? (
            <div className="rounded-lg border border-slate-200 bg-white p-10 text-center space-y-2">
              <Activity className="mx-auto h-6 w-6 text-slate-400" />
              <div className="text-sm font-medium text-slate-900">
                No E2E compatibility run recorded yet
              </div>
              <p className="text-xs text-slate-500">
                Run all 12 E2E scenarios to measure real cold vs. warm timings, CoW reflink / hardlink materialization, peer-context isolation, compliance gating, and external lockfile parity.
              </p>
            </div>
          ) : (
            <div className="space-y-6">
              <div className="grid grid-cols-2 lg:grid-cols-4 border border-slate-200 bg-white rounded-lg divide-y lg:divide-y-0 lg:divide-x divide-slate-200">
                <div className="p-4">
                  <div className="text-xs font-medium text-slate-500">E2E Fixtures Passed</div>
                  <div
                    className={`mt-1 text-2xl font-semibold tabular-nums ${
                      benchReport.allPassed ? 'text-emerald-700' : 'text-red-700'
                    }`}
                  >
                    {benchReport.passedCount}/{benchReport.totalScenarios}
                  </div>
                </div>
                <div className="p-4">
                  <div className="text-xs font-medium text-slate-500">Cold Total Time</div>
                  <div className="mt-1 text-2xl font-semibold text-slate-900 tabular-nums">
                    {benchReport.totalColdMs} ms
                  </div>
                </div>
                <div className="p-4">
                  <div className="text-xs font-medium text-slate-500">Warm Incremental Time</div>
                  <div className="mt-1 text-2xl font-semibold text-emerald-700 tabular-nums">
                    {benchReport.totalWarmMs} ms
                  </div>
                </div>
                <div className="p-4">
                  <div className="text-xs font-medium text-slate-500">Host Environment</div>
                  <div className="mt-1 font-mono text-xs font-medium text-slate-800">
                    {benchReport.platform} · {benchReport.nodeVersion}
                  </div>
                </div>
              </div>

              {benchReport.externalTools.length > 0 && (
                <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
                  <div className="border-b border-slate-200 px-4 py-2.5 flex items-center justify-between text-xs">
                    <span className="font-semibold text-slate-900">
                      Host Package Manager Comparison (31-File Local .tgz Offline Install)
                    </span>
                    <span className="font-mono text-slate-500">
                      Cold (empty cache) vs. Warm (populated cache)
                    </span>
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-slate-200 text-xs">
                    {benchReport.externalTools.map((t) => (
                      <div key={t.tool} className="px-4 py-3 space-y-1.5">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono font-semibold text-slate-900">{t.tool}</span>
                          <span
                            className={`font-mono font-semibold ${
                              t.available ? 'text-emerald-700' : 'text-slate-400'
                            }`}
                          >
                            {t.available ? `v${t.version}` : 'unavailable'}
                          </span>
                        </div>
                        {t.available && (t.coldMs !== undefined || t.warmMs !== undefined) ? (
                          <div className="flex items-center gap-3 font-mono text-[11px] tabular-nums">
                            <span className="text-slate-600">
                              Cold: <strong className="text-slate-900">{t.coldMs ?? '-'} ms</strong>
                            </span>
                            <span className="text-emerald-700">
                              Warm: <strong>{t.warmMs ?? '-'} ms</strong>
                            </span>
                          </div>
                        ) : (
                          <div className="text-[11px] text-slate-500">{t.detail}</div>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              )}

              <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
                <div className="border-b border-slate-200 px-4 py-3 flex items-center justify-between">
                  <h3 className="text-sm font-semibold text-slate-900">Scenario Breakdown</h3>
                  <span className="font-mono text-xs text-slate-500">
                    scripts/bench.sh + sage bench
                  </span>
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-slate-200 bg-slate-50 font-medium text-slate-500">
                      <tr>
                        <th className="px-4 py-2.5">Status</th>
                        <th className="px-4 py-2.5">Scenario</th>
                        <th className="px-4 py-2.5">Category</th>
                        <th className="px-4 py-2.5 text-right">Cold</th>
                        <th className="px-4 py-2.5 text-right">Warm</th>
                        <th className="px-4 py-2.5 text-right">Speedup</th>
                        <th className="px-4 py-2.5">Verification Detail</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {benchReport.scenarios.map((s) => (
                        <tr key={s.id} className="hover:bg-slate-50">
                          <td className="px-4 py-2.5 font-mono font-semibold">
                            <span className={s.passed ? 'text-emerald-700' : 'text-red-700'}>
                              {s.passed ? 'PASS' : 'FAIL'}
                            </span>
                          </td>
                          <td className="px-4 py-2.5 font-medium text-slate-900">{s.title}</td>
                          <td className="px-4 py-2.5 text-slate-500">{s.category}</td>
                          <td className="px-4 py-2.5 text-right font-mono tabular-nums text-slate-700">
                            {s.coldMs} ms
                          </td>
                          <td className="px-4 py-2.5 text-right font-mono tabular-nums text-emerald-700">
                            {s.warmMs} ms
                          </td>
                          <td className="px-4 py-2.5 text-right font-mono tabular-nums text-slate-800">
                            {s.speedup}x
                          </td>
                          <td className="px-4 py-2.5 text-slate-600">{s.detail}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* TAB 2: OUTDATED, OVERRIDES, PATCHES & TRUSTED SCRIPTS */}
      {tab === 'outdated' && (
        <div className="space-y-6">
          <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-4 py-3">
              <div>
                <h2 className="text-sm font-semibold text-slate-900">Outdated Packages</h2>
                <p className="text-xs text-slate-500">
                  Compares locked versions against SemVer wanted and latest dist-tags
                </p>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={checkingOutdated || !resolved}
                  onClick={handleCheckOutdated}
                  className="inline-flex items-center gap-1.5 rounded-md bg-emerald-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-800 disabled:opacity-40 transition-colors whitespace-nowrap shrink-0"
                >
                  <RefreshCw className="h-3.5 w-3.5" />
                  {checkingOutdated ? 'Checking...' : 'Check Outdated'}
                </button>
                {outdatedItems && outdatedItems.some((i) => i.updateType !== 'up-to-date') && (
                  <button
                    type="button"
                    disabled={loading}
                    onClick={handleUpdateAll}
                    className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:border-emerald-600 hover:text-emerald-700 disabled:opacity-40 transition-colors whitespace-nowrap shrink-0"
                  >
                    Update All Wanted
                  </button>
                )}
              </div>
            </div>

            {outdatedError && (
              <div className="px-4 py-3 bg-red-50 text-xs text-red-700 border-b border-red-200">
                {outdatedError}
              </div>
            )}

            {!outdatedItems ? (
              <div className="p-8 text-center text-xs text-slate-500">
                Click Check Outdated to query latest registry releases for your direct dependencies.
              </div>
            ) : outdatedItems.length === 0 ? (
              <div className="p-8 text-center text-xs text-slate-500">
                No direct dependencies declared in package.json.
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-200 bg-slate-50 font-medium text-slate-500">
                    <tr>
                      <th className="px-4 py-2.5">Package</th>
                      <th className="px-4 py-2.5">Current</th>
                      <th className="px-4 py-2.5">Wanted</th>
                      <th className="px-4 py-2.5">Latest</th>
                      <th className="px-4 py-2.5">Delta</th>
                      <th className="px-4 py-2.5 text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {outdatedItems.map((item) => (
                      <tr key={item.name} className="hover:bg-slate-50">
                        <td className="px-4 py-2.5 font-medium text-slate-900">{item.name}</td>
                        <td className="px-4 py-2.5 font-mono text-slate-600 tabular-nums">
                          {item.current}
                        </td>
                        <td className="px-4 py-2.5 font-mono text-emerald-700 tabular-nums">
                          {item.wanted}
                        </td>
                        <td className="px-4 py-2.5 font-mono text-slate-900 tabular-nums">
                          {item.latest}
                        </td>
                        <td className="px-4 py-2.5 font-mono uppercase">
                          <span
                            className={
                              item.updateType === 'major'
                                ? 'text-orange-700 font-semibold'
                                : item.updateType === 'minor' || item.updateType === 'patch'
                                  ? 'text-emerald-700 font-semibold'
                                  : 'text-slate-400'
                            }
                          >
                            {item.updateType}
                          </span>
                        </td>
                        <td className="px-4 py-2.5 text-right">
                          {item.updateType !== 'up-to-date' ? (
                            <button
                              type="button"
                              disabled={loading}
                              onClick={() => handleUpgradeSingle(item)}
                              className="rounded border border-slate-200 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:border-emerald-600 hover:text-emerald-700 disabled:opacity-40 whitespace-nowrap"
                            >
                              Upgrade to {item.latest}
                            </button>
                          ) : (
                            <span className="text-slate-400">Up to date</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {/* Peer Dependency Audit & Lockfile Deduplication */}
          <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-4 py-3">
              <div>
                <h2 className="text-sm font-semibold text-slate-900">
                  Strict Peer Dependency Audit &amp; Lockfile Deduplication (sage dedupe)
                </h2>
                <p className="text-xs text-slate-500">
                  Verifies peerDependency SemVer satisfaction across node_modules and consolidates redundant versions
                </p>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={peerAuditing || !resolved}
                  onClick={handleRunPeerAudit}
                  className="rounded-md border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:border-emerald-600 hover:text-emerald-700 disabled:opacity-40 whitespace-nowrap"
                >
                  {peerAuditing ? 'Checking Peers...' : 'Run Peer Audit'}
                </button>
                <button
                  type="button"
                  disabled={deduping || !resolved}
                  onClick={handleRunDedupe}
                  className="rounded-md bg-emerald-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-800 disabled:opacity-40 whitespace-nowrap"
                >
                  {deduping ? 'Deduping...' : 'Dedupe Lockfile'}
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 divide-y md:divide-y-0 md:divide-x divide-slate-200 text-xs">
              <div className="p-4 space-y-2">
                <div className="font-medium text-slate-700">Peer Dependency Graph</div>
                {!peerAuditReport ? (
                  <div className="text-slate-500">Click Run Peer Audit to inspect peer constraints.</div>
                ) : peerAuditReport.ok ? (
                  <div className="text-emerald-700 font-medium">
                    Passed: {peerAuditReport.totalChecks} peer dependency constraints satisfied (0 conflicts).
                  </div>
                ) : (
                  <div className="space-y-1 text-red-700 font-mono">
                    <div>{peerAuditReport.conflictCount} peer conflicts found:</div>
                    {peerAuditReport.conflicts.map((c, idx) => (
                      <div key={`${c.requester}-${c.peerName}-${idx}`}>
                        • {c.requester} needs {c.peerName}@{c.requiredRange} ({c.installedVersion ?? 'missing'})
                      </div>
                    ))}
                  </div>
                )}
              </div>
              <div className="p-4 space-y-2">
                <div className="font-medium text-slate-700">Lockfile Deduplication</div>
                {!dedupeReport ? (
                  <div className="text-slate-500">
                    Click Dedupe Lockfile to collapse duplicate SemVer-compatible package versions.
                  </div>
                ) : dedupeReport.consolidatedCount === 0 ? (
                  <div className="text-emerald-700 font-medium">
                    Optimal: zero duplicate SemVer entries found in sage.lock.
                  </div>
                ) : (
                  <div className="space-y-1 text-emerald-800 font-mono">
                    <div>
                      Consolidated {dedupeReport.consolidatedCount} duplicate entries (saved{' '}
                      {formatBytes(dedupeReport.savedBytes)}).
                    </div>
                    {dedupeReport.removedKeys.map((k) => (
                      <div key={k}>• {k}</div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          </div>

          {/* Third-Party Package Patching (patchedDependencies) */}
          <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
            <div className="border-b border-slate-200 px-4 py-3 flex items-center justify-between">
              <div>
                <h2 className="text-sm font-semibold text-slate-900">
                  Third-Party Package Patching (patchedDependencies)
                </h2>
                <p className="text-xs text-slate-500">
                  Generates unified diffs in patches/ and applies copy-on-write during install without mutating ~/.sage/store/v1
                </p>
              </div>
              <span className="text-xs text-slate-500 tabular-nums">
                {Object.keys(activePatches).length} active patches
              </span>
            </div>

            <form
              onSubmit={handleCreatePatch}
              className="p-4 border-b border-slate-100 grid grid-cols-1 md:grid-cols-12 gap-2"
            >
              <select
                value={patchPkgKey}
                onChange={(e) => setPatchPkgKey(e.target.value)}
                aria-label="Target package to patch"
                className="md:col-span-3 rounded-md border border-slate-200 bg-slate-50 px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-emerald-600 focus:bg-white focus:outline-none"
              >
                {lockedKeys.length === 0 && <option value="">Install packages first</option>}
                {lockedKeys.map((k) => (
                  <option key={k} value={k}>
                    {k}
                  </option>
                ))}
              </select>
              <input
                type="text"
                value={patchRelFile}
                onChange={(e) => setPatchRelFile(e.target.value)}
                placeholder="package.json or dist/index.js"
                className="md:col-span-2 rounded-md border border-slate-200 bg-slate-50 px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-emerald-600 focus:bg-white focus:outline-none"
              />
              <input
                type="text"
                value={patchFind}
                onChange={(e) => setPatchFind(e.target.value)}
                placeholder="Find exact text"
                className="md:col-span-3 rounded-md border border-slate-200 bg-slate-50 px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-emerald-600 focus:bg-white focus:outline-none"
              />
              <input
                type="text"
                value={patchReplace}
                onChange={(e) => setPatchReplace(e.target.value)}
                placeholder="Replace with"
                className="md:col-span-2 rounded-md border border-slate-200 bg-slate-50 px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-emerald-600 focus:bg-white focus:outline-none"
              />
              <button
                type="submit"
                disabled={patching || loading || !patchPkgKey || !patchFind}
                className="md:col-span-2 inline-flex items-center justify-center gap-1 rounded-md bg-emerald-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-800 disabled:opacity-40 whitespace-nowrap"
              >
                <Wrench className="h-3.5 w-3.5" />
                {patching ? 'Patching...' : 'Create & Apply'}
              </button>
            </form>

            {patchError && (
              <div className="px-4 py-2 bg-red-50 text-xs text-red-700 border-b border-red-200">
                {patchError}
              </div>
            )}
            {patchSuccess && (
              <div className="px-4 py-2 bg-emerald-50 text-xs text-emerald-800 border-b border-emerald-200">
                {patchSuccess}
              </div>
            )}

            <div className="divide-y divide-slate-100">
              {Object.keys(activePatches).length === 0 ? (
                <div className="p-5 text-center text-xs text-slate-500">
                  No patchedDependencies configured yet.
                </div>
              ) : (
                Object.entries(activePatches).map(([k, p]) => (
                  <div key={k} className="flex items-center justify-between px-4 py-2.5 text-xs">
                    <span className="font-mono text-slate-900">
                      {k} <span className="text-slate-400">→</span>{' '}
                      <span className="text-emerald-700">{p}</span>
                    </span>
                    <button
                      type="button"
                      disabled={loading}
                      onClick={() => handleRemovePatch(k)}
                      className="text-slate-400 hover:text-red-700 p-1"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                ))
              )}
            </div>
          </div>

          {/* Overrides & Resolutions Editor + Trusted Install Scripts */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
              <div className="border-b border-slate-200 px-4 py-3">
                <h2 className="text-sm font-semibold text-slate-900">
                  Dependency Overrides &amp; Resolutions
                </h2>
                <p className="text-xs text-slate-500">
                  Force transitive dependency versions globally or via parent&gt;pkg
                </p>
              </div>
              <form onSubmit={handleAddOverride} className="p-4 border-b border-slate-100 flex gap-2">
                <input
                  type="text"
                  value={overridePkg}
                  onChange={(e) => setOverridePkg(e.target.value)}
                  placeholder="pkg or parent>pkg"
                  className="flex-1 rounded-md border border-slate-200 bg-slate-50 px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-emerald-600 focus:bg-white focus:outline-none"
                />
                <input
                  type="text"
                  value={overrideRange}
                  onChange={(e) => setOverrideRange(e.target.value)}
                  placeholder="^4.21.2"
                  className="w-32 rounded-md border border-slate-200 bg-slate-50 px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-emerald-600 focus:bg-white focus:outline-none"
                />
                <button
                  type="submit"
                  disabled={loading || !overridePkg.trim() || !overrideRange.trim()}
                  className="inline-flex items-center gap-1 rounded-md bg-emerald-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-800 disabled:opacity-40 whitespace-nowrap shrink-0"
                >
                  <Plus className="h-3.5 w-3.5" />
                  Apply
                </button>
              </form>
              <div className="divide-y divide-slate-100">
                {Object.keys(activeOverrides).length === 0 ? (
                  <div className="p-6 text-center text-xs text-slate-500">
                    No active overrides configured in package.json.
                  </div>
                ) : (
                  Object.entries(activeOverrides).map(([k, v]) => (
                    <div key={k} className="flex items-center justify-between px-4 py-2.5 text-xs">
                      <span className="font-mono text-slate-900">
                        {k} <span className="text-slate-400">→</span>{' '}
                        <span className="text-emerald-700">{v}</span>
                      </span>
                      <button
                        type="button"
                        disabled={loading}
                        onClick={() => handleRemoveOverride(k)}
                        className="text-slate-400 hover:text-red-700 p-1"
                        aria-label={`Remove override ${k}`}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  ))
                )}
              </div>
            </div>

            <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
              <div className="border-b border-slate-200 px-4 py-3 flex items-center justify-between">
                <div>
                  <h2 className="text-sm font-semibold text-slate-900">
                    Lifecycle Install Script Policy (trustedDependencies)
                  </h2>
                  <p className="text-xs text-slate-500">
                    Executes preinstall/install/postinstall hooks only when explicitly trusted
                  </p>
                </div>
                <span className="text-xs text-slate-500 tabular-nums">
                  {installScriptPackages.length} detected
                </span>
              </div>
              <div className="divide-y divide-slate-100 max-h-64 overflow-y-auto">
                {installScriptPackages.length === 0 ? (
                  <div className="p-6 text-center text-xs text-slate-500">
                    No packages with lifecycle install scripts in current dependency graph.
                  </div>
                ) : (
                  installScriptPackages.map((pkg) => {
                    const trusted = (packageJson.trustedDependencies ?? []).includes(pkg.name);
                    return (
                      <div
                        key={`${pkg.name}@${pkg.version}`}
                        className="flex items-center justify-between px-4 py-2.5 text-xs"
                      >
                        <div className="min-w-0">
                          <div className="font-mono font-medium text-slate-900 truncate">
                            {pkg.name}@{pkg.version}
                          </div>
                          <div className="text-slate-500">
                            {trusted ? 'Trusted: runs safely during install' : 'Blocked by default policy'}
                          </div>
                        </div>
                        <button
                          type="button"
                          disabled={loading}
                          onClick={() => handleToggleTrusted(pkg.name)}
                          className={`rounded px-2.5 py-1 text-xs font-medium whitespace-nowrap shrink-0 transition-colors ${
                            trusted
                              ? 'bg-emerald-50 text-emerald-800 border border-emerald-200'
                              : 'bg-white text-slate-700 border border-slate-200 hover:border-emerald-600'
                          }`}
                        >
                          {trusted ? 'Trusted' : 'Trust Script'}
                        </button>
                      </div>
                    );
                  })
                )}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* TAB 3: MONOREPO WORKSPACES, TOPOLOGICAL RUNNER & SCRIPT RUNNER */}
      {tab === 'workspaces' && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            <div className="lg:col-span-7 rounded-lg border border-slate-200 bg-white overflow-hidden">
              <div className="flex items-center justify-between border-b border-slate-200 px-4 py-3">
                <div>
                  <h2 className="text-sm font-semibold text-slate-900">Monorepo Workspace Packages</h2>
                  <p className="text-xs text-slate-500">
                    Local workspace:* symlinks across packages/* and apps/*
                  </p>
                </div>
                <span className="text-xs text-slate-500 tabular-nums">
                  {localWorkspaces.length} packages
                </span>
              </div>

              <form
                onSubmit={handleCreateFullMonorepo}
                className="p-4 border-b border-slate-200 bg-slate-50/70 flex flex-wrap items-center justify-between gap-2"
              >
                <div className="text-xs text-slate-700 font-medium">
                  Scaffold full multi-package monorepo (apps/web, packages/ui, packages/shared, tsconfig.base.json)
                </div>
                <div className="flex items-center gap-2">
                  <input
                    type="text"
                    value={monorepoName}
                    onChange={(e) => setMonorepoName(e.target.value)}
                    placeholder="acme-platform"
                    aria-label="Monorepo name"
                    className="w-40 rounded-md border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 focus:border-emerald-600 focus:outline-none"
                  />
                  <button
                    type="submit"
                    disabled={creatingMonorepo || loading || !monorepoName.trim()}
                    className="inline-flex items-center gap-1 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:border-emerald-600 hover:text-emerald-700 disabled:opacity-40 whitespace-nowrap shrink-0"
                  >
                    <Plus className="h-3.5 w-3.5" />
                    {creatingMonorepo ? 'Scaffolding...' : 'Create Monorepo'}
                  </button>
                </div>
              </form>

              <form
                onSubmit={handleCreateWorkspacePkg}
                className="p-4 border-b border-slate-100 flex flex-wrap items-center gap-2"
              >
                <input
                  type="text"
                  value={newWsName}
                  onChange={(e) => setNewWsName(e.target.value)}
                  placeholder="@acme/shared"
                  aria-label="Sub-package name"
                  className="flex-1 min-w-[120px] rounded-md border border-slate-200 bg-slate-50 px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-emerald-600 focus:bg-white focus:outline-none"
                />
                <input
                  type="text"
                  value={newWsPath}
                  onChange={(e) => setNewWsPath(e.target.value)}
                  placeholder="packages/shared"
                  aria-label="Workspace path"
                  className="flex-1 min-w-[120px] rounded-md border border-slate-200 bg-slate-50 px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-emerald-600 focus:bg-white focus:outline-none"
                />
                <select
                  value={newWsKind}
                  onChange={(e) => setNewWsKind(e.target.value as 'lib' | 'app')}
                  aria-label="Sub-package kind"
                  className="rounded-md border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-xs text-slate-900"
                >
                  <option value="lib">Library</option>
                  <option value="app">App</option>
                </select>
                <button
                  type="submit"
                  disabled={creatingWs || loading}
                  className="inline-flex items-center gap-1 rounded-md bg-emerald-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-800 disabled:opacity-40 whitespace-nowrap shrink-0"
                >
                  <Plus className="h-3.5 w-3.5" />
                  Add Workspace
                </button>
              </form>

              {wsError && (
                <div className="px-4 py-2 bg-red-50 text-xs text-red-700 border-b border-red-200">
                  {wsError}
                </div>
              )}

              {localWorkspaces.length === 0 ? (
                <div className="p-8 text-center text-xs text-slate-500">
                  No workspace subpackages configured. Create a monorepo above or add a sub-package to begin.
                </div>
              ) : (
                <div className="divide-y divide-slate-100">
                  {localWorkspaces.map((ws) => (
                    <div key={ws.name} className="px-4 py-3 flex items-center justify-between gap-4">
                      <div className="min-w-0">
                        <div className="flex items-center gap-2">
                          <span className="font-mono text-xs font-semibold text-slate-900">
                            {ws.name}
                          </span>
                          <span className="font-mono text-xs text-emerald-700">v{ws.version}</span>
                        </div>
                        <div className="mt-0.5 font-mono text-xs text-slate-500">
                          {ws.relPath} · deps: {Object.keys(ws.dependencies).length}
                        </div>
                      </div>
                      <span className="font-mono text-xs text-slate-500 shrink-0">
                        workspace:*
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="lg:col-span-5 rounded-lg border border-slate-200 bg-white overflow-hidden flex flex-col">
              <div className="border-b border-slate-200 px-4 py-3">
                <h2 className="text-sm font-semibold text-slate-900">Root Script Runner</h2>
                <p className="text-xs text-slate-500">
                  Runs package.json scripts + pre/post hooks with node_modules/.bin PATH
                </p>
              </div>

              <div className="p-4 border-b border-slate-100 flex flex-wrap gap-2">
                {scriptsEntries.length === 0 ? (
                  <span className="text-xs text-slate-500">No scripts defined in package.json.</span>
                ) : (
                  scriptsEntries.map(([name, cmd]) => (
                    <button
                      key={name}
                      type="button"
                      disabled={runningScript !== null}
                      onClick={() => handleRunScript(name)}
                      title={cmd}
                      className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 bg-white px-3 py-1.5 font-mono text-xs font-medium text-slate-800 hover:border-emerald-600 hover:text-emerald-700 disabled:opacity-40 whitespace-nowrap shrink-0"
                    >
                      <Play className="h-3 w-3 text-emerald-700" />
                      sage run {name}
                    </button>
                  ))
                )}
              </div>

              {scriptError && (
                <div className="px-4 py-2.5 bg-red-50 text-xs text-red-700 border-b border-red-200">
                  {scriptError}
                </div>
              )}

              <div className="flex-1 bg-slate-950 text-slate-200 p-4 font-mono text-xs min-h-[180px] overflow-y-auto space-y-2">
                {!scriptResult ? (
                  <div className="text-slate-500">
                    Select a script above to execute with pre/post hooks.
                  </div>
                ) : (
                  scriptResult.executedSteps.map((step) => (
                    <div key={step.name} className="space-y-1">
                      <div className="flex items-center justify-between text-emerald-400">
                        <span>
                          $ {step.name} ({step.command})
                        </span>
                        <span className="tabular-nums text-slate-400">
                          exit {step.exitCode} · {step.durationMs}ms
                        </span>
                      </div>
                      {step.stdout && (
                        <pre className="whitespace-pre-wrap text-slate-200 pl-3">{step.stdout}</pre>
                      )}
                      {step.stderr && (
                        <pre className="whitespace-pre-wrap text-red-400 pl-3">{step.stderr}</pre>
                      )}
                    </div>
                  ))
                )}
              </div>
            </div>
          </div>

          {/* Topological Workspace Runner + Git Affected (--since) + Remote Task Cache */}
          <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-4 py-3">
              <div>
                <h2 className="text-sm font-semibold text-slate-900">
                  Topological &amp; Git-Affected Runner (sage run -r --since --remote-cache)
                </h2>
                <p className="text-xs text-slate-500">
                  Runs workspaces in dependency order, scopes to Git-changed packages + dependents via --since, and shares CI task outputs
                </p>
              </div>
              <form onSubmit={handleRunRecursive} className="flex flex-wrap items-center gap-2">
                <input
                  type="text"
                  value={recursiveScript}
                  onChange={(e) => setRecursiveScript(e.target.value)}
                  placeholder="build"
                  aria-label="Workspace script name"
                  className="w-24 rounded-md border border-slate-200 bg-slate-50 px-2.5 py-1.5 font-mono text-xs text-slate-900 focus:border-emerald-600 focus:bg-white focus:outline-none"
                />
                <input
                  type="text"
                  value={recursiveFilter}
                  onChange={(e) => setRecursiveFilter(e.target.value)}
                  placeholder="--filter @acme/*"
                  aria-label="Workspace filter pattern"
                  className="w-36 rounded-md border border-slate-200 bg-slate-50 px-2.5 py-1.5 font-mono text-xs text-slate-900 focus:border-emerald-600 focus:bg-white focus:outline-none"
                />
                <input
                  type="text"
                  value={recursiveSince}
                  onChange={(e) => setRecursiveSince(e.target.value)}
                  placeholder="--since main"
                  aria-label="Git ref since"
                  className="w-32 rounded-md border border-slate-200 bg-slate-50 px-2.5 py-1.5 font-mono text-xs text-slate-900 focus:border-emerald-600 focus:bg-white focus:outline-none"
                />
                <label className="inline-flex items-center gap-1.5 text-xs text-slate-700 px-1.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={recursiveParallel}
                    onChange={(e) => setRecursiveParallel(e.target.checked)}
                    className="rounded border-slate-300 text-emerald-700 focus:ring-emerald-600"
                  />
                  Parallel
                </label>
                <label className="inline-flex items-center gap-1.5 text-xs text-slate-700 px-1.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={recursiveRemoteCache}
                    onChange={(e) => setRecursiveRemoteCache(e.target.checked)}
                    className="rounded border-slate-300 text-emerald-700 focus:ring-emerald-600"
                  />
                  Remote Cache
                </label>
                <button
                  type="submit"
                  disabled={runningRecursive || !recursiveScript.trim()}
                  className="inline-flex items-center gap-1.5 rounded-md bg-emerald-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-800 disabled:opacity-40 whitespace-nowrap shrink-0"
                >
                  <Play className="h-3.5 w-3.5" />
                  {runningRecursive ? 'Running...' : 'Run Topological (-r)'}
                </button>
              </form>
            </div>

            {recursiveResult && (
              <div className="p-4 space-y-3 text-xs border-b border-slate-200">
                <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-slate-700">
                  <span>
                    Execution Order:{' '}
                    <span className="font-semibold text-emerald-700">
                      {recursiveResult.executionOrder.join(' -> ') || 'none'}
                    </span>
                  </span>
                  {recursiveResult.since && (
                    <span className="text-slate-600">
                      Affected since {recursiveResult.since}:{' '}
                      {(recursiveResult.affectedWorkspaces ?? []).join(', ') || 'none'}
                    </span>
                  )}
                </div>
                <div className="divide-y divide-slate-100 border border-slate-200 rounded-md">
                  {recursiveResult.results.map((r) => (
                    <div key={r.workspaceName} className="px-3 py-2 flex items-center justify-between gap-4">
                      <span className="font-mono font-medium text-slate-900">{r.workspaceName}</span>
                      <span className="font-mono text-slate-600 tabular-nums">
                        {r.skipped
                          ? `skipped (${r.skipReason ?? `no "${recursiveResult.scriptName}" script`})`
                          : `${r.steps.map((s) => `${s.stdout || `exit ${s.exitCode}`} (${s.durationMs}ms)`).join(' · ')}${r.cached ? ` · ${r.cacheSource ?? 'local'} cache hit` : ''}`}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            <div className="p-4 space-y-2.5 bg-slate-50/50">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="text-xs">
                  <span className="font-semibold text-slate-900">Remote CI Task Cache</span>
                  <span className="text-slate-400 mx-2" aria-hidden="true">·</span>
                  <span className="font-mono text-slate-600 tabular-nums">
                    {remoteCacheEntries.length} cached artifacts ({formatBytes(remoteCacheBytes)})
                  </span>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={loadingRemoteCache}
                    onClick={loadRemoteCache}
                    className="inline-flex items-center gap-1 rounded border border-slate-200 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:border-slate-300 whitespace-nowrap"
                  >
                    <RefreshCw className="h-3 w-3" />
                    Refresh
                  </button>
                  <button
                    type="button"
                    disabled={remoteCacheEntries.length === 0}
                    onClick={handleClearRemoteCache}
                    className="inline-flex items-center gap-1 rounded border border-slate-200 bg-white px-2.5 py-1 text-xs font-medium text-red-700 hover:border-red-300 hover:bg-red-50 disabled:opacity-40 whitespace-nowrap"
                  >
                    <Trash2 className="h-3 w-3" />
                    Purge Remote Cache
                  </button>
                </div>
              </div>
              {remoteCacheEntries.length > 0 && (
                <div className="divide-y divide-slate-100 border border-slate-200 rounded-md bg-white max-h-40 overflow-y-auto">
                  {remoteCacheEntries.map((entry) => (
                    <div key={entry.hash} className="px-3 py-2 flex items-center justify-between gap-4 text-xs">
                      <span className="font-mono text-slate-900 truncate">
                        {entry.workspaceName} · {entry.scriptName} · {entry.hash.slice(-16)}
                      </span>
                      <span className="font-mono text-slate-500 tabular-nums shrink-0">
                        {formatBytes(entry.sizeBytes)} · {entry.hits} reuse hit{entry.hits === 1 ? '' : 's'}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>

          {/* Workspace Catalogs (catalog: / catalogs:) */}
          <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-4 py-3">
              <div>
                <h2 className="text-sm font-semibold text-slate-900">
                  Workspace Dependency Catalogs (catalog: / catalogs:)
                </h2>
                <p className="text-xs text-slate-500">
                  Centralizes shared dependency SemVer ranges in root catalog or sage-workspace.yaml across monorepo packages
                </p>
              </div>
              <span className="text-xs text-slate-500 tabular-nums">
                {Object.keys(packageJson.catalog ?? {}).length} catalog entries
              </span>
            </div>

            <form
              onSubmit={handleAddCatalogEntry}
              className="p-4 border-b border-slate-100 flex flex-wrap items-center gap-2"
            >
              <input
                type="text"
                value={catalogPkg}
                onChange={(e) => setCatalogPkg(e.target.value)}
                placeholder="Package name (e.g. zod)"
                aria-label="Catalog package name"
                className="flex-1 min-w-[160px] rounded-md border border-slate-200 bg-slate-50 px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-emerald-600 focus:bg-white focus:outline-none"
              />
              <input
                type="text"
                value={catalogRange}
                onChange={(e) => setCatalogRange(e.target.value)}
                placeholder="^3.23.8"
                aria-label="Catalog SemVer range"
                className="w-40 rounded-md border border-slate-200 bg-slate-50 px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-emerald-600 focus:bg-white focus:outline-none"
              />
              <button
                type="submit"
                disabled={loading || !catalogPkg.trim() || !catalogRange.trim()}
                className="inline-flex items-center gap-1.5 rounded-md bg-emerald-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-800 disabled:opacity-40 whitespace-nowrap"
              >
                <Plus className="h-3.5 w-3.5" />
                Add &amp; Link catalog:
              </button>
            </form>

            <div className="divide-y divide-slate-100">
              {Object.keys(packageJson.catalog ?? {}).length === 0 ? (
                <div className="p-5 text-center text-xs text-slate-500">
                  No catalog entries defined yet. Add one above to resolve &quot;catalog:&quot; dependency ranges cleanly.
                </div>
              ) : (
                Object.entries(packageJson.catalog ?? {}).map(([name, range]) => (
                  <div key={name} className="flex items-center justify-between px-4 py-2.5 text-xs">
                    <span className="font-mono text-slate-900">
                      {name} <span className="text-slate-400">→</span>{' '}
                      <span className="text-emerald-700">{range}</span>
                    </span>
                    <button
                      type="button"
                      disabled={loading}
                      onClick={() => handleRemoveCatalogEntry(name)}
                      className="text-slate-400 hover:text-red-700 p-1"
                      aria-label={`Remove catalog entry ${name}`}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      )}

      {/* TAB 4: .NPMRC, OFFLINE/PROD & CI LOCKFILE POLICY */}
      {tab === 'npmrc' && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            <div className="lg:col-span-7 rounded-lg border border-slate-200 bg-white overflow-hidden">
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-4 py-3">
                <div>
                  <h2 className="text-sm font-semibold text-slate-900">.npmrc Scoped Registry &amp; Auth</h2>
                  <p className="text-xs text-slate-500">
                    Supports @scope:registry routing and ${'{ENV_VAR}'} Bearer token expansion (tokens masked at rest)
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={npmrcSaving}
                    onClick={() => handleSaveNpmrc(false)}
                    className="rounded-md border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:border-slate-300 disabled:opacity-40 whitespace-nowrap"
                  >
                    Save .npmrc
                  </button>
                  <button
                    type="button"
                    disabled={npmrcSaving || loading}
                    onClick={() => handleSaveNpmrc(true)}
                    className="rounded-md bg-emerald-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-800 disabled:opacity-40 whitespace-nowrap"
                  >
                    Save &amp; Re-install
                  </button>
                </div>
              </div>

              <div className="p-4 space-y-3">
                {npmrcError && (
                  <div className="rounded border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800">
                    {npmrcError}
                  </div>
                )}
                {npmrcMessage && (
                  <div className="rounded border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-800">
                    {npmrcMessage}
                  </div>
                )}

                <textarea
                  value={npmrcText}
                  onChange={(e) => setNpmrcText(e.target.value)}
                  spellCheck={false}
                  rows={8}
                  aria-label=".npmrc configuration editor"
                  className="w-full rounded-md border border-slate-200 bg-slate-950 p-3 font-mono text-xs text-slate-100 focus:border-emerald-600 focus:outline-none"
                />

                {npmrcSummary && (
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs border-t border-slate-100 pt-3">
                    <div>
                      <div className="font-medium text-slate-500">Default Registry</div>
                      <div className="mt-0.5 font-mono text-slate-900 truncate">
                        {npmrcSummary.defaultRegistry}
                      </div>
                    </div>
                    <div>
                      <div className="font-medium text-slate-500">Auth &amp; Scoped Registries</div>
                      <div className="mt-0.5 font-mono text-slate-700 tabular-nums">
                        {Object.keys(npmrcSummary.scopedRegistries).length} scopes ·{' '}
                        {npmrcSummary.authHosts.length} bearer ·{' '}
                        {npmrcSummary.basicAuthHosts?.length ?? 0} basic
                      </div>
                    </div>
                    <div>
                      <div className="font-medium text-slate-500">Proxy &amp; mTLS</div>
                      <div className="mt-0.5 font-mono text-slate-700 truncate">
                        {npmrcSummary.httpsProxy || npmrcSummary.proxy || 'direct'} ·{' '}
                        {npmrcSummary.hasMtls ? 'mTLS active' : 'no mTLS'}
                      </div>
                    </div>
                  </div>
                )}
              </div>
            </div>

            <div className="lg:col-span-5 rounded-lg border border-slate-200 bg-white overflow-hidden">
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-4 py-3">
                <div>
                  <h2 className="text-sm font-semibold text-slate-900">
                    CI Modes (--frozen-lockfile, --offline, --prod)
                  </h2>
                  <p className="text-xs text-slate-500">
                    Verify lockfile parity across sage.lock, pnpm-lock.yaml, package-lock.json, yarn.lock, or bun.lock
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <select
                    value={ciLockfileMode}
                    onChange={(e) => setCiLockfileMode(e.target.value as LockfileSourceMode)}
                    aria-label="CI lockfile format"
                    className="rounded-md border border-slate-200 bg-slate-50 px-2.5 py-1.5 font-mono text-xs text-slate-900"
                  >
                    <option value="auto">auto</option>
                    <option value="sage">sage.lock</option>
                    <option value="pnpm-lock">pnpm-lock.yaml</option>
                    <option value="package-lock">package-lock.json</option>
                    <option value="yarn-lock">yarn.lock</option>
                    <option value="bun-lock">bun.lock</option>
                  </select>
                  <button
                    type="button"
                    disabled={ciChecking}
                    onClick={handleCiCheck}
                    className="inline-flex items-center gap-1.5 rounded-md bg-emerald-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-800 disabled:opacity-40 whitespace-nowrap shrink-0"
                  >
                    <FileCode2 className="h-3.5 w-3.5" />
                    {ciChecking ? 'Verifying...' : 'Verify Frozen Lockfile'}
                  </button>
                </div>
              </div>

              <div className="p-4 border-b border-slate-100 flex flex-wrap gap-2">
                <button
                  type="button"
                  disabled={loading || !resolved?.lockfile}
                  onClick={() =>
                    onApplyManifest(packageJson, 'sage install --offline', {
                      offline: true,
                      lockfileMode: ciLockfileMode,
                      lockfile: resolved?.lockfile,
                    })
                  }
                  className="rounded-md border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:border-emerald-600 hover:text-emerald-700 disabled:opacity-40 whitespace-nowrap"
                >
                  Run Offline Install (--offline)
                </button>
                <button
                  type="button"
                  disabled={loading}
                  onClick={() =>
                    onApplyManifest(packageJson, 'sage install --prod', {
                      prod: true,
                      lockfileMode: ciLockfileMode,
                    })
                  }
                  className="rounded-md border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:border-emerald-600 hover:text-emerald-700 disabled:opacity-40 whitespace-nowrap"
                >
                  Production Only (--prod)
                </button>
              </div>

              <div className="p-5">
                {!ciResult ? (
                  <div className="text-xs text-slate-500">
                    Click Verify Frozen Lockfile to assert zero drift between package.json and {ciLockfileMode === 'auto' ? 'active lockfile' : ciLockfileMode}.
                  </div>
                ) : ciResult.ok ? (
                  <div className="flex items-start gap-2.5 rounded-md border border-emerald-200 bg-emerald-50 p-3 text-xs text-emerald-900">
                    <CheckCircle2 className="h-4 w-4 text-emerald-700 shrink-0 mt-0.5" />
                    <div>
                      <div className="font-semibold">
                        Frozen lockfile verified ({ciResult.lockfileSource ?? 'sage.lock'})
                      </div>
                      <div className="mt-0.5 text-emerald-800">
                        Every dependency range, override, and exact v2 edge in package.json matches cleanly.
                      </div>
                    </div>
                  </div>
                ) : (
                  <div className="space-y-2 rounded-md border border-red-200 bg-red-50 p-3 text-xs text-red-900">
                    <div className="flex items-center gap-2 font-semibold">
                      <AlertTriangle className="h-4 w-4 text-red-700 shrink-0" />
                      Lockfile drift detected ({ciResult.lockfileSource ?? ciLockfileMode})
                    </div>
                    <ul className="list-disc pl-5 space-y-1 font-mono text-[11px]">
                      {ciResult.driftReasons.map((reason) => (
                        <li key={reason}>{reason}</li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            </div>
          </div>

          {/* Offline Registry Mirror (sage registry serve) */}
          <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-4 py-3">
              <div>
                <h2 className="text-sm font-semibold text-slate-900">
                  Offline Registry Mirror (sage registry serve)
                </h2>
                <p className="text-xs text-slate-500">
                  Serves npm-compatible packuments &amp; .tgz tarballs directly from the cached store for air-gapped environments
                </p>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={loadMirrorStatus}
                  className="inline-flex items-center gap-1 rounded-md border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:border-slate-300 whitespace-nowrap"
                >
                  <RefreshCw className="h-3.5 w-3.5" />
                  Refresh Store
                </button>
                <button
                  type="button"
                  disabled={togglingMirror}
                  onClick={handleToggleMirror}
                  className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium text-white whitespace-nowrap shrink-0 ${
                    mirrorStatus?.enabled
                      ? 'bg-slate-800 hover:bg-slate-900'
                      : 'bg-emerald-700 hover:bg-emerald-800'
                  }`}
                >
                  {mirrorStatus?.enabled ? 'Stop Mirror' : 'Start Mirror'}
                </button>
              </div>
            </div>

            <div className="p-4 space-y-3 text-xs">
              <div className="grid grid-cols-1 sm:grid-cols-4 gap-4 border-b border-slate-100 pb-3">
                <div>
                  <div className="text-slate-500">Mirror State</div>
                  <div className={`mt-0.5 font-mono font-semibold ${mirrorStatus?.enabled ? 'text-emerald-700' : 'text-slate-600'}`}>
                    {mirrorStatus?.enabled ? 'ACTIVE · SERVING' : 'STOPPED'}
                  </div>
                </div>
                <div>
                  <div className="text-slate-500">Mirrored Packages</div>
                  <div className="mt-0.5 font-mono font-semibold text-slate-900 tabular-nums">
                    {mirrorStatus?.packageCount ?? 0} packages · {mirrorStatus?.versionCount ?? 0} versions
                  </div>
                </div>
                <div>
                  <div className="text-slate-500">Store Footprint</div>
                  <div className="mt-0.5 font-mono font-semibold text-slate-900 tabular-nums">
                    {formatBytes(mirrorStatus?.totalBytes ?? 0)}
                  </div>
                </div>
                <div>
                  <div className="text-slate-500">Air-Gapped .npmrc Endpoint</div>
                  <div className="mt-0.5 font-mono text-slate-700 truncate">
                    {typeof window !== 'undefined' ? `${window.location.origin}/registry-mirror` : '/registry-mirror'}
                  </div>
                </div>
              </div>

              {mirrorStatus && mirrorStatus.packages.length > 0 ? (
                <div className="divide-y divide-slate-100 border border-slate-200 rounded-md max-h-48 overflow-y-auto">
                  {mirrorStatus.packages.slice(0, 40).map((pkg) => (
                    <div key={pkg.name} className="px-3 py-2 flex items-center justify-between gap-4">
                      <span className="font-mono font-medium text-slate-900">{pkg.name}</span>
                      <span className="font-mono text-slate-600 tabular-nums">
                        versions: {pkg.versions.join(', ')} · {formatBytes(pkg.totalBytes)}
                      </span>
                    </div>
                  ))}
                </div>
              ) : (
                <div className="text-slate-500 py-2">
                  Run <span className="font-mono text-slate-700">sage install</span> to populate the store mirror.
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* TAB 5: EPHEMERAL DLX, PACK/PUBLISH & LOCKFILE MIGRATION */}
      {tab === 'release' && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            {/* Ephemeral Runner (sage dlx) */}
            <div className="lg:col-span-6 rounded-lg border border-slate-200 bg-white overflow-hidden flex flex-col">
              <div className="border-b border-slate-200 px-4 py-3">
                <h2 className="text-sm font-semibold text-slate-900">
                  Ephemeral Binary Runner (sage dlx)
                </h2>
                <p className="text-xs text-slate-500">
                  Fetches and runs npm CLI binaries without adding them to package.json
                </p>
              </div>
              <form onSubmit={handleRunDlx} className="p-4 border-b border-slate-100 flex flex-wrap gap-2">
                <input
                  type="text"
                  value={dlxSpec}
                  onChange={(e) => setDlxSpec(e.target.value)}
                  placeholder="semver@7.6.3 or cowsay"
                  className="flex-1 min-w-[140px] rounded-md border border-slate-200 bg-slate-50 px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-emerald-600 focus:bg-white focus:outline-none"
                />
                <input
                  type="text"
                  value={dlxArgsText}
                  onChange={(e) => setDlxArgsText(e.target.value)}
                  placeholder="CLI arguments"
                  className="flex-1 min-w-[140px] rounded-md border border-slate-200 bg-slate-50 px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-emerald-600 focus:bg-white focus:outline-none"
                />
                <button
                  type="submit"
                  disabled={dlxRunning || !dlxSpec.trim()}
                  className="inline-flex items-center gap-1.5 rounded-md bg-emerald-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-800 disabled:opacity-40 whitespace-nowrap"
                >
                  <Terminal className="h-3.5 w-3.5" />
                  {dlxRunning ? 'Running...' : 'Run dlx'}
                </button>
              </form>
              {dlxError && (
                <div className="px-4 py-2 bg-red-50 text-xs text-red-700 border-b border-red-200">
                  {dlxError}
                </div>
              )}
              <div className="flex-1 bg-slate-950 p-4 font-mono text-xs text-slate-200 min-h-[150px] overflow-y-auto">
                {!dlxResult ? (
                  <div className="text-slate-500">
                    Try running &quot;semver@7.6.3&quot; with &quot;-r ^7.0.0 7.6.3&quot;.
                  </div>
                ) : (
                  <div className="space-y-1.5">
                    <div className="text-emerald-400">
                      $ {dlxResult.command} (exit {dlxResult.exitCode} · {dlxResult.durationMs}ms)
                    </div>
                    {dlxResult.stdout && (
                      <pre className="whitespace-pre-wrap text-slate-200">{dlxResult.stdout}</pre>
                    )}
                    {dlxResult.stderr && (
                      <pre className="whitespace-pre-wrap text-red-400">{dlxResult.stderr}</pre>
                    )}
                  </div>
                )}
              </div>
            </div>

            {/* Pack & Publish */}
            <div className="lg:col-span-6 rounded-lg border border-slate-200 bg-white overflow-hidden">
              <div className="border-b border-slate-200 px-4 py-3">
                <h2 className="text-sm font-semibold text-slate-900">
                  Package Tarball Pack &amp; Registry Publish
                </h2>
                <p className="text-xs text-slate-500">
                  Builds deterministic .tgz release archives with SHA-512 SRI integrity and dry-run / authenticated publish
                </p>
              </div>
              <div className="p-4 space-y-4">
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    disabled={packing}
                    onClick={handlePack}
                    className="inline-flex items-center gap-1.5 rounded-md bg-emerald-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-800 disabled:opacity-40 whitespace-nowrap"
                  >
                    <Package className="h-3.5 w-3.5" />
                    {packing ? 'Packing...' : 'Pack .tgz'}
                  </button>
                  <input
                    type="text"
                    value={publishTag}
                    onChange={(e) => setPublishTag(e.target.value)}
                    placeholder="latest"
                    aria-label="Publish dist-tag"
                    className="w-24 rounded-md border border-slate-200 bg-slate-50 px-2.5 py-1.5 font-mono text-xs text-slate-900"
                  />
                  <button
                    type="button"
                    disabled={publishing}
                    onClick={() => handlePublish(true)}
                    className="rounded-md border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:border-emerald-600 hover:text-emerald-700 disabled:opacity-40 whitespace-nowrap"
                  >
                    Publish Dry Run
                  </button>
                  <button
                    type="button"
                    disabled={publishing}
                    onClick={() => handlePublish(false)}
                    className="rounded-md border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:border-slate-400 disabled:opacity-40 whitespace-nowrap"
                  >
                    Publish Live
                  </button>
                </div>

                {publishError && (
                  <div className="rounded border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800">
                    {publishError}
                  </div>
                )}

                {packResult && (
                  <div className="rounded-md border border-slate-200 bg-slate-50 p-3 text-xs space-y-1.5">
                    <div className="flex items-center justify-between">
                      <span className="font-mono font-semibold text-slate-900">
                        {packResult.filename}
                      </span>
                      <a
                        href={`/api/sage/pack-download?project=${encodeURIComponent(packageJson.name)}&file=${encodeURIComponent(packResult.filename)}`}
                        download={packResult.filename}
                        className="inline-flex items-center gap-1 font-medium text-emerald-700 hover:underline"
                      >
                        <Download className="h-3 w-3" />
                        Download .tgz
                      </a>
                    </div>
                    <div className="font-mono text-slate-600 tabular-nums">
                      {formatBytes(packResult.tarballSize)} tgz · {formatBytes(packResult.unpackedSize)} unpacked · {packResult.fileCount} files
                    </div>
                    <div className="font-mono text-[11px] text-slate-500 truncate">
                      {packResult.integrity}
                    </div>
                  </div>
                )}

                {publishResult && (
                  <div className="rounded-md border border-emerald-200 bg-emerald-50 p-3 text-xs text-emerald-900">
                    {publishResult.message}
                  </div>
                )}
              </div>
            </div>
          </div>

          {/* Coordinated Monorepo Release (sage publish -r) */}
          <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-4 py-3">
              <div>
                <h2 className="text-sm font-semibold text-slate-900">
                  Coordinated Monorepo Release (sage publish -r)
                </h2>
                <p className="text-xs text-slate-500">
                  Bumps versions in topological dependency order, rewrites workspace:* ranges to SemVer, packs .tgz, and publishes
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <select
                  value={releaseBump}
                  onChange={(e) => setReleaseBump(e.target.value as 'patch' | 'minor' | 'major')}
                  aria-label="Monorepo version bump"
                  className="rounded-md border border-slate-200 bg-slate-50 px-2.5 py-1.5 font-mono text-xs text-slate-900"
                >
                  <option value="patch">patch</option>
                  <option value="minor">minor</option>
                  <option value="major">major</option>
                </select>
                <button
                  type="button"
                  disabled={releasingMonorepo}
                  onClick={() => handleMonorepoRelease(true)}
                  className="rounded-md border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:border-emerald-600 hover:text-emerald-700 disabled:opacity-40 whitespace-nowrap"
                >
                  {releasingMonorepo ? 'Releasing...' : 'Dry-Run Monorepo Release'}
                </button>
                <button
                  type="button"
                  disabled={releasingMonorepo}
                  onClick={() => handleMonorepoRelease(false)}
                  className="rounded-md bg-emerald-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-800 disabled:opacity-40 whitespace-nowrap"
                >
                  Publish Monorepo Live
                </button>
              </div>
            </div>

            {monorepoReleaseReport && (
              <div className="p-4 space-y-3 text-xs">
                <div className="font-mono text-slate-700">
                  Release Order:{' '}
                  <span className="font-semibold text-emerald-700">
                    {monorepoReleaseReport.executionOrder.join(' -> ') || 'none'}
                  </span>
                </div>
                <div className="divide-y divide-slate-100 border border-slate-200 rounded-md">
                  {monorepoReleaseReport.steps.map((step) => (
                    <div key={step.name} className="px-3 py-2 flex flex-wrap items-center justify-between gap-2">
                      <span className="font-mono font-medium text-slate-900">
                        {step.name}: {step.previousVersion} →{' '}
                        <span className="text-emerald-700">{step.nextVersion}</span>
                      </span>
                      <span className="font-mono text-slate-500">
                        {step.filename} ({formatBytes(step.tarballSize)}) · {step.message}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>

          {/* Lockfile Migration Importer */}
          <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-4 py-3">
              <div>
                <h2 className="text-sm font-semibold text-slate-900">
                  Lockfile Importer (package-lock.json / pnpm-lock.yaml / yarn.lock / bun.lock)
                </h2>
                <p className="text-xs text-slate-500">
                  Converts existing npm, pnpm, Yarn (v1 &amp; Berry v2–v4), or Bun JSONC lockfiles directly into deterministic sage.lock
                </p>
              </div>
              <button
                type="button"
                disabled={importing || !importText.trim()}
                onClick={handleImportLockfile}
                className="inline-flex items-center gap-1.5 rounded-md bg-emerald-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-800 disabled:opacity-40 whitespace-nowrap"
              >
                <Upload className="h-3.5 w-3.5" />
                {importing ? 'Importing...' : 'Import to sage.lock'}
              </button>
            </div>
            <div className="p-4 space-y-3">
              {importError && (
                <div className="rounded border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800">
                  {importError}
                </div>
              )}
              {importSuccess && (
                <div className="rounded border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-800">
                  {importSuccess}
                </div>
              )}
              <textarea
                value={importText}
                onChange={(e) => setImportText(e.target.value)}
                rows={6}
                spellCheck={false}
                placeholder="Paste package-lock.json, pnpm-lock.yaml, yarn.lock, or bun.lock content here..."
                aria-label="External lockfile content"
                className="w-full rounded-md border border-slate-200 bg-slate-950 p-3 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-emerald-600 focus:outline-none"
              />
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
