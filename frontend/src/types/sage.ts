export interface LicensePolicyConfig {
  deny?: string[];
  allow?: string[];
}

export interface PackageJson {
  name: string;
  version: string;
  description?: string;
  license?: string;
  files?: string[];
  scripts?: Record<string, string>;
  dependencies: Record<string, string>;
  devDependencies: Record<string, string>;
  optionalDependencies?: Record<string, string>;
  overrides?: Record<string, string>;
  resolutions?: Record<string, string>;
  workspaces?: string[];
  catalog?: Record<string, string>;
  catalogs?: Record<string, Record<string, string>>;
  trustedDependencies?: string[];
  patchedDependencies?: Record<string, string>;
  licensePolicy?: LicensePolicyConfig;
}

export interface LockedPackage {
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

export interface ImporterLock {
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
  resolvedDependencies?: Record<string, string>;
}

export type LockfileSourceMode = 'auto' | 'sage' | 'pnpm-lock' | 'package-lock' | 'yarn-lock' | 'bun-lock';
export type GateSeverityThreshold = 'critical' | 'high' | 'moderate' | 'low';

export interface SageLock {
  lockfileVersion: number;
  rootDependencies: Record<string, string>;
  resolvedRootDependencies?: Record<string, string>;
  importers?: Record<string, ImporterLock>;
  overrides?: Record<string, string>;
  packages: Record<string, LockedPackage>;
}

export interface StoreEntry {
  key: string;
  storePath: string;
  linkPath: string;
  tarballSize: number;
  unpackedSize: number;
  fileCount: number;
  cached: boolean;
  inode?: number;
  integrity?: string;
}

export interface SymlinkEntry {
  linkPath: string;
  targetPath: string;
  kind: 'direct' | 'bin' | 'transitive';
  packageKey: string;
}

export interface WorkspaceSubPackage {
  name: string;
  version: string;
  relPath: string;
  dependencies: Record<string, string>;
  devDependencies: Record<string, string>;
  scripts: Record<string, string>;
}

export interface SageWorkspaceConfig {
  packages: string[];
  catalog: Record<string, string>;
  catalogs: Record<string, Record<string, string>>;
  onlyBuiltDependencies: string[];
  neverBuiltDependencies: string[];
  overrides: Record<string, string>;
  patchedDependencies: Record<string, string>;
  shamefullyHoist: boolean;
  publicHoistPattern: string[];
  linkWorkspacePackages: boolean;
  saveWorkspaceProtocol: 'rolling' | 'strict' | boolean;
  autoInstallPeers: boolean;
  strictPeerDependencies: boolean;
  minimumReleaseAge: number;
}

export interface WorkspaceYamlState {
  exists: boolean;
  filename: string;
  rawText: string;
  config: SageWorkspaceConfig;
}

export interface MaskedNpmrcSummary {
  defaultRegistry: string;
  scopedRegistries: Record<string, string>;
  authHosts: string[];
  basicAuthHosts?: string[];
  proxy?: string;
  httpsProxy?: string;
  hasMtls?: boolean;
  strictSsl: boolean;
  alwaysAuth: boolean;
  shamefullyHoist?: boolean;
  publicHoistPatterns?: string[];
  rawTextMasked: string;
}

export interface SecurityAdvisoryItem {
  id: number;
  package: string;
  installedVersion: string;
  severity: 'critical' | 'high' | 'moderate' | 'low' | 'info';
  title: string;
  url: string;
  vulnerableVersions: string;
  patchedVersions: string;
  cves: string[];
  viaPaths: string[][];
}

export interface SecurityAuditReport {
  auditedAt: string;
  totalPackages: number;
  totalVulnerabilities: number;
  counts: {
    critical: number;
    high: number;
    moderate: number;
    low: number;
  };
  advisories: SecurityAdvisoryItem[];
  suggestedOverrides: Record<string, string>;
}

export interface OutdatedPackageItem {
  name: string;
  section: 'dependencies' | 'devDependencies';
  requestedRange: string;
  current: string;
  wanted: string;
  latest: string;
  updateType: 'up-to-date' | 'patch' | 'minor' | 'major' | 'missing';
}

export interface ScriptStepResult {
  name: string;
  command: string;
  exitCode: number;
  stdout: string;
  stderr: string;
  durationMs: number;
}

export interface RecursiveScriptResult {
  scriptName: string;
  parallel?: boolean;
  cache?: boolean;
  remoteCache?: boolean;
  since?: string;
  affectedWorkspaces?: string[];
  executionOrder: string[];
  results: Array<{
    workspaceName: string;
    relPath: string;
    skipped: boolean;
    cached?: boolean;
    cacheSource?: 'local' | 'remote';
    skipReason?: string;
    steps: ScriptStepResult[];
  }>;
}

export interface DlxResult {
  packageName: string;
  version: string;
  binName: string;
  command: string;
  exitCode: number;
  stdout: string;
  stderr: string;
  durationMs: number;
}

export interface PackResult {
  filename: string;
  tarballSize: number;
  unpackedSize: number;
  fileCount: number;
  integrity: string;
  shasum: string;
  files: string[];
}

export interface PublishResult {
  published: boolean;
  dryRun: boolean;
  otpRequired?: boolean;
  registryUrl: string;
  packageName: string;
  version: string;
  tag: string;
  filename: string;
  integrity: string;
  message: string;
}

export interface PolicyViolation {
  packageKey: string;
  name: string;
  version: string;
  license: string;
  reason: string;
}

export interface PolicyCheckReport {
  ok: boolean;
  totalPackages: number;
  provenanceVerifiedCount: number;
  integrityVerifiedCount: number;
  violations: PolicyViolation[];
}

export interface ImportLockfileResult {
  detectedFormat: 'package-lock' | 'pnpm-lock' | 'yarn-lock' | 'bun-lock';
  importedCount: number;
  packageJson: PackageJson;
  lockfile: SageLock;
}

export interface ProvenanceVerificationItem {
  packageKey: string;
  name: string;
  version: string;
  status: 'verified' | 'partial' | 'unverified';
  signatureVerified: boolean;
  signatureKeyId?: string;
  slsaPredicateType?: string;
  builderId?: string;
  sourceRepository?: string;
  rekorLogIndex?: number;
  subjectDigestMatch?: boolean;
  detail: string;
}

export interface ProvenanceVerifyReport {
  verifiedAt: string;
  totalPackages: number;
  verifiedCount: number;
  signatureVerifiedCount: number;
  unverifiedCount: number;
  items: ProvenanceVerificationItem[];
}

export interface PeerConflictItem {
  requester: string;
  peerName: string;
  requiredRange: string;
  installedVersion?: string;
  status: 'missing' | 'mismatch';
}

export interface PeerAuditReport {
  ok: boolean;
  totalChecks: number;
  conflictCount: number;
  conflicts: PeerConflictItem[];
}

export interface DedupeReport {
  removedKeys: string[];
  consolidatedCount: number;
  savedBytes: number;
  lockfile: SageLock;
}

export interface MonorepoReleaseStep {
  name: string;
  previousVersion: string;
  nextVersion: string;
  filename: string;
  tarballSize: number;
  integrity: string;
  published: boolean;
  dryRun: boolean;
  message: string;
}

export interface MonorepoReleaseReport {
  bump: 'patch' | 'minor' | 'major';
  dryRun: boolean;
  tag: string;
  executionOrder: string[];
  steps: MonorepoReleaseStep[];
}

export interface ResolveResponse {
  packageJson: PackageJson;
  lockfile: SageLock;
  lockfileSource?: string;
  storeEntries: StoreEntry[];
  symlinkEntries: SymlinkEntry[];
  workspaces?: WorkspaceSubPackage[];
  workspaceYaml?: WorkspaceYamlState;
  npmrc?: MaskedNpmrcSummary;
  durationMs: number;
  offlineMode?: boolean;
  prodMode?: boolean;
  shamefullyHoist?: boolean;
  ignoredBuilds?: string[];
  lifecycleLogs?: Array<{ packageKey: string; script: string; exitCode: number; output: string }>;
  stats: {
    totalPackages: number;
    directCount: number;
    transitiveCount: number;
    peerCount: number;
    optionalCount: number;
    skippedOptionalCount: number;
    workspaceCount?: number;
    lifecycleScriptsCount?: number;
    patchedCount?: number;
    provenanceCount?: number;
    reusedCount: number;
    reusedFromLockfileCount?: number;
    exactEdgeCount?: number;
    downloadedCount: number;
    downloadedBytes: number;
    totalUnpackedBytes: number;
    diskSavedBytes: number;
    totalFilesLinked: number;
    cowReflinks?: number;
    hardlinks?: number;
    copies?: number;
    symlinksCreated: number;
    binsLinked: number;
    registryRequests: number;
  };
  warnings: string[];
}

export interface ComplianceGateCheckResult {
  id:
    | 'frozen-lockfile'
    | 'lifecycle-scripts'
    | 'strict-peer-dependencies'
    | 'license-policy'
    | 'integrity-provenance'
    | 'security-advisories';
  label: string;
  passed: boolean;
  detail: string;
  findingsCount: number;
}

export interface ComplianceGateReport {
  ok: boolean;
  evaluatedAt: string;
  lockfileSource: string;
  failOnSeverity: GateSeverityThreshold;
  deniedLicenses: string[];
  totalPackages: number;
  gates: ComplianceGateCheckResult[];
  untrustedScripts: Array<{ key: string; name: string; version: string }>;
  missingIntegrity: string[];
  frozen: { ok: boolean; driftReasons: string[] };
  policy: PolicyCheckReport;
  provenance: ProvenanceVerifyReport | null;
  audit: SecurityAuditReport | null;
  licenseCounts: Record<string, number>;
  sbom: Record<string, unknown>;
  sarif: Record<string, unknown>;
}

export interface CompatBenchmarkScenario {
  id: string;
  title: string;
  category: string;
  passed: boolean;
  coldMs: number;
  warmMs: number;
  speedup: number;
  metrics: Record<string, string | number | boolean>;
  detail: string;
}

export interface ExternalToolBenchmark {
  tool: 'sage' | 'npm' | 'bun' | 'pnpm';
  available: boolean;
  version?: string;
  coldMs?: number;
  warmMs?: number;
  fixtureMs?: number;
  detail: string;
}

export interface CompatBenchReport {
  ranAt: string;
  platform: string;
  nodeVersion: string;
  allPassed: boolean;
  totalScenarios: number;
  passedCount: number;
  totalColdMs: number;
  totalWarmMs: number;
  scenarios: CompatBenchmarkScenario[];
  externalTools: ExternalToolBenchmark[];
}

export interface InstallProgressItem {
  key: string;
  name: string;
  version: string;
  tarballSize: number;
  unpackedSize: number;
  fileCount: number;
  source: 'reused' | 'downloaded';
  verified: boolean;
  resumedFromBytes?: number;
}

export interface InstallProgressState {
  phase: 'resolving' | 'fetching' | 'linking' | 'done';
  message: string;
  resolvedCount: number;
  totalToFetch: number;
  completedFetch: number;
  reusedCount: number;
  downloadedCount: number;
  downloadedBytes: number;
  totalUnpackedBytes: number;
  filesLinked: number;
  cowReflinks?: number;
  hardlinks?: number;
  copies?: number;
  symlinksCreated: number;
  currentPackage?: string;
  recentItems: InstallProgressItem[];
}

export interface NpmSearchResult {
  name: string;
  version: string;
  description: string;
  publisher?: string;
  date?: string;
  score?: number;
}

export interface RustSourceFile {
  path: string;
  language: string;
  content: string;
  lines: number;
}

export interface TerminalEntry {
  id: string;
  command: string;
  output: string[];
  status: 'success' | 'error' | 'info';
  durationMs?: number;
  timestamp: string;
}

export interface WorkspaceFileEntry {
  path: string;
  content: string;
  isTest: boolean;
  sizeBytes: number;
  lines: number;
}

export interface TestCaseResult {
  id: string;
  file: string;
  suitePath: string[];
  name: string;
  fullName: string;
  status: 'pass' | 'fail' | 'skip' | 'todo';
  durationMs: number;
  expectCount: number;
  error?: {
    message: string;
    expected?: string;
    received?: string;
    stack?: string;
  };
  logs: string[];
}

export interface TestFileReport {
  file: string;
  transpileMs: number;
  durationMs: number;
  passed: number;
  failed: number;
  skipped: number;
  todo: number;
  expectCalls: number;
  loadError?: string;
  cases: TestCaseResult[];
}

export interface TestRunSummary {
  projectName: string;
  filter: string;
  bail: boolean;
  timeoutMs: number;
  passed: number;
  failed: number;
  skipped: number;
  todo: number;
  totalTests: number;
  totalFiles: number;
  expectCalls: number;
  transpileMs: number;
  durationMs: number;
  files: TestFileReport[];
}

export interface LintDiagnostic {
  file: string;
  line: number;
  column: number;
  severity: 'error' | 'warning';
  rule: string;
  message: string;
  fixable: boolean;
}

export interface LintReport {
  filesScanned: number;
  filesWithIssues: number;
  errors: number;
  warnings: number;
  fixedCount: number;
  diagnostics: LintDiagnostic[];
  durationMs: number;
  maxWarningsExceeded?: boolean;
  ok?: boolean;
}

export interface FormatFileResult {
  file: string;
  changed: boolean;
}

export interface FormatReport {
  filesScanned: number;
  changedFiles: number;
  unchangedFiles: number;
  checkOnly: boolean;
  files: FormatFileResult[];
  durationMs: number;
}

export interface TsExecResult {
  file: string;
  transpileMs: number;
  durationMs: number;
  exitCode: number;
  stdout: string;
  stderr: string;
}

export interface BundleOutputArtifact {
  file: string;
  bytes: number;
  kind: 'js' | 'css' | 'sourcemap' | 'asset';
}

export interface BundleResult {
  entry: string;
  outdir: string;
  minify: boolean;
  sourcemap: boolean;
  format: 'esm' | 'cjs' | 'iife';
  outputs: BundleOutputArtifact[];
  totalBytes: number;
  durationMs: number;
}

export interface RemoteCacheEntry {
  hash: string;
  workspaceName: string;
  scriptName: string;
  command: string;
  sizeBytes: number;
  createdAt: string;
  hits: number;
}

export interface DevServerLogLine {
  timestamp: string;
  stream: 'stdout' | 'stderr' | 'system';
  text: string;
}

export interface ManagedDevServerSnapshot {
  id: string;
  projectName: string;
  scriptName: string;
  command: string;
  port: number;
  url: string;
  pid?: number;
  status: 'running' | 'stopped' | 'error';
  startedAt: string;
  uptimeMs: number;
  logs: DevServerLogLine[];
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

