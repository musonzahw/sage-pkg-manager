import React from 'react';
import { Trash2 } from 'lucide-react';

export type LegalTab = 'cookies' | 'terms';

interface LegalViewProps {
  activeTab: LegalTab;
  onTabChange: (tab: LegalTab) => void;
  functionalStorageEnabled: boolean;
  onToggleFunctionalStorage: (enabled: boolean) => void;
  historyCount: number;
  onClearStoredData: () => void;
}

const LAST_UPDATED = 'December 3, 2026';

export function LegalView({
  activeTab,
  onTabChange,
  functionalStorageEnabled,
  onToggleFunctionalStorage,
  historyCount,
  onClearStoredData,
}: LegalViewProps) {
  return (
    <div className="space-y-6">
      {/* Header & Tab Switcher */}
      <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6">
        <div className="flex flex-wrap items-start justify-between gap-6">
          <div className="max-w-2xl space-y-2">
            <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
              <span>Sage Package Manager</span>
              <span aria-hidden="true">·</span>
              <span>Witness Musonza (Creative Sage)</span>
              <span aria-hidden="true">·</span>
              <span>Effective {LAST_UPDATED}</span>
            </div>
            <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-white text-balance">
              {activeTab === 'cookies' ? 'Cookie & Local Storage Policy' : 'Terms and Conditions'}
            </h1>
            <p className="text-sm leading-relaxed text-slate-600 dark:text-slate-300">
              {activeTab === 'cookies'
                ? 'Transparent disclosure of cookies, browser local storage, and data handling across the Sage Package Manager Web Workbench.'
                : 'Terms governing use of the Sage Package Manager CLI, GitHub Action, and interactive Web Workbench.'}
            </p>
          </div>

          <div
            role="tablist"
            aria-label="Legal documents"
            className="flex items-center gap-1 rounded-lg bg-slate-100 dark:bg-slate-800 p-1 shrink-0"
          >
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'cookies'}
              onClick={() => onTabChange('cookies')}
              className={`rounded-md px-3.5 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                activeTab === 'cookies'
                  ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-sm'
                  : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              Cookie Policy
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'terms'}
              onClick={() => onTabChange('terms')}
              className={`rounded-md px-3.5 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                activeTab === 'terms'
                  ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-sm'
                  : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              Terms & Conditions
            </button>
          </div>
        </div>
      </section>

      {activeTab === 'cookies' ? (
        <div className="space-y-6">
          {/* Summary */}
          <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 space-y-4">
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
              01. Overview of Cookies & Browser Storage
            </h2>
            <p className="text-sm leading-relaxed text-slate-600 dark:text-slate-300">
              Sage Package Manager (&ldquo;Sage&rdquo;), operated by{' '}
              <strong className="font-medium text-slate-800 dark:text-slate-100">
                Witness Musonza (Creative Sage)
              </strong>
              , follows a data-minimization architecture. The Web Workbench does{' '}
              <strong className="font-medium text-slate-800 dark:text-slate-100">not</strong> set third-party
              advertising cookies, cross-site behavioral trackers, or marketing analytics cookies.
            </p>
            <p className="text-sm leading-relaxed text-slate-600 dark:text-slate-300">
              Only essential transport security (if served behind hosting infrastructure) and
              optional functional <code className="font-mono text-xs bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 rounded">localStorage</code>{' '}
              entries strictly scoped to your browser are used. Registry authentication tokens are
              never persisted in browser <code className="font-mono text-xs bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 rounded">localStorage</code> or cookies.
            </p>
          </section>

          {/* Storage Inventory Table */}
          <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
            <div className="border-b border-slate-200 dark:border-slate-800 px-6 py-4">
              <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                02. Storage & Cookie Inventory
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Exact client-side keys and infrastructure cookies applicable to this application.
              </p>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-800/50 text-xs font-medium text-slate-500 dark:text-slate-400">
                    <th className="py-2.5 px-6">Identifier</th>
                    <th className="py-2.5 px-4">Mechanism</th>
                    <th className="py-2.5 px-4">Category</th>
                    <th className="py-2.5 px-4">Retention</th>
                    <th className="py-2.5 px-6">Purpose</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                  <tr>
                    <td className="py-3 px-6 font-mono text-slate-900 dark:text-slate-100 whitespace-nowrap">
                      sage.storage.consent
                    </td>
                    <td className="py-3 px-4 text-slate-600 dark:text-slate-300 whitespace-nowrap">localStorage</td>
                    <td className="py-3 px-4 text-slate-700 dark:text-slate-200 font-medium whitespace-nowrap">
                      Strictly Necessary
                    </td>
                    <td className="py-3 px-4 text-slate-600 dark:text-slate-300 whitespace-nowrap">Until cleared</td>
                    <td className="py-3 px-6 text-slate-600 dark:text-slate-300">
                      Remembers whether you opted in or out of saving functional CLI command history.
                    </td>
                  </tr>
                  <tr>
                    <td className="py-3 px-6 font-mono text-slate-900 dark:text-slate-100 whitespace-nowrap">
                      sage.theme
                    </td>
                    <td className="py-3 px-4 text-slate-600 dark:text-slate-300 whitespace-nowrap">localStorage</td>
                    <td className="py-3 px-4 text-slate-700 dark:text-slate-200 font-medium whitespace-nowrap">
                      Functional Preference
                    </td>
                    <td className="py-3 px-4 text-slate-600 dark:text-slate-300 whitespace-nowrap">Until cleared</td>
                    <td className="py-3 px-6 text-slate-600 dark:text-slate-300">
                      Remembers your chosen light or dark appearance setting.
                    </td>
                  </tr>
                  <tr>
                    <td className="py-3 px-6 font-mono text-slate-900 dark:text-slate-100 whitespace-nowrap">
                      sage.cli.history
                    </td>
                    <td className="py-3 px-4 text-slate-600 dark:text-slate-300 whitespace-nowrap">localStorage</td>
                    <td className="py-3 px-4 text-slate-700 dark:text-slate-200 font-medium whitespace-nowrap">
                      Functional (Optional)
                    </td>
                    <td className="py-3 px-4 text-slate-600 dark:text-slate-300 whitespace-nowrap">
                      Max 100 entries
                    </td>
                    <td className="py-3 px-6 text-slate-600 dark:text-slate-300">
                      Stores your recent CLI Workbench commands locally for up/down arrow recall.
                    </td>
                  </tr>
                  <tr>
                    <td className="py-3 px-6 font-mono text-slate-900 dark:text-slate-100 whitespace-nowrap">
                      Host / Proxy Session
                    </td>
                    <td className="py-3 px-4 text-slate-600 dark:text-slate-300 whitespace-nowrap">HTTP Cookie</td>
                    <td className="py-3 px-4 text-slate-700 dark:text-slate-200 font-medium whitespace-nowrap">
                      Strictly Necessary
                    </td>
                    <td className="py-3 px-4 text-slate-600 dark:text-slate-300 whitespace-nowrap">Session</td>
                    <td className="py-3 px-6 text-slate-600 dark:text-slate-300">
                      Managed solely by hosting edge proxies (e.g. load balancing or DDoS protection) when deployed remotely.
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </section>

          {/* Interactive Preferences */}
          <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 divide-y divide-slate-200 dark:divide-slate-800">
            <div className="px-6 py-4 flex flex-wrap items-center justify-between gap-4">
              <div>
                <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                  03. Manage Your Storage Preferences
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 tabular-nums">
                  Currently stored CLI history entries: {historyCount}
                </p>
              </div>

              <button
                type="button"
                onClick={onClearStoredData}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-700 hover:text-slate-900 dark:hover:text-white transition-colors whitespace-nowrap shrink-0"
              >
                <Trash2 className="h-3.5 w-3.5 text-slate-500 dark:text-slate-400" />
                Clear Saved History
              </button>
            </div>

            <div className="px-6 py-4 flex items-center justify-between gap-4">
              <div className="space-y-0.5">
                <div className="text-sm font-medium text-slate-900 dark:text-white">
                  Strictly Necessary Storage
                </div>
                <p className="text-xs text-slate-600 dark:text-slate-300">
                  Required to preserve your storage preference and keep active UI state functional.
                </p>
              </div>
              <span className="text-xs font-medium text-emerald-700 dark:text-emerald-400 whitespace-nowrap shrink-0">
                Always Active
              </span>
            </div>

            <div className="px-6 py-4 flex items-center justify-between gap-4">
              <div className="space-y-0.5">
                <div className="text-sm font-medium text-slate-900 dark:text-white">
                  Functional Storage (CLI Command History)
                </div>
                <p className="text-xs text-slate-600 dark:text-slate-300">
                  Persists up to 100 recent commands in <code className="font-mono text-xs">sage.cli.history</code> across page reloads. Disabling immediately stops persistence and clears saved history.
                </p>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={functionalStorageEnabled}
                onClick={() => onToggleFunctionalStorage(!functionalStorageEnabled)}
                className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors focus:outline-none focus:ring-2 focus:ring-emerald-600 focus:ring-offset-2 ${
                  functionalStorageEnabled ? 'bg-emerald-700' : 'bg-slate-300 dark:bg-slate-700'
                }`}
              >
                <span className="sr-only">Toggle functional CLI history storage</span>
                <span
                  aria-hidden="true"
                  className={`pointer-events-none inline-block h-5 w-5 transform rounded-full bg-white shadow transition-transform ${
                    functionalStorageEnabled ? 'translate-x-5' : 'translate-x-0'
                  }`}
                />
              </button>
            </div>
          </section>

          {/* Regional Rights */}
          <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 space-y-3">
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
              04. Compliance & Regional Rights (GDPR / ePrivacy / CCPA)
            </h2>
            <p className="text-sm leading-relaxed text-slate-600 dark:text-slate-300">
              Because Sage does not sell personal information, share data with ad networks, or profile
              users across websites, you can opt out of optional browser persistence at any time
              using the switch above or your browser&rsquo;s site-data settings. For compliance
              inquiries, contact{' '}
              <a
                href="mailto:sagetechzw@gmail.com"
                className="font-medium text-emerald-800 dark:text-emerald-400 hover:underline underline-offset-2"
              >
                sagetechzw@gmail.com
              </a>
              .
            </p>
          </section>
        </div>
      ) : (
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 divide-y divide-slate-200 dark:divide-slate-800">
          <section className="p-6 space-y-2">
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
              01. Acceptance & Ownership
            </h2>
            <p className="text-sm leading-relaxed text-slate-600 dark:text-slate-300">
              By installing or running Sage Package Manager (&ldquo;Sage&rdquo;), including the{' '}
              <code className="font-mono text-xs bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 rounded">sage-pm</code>{' '}
              Rust CLI, GitHub Actions gate, and interactive Web Workbench, you agree to these Terms
              and Conditions. Sage is created and maintained by{' '}
              <strong className="font-medium text-slate-800 dark:text-slate-100">
                Witness Musonza (Creative Sage)
              </strong>
              .
            </p>
          </section>

          <section className="p-6 space-y-2">
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
              02. Open-Source License & Attribution
            </h2>
            <p className="text-sm leading-relaxed text-slate-600 dark:text-slate-300">
              The Sage source code is distributed under the{' '}
              <strong className="font-medium text-slate-800 dark:text-slate-100">MIT License</strong> (see{' '}
              <code className="font-mono text-xs bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 rounded">LICENSE</code>{' '}
              in the repository). You may inspect, modify, and redistribute the software in
              accordance with MIT terms provided original copyright and permission notices remain
              intact.
            </p>
          </section>

          <section className="p-6 space-y-2">
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
              03. Acceptable Use & Package Security Responsibility
            </h2>
            <p className="text-sm leading-relaxed text-slate-600 dark:text-slate-300">
              Sage resolves, verifies, and installs packages from npm-compatible registries, Git
              repositories, and local workspaces at your direction. You are solely responsible for:
            </p>
            <ul className="list-disc pl-5 text-sm leading-relaxed text-slate-600 dark:text-slate-300 space-y-1">
              <li>
                Reviewing dependencies, SPDX licenses, and lifecycle build scripts before adding
                packages to <code className="font-mono text-xs bg-slate-100 dark:bg-slate-800 px-1 py-0.5 rounded">trustedDependencies</code> or running{' '}
                <code className="font-mono text-xs bg-slate-100 dark:bg-slate-800 px-1 py-0.5 rounded">sage approve-builds</code>.
              </li>
              <li>
                Safeguarding any private registry credentials, <code className="font-mono text-xs bg-slate-100 dark:bg-slate-800 px-1 py-0.5 rounded">.npmrc</code> tokens, and 2FA OTPs used with{' '}
                <code className="font-mono text-xs bg-slate-100 dark:bg-slate-800 px-1 py-0.5 rounded">sage login</code> or{' '}
                <code className="font-mono text-xs bg-slate-100 dark:bg-slate-800 px-1 py-0.5 rounded">sage publish</code>.
              </li>
              <li>
                Complying with the terms of external package registries (such as{' '}
                <code className="font-mono text-xs bg-slate-100 dark:bg-slate-800 px-1 py-0.5 rounded">registry.npmjs.org</code>) and refraining from abusive automated traffic or malware distribution.
              </li>
            </ul>
          </section>

          <section className="p-6 space-y-2">
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
              04. Supply-Chain & Advisory Disclaimers
            </h2>
            <p className="text-sm leading-relaxed text-slate-600 dark:text-slate-300">
              Features such as <code className="font-mono text-xs bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 rounded">sage gate</code>,{' '}
              <code className="font-mono text-xs bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 rounded">sage audit</code>, and{' '}
              <code className="font-mono text-xs bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 rounded">sage verify-provenance</code>{' '}
              surface cryptographic integrity, SPDX license metadata, and upstream advisory feeds as
              engineering safeguards. They do not constitute a legal compliance certification or
              guarantee that third-party packages are defect-free.
            </p>
          </section>

          <section className="p-6 space-y-2">
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
              05. Disclaimer of Warranty & Limitation of Liability
            </h2>
            <p className="text-sm leading-relaxed text-slate-600 dark:text-slate-300">
              THE SOFTWARE IS PROVIDED &ldquo;AS IS&rdquo;, WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
              IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A
              PARTICULAR PURPOSE, AND NONINFRINGEMENT. IN NO EVENT SHALL WITNESS MUSONZA (CREATIVE
              SAGE) OR CONTRIBUTORS BE LIABLE FOR ANY CLAIM, DAMAGES, OR OTHER LIABILITY ARISING
              FROM USE OF THE SOFTWARE.
            </p>
          </section>

          <section className="p-6 space-y-2">
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
              06. Changes & Contact
            </h2>
            <p className="text-sm leading-relaxed text-slate-600 dark:text-slate-300">
              These Terms may be updated alongside new releases in the{' '}
              <code className="font-mono text-xs bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 rounded">
                musonzahw/sage
              </code>{' '}
              repository. Questions or compliance requests can be sent to{' '}
              <a
                href="mailto:sagetechzw@gmail.com"
                className="font-medium text-emerald-800 dark:text-emerald-400 hover:underline underline-offset-2"
              >
                sagetechzw@gmail.com
              </a>
              .
            </p>
          </section>
        </div>
      )}
    </div>
  );
}
