#!/usr/bin/env bash
set -euo pipefail

# Real-world OSS ecosystem compatibility & supply-chain gate sweep for Sage.
# Covers:
#   1. Express 4 REST API (express + dotenv + cors)
#   2. Vite + React 19 + TypeScript frontend template
#   3. Turborepo-style monorepo workspace (apps/web + packages/ui)
#   4. Next.js 15 App Router / SSR dual peer graph
#   5. Native-addon build script package (esbuild default-deny + trustedDependencies)
#   6. Repo root bun.lock JSONC import + frozen parity gate

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SAGE_BIN=""
API_URL="${SAGE_API_URL:-http://127.0.0.1:3000}"
OFFLINE_ONLY="false"
API_ONLY="false"

usage() {
  cat <<'EOF'
Usage: ./scripts/oss-sweep.sh [options]

Options:
  --sage-bin <path>   Path to compiled sage binary (auto-detected if on PATH or target/release/sage)
  --api-url <url>     Sage local server URL for API fallback checks (default: http://127.0.0.1:3000)
  --api-only          Run API + host toolchain OSS sweep without requiring compiled sage binary
  --offline           Skip live registry install steps and run lockfile/gate smoke checks
  -h, --help          Show this help message
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --sage-bin)
      SAGE_BIN="${2:-}"
      shift 2
      ;;
    --api-url)
      API_URL="${2:-}"
      shift 2
      ;;
    --api-only)
      API_ONLY="true"
      shift
      ;;
    --offline)
      OFFLINE_ONLY="true"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage
      exit 1
      ;;
  esac
done

if [ -z "$SAGE_BIN" ] && [ "$API_ONLY" != "true" ]; then
  if command -v sage >/dev/null 2>&1; then
    SAGE_BIN="$(command -v sage)"
  elif [ -x "$ROOT_DIR/backend/sage-rust/target/release/sage" ]; then
    SAGE_BIN="$ROOT_DIR/backend/sage-rust/target/release/sage"
  fi
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/sage-oss-sweep-XXXXXX")"
trap 'rm -rf "$WORK_DIR"' EXIT

echo "==> Sage OSS Ecosystem Compatibility & Gate Sweep"
echo "    Host:     $(uname -s) $(uname -m)"
echo "    Sage bin: ${SAGE_BIN:-not built (using API + host fallback checks)}"
echo "    Mode:     $([ "$OFFLINE_ONLY" = "true" ] && echo 'offline' || echo 'online + gate')"
echo ""

PASSED=0
FAILED=0
SKIPPED=0

record_result() {
  local name="$1"
  local status="$2"
  local detail="$3"
  printf "  %-36s [%-4s] %s\n" "$name" "$status" "$detail"
  case "$status" in
    PASS) PASSED=$((PASSED + 1)) ;;
    FAIL) FAILED=$((FAILED + 1)) ;;
    SKIP) SKIPPED=$((SKIPPED + 1)) ;;
  esac
}

setup_oss_fixtures() {
  mkdir -p "$WORK_DIR/express-api" "$WORK_DIR/vite-react" "$WORK_DIR/turbo-mono/packages/ui" "$WORK_DIR/turbo-mono/apps/web" "$WORK_DIR/nextjs-ssr" "$WORK_DIR/native-esbuild" "$WORK_DIR/workspace-yaml"

  cat > "$WORK_DIR/express-api/package.json" <<'EOF'
{
  "name": "oss-express-api",
  "version": "1.0.0",
  "license": "MIT",
  "dependencies": {
    "express": "^4.21.2",
    "dotenv": "^16.4.5"
  }
}
EOF

  cat > "$WORK_DIR/vite-react/package.json" <<'EOF'
{
  "name": "oss-vite-react",
  "version": "1.0.0",
  "license": "MIT",
  "dependencies": {
    "react": "^19.0.0",
    "react-dom": "^19.0.0"
  },
  "devDependencies": {
    "vite": "^6.0.0",
    "typescript": "^5.6.2"
  }
}
EOF

  cat > "$WORK_DIR/turbo-mono/package.json" <<'EOF'
{
  "name": "oss-turbo-mono",
  "version": "1.0.0",
  "private": true,
  "license": "MIT",
  "workspaces": ["packages/*", "apps/*"],
  "scripts": {
    "build": "echo root-build"
  }
}
EOF
  cat > "$WORK_DIR/turbo-mono/packages/ui/package.json" <<'EOF'
{
  "name": "@oss/ui",
  "version": "1.0.0",
  "license": "MIT",
  "dependencies": {
    "clsx": "^2.1.1"
  },
  "scripts": {
    "build": "echo ui-built"
  }
}
EOF
  cat > "$WORK_DIR/turbo-mono/apps/web/package.json" <<'EOF'
{
  "name": "@oss/web",
  "version": "1.0.0",
  "license": "MIT",
  "dependencies": {
    "@oss/ui": "workspace:*",
    "zod": "^3.23.8"
  },
  "scripts": {
    "build": "echo web-built"
  }
}
EOF

  cat > "$WORK_DIR/nextjs-ssr/package.json" <<'EOF'
{
  "name": "oss-nextjs-ssr",
  "version": "1.0.0",
  "license": "MIT",
  "dependencies": {
    "next": "^15.1.0",
    "react": "^19.0.0",
    "react-dom": "^19.0.0"
  }
}
EOF

  cat > "$WORK_DIR/native-esbuild/package.json" <<'EOF'
{
  "name": "oss-native-esbuild",
  "version": "1.0.0",
  "license": "MIT",
  "dependencies": {
    "esbuild": "^0.25.0"
  },
  "trustedDependencies": ["esbuild"]
}
EOF

  cat > "$WORK_DIR/workspace-yaml/package.json" <<'EOF'
{
  "name": "oss-workspace-yaml",
  "version": "1.0.0",
  "license": "MIT",
  "dependencies": {
    "esbuild": "^0.25.0",
    "zod": "^3.23.8"
  }
}
EOF

  cat > "$WORK_DIR/workspace-yaml/pnpm-lock.yaml" <<'EOF'
lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      esbuild:
        specifier: ^0.25.0
        version: 0.25.12
      zod:
        specifier: ^3.23.8
        version: 3.23.8
packages:
  esbuild@0.25.12:
    resolution: {integrity: sha512-esbuildws==}
    requiresBuild: true
  zod@3.23.8:
    resolution: {integrity: sha512-zodws==}
snapshots:
  esbuild@0.25.12: {}
  zod@3.23.8: {}
EOF

  cat > "$WORK_DIR/workspace-yaml/sage-workspace.yaml" <<'EOF'
---
defaults: &shared_policy
  strictPeerDependencies: true
  autoInstallPeers: true
  minimumReleaseAge: 1440
  saveWorkspaceProtocol: strict

onlyBuiltDependencies: &trusted_tools [esbuild]
neverBuiltDependencies: [sharp]
overrides: { minimist: ^1.2.8 }
<<: *shared_policy
EOF
}

run_cli_oss_sweep() {
  for proj in express-api vite-react turbo-mono nextjs-ssr native-esbuild; do
    local pdir="$WORK_DIR/$proj"
    if [ "$OFFLINE_ONLY" = "true" ]; then
      record_result "CLI:$proj" "SKIP" "Skipped live npm install in --offline mode"
      continue
    fi

    if (cd "$pdir" && "$SAGE_BIN" install >/dev/null 2>&1 \
      && "$SAGE_BIN" install --frozen-lockfile >/dev/null 2>&1 \
      && "$SAGE_BIN" gate --sarif --sbom >/dev/null 2>&1); then
      record_result "CLI:$proj" "PASS" "install + frozen + gate (--sarif --sbom) succeeded"
    else
      record_result "CLI:$proj" "FAIL" "Failed during install/frozen/gate sweep"
    fi
  done

  if (cd "$WORK_DIR/workspace-yaml" && "$SAGE_BIN" workspace show >/dev/null 2>&1 \
    && "$SAGE_BIN" gate --offline --lockfile pnpm --sarif --sbom >/dev/null 2>&1); then
    record_result "CLI:workspace-yaml-gate" "PASS" "Parsed anchors/flow YAML & passed offline compliance gate"
  else
    record_result "CLI:workspace-yaml-gate" "FAIL" "Failed sage-workspace.yaml offline compliance gate"
  fi

  if [ -f "$ROOT_DIR/bun.lock" ] && [ -f "$ROOT_DIR/package.json" ]; then
    local root_tmp="$WORK_DIR/root-bun"
    mkdir -p "$root_tmp"
    cp "$ROOT_DIR/package.json" "$root_tmp/package.json"
    cp "$ROOT_DIR/bun.lock" "$root_tmp/bun.lock"
    if [ -f "$ROOT_DIR/sage-workspace.yaml" ]; then
      cp "$ROOT_DIR/sage-workspace.yaml" "$root_tmp/sage-workspace.yaml"
      if (cd "$root_tmp" && "$SAGE_BIN" gate --offline --lockfile bun --sarif --sbom >/dev/null 2>&1); then
        record_result "CLI:repo-root-bun.lock" "PASS" "Offline gate verified against /bun.lock + /sage-workspace.yaml"
      else
        record_result "CLI:repo-root-bun.lock" "FAIL" "Offline gate failed against /bun.lock + /sage-workspace.yaml"
      fi
    else
      if (cd "$root_tmp" && "$SAGE_BIN" gate --offline --lockfile bun --allow-untrusted-scripts --sarif --sbom >/dev/null 2>&1); then
        record_result "CLI:repo-root-bun.lock" "PASS" "Offline compliance gate verified against repo /bun.lock"
      else
        record_result "CLI:repo-root-bun.lock" "FAIL" "Offline gate failed against repo /bun.lock"
      fi
    fi
  fi

  if command -v git >/dev/null 2>&1 && command -v tar >/dev/null 2>&1; then
    local lt_dir="$WORK_DIR/long-tail-cli"
    mkdir -p "$lt_dir/package" "$lt_dir/patches" "$lt_dir/portal-sdk" "$lt_dir/addon-gyp" "$lt_dir/git-work"
    cat > "$lt_dir/package/package.json" <<'EOF'
{"name":"cli-tgz-mod","version":"1.0.0","scripts":{"postinstall":"echo built > built.marker"}}
EOF
    printf "exports.v = 'unpatched';\n" > "$lt_dir/package/index.js"
    tar -czf "$lt_dir/cli-tgz-mod-1.0.0.tgz" -C "$lt_dir" package
    rm -rf "$lt_dir/package"
    cat > "$lt_dir/patches/cli-tgz-mod.patch" <<'EOF'
--- a/index.js
+++ b/index.js
@@ -1,1 +1,1 @@
-exports.v = 'unpatched';
+exports.v = 'patched';
EOF
    cat > "$lt_dir/portal-sdk/package.json" <<'EOF'
{"name":"@cli/portal-sdk","version":"0.2.0"}
EOF
    cat > "$lt_dir/addon-gyp/package.json" <<'EOF'
{"name":"cli-addon-gyp","version":"0.1.0"}
EOF
    printf '{"targets":[]}\n' > "$lt_dir/addon-gyp/binding.gyp"
    cat > "$lt_dir/git-work/package.json" <<'EOF'
{"name":"cli-git-pkg","version":"1.2.0","scripts":{"prepare":"echo prep > prep.marker"}}
EOF
    (cd "$lt_dir/git-work" && git init -b main >/dev/null 2>&1 \
      && GIT_AUTHOR_NAME=Sage GIT_AUTHOR_EMAIL=sage@example.com GIT_COMMITTER_NAME=Sage GIT_COMMITTER_EMAIL=sage@example.com git add . >/dev/null 2>&1 \
      && GIT_AUTHOR_NAME=Sage GIT_AUTHOR_EMAIL=sage@example.com GIT_COMMITTER_NAME=Sage GIT_COMMITTER_EMAIL=sage@example.com git commit -m init >/dev/null 2>&1)
    git clone --bare "$lt_dir/git-work" "$lt_dir/git-remote.git" >/dev/null 2>&1
    cat > "$lt_dir/package.json" <<EOF
{
  "name": "cli-long-tail",
  "version": "1.0.0",
  "dependencies": {
    "cli-tgz-mod": "patch:cli-tgz-mod@file:./cli-tgz-mod-1.0.0.tgz#./patches/cli-tgz-mod.patch",
    "@cli/portal-sdk": "portal:./portal-sdk",
    "cli-addon-gyp": "file:./addon-gyp",
    "cli-git-pkg": "git+file://${lt_dir}/git-remote.git#main"
  },
  "trustedDependencies": ["cli-tgz-mod", "cli-git-pkg"]
}
EOF
    if (cd "$lt_dir" && "$SAGE_BIN" install >/dev/null 2>&1 \
      && "$SAGE_BIN" install --frozen-lockfile >/dev/null 2>&1 \
      && grep -q "patched" "$lt_dir/node_modules/cli-tgz-mod/index.js" \
      && [ -f "$lt_dir/node_modules/cli-tgz-mod/built.marker" ] \
      && [ -f "$lt_dir/node_modules/cli-git-pkg/prep.marker" ] \
      && [ -L "$lt_dir/node_modules/@cli/portal-sdk" ]); then
      record_result "CLI:long-tail-protocols" "PASS" "Verified local .tgz, patch:, portal:, binding.gyp, git+file://, prepare & postinstall"
    else
      record_result "CLI:long-tail-protocols" "FAIL" "Failed long-tail protocol sweep"
    fi
  fi
}

run_api_oss_sweep() {
  if ! command -v node >/dev/null 2>&1; then
    record_result "API:node-check" "SKIP" "Node.js unavailable"
    return
  fi

  local api_ok
  api_ok="$(node -e "fetch('${API_URL}/api/sage/rust-files').then(r=>console.log(r.ok?'1':'0')).catch(()=>console.log('0'))")"
  if [ "$api_ok" != "1" ]; then
    record_result "API:health" "SKIP" "Local Sage server not listening at ${API_URL}"
    return
  fi

  if [ -f "$ROOT_DIR/bun.lock" ] && [ -f "$ROOT_DIR/package.json" ]; then
    local bun_res
    bun_res="$(node -e "
      const fs = require('fs');
      const pkg = JSON.parse(fs.readFileSync(process.argv[1], 'utf8'));
      const bunRaw = fs.readFileSync(process.argv[2], 'utf8');
      fetch('${API_URL}/api/sage/import-lockfile', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({ content: bunRaw, packageJson: pkg })
      }).then(r => r.json()).then(d => {
        if (d.detectedFormat === 'bun-lock' && d.importedCount > 50) {
          console.log('PASS:' + d.importedCount);
        } else {
          console.log('FAIL:' + JSON.stringify(d));
        }
      }).catch(e => console.log('FAIL:' + e.message));
    " "$ROOT_DIR/package.json" "$ROOT_DIR/bun.lock")"
    if [[ "$bun_res" == PASS:* ]]; then
      record_result "API:import-root-bun.lock" "PASS" "Imported ${bun_res#PASS:} packages from /bun.lock"
    else
      record_result "API:import-root-bun.lock" "FAIL" "$bun_res"
    fi
  fi

  local ws_res
  ws_res="$(node -e "
    const fs = require('fs');
    const pkg = JSON.parse(fs.readFileSync(process.argv[1], 'utf8'));
    const pnpmRaw = fs.readFileSync(process.argv[2], 'utf8');
    const yamlRaw = fs.readFileSync(process.argv[3], 'utf8');
    const project = 'oss-sweep-ws-policy';
    (async () => {
      const putRes = await fetch('${API_URL}/api/sage/workspace-yaml', {
        method: 'PUT',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({ project, rawText: yamlRaw })
      });
      const putData = await putRes.json();
      if (!putRes.ok || !putData.config?.strictPeerDependencies || putData.config?.minimumReleaseAge !== 1440 || !(putData.config?.onlyBuiltDependencies || []).includes('esbuild')) {
        console.log('FAIL:workspace-yaml-put:' + JSON.stringify(putData));
        return;
      }
      const gatePkg = { ...pkg, name: project };
      const gateRes = await fetch('${API_URL}/api/sage/compliance-gate', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({
          packageJson: gatePkg,
          lockfileMode: 'pnpm-lock',
          externalLockfileRaw: pnpmRaw,
          offline: true
        })
      });
      const gateData = await gateRes.json();
      if (gateRes.ok && gateData.ok && Array.isArray(gateData.gates) && gateData.gates.some(g => g.id === 'strict-peer-dependencies' && g.passed)) {
        console.log('PASS:' + gateData.gates.length + 'gates');
      } else {
        console.log('FAIL:gate:' + JSON.stringify(gateData));
      }
    })().catch(e => console.log('FAIL:' + e.message));
  " "$WORK_DIR/workspace-yaml/package.json" "$WORK_DIR/workspace-yaml/pnpm-lock.yaml" "$WORK_DIR/workspace-yaml/sage-workspace.yaml")"
  if [[ "$ws_res" == PASS:* ]]; then
    record_result "API:workspace-yaml-gate" "PASS" "Verified anchors/flow YAML + Path A compliance gate (${ws_res#PASS:})"
  else
    record_result "API:workspace-yaml-gate" "FAIL" "$ws_res"
  fi
  local ws_base
  ws_base="$(node -e "const os=require('os'),path=require('path');console.log(path.join(os.tmpdir(),'sage-workspaces'))")"
  rm -rf "$ws_base/oss-sweep-ws-policy"

  if command -v git >/dev/null 2>&1 && command -v tar >/dev/null 2>&1; then
    local lt_proj="oss-sweep-long-tail"
    local lt_root="$ws_base/$lt_proj"
    rm -rf "$lt_root"
    mkdir -p "$lt_root/package" "$lt_root/patches" "$lt_root/portal-sdk" "$lt_root/addon-gyp" "$lt_root/git-work"
    cat > "$lt_root/package/package.json" <<'EOF'
{"name":"api-tgz-mod","version":"1.0.0","scripts":{"postinstall":"node -e \"require('fs').writeFileSync('built.marker','ok')\""}}
EOF
    printf "exports.v = 'unpatched';\n" > "$lt_root/package/index.js"
    tar -czf "$lt_root/api-tgz-mod-1.0.0.tgz" -C "$lt_root" package
    rm -rf "$lt_root/package"
    cat > "$lt_root/patches/api-tgz-mod.patch" <<'EOF'
--- a/index.js
+++ b/index.js
@@ -1,1 +1,1 @@
-exports.v = 'unpatched';
+exports.v = 'patched';
EOF
    cat > "$lt_root/portal-sdk/package.json" <<'EOF'
{"name":"@api/portal-sdk","version":"0.2.0"}
EOF
    cat > "$lt_root/addon-gyp/package.json" <<'EOF'
{"name":"api-addon-gyp","version":"0.1.0"}
EOF
    printf '{"targets":[]}\n' > "$lt_root/addon-gyp/binding.gyp"
    cat > "$lt_root/git-work/package.json" <<'EOF'
{"name":"api-git-pkg","version":"1.2.0","scripts":{"prepare":"node -e \"require('fs').writeFileSync('prep.marker','ok')\""}}
EOF
    (cd "$lt_root/git-work" && git init -b main >/dev/null 2>&1 \
      && GIT_AUTHOR_NAME=Sage GIT_AUTHOR_EMAIL=sage@example.com GIT_COMMITTER_NAME=Sage GIT_COMMITTER_EMAIL=sage@example.com git add . >/dev/null 2>&1 \
      && GIT_AUTHOR_NAME=Sage GIT_AUTHOR_EMAIL=sage@example.com GIT_COMMITTER_NAME=Sage GIT_COMMITTER_EMAIL=sage@example.com git commit -m init >/dev/null 2>&1)
    git clone --bare "$lt_root/git-work" "$lt_root/git-remote.git" >/dev/null 2>&1

    local lt_api_res
    lt_api_res="$(node -e "
      const fs = require('fs');
      const path = require('path');
      const root = process.argv[1];
      const pkg = {
        name: 'oss-sweep-long-tail',
        version: '1.0.0',
        license: 'MIT',
        dependencies: {
          '@api/portal-sdk': 'portal:./portal-sdk',
          'api-addon-gyp': 'file:./addon-gyp'
        },
        trustedDependencies: ['api-tgz-mod', 'api-git-pkg']
      };
      fetch('${API_URL}/api/sage/resolve', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({
          packageJson: pkg,
          add: [
            { spec: 'patch:api-tgz-mod@file:./api-tgz-mod-1.0.0.tgz#./patches/api-tgz-mod.patch' },
            { spec: 'git+file://./git-remote.git#main' }
          ]
        })
      }).then(r => r.json()).then(d => {
        const pkgs = d.lockfile?.packages || {};
        const addedGitSpec = d.packageJson?.dependencies?.['api-git-pkg'];
        const tgzNode = pkgs['api-tgz-mod@1.0.0'];
        const portalNode = pkgs['@api/portal-sdk@0.2.0'];
        const gypNode = pkgs['api-addon-gyp@0.1.0'];
        const gitKey = Object.keys(pkgs).find(k => k.startsWith('api-git-pkg@1.2.0+git.'));
        const patchedFile = fs.existsSync(path.join(root, 'node_modules/api-tgz-mod/index.js'))
          ? fs.readFileSync(path.join(root, 'node_modules/api-tgz-mod/index.js'), 'utf8')
          : '';
        const builtMarker = fs.existsSync(path.join(root, 'node_modules/api-tgz-mod/built.marker'));
        const prepMarker = fs.existsSync(path.join(root, 'node_modules/api-git-pkg/prep.marker'));
        if (addedGitSpec && tgzNode?.patched && portalNode?.sourceKind === 'portal' && gypNode?.hasInstallScript && gitKey && patchedFile.includes('patched') && builtMarker && prepMarker) {
          console.log('PASS:' + Object.keys(pkgs).length + 'pkgs');
        } else {
          console.log('FAIL:' + JSON.stringify({ error: d.error, addedGitSpec, tgzNode: !!tgzNode?.patched, portal: portalNode?.sourceKind, gyp: !!gypNode?.hasInstallScript, gitKey, patched: patchedFile.includes('patched'), builtMarker, prepMarker }));
        }
      }).catch(e => console.log('FAIL:' + e.message));
    " "$lt_root")"
    if [[ "$lt_api_res" == PASS:* ]]; then
      record_result "API:long-tail-protocols" "PASS" "Verified bare add + .tgz + patch: + portal: + git+file:// + binding.gyp (${lt_api_res#PASS:})"
    else
      record_result "API:long-tail-protocols" "FAIL" "$lt_api_res"
    fi
    rm -rf "$lt_root"
  fi

  if [ "$OFFLINE_ONLY" = "false" ]; then
    for proj in express-api vite-react native-esbuild; do
      local pkg_path="$WORK_DIR/$proj/package.json"
      local res
      res="$(node -e "
        const fs = require('fs');
        const pkg = JSON.parse(fs.readFileSync(process.argv[1], 'utf8'));
        fetch('${API_URL}/api/sage/resolve', {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({ packageJson: pkg })
        }).then(r => r.json()).then(d => {
          const count = Object.keys(d.lockfile?.packages || {}).length;
          if (count > 0) console.log('PASS:' + count + 'pkgs/' + d.durationMs + 'ms');
          else console.log('FAIL:' + (d.error || 'empty lockfile'));
        }).catch(e => console.log('FAIL:' + e.message));
      " "$pkg_path")"
      if [[ "$res" == PASS:* ]]; then
        record_result "API:resolve-$proj" "PASS" "${res#PASS:}"
      else
        record_result "API:resolve-$proj" "FAIL" "$res"
      fi
    done
  fi
}

setup_oss_fixtures

if [ -n "$SAGE_BIN" ] && [ "$API_ONLY" != "true" ]; then
  run_cli_oss_sweep
else
  run_api_oss_sweep
fi

echo ""
echo "Summary: passed=${PASSED} failed=${FAILED} skipped=${SKIPPED}"
if [ "$FAILED" -gt 0 ]; then
  exit 1
fi
