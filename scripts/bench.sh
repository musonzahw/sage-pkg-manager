#!/usr/bin/env bash
set -euo pipefail

# Reproducible E2E compatibility & cold/warm install benchmark harness for Sage vs. npm/pnpm/bun.
# Usage: ./scripts/bench.sh [sage-binary-path]

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SAGE_BIN="${1:-}"

if [ -z "$SAGE_BIN" ]; then
  if command -v sage >/dev/null 2>&1; then
    SAGE_BIN="$(command -v sage)"
  elif [ -x "$ROOT_DIR/backend/sage-rust/target/release/sage" ]; then
    SAGE_BIN="$ROOT_DIR/backend/sage-rust/target/release/sage"
  fi
fi

echo "==> Sage E2E Compatibility & Benchmark Harness"
echo "    Host: $(uname -s) $(uname -m)"
echo "    Node: $(command -v node >/dev/null 2>&1 && node -v || echo 'missing')"
echo "    npm:  $(command -v npm >/dev/null 2>&1 && npm -v || echo 'missing')"
echo "    pnpm: $(command -v pnpm >/dev/null 2>&1 && pnpm -v || echo 'missing')"
echo "    bun:  $(command -v bun >/dev/null 2>&1 && bun -v || echo 'missing')"
echo "    sage: ${SAGE_BIN:-not built}"
echo ""

if [ -n "$SAGE_BIN" ]; then
  "$SAGE_BIN" bench --compare
  exit 0
fi

if ! command -v node >/dev/null 2>&1; then
  echo "Error: Node.js is required when prebuilt 'sage' binary is not present." >&2
  exit 1
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/sage-bench-XXXXXX")"
trap 'rm -rf "$WORK_DIR"' EXIT

mkdir -p "$WORK_DIR/vendor/package/lib"
cat > "$WORK_DIR/vendor/package/package.json" <<'EOF'
{
  "name": "bench-kit",
  "version": "1.0.0",
  "license": "MIT"
}
EOF
for i in $(seq 0 29); do
  printf 'exports.id = %d; exports.payload = "%s";\n' "$i" "sage-bench-fixture" > "$WORK_DIR/vendor/package/lib/mod-$i.js"
done
KIT_TGZ="$WORK_DIR/vendor/bench-kit-1.0.0.tgz"
tar -czf "$KIT_TGZ" -C "$WORK_DIR/vendor" package

now_ms() {
  node -e 'console.log((Number(process.hrtime.bigint()) / 1e6).toFixed(2))'
}

echo "Measuring 31-file local .tgz offline cold & warm install times:"
for tool in npm pnpm bun; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    printf "  %-8s not installed\n" "$tool"
    continue
  fi

  proj_dir="$WORK_DIR/proj-$tool"
  cache_dir="$WORK_DIR/cache-$tool"
  mkdir -p "$proj_dir" "$cache_dir"
  cat > "$proj_dir/package.json" <<EOF
{
  "name": "bench-$tool",
  "version": "1.0.0",
  "private": true,
  "dependencies": {
    "bench-kit": "file:$KIT_TGZ"
  }
}
EOF

  t0="$(now_ms)"
  case "$tool" in
    npm)  (cd "$proj_dir" && npm install --offline --ignore-scripts --no-audit --no-fund --cache "$cache_dir" >/dev/null 2>&1 || true) ;;
    pnpm) (cd "$proj_dir" && pnpm install --ignore-scripts --store-dir "$cache_dir" >/dev/null 2>&1 || true) ;;
    bun)  (cd "$proj_dir" && BUN_INSTALL_CACHE_DIR="$cache_dir" bun install --ignore-scripts --no-cache >/dev/null 2>&1 || true) ;;
  esac
  t1="$(now_ms)"
  cold_ms="$(node -e "console.log(($t1 - $t0).toFixed(2))")"

  rm -rf "$proj_dir/node_modules"
  t2="$(now_ms)"
  case "$tool" in
    npm)  (cd "$proj_dir" && npm install --offline --ignore-scripts --no-audit --no-fund --cache "$cache_dir" >/dev/null 2>&1 || true) ;;
    pnpm) (cd "$proj_dir" && pnpm install --offline --ignore-scripts --store-dir "$cache_dir" >/dev/null 2>&1 || true) ;;
    bun)  (cd "$proj_dir" && BUN_INSTALL_CACHE_DIR="$cache_dir" bun install --ignore-scripts >/dev/null 2>&1 || true) ;;
  esac
  t3="$(now_ms)"
  warm_ms="$(node -e "console.log(($t3 - $t2).toFixed(2))")"

  printf "  %-8s cold: %8s ms   warm: %8s ms\n" "$tool" "$cold_ms" "$warm_ms"
done

echo ""
echo "Build Rust binary with 'cd sage-rust && cargo build --release' and run 'sage bench --compare' for full 12-scenario suite."
