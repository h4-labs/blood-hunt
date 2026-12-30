#!/usr/bin/env bash
set -euo pipefail
export PATH="$HOME/.blood/bin:$PATH"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
run_case() {
  local name="$1" caps="$2" body="$3" expect="$4"
  local dir="$TMP/$name"; mkdir -p "$dir"
  cat > "$dir/package.blood" <<EOF
Package {
    name: "$name"
    entry: "main"
    caps: [$caps]
    test_caps: [$caps]
}
EOF
  printf '%s\n' "$body" > "$dir/main.blood"
  set +e
  local out; out=$(cd "$dir" && blood check --json 2>&1)
  local rc=$?
  set -e
  [ "$rc" -ne 0 ] || { echo "FAIL [$name]: expected rejection"; exit 1; }
  echo "$out" | grep -q "$expect" || { echo "FAIL [$name]: missing $expect: $out"; exit 1; }
  echo "PASS [$name]: rejected with $expect"
}
run_case "core_fs" "" 'pub fn main() -> u8 needs { std.sys.Fs } { 0u8 }' "service_wiring"
run_case "core_net" "" 'pub fn main() -> u8 needs { std.sys.Net } { 0u8 }' "service_wiring"
run_case "core_proc" "" 'pub fn main() -> u8 needs { std.sys.Process } { 0u8 }' "service_wiring"
run_case "core_env" "" 'pub fn main() -> u8 needs { std.sys.Env } { 0u8 }' "service_wiring"
run_case "core_stdio" "" 'pub fn main() -> u8 needs { std.sys.Stdio } { 0u8 }' "service_wiring"
run_case "cli_net" ".Fs, .Stdio, .Env" 'pub fn main() -> u8 needs { std.sys.Net } { 0u8 }' "service_wiring"
run_case "cli_proc" ".Fs, .Stdio, .Env" 'pub fn main() -> u8 needs { std.sys.Process } { 0u8 }' "service_wiring"
run_case "cli_clock" ".Fs, .Stdio, .Env" 'pub fn main() -> u8 needs { std.sys.Clock } { 0u8 }' "service_wiring"
run_case "cli_random" ".Fs, .Stdio, .Env" 'pub fn main() -> u8 needs { std.sys.Random } { 0u8 }' "service_wiring"
echo "ALL 9 LEAK CONTROLS PASSED"
