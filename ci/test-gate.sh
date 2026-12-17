#!/usr/bin/env bash
# Tests for ci/gate.sh: what must block a release, what must not, and that a
# report the gate cannot read fails it instead of passing with nothing found.
#
#   ci/test-gate.sh
set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
failures=0

trivy() { # severity fixed-version ("" for no fix), or nothing for a clean report
  local vulns='[]'
  [[ $# -gt 0 ]] && vulns=$(jq -n --arg s "$1" --arg f "$2" \
    '[{VulnerabilityID: "CVE-2099-0001", Severity: $s, PkgName: "libexample", InstalledVersion: "1.0", FixedVersion: $f}]')
  jq -n --argjson v "$vulns" '{SchemaVersion: 2, ArtifactName: "test", Results: [{Target: "t", Vulnerabilities: $v}]}'
}
grype() { # severity fix-state, or nothing for a clean report
  local matches='[]'
  [[ $# -gt 0 ]] && matches=$(jq -n --arg s "$1" --arg st "$2" \
    '[{vulnerability: {id: "GHSA-test-0001", severity: $s, fix: {state: $st, versions: ["1.1"]}},
       relatedVulnerabilities: [{id: "CVE-2099-0002"}], artifact: {name: "libother", version: "1.0"}}]')
  jq -n --argjson m "$matches" '{matches: $m, descriptor: {name: "grype", version: "test"}}'
}

run() { # name expected-exit trivy-json grype-json [allowlist-text]
  local name=$1 want=$2 dir got
  dir=$(mktemp -d -p "$tmp")
  [[ $3 != MISSING ]] && printf '%s' "$3" > "$dir/trivy.json"
  [[ $4 != MISSING ]] && printf '%s' "$4" > "$dir/grype.json"
  printf '%s\n' "${5:-}" > "$dir/allow.txt"
  "$here/gate.sh" "$dir" "$dir/allow.txt" >/dev/null 2>&1
  got=$?
  if [[ $got == "$want" ]]; then echo "PASS  $name"; else echo "FAIL  $name: exit $got, want $want"; failures=$((failures + 1)); fi
}

future=$(date -u -d '+30 days' +%F)
past=$(date -u -d '-1 day' +%F)

run "clean reports pass"                         0 "$(trivy)" "$(grype)"
run "Trivy HIGH with a fix blocks"               1 "$(trivy HIGH 1.1)" "$(grype)"
run "Trivy CRITICAL with a fix blocks"           1 "$(trivy CRITICAL 1.1)" "$(grype)"
run "Trivy HIGH without a fix is reported only"  0 "$(trivy HIGH "")" "$(grype)"
run "Trivy MEDIUM with a fix passes"             0 "$(trivy MEDIUM 1.1)" "$(grype)"
run "Grype Critical with a fix blocks"           1 "$(trivy)" "$(grype Critical fixed)"
run "Grype High without a fix is reported only"  0 "$(trivy)" "$(grype High not-fixed)"
run "an allowlisted ID is waived"                0 "$(trivy HIGH 1.1)" "$(grype)" "CVE-2099-0001 $future accepted for the test"
run "a Grype finding is waived by its alias"     0 "$(trivy)" "$(grype High fixed)" "CVE-2099-0002 $future accepted for the test"
run "an expired waiver no longer applies"        1 "$(trivy HIGH 1.1)" "$(grype)" "CVE-2099-0001 $past accepted for the test"
run "a waiver without a reason does not apply"   1 "$(trivy HIGH 1.1)" "$(grype)" "CVE-2099-0001 $future"
run "a missing Trivy report fails"               2 MISSING "$(grype)"
run "a missing Grype report fails"               2 "$(trivy)" MISSING
run "a truncated Trivy report fails"             2 '{"SchemaVersion": 2, "ArtifactName": "test", "Results": [{"Vulnerab' "$(grype)"
run "an error message as the Trivy report fails" 2 'FATAL: scan interrupted' "$(grype)"
run "an empty object as the Trivy report fails"  2 '{}' "$(grype)"
run "JSON of another shape as Grype's fails"     2 "$(trivy)" '{"error": "x"}'
run "a Trivy report as Grype's fails"            2 "$(trivy)" "$(trivy)"

if (( failures )); then echo "test-gate.sh: $failures failure(s)"; exit 1; fi
echo "test-gate.sh: all checks passed"
