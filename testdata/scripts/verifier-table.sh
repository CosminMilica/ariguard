#!/usr/bin/env bash
# Render the per-kernel verifier stats JSON (TestVerifierStats, ARIGUARD_VERIFIER_OUT)
# as one program x kernel markdown table. Usage: verifier-table.sh bin/verifier/*.json
set -euo pipefail

files=()
for f in "$@"; do
  [[ -e $f ]] && files+=("$f")
done
if ((${#files[@]} == 0)); then
  echo "No verifier stats found."
  exit 0
fi

jq -rs '
  def order: .kernel | if test("^[0-9.]+$") then [0, (split(".") | map(tonumber))] elif . == "stable" then [1] else [2] end;
  def cell($leg; $p):
    ([$leg.programs[] | select(.program == $p)] | first) as $s
    | ([$leg.violations[]? | select(.program == $p)] | length > 0) as $bad
    | (if $s == null then "-"
       elif $s.error then "load failed"
       elif $s.skipped then "skipped"
       else "\($s.insns) (\(($s.insns / 1000 | round) / 10)%)" end)
    | if $bad then "❌ " + . else . end;
  sort_by(order) as $legs
  | ($legs | map(.programs[].program) | unique) as $progs
  | "## Verifier stats", "",
    "Processed insns per program (% of the 1M limit). Ceiling 70% on every kernel; >15% and >2,000-insn regression vs baseline on kernels marked *.", "",
    "| program | " + ($legs | map(.kernel + (if .baselined then "*" else "" end) + " (" + .release + ")") | join(" | ")) + " |",
    "|---|" + ($legs | map("---:") | join("|")) + "|",
    ($progs[] as $p | "| `\($p)` | " + ($legs | map(cell(.; $p)) | join(" | ")) + " |"),
    "",
    ($legs[] | .kernel as $k | .violations[]? | "- ❌ \($k): `\(.program)`: \(.reason)")
' "${files[@]}"
