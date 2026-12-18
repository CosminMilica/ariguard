#!/usr/bin/env bash
# Conventional Commits for AriGuard.
#   testdata/scripts/commits.sh check <range>   fails on a commit header that is not "type(scope)!: subject"
#   testdata/scripts/commits.sh next-version    prints the next version from the commits since the last vX.Y.Z
#                                               tag, or nothing when none is a feat, fix, perf, revert or breaking
set -euo pipefail

TYPES='build|chore|ci|docs|feat|fix|perf|refactor|revert|test'
HEADER="^($TYPES)(\([^)]+\))?(!)?: [^ ].*"
MAX_HEADER=100

# Each non-merge commit of the range as "<sha> <header>\x1f<body>\x1e".
commits() {
  git log --no-merges --format='%h %s%x1f%b%x1e' "$@"
}

check() {
  local range=$1 failed=0 record sha header
  while IFS= read -r -d $'\x1e' record; do
    record=${record#$'\n'}
    [ -n "$record" ] || continue
    sha=${record%% *}
    header=${record#* }
    header=${header%%$'\x1f'*}
    if ! printf '%s' "$header" | grep -Eq "$HEADER"; then
      echo "::error::$sha \"$header\" is not \"type(scope): subject\" with a type out of ${TYPES//|/, }"
      failed=1
    elif [ "${#header}" -gt "$MAX_HEADER" ]; then
      echo "::error::$sha \"$header\" is longer than $MAX_HEADER characters"
      failed=1
    fi
  done < <(commits "$range")
  [ "$failed" -eq 0 ] && echo "Every commit in $range follows Conventional Commits."
  return "$failed"
}

next_version() {
  local last range bump=0 record header body major minor patch
  last=$(git describe --tags --abbrev=0 --match 'v[0-9]*.[0-9]*.[0-9]*' 2>/dev/null || true)
  if [ -n "$last" ]; then range="$last..HEAD"; else range=HEAD; last=v0.0.0; fi
  while IFS= read -r -d $'\x1e' record; do
    record=${record#$'\n'}
    [ -n "$record" ] || continue
    header=${record#* }
    header=${header%%$'\x1f'*}
    body=${record#*$'\x1f'}
    if printf '%s' "$header" | grep -Eq "^($TYPES)(\([^)]*\))?!: " || printf '%s\n' "$body" | grep -Eq '^BREAKING[ -]CHANGE: '; then
      bump=3
    elif printf '%s' "$header" | grep -Eq '^feat(\([^)]*\))?: '; then
      [ "$bump" -ge 2 ] || bump=2
    elif printf '%s' "$header" | grep -Eq '^(fix|perf|revert)(\([^)]*\))?: '; then
      [ "$bump" -ge 1 ] || bump=1
    fi
  done < <(commits "$range")
  IFS=. read -r major minor patch <<<"${last#v}"
  case $bump in
    3) echo "$((major + 1)).0.0" ;;
    2) echo "$major.$((minor + 1)).0" ;;
    1) echo "$major.$minor.$((patch + 1))" ;;
  esac
}

case ${1:-} in
  check) check "${2:?usage: testdata/scripts/commits.sh check <range>}" ;;
  next-version) next_version ;;
  *) echo "usage: testdata/scripts/commits.sh check <range> | next-version" >&2; exit 2 ;;
esac
