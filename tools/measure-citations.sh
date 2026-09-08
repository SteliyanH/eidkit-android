#!/usr/bin/env bash
#
# measure-citations.sh — COUNTS what the allowlist header used to REMEMBER.
#
# tools/constants-allowlist.txt used to state, in prose, how
# many entries it holds and how many inline `spec-cite` markers answer for the
# rest. Its header said "No entries" while the file held dozens. That had been
# true once; the tree moved and the prose did not. The iOS twin's NOTICE carried
# the same defect twice over, in the file that certifies the repository's claims.
#
# That is not a proofreading failure, it is a design failure, and the design
# fix is that NO DOCUMENT IN THIS REPOSITORY STATES THESE NUMBERS ANY MORE.
# They are derived here, from the tree, on demand. A number nobody has to
# remember cannot go stale.
#
# This is NOT a gate. It asserts nothing and it has no floor: there is no
# correct number of citations, only a correct number of UNEXPLAINED bytes, and
# tools/no-card-constants.sh is what holds that at zero. This script exists so
# that a reader who wants the figures gets them measured rather than recalled.
#
# It still FAILS CLOSED, for the reason every tool here does: a measurement
# that silently reads nothing prints a small number, and a small number reads
# like a real answer. A missing directory, a missing allowlist or a `grep` that
# cannot run is a hard, non-zero exit, never a zero.
#
# Usage: tools/measure-citations.sh
# Exit status: 0 measured; 2 the tree is not in a state that can be measured.
#
# SPDX-License-Identifier: MIT

set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)" || exit 2
cd "$REPO_ROOT" || exit 2

fatal() { echo "measure-citations: $*" >&2; exit 2; }

SOURCE_DIRS=("eidkit-core/src" "eidkit-android/src")
ALLOWLIST="tools/constants-allowlist.txt"
MARKER="spec-cite"

for d in "${SOURCE_DIRS[@]}"; do
    [[ -d "$d" ]] || fatal "no $d directory here; refusing to report a measurement of nothing"
done
[[ -r "$ALLOWLIST"  ]] || fatal "cannot read $ALLOWLIST; refusing to report a measurement of nothing"

# Markers, and the files carrying them. `grep -o` counts OCCURRENCES, which is
# the figure that matters: two markers on one line are two clauses cited.
MARKERS="$(grep -ro -- "$MARKER" "${SOURCE_DIRS[@]}" | wc -l | tr -d ' ')" || fatal "grep failed over ${SOURCE_DIRS[*]}"
MARKER_FILES="$(grep -rl -- "$MARKER" "${SOURCE_DIRS[@]}" | wc -l | tr -d ' ')" || fatal "grep failed over ${SOURCE_DIRS[*]}"

# An allowlist entry is a line that is neither blank nor a comment. The format
# is <rule>|<exact path>|<value>|<reason>, so every entry carries a separator.
ENTRIES="$(grep -cE '^[^#[:space:]].*\|' "$ALLOWLIST")" || ENTRIES="0"
COMMENTED="$(grep -cE '^#' "$ALLOWLIST")" || COMMENTED="0"

# A tree that produced nothing at all is a broken measurement, not a clean one.
if [[ "$MARKERS" -eq 0 && "$ENTRIES" -eq 0 ]]; then
    fatal "measured no markers AND no allowlist entries. That is not a plausible state for this repository; something is not being read."
fi

echo "measure-citations: measured $(date -u '+%Y-%m-%d') from the working tree"
printf '  %-46s %s\n' "inline '$MARKER' markers in ${SOURCE_DIRS[*]}" "$MARKERS"
printf '  %-46s %s\n' "files carrying at least one"          "$MARKER_FILES"
printf '  %-46s %s\n' "entries in $ALLOWLIST"                "$ENTRIES"
printf '  %-46s %s\n' "comment lines in the same file"       "$COMMENTED"
echo
echo "measure-citations: do not copy these into NOTICE or into any header."
echo "measure-citations: the allowlist header names this script precisely so that it does not have to."
exit 0
