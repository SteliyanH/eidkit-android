#!/usr/bin/env bash
#
# no-card-constants.sh — the mechanical guard.
#
# This repository is public. Card-specific identifiers, key references and
# status-word reinterpretations live only in the private profiles of consuming
# applications. This script is what makes that a property of the repository
# rather than an intention.
#
# It scans the working tree, and every commit reachable from ANY ref together
# with every commit message, because `git rm` removes nothing from a published
# history and a constant on a side branch is just as published as one on main.
#
# HOW IT IS PUT TOGETHER
#   tools/card-constants.rules    the forbidden SHAPES, as data. Unlike the iOS
#                                 twin's file, it names no card constant — see
#                                 the header there for the decision and its cost.
#   tools/lib/scan.pl             the matching engine
#   tools/constants-allowlist.txt exemptions, exact path and named value
#   tools/scanner-tests/          two corpora the gate is checked against on
#                                 every run, before it is trusted with the repo
#
# THE SELF-TEST IS NOT OPTIONAL, AND THERE ARE TWO OF THEM.
#
#   1. rules.test + fire/ + pass/           proves the matching ENGINE works, in
#                                           every spelling, with invented values.
#   2. card-constants.rules + live-fire/    proves THIS REPOSITORY'S OWN RULES
#      + live-pass/                         fire, and that the things they must
#                                           not fire on stay silent.
#
# The second exists because the first cannot see a rules file that stopped
# matching. Both are carried forward from what the iOS twin paid for: an
# earlier guard there claimed to catch a constant in "ANY spelling" and in fact
# matched only 0x-prefixed bytes and same-line bracketed decimals, so a file
# path written as UInt8(171), UInt8(1), ... went straight through and it
# reported clean for months; and a second gate there, pointed at a directory
# that did not exist, swallowed the failure, printed nothing and exited 0.
#
# THE WORKED EXAMPLE ABOVE IS AN INVENTED VALUE — see the note in
# tools/lib/scan.pl. A GUARD MUST NOT CONTAIN WHAT IT GUARDS AGAINST, and its
# comments are part of the guard.
#
# EVERY EDGE FAILS CLOSED. A missing rules file, an unreadable engine, an empty
# corpus, a `git ls-files` that fails, a scan that reads fewer records than the
# producer emitted — every one of them is a hard, non-zero exit. NONE of them
# is a skip. A guard that is trusted and does not work is worse than no guard.
#
# WHY THERE IS AN ALLOWLIST
# Some byte sequences are generic ISO 7816-4 or BSI TR-03110 protocol and appear
# legitimately in specification citations. A gate that fires on those is a gate
# people learn to pass with --no-verify. So rules honour an inline `spec-cite`
# marker, and an allowlist entry must name an EXACT path and the SPECIFIC value
# it exempts — never a whole file.
#
# Usage:
#   tools/no-card-constants.sh              self-tests, then tree and history
#   tools/no-card-constants.sh --tree       self-tests, then working tree only
#   tools/no-card-constants.sh --history    self-tests, then history only
#   tools/no-card-constants.sh --self-test  the corpora only
#   tools/no-card-constants.sh --reflog     additionally scan unreachable
#                                           objects named by the reflog
#
# Environment:
#   EIDKIT_EXTRA_RULES=<path>   an ADDITIONAL rules file, appended to this
#                               repository's own. Its format is the iOS twin's,
#                               so a private denylist can be run against this
#                               tree without living in it. If the variable is
#                               set and the file cannot be read, the gate FAILS
#                               rather than quietly scanning without it.
#
# Exit status: 0 clean, 1 on any real hit or self-test failure, 2 on a usage or
# environment error.
#
# SPDX-License-Identifier: MIT

set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)" || exit 2
cd "$REPO_ROOT" || exit 2

SCANNER="tools/lib/scan.pl"
RULES="tools/card-constants.rules"
ALLOWLIST="tools/constants-allowlist.txt"
TESTS="tools/scanner-tests"

# Corpus floors. A corpus that shrank is a corpus someone deleted a case from;
# a corpus that is EMPTY makes the self-test pass by checking nothing, which is
# the failure this whole file is written against. Raise these when you add
# fixtures.
ENGINE_FIRE_FLOOR=30
ENGINE_PASS_FLOOR=12
LIVE_FIRE_FLOOR=14
LIVE_PASS_FLOOR=11
# The tree cannot plausibly be smaller than this and still be this repository.
TREE_FILE_FLOOR=20

# These carry the forbidden values or the matching logic by construction and
# are excluded everywhere, in the tree and in the history.
EXCLUDED_RE='^(tools/no-card-constants\.sh|tools/card-constants\.rules|tools/lib/scan\.pl|tools/constants-allowlist\.txt|tools/scanner-tests/.*)$'

MODE="all"
SCAN_REFLOG=0
for arg in "$@"; do
    case "$arg" in
        --tree)      MODE="tree" ;;
        --history)   MODE="history" ;;
        --self-test) MODE="self-test" ;;
        --reflog)    SCAN_REFLOG=1 ;;
        *) echo "usage: $0 [--tree|--history|--self-test] [--reflog]" >&2; exit 2 ;;
    esac
done

fatal() { echo "no-card-constants: $*" >&2; exit 2; }

command -v perl >/dev/null 2>&1 || fatal "perl is required"
command -v git  >/dev/null 2>&1 || fatal "git is required"
for f in "$SCANNER" "$RULES" "$ALLOWLIST"; do
    [[ -r "$f" ]] || fatal "missing or unreadable $f"
done
[[ -d "$TESTS" ]] || fatal "missing corpus directory $TESTS"

# The effective rules file: this repository's, plus an optional private
# denylist. Concatenated into a temporary file so the engine sees one input and
# so a broken EIDKIT_EXTRA_RULES cannot be mistaken for "no extra rules".
EFFECTIVE_RULES="$(mktemp -t eidkit-rules.XXXXXX)" || fatal "cannot create a temporary file"
trap 'rm -f "$EFFECTIVE_RULES"' EXIT
cat "$RULES" > "$EFFECTIVE_RULES" || fatal "cannot read $RULES"
if [[ -n "${EIDKIT_EXTRA_RULES:-}" ]]; then
    [[ -r "$EIDKIT_EXTRA_RULES" ]] || fatal "EIDKIT_EXTRA_RULES is set to '$EIDKIT_EXTRA_RULES', which cannot be read. Refusing to scan without it."
    printf '\n' >> "$EFFECTIVE_RULES"
    cat "$EIDKIT_EXTRA_RULES" >> "$EFFECTIVE_RULES" || fatal "cannot read $EIDKIT_EXTRA_RULES"
    echo "no-card-constants: additional rules from $EIDKIT_EXTRA_RULES"
fi

scan() { perl "$SCANNER" "$EFFECTIVE_RULES" "$ALLOWLIST"; }

# ---------------------------------------------------------------------------
# Corpus driver. Feeds one fixture through the engine under a chosen path and
# reports whether the expected rule fired.
# ---------------------------------------------------------------------------
# $1 fixture file  $2 synthetic path  $3 rules  $4 allowlist
drive() {
    awk -v p="$2" '{ printf "self-test\t%s\t%d\t%s\n", p, NR, $0 }' "$1" \
        | perl "$SCANNER" "$3" "$4"
}

scope_path() {
    case "$1" in
        src)   echo "eidkit-core/src/main/kotlin/Fixture.kt" ;;
        msg)   echo "COMMIT_MSG" ;;
        doc)   echo "docs/Fixture.md" ;;
        other) echo "build.gradle.kts" ;;
        *)     echo "" ;;
    esac
}

FAILURES=0
CHECKED=0

run_corpus() {
    local fire_dir="$1" pass_dir="$2" rules="$3" allow="$4" label="$5" scoped="$6"
    local fire_floor="$7" pass_floor="$8"
    local f name expected scope path output count

    [[ -r "$rules" ]] || fatal "missing $rules"
    [[ -d "$fire_dir" && -d "$pass_dir" ]] || fatal "missing corpus directories for $label"

    count=$(find "$fire_dir" -name '*.txt' -type f | wc -l | tr -d ' ')
    [[ "$count" -ge "$fire_floor" ]] || {
        echo "no-card-constants: $label fire corpus has $count fixtures, floor is $fire_floor." >&2
        echo "no-card-constants: a corpus that shrank cannot vouch for the engine. Refusing to scan." >&2
        return 1
    }
    count=$(find "$pass_dir" -name '*.txt' -type f | wc -l | tr -d ' ')
    [[ "$count" -ge "$pass_floor" ]] || {
        echo "no-card-constants: $label pass corpus has $count fixtures, floor is $pass_floor." >&2
        return 1
    }

    for f in "$fire_dir"/*.txt; do
        [[ -e "$f" ]] || continue
        [[ -s "$f" ]] || { echo "SELF-TEST FAIL [$label]: $(basename "$f") is empty"; FAILURES=$((FAILURES + 1)); continue; }
        CHECKED=$((CHECKED + 1))
        name="$(basename "$f")"
        expected="${name%%__*}"
        if [[ "$scoped" == "scoped" ]]; then
            scope="${name#*__}"; scope="${scope%%__*}"
            path="$(scope_path "$scope")"
            [[ -n "$path" ]] || { echo "SELF-TEST FAIL [$label]: $name names no known scope"; FAILURES=$((FAILURES + 1)); continue; }
        else
            path="$f"
        fi
        output="$(drive "$f" "$path" "$rules" "$allow")"
        if [[ -z "$output" ]]; then
            echo "SELF-TEST FAIL [$label]: $name should have fired [$expected] and did not"
            FAILURES=$((FAILURES + 1))
        elif ! grep -q "\[$expected:" <<<"$output"; then
            echo "SELF-TEST FAIL [$label]: $name fired, but not for [$expected]:"
            sed 's/^/    /' <<<"$output"
            FAILURES=$((FAILURES + 1))
        fi
    done

    for f in "$pass_dir"/*.txt; do
        [[ -e "$f" ]] || continue
        [[ -s "$f" ]] || { echo "SELF-TEST FAIL [$label]: $(basename "$f") is empty"; FAILURES=$((FAILURES + 1)); continue; }
        CHECKED=$((CHECKED + 1))
        name="$(basename "$f")"
        if [[ "$scoped" == "scoped" ]]; then
            scope="${name#*__}"; scope="${scope%%__*}"
            path="$(scope_path "$scope")"
            [[ -n "$path" ]] || { echo "SELF-TEST FAIL [$label]: $name names no known scope"; FAILURES=$((FAILURES + 1)); continue; }
        else
            path="$f"
        fi
        output="$(drive "$f" "$path" "$rules" "$allow")"
        if [[ -n "$output" ]]; then
            echo "SELF-TEST FAIL [$label]: $name should have stayed clean but fired:"
            sed 's/^/    /' <<<"$output"
            FAILURES=$((FAILURES + 1))
        fi
    done
    return 0
}

self_test() {
    FAILURES=0
    CHECKED=0
    run_corpus "$TESTS/fire" "$TESTS/pass" "$TESTS/rules.test" "$TESTS/allowlist.test" \
               "engine" "unscoped" "$ENGINE_FIRE_FLOOR" "$ENGINE_PASS_FLOOR" || return 1
    run_corpus "$TESTS/live-fire" "$TESTS/live-pass" "$RULES" "$ALLOWLIST" \
               "live rules" "scoped" "$LIVE_FIRE_FLOOR" "$LIVE_PASS_FLOOR" || return 1

    if [[ $FAILURES -ne 0 ]]; then
        echo "no-card-constants: SELF-TEST FAILED ($FAILURES of $CHECKED). The guard is not trustworthy; refusing to scan." >&2
        return 1
    fi
    echo "no-card-constants: self-test passed ($CHECKED fixtures, two corpora)"
    return 0
}

# ---------------------------------------------------------------------------
# Record producers. Each writes its record count to the file named by $1, so
# the caller can hand the engine a floor and the engine can refuse a scan that
# read less than was produced.
# ---------------------------------------------------------------------------
emit_tree() {
    local countfile="$1" n=0
    # NUL-DELIMITED, THROUGH A FILE AND NOT THROUGH A VARIABLE. A bash variable
    # cannot hold a NUL byte, so `files="$(git ls-files -z)"` silently yields an
    # empty string and the loop below reads nothing — which the record floor
    # caught on the first run of this gate, reporting "scanned only 0 tracked
    # text files" instead of "clean". That is the floor doing its whole job.
    local listing
    listing="$(mktemp -t eidkit-listing.XXXXXX)" || fatal "cannot create a temporary file"
    # TRACKED **AND UNTRACKED-BUT-NOT-IGNORED**. `git ls-files` alone lists only
    # tracked files, so a NEW file that had not been staged yet was never
    # scanned and the gate reported clean over a file it had not read. Proven:
    # a forbidden byte run in an unstaged new file exited 0; `git add` and the
    # same gate exited 1. That is the failure this whole guard exists to
    # prevent, in the guard itself — a scan that reports on what it happens to
    # have been handed rather than on what is there.
    git ls-files -z > "$listing" || { rm -f "$listing"; fatal "git ls-files failed; refusing to report a clean tree"; }
    git ls-files -z --others --exclude-standard >> "$listing" || { rm -f "$listing"; fatal "git ls-files --others failed; refusing to report a clean tree"; }
    local path
    while IFS= read -r -d "" path; do
        [[ "$path" =~ $EXCLUDED_RE ]] && continue
        [[ -r "$path" ]] || fatal "$path is tracked but unreadable; refusing to skip it"
        if ! file --mime "$path" 2>/dev/null | grep -q 'charset=binary'; then
            awk -v p="$path" '{ printf "tree\t%s\t%d\t%s\n", p, NR, $0 }' "$path" || fatal "cannot read $path"
            n=$((n + 1))
        fi
    done < "$listing"
    rm -f "$listing"
    echo "$n" > "$countfile"
}

# Added lines across every commit reachable from ANY ref. --all matters: an
# earlier iOS version walked HEAD ancestry only, so a constant on a side branch
# was invisible to it.
emit_history() {
    git log $1 -p --no-color --no-merges --unified=0 --format='%n@@COMMIT@@ %H' \
    | awk '
        /^@@COMMIT@@ / { commit = substr($0, 12); next }
        /^\+\+\+ b\// { path = substr($0, 7); next }
        /^\+\+\+ \/dev\/null/ { path = ""; next }
        /^\+/ && !/^\+\+\+/ {
            if (path != "") {
                printf "history(%s)\t%s\t0\t%s\n", substr(commit, 1, 8), path, substr($0, 2)
            }
        }
    '
}

emit_commit_messages() {
    git log $1 --no-color --format='%H%x01%B%x02' \
    | awk 'BEGIN { RS = "\002" }
           NF {
               split($0, parts, "\001")
               n = split(parts[2], lines, "\n")
               for (i = 1; i <= n; i++) {
                   if (lines[i] != "") {
                       printf "commit-message(%s)\tCOMMIT_MSG\t%d\t%s\n", substr(parts[1], 1, 8), i, lines[i]
                   }
               }
           }'
}

drop_excluded() {
    awk -F'\t' -v re="$EXCLUDED_RE" '$2 !~ re'
}

# ---------------------------------------------------------------------------

if ! self_test; then exit 1; fi
[[ "$MODE" == "self-test" ]] && exit 0

git rev-parse --git-dir >/dev/null 2>&1 || fatal "not a git repository; the history scan is not optional"

STATUS=0

if [[ "$MODE" == "tree" || "$MODE" == "all" ]]; then
    echo "no-card-constants: scanning working tree"
    COUNTFILE="$(mktemp -t eidkit-count.XXXXXX)" || fatal "cannot create a temporary file"
    RECORDS="$(mktemp -t eidkit-records.XXXXXX)" || fatal "cannot create a temporary file"
    emit_tree "$COUNTFILE" > "$RECORDS" || exit 2
    FILES_SCANNED="$(cat "$COUNTFILE")"
    LINES_SCANNED="$(wc -l < "$RECORDS" | tr -d ' ')"
    if [[ "$FILES_SCANNED" -lt "$TREE_FILE_FLOOR" ]]; then
        rm -f "$COUNTFILE" "$RECORDS"
        fatal "scanned only $FILES_SCANNED tracked text files, floor is $TREE_FILE_FLOOR. A scan that read almost nothing is not a clean scan."
    fi
    echo "no-card-constants: $FILES_SCANNED files, $LINES_SCANNED lines"
    SCAN_RECORD_FLOOR="$LINES_SCANNED" scan < "$RECORDS"
    case $? in
        0) ;;
        1) STATUS=1 ;;
        *) rm -f "$COUNTFILE" "$RECORDS"; fatal "the engine failed its own record floor on the working tree" ;;
    esac
    rm -f "$COUNTFILE" "$RECORDS"
fi

if [[ "$MODE" == "history" || "$MODE" == "all" ]]; then
    if git rev-parse --verify --quiet HEAD >/dev/null 2>&1; then
        echo "no-card-constants: scanning history of all refs"
        RECORDS="$(mktemp -t eidkit-history.XXXXXX)" || fatal "cannot create a temporary file"
        { emit_history "--all"; emit_commit_messages "--all"; } | drop_excluded > "$RECORDS" || exit 2
        LINES_SCANNED="$(wc -l < "$RECORDS" | tr -d ' ')"
        if [[ "$LINES_SCANNED" -lt 1 ]]; then
            rm -f "$RECORDS"
            fatal "HEAD exists but the history scan produced no records. Refusing to report clean."
        fi
        echo "no-card-constants: $LINES_SCANNED history lines"
        SCAN_RECORD_FLOOR="$LINES_SCANNED" scan < "$RECORDS"
        case $? in
            0) ;;
            1) STATUS=1 ;;
            *) rm -f "$RECORDS"; fatal "the engine failed its own record floor on the history" ;;
        esac
        rm -f "$RECORDS"

        if [[ $SCAN_REFLOG -eq 1 ]]; then
            echo "no-card-constants: scanning unreachable objects named by the reflog"
            if ! { emit_history "--all --reflog"; emit_commit_messages "--all --reflog"; } | drop_excluded | scan; then
                STATUS=1
            fi
        fi
    else
        # An unborn HEAD is the one legitimate empty history: a repository with
        # no commits yet. Say so out loud rather than printing "clean".
        echo "no-card-constants: no commits yet, history scan has nothing to read"
    fi
fi

if [[ $STATUS -ne 0 ]]; then
    cat >&2 <<'EOF'

no-card-constants: FAILED.

A card-specific constant, or an unexplained byte literal, is present. This
repository is public and must carry none: the real profile lives only in the
private application repositories.

If a hit is a genuine specification citation rather than card knowledge, add an
inline `spec-cite` marker on the line, or an entry to
tools/constants-allowlist.txt naming the exact path and the specific value.
Do not widen a rule, and do not exempt a whole file, to make a real hit
disappear.

A hit reported against history cannot be fixed by editing the working tree.
Report it; do not rewrite history on your own initiative.
EOF
    exit 1
fi

echo "no-card-constants: clean"
exit 0
