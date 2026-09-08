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
# THE SCRIPT, THE ENGINE AND THE RULES FILE ARE ALL IN SCOPE OF THIS SCAN. They
# used to be excluded from it, along with the allowlist and the corpus — five
# paths, inherited from the iOS twin, where four of the five existed only
# because that twin's rules NAMED the values. These rules never have. Two
# exclusions remain, each justified where EXCLUDED_RE is declared, each PRINTED
# on every run, and neither hidden from a private denylist.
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
# THE VALUES ARE QUOTED ON PURPOSE. Unquoted, a bare two- or three-digit floor
# is a decimal byte sitting where a byte value sits, and several in a row
# reassemble over the engine's rolling window into a byte run that this script's
# own guardByteRun rule now reports. Quoting them is the honest fix; an
# allowlist entry naming the reassembled value would have to be rewritten every
# time a floor moved.
ENGINE_FIRE_FLOOR="32"
ENGINE_PASS_FLOOR="14"
LIVE_FIRE_FLOOR="16"
LIVE_PASS_FLOOR="12"
# The tree cannot plausibly be smaller than this and still be this repository.
#
# SET CLOSE TO THE MEASURED TREE, AND RAISE IT WITH THE TREE. It was 20 against
# a tree the scanner measured in the hundreds — a floor most of the repository
# could vanish underneath while the gate printed "clean" — and the record floor
# that caught `git ls-files -z` being read into a bash variable, on this gate's
# very first run, is the reason a floor exists at all. A loose floor is not a
# lenient floor, it is an ABSENT one: the failure it is written against is a
# listing that stops producing paths, and that failure does not stop at whatever
# number somebody once felt safe about. It is now within about fifteen per cent
# of measured. NOTE THAT THE COUNT COVERS THE WHOLE LISTING, INCLUDING THE
# RECORDS DROPPED LATER BY EXCLUDED_RE — the exclusion moved downstream so a
# private denylist could still read them, which raised this number without a
# single new file appearing. The scanner prints the count on every run, so
# re-measuring is free.
TREE_FILE_FLOOR="163"

# ── THE EXCLUSIONS: TWO PATHS, EACH JUSTIFIED ON ITS OWN ───────────────────
#
# IT USED TO BE FIVE, AND FIVE IS THE SHAPE OF THIS PROJECT'S ONLY REAL LEAK.
# This script, the engine, the rules file, the allowlist and the corpus were all
# invisible to every scan. On the iOS twin four of those five existed only
# because the rules file NAMED the forbidden values — a scanner cannot report
# its own denylist — and so the complete card specification sat in the one file
# no gate could see, was committed, and was published, while six green gates
# reported clean. THESE RULES HAVE NEVER NAMED A VALUE, so four of the five
# exclusions here were never earned; they were inherited from the twin along
# with the comments. This repository nevertheless shipped eleven commits in
# which the engine, this script and the rules file each carried a real
# certificate path in a WORKED EXAMPLE, and nothing could have reported that
# either, for exactly this reason.
#
# The script, the engine and the rules file are all scanned now, in the tree and
# in every commit, by the `guardByteRun` rule in tools/card-constants.rules,
# written for that purpose. Plant a denylist line back into any of them and the
# gate names it. Two remain:
#
#   1. tools/scanner-tests/
#      THE FIXTURE CORPUS. Every fixture in it exists in order to BE a constant
#      the engine is required to find. A corpus that did not carry them would
#      prove nothing, and scanning it would mean the gate reports its own
#      passing test suite on every run. Every value in it is invented.
#
#   2. tools/constants-allowlist.txt
#      THE ALLOWLIST ITSELF. An entry must NAME the value it exempts, so the
#      file carries every exempted value by construction; and a key-reference
#      entry must NAME that rule, so it also carries the words the context rules
#      match on. Every rule it can trip, it trips structurally, for every entry,
#      forever. Self-entries do not converge — the reported value is the whole
#      byte set of the line, so exempting an entry changes the line and
#      therefore the value.
#
# WHAT LIMITS THE DAMAGE, AND IT IS THE PART THAT MATTERS:
#   * two paths, not five, and both short enough to read in full;
#   * the exclusion is PRINTED on every run with the number of paths it removed,
#     so it can never again be silent;
#   * A PRIVATE DENYLIST SUPPLIED THROUGH EIDKIT_EXTRA_RULES IS RUN OVER THE
#     EXCLUDED RECORDS TOO. Neither path is hidden from it. It used to be
#     concatenated onto this repository's rules and run over the ALREADY
#     FILTERED stream, so a private denylist could not reach the two files a
#     real value would most plausibly be smuggled into — and only a denylist
#     could ever have recognised one there in the first place. It is now kept
#     separate and run over everything.
#
# Set this to the empty string to scan both anyway; the script handles that
# correctly and the only cost is the structural noise described above.
EXCLUDED_RE='^tools/(scanner-tests/|constants-allowlist\.txt$)'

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

# The private denylist, if one was supplied. IT IS KEPT SEPARATE from this
# repository's rules rather than concatenated onto them, because it is run over
# a different — larger — set of records: everything, with no exclusion at all.
# Concatenating them, as this script used to, meant the private rules inherited
# this repository's exclusions and could not see the fixture corpus or the
# allowlist. A broken EIDKIT_EXTRA_RULES is still a hard failure and never
# "no extra rules".
EXTRA_RULES=""
if [[ -n "${EIDKIT_EXTRA_RULES:-}" ]]; then
    [[ -r "$EIDKIT_EXTRA_RULES" ]] || fatal "EIDKIT_EXTRA_RULES is set to '$EIDKIT_EXTRA_RULES', which cannot be read. Refusing to scan without it."
    EXTRA_RULES="$EIDKIT_EXTRA_RULES"
    echo "no-card-constants: additional rules from $EXTRA_RULES, applied to every record without exception"
fi

scan()       { perl "$SCANNER" "$RULES" "$ALLOWLIST"; }
scan_extra() { perl "$SCANNER" "$EXTRA_RULES" "$ALLOWLIST"; }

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
        guard) echo "tools/fixture.rules" ;;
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
    # NOT FILTERED HERE. The exclusion is applied downstream, in drop_excluded,
    # so that a private denylist can still be run over the records this
    # repository's own rules do not see.
    while IFS= read -r -d "" path; do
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

# PERL, NOT AWK, AND THE CHOICE IS LOAD-BEARING. This used to be an awk
# program with RS="\002", and on macOS BSD awk (version 20200816) a record
# read under that RS is TRUNCATED at its first newline. The effect, measured
# on 2026-09-08: this history's commit bodies held over two thousand non-empty
# lines and the awk emitter produced exactly one record per commit — the
# subject line only, seventy-four lines in all. (The counts are written in
# words because this file is scanned by its own guardByteRun rule, and a
# delimited four-digit count reads as a byte run.) EVERY LINE OF EVERY COMMIT MESSAGE BELOW THE SUBJECT HAD NEVER
# BEEN SCANNED ON macOS. GNU awk on the Linux runner read the records whole,
# which is how CI found in 26 seconds what every local run had reported clean
# — and even there the origin label was wrong, because records after the
# first begin with the newline git puts between commits, so substr() captured
# it and the printed commit id broke across two lines and tripped the record
# floor. Perl's $/ is a defined, portable record separator; awk's RS beyond a
# single newline is whatever the installed variant says it is. emit_history
# above stays awk because it splits on plain newlines, the one RS every
# variant agrees on — verified 2026-09-08 by diffing its output against a
# Perl port over this full history: byte-identical, 38196 lines.
emit_commit_messages() {
    git log $1 --no-color --format='%H%x01%B%x02' \
    | perl -e '
        local $/ = "\002";
        while (my $rec = <STDIN>) {
            chomp $rec;              # strip the record separator
            $rec =~ s/^\n+//;        # git writes a newline between records
            next unless $rec =~ /\S/;
            my ($hash, $body) = split /\001/, $rec, 2;
            next unless defined $body;
            my $id = substr($hash, 0, 8);
            my $n = 0;
            for my $line (split /\n/, $body, -1) {
                $n++;
                next if $line eq "";
                print "commit-message($id)\tCOMMIT_MSG\t$n\t$line\n";
            }
        }'
}

# Removes the excluded paths from a record stream, and SAYS SO. An exclusion
# applied silently is the exclusion that let a guard publish what it guarded
# against.
drop_excluded() {
    local label="$1"
    if [[ -z "$EXCLUDED_RE" ]]; then
        cat
        return
    fi
    local kept dropped
    kept="$(mktemp -t eidkit-kept.XXXXXX)" || fatal "cannot create a temporary file"
    dropped="$(mktemp -t eidkit-dropped.XXXXXX)" || fatal "cannot create a temporary file"
    awk -F'\t' -v re="$EXCLUDED_RE" -v k="$kept" -v d="$dropped" \
        '{ if ($2 ~ re) print $2 > d; else print > k }'
    local n
    n=$(sort -u "$dropped" | wc -l | tr -d ' ')
    if [[ "$n" -gt 0 ]]; then
        echo "no-card-constants: EXCLUDED from the $label scan: $n path(s) matching $EXCLUDED_RE" >&2
        echo "no-card-constants: those are the fixture corpus and the allowlist. See the comment on EXCLUDED_RE for why each one, and for what still reads them." >&2
    fi
    cat "$kept"
    rm -f "$kept" "$dropped"
}

# Runs this repository's rules over the non-excluded records, and any private
# denylist over ALL of them.
scan_both() {
    local all="$1" label="$2" rc
    local kept
    kept="$(mktemp -t eidkit-kept.XXXXXX)" || fatal "cannot create a temporary file"
    drop_excluded "$label" < "$all" > "$kept"
    local n
    n="$(wc -l < "$kept" | tr -d ' ')"
    if [[ "$n" -lt 1 ]]; then
        rm -f "$kept"
        fatal "the $label scan produced no records after exclusion. Refusing to report clean."
    fi
    SCAN_RECORD_FLOOR="$n" scan < "$kept"
    rc=$?
    rm -f "$kept"
    case $rc in
        0) ;;
        1) STATUS=1 ;;
        *) fatal "the engine failed its own record floor on the $label" ;;
    esac
    if [[ -n "$EXTRA_RULES" ]]; then
        n="$(wc -l < "$all" | tr -d ' ')"
        SCAN_RECORD_FLOOR="$n" scan_extra < "$all"
        rc=$?
        case $rc in
            0) ;;
            1) STATUS=1 ;;
            *) fatal "the private denylist failed its own record floor on the $label" ;;
        esac
    fi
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
    scan_both "$RECORDS" "working tree"
    rm -f "$COUNTFILE" "$RECORDS"
fi

if [[ "$MODE" == "history" || "$MODE" == "all" ]]; then
    if git rev-parse --verify --quiet HEAD >/dev/null 2>&1; then
        echo "no-card-constants: scanning history of all refs"
        RECORDS="$(mktemp -t eidkit-history.XXXXXX)" || fatal "cannot create a temporary file"
        { emit_history "--all"; emit_commit_messages "--all"; } > "$RECORDS" || exit 2
        LINES_SCANNED="$(wc -l < "$RECORDS" | tr -d ' ')"
        if [[ "$LINES_SCANNED" -lt 1 ]]; then
            rm -f "$RECORDS"
            fatal "HEAD exists but the history scan produced no records. Refusing to report clean."
        fi
        echo "no-card-constants: $LINES_SCANNED history lines"
        scan_both "$RECORDS" "history"
        rm -f "$RECORDS"

        if [[ $SCAN_REFLOG -eq 1 ]]; then
            echo "no-card-constants: scanning unreachable objects named by the reflog"
            REFRECORDS="$(mktemp -t eidkit-reflog.XXXXXX)" || fatal "cannot create a temporary file"
            { emit_history "--all --reflog"; emit_commit_messages "--all --reflog"; } > "$REFRECORDS" || exit 2
            scan_both "$REFRECORDS" "reflog"
            rm -f "$REFRECORDS"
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

A hit in a COMMIT MESSAGE cannot be edited at all — the message is immutable.
If it is prose rather than a card constant, allowlist it by naming the exact
commit and line: the entry's path field is COMMIT_MSG@<commit8>:<line>, where
<commit8> is the eight-character id in the finding's origin label. A bare
COMMIT_MSG path is rejected: it would exempt every commit message forever.
EOF
    exit 1
fi

echo "no-card-constants: clean"
exit 0
