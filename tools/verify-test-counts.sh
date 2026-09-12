#!/usr/bin/env bash
#
# verify-test-counts.sh — asserts the whole suite actually RAN.
#
# THIS IS THE PROJECT'S OWN DEFECT 6, REPRODUCED ON THIS PLATFORM AND NOW
# ANSWERED. `./gradlew test` exits 0 as long as every test THAT RAN passed. It
# cannot tell "the suite ran and passed" apart from "a filter, a misconfigured
# source set, a module that stopped being included, or a task that was skipped
# as UP-TO-DATE meant forty tests were discovered instead of the whole suite,
# and those forty passed". Silence from a task that never ran reads exactly like
# success — which is the same shape as the iOS twin's two test-runner summary
# lines, where a missing line read as zero and zero read as fine. That gate has
# had tools/verify-test-counts.sh since the day it was found. This side had
# nothing, and a green CI run here proved less than it appeared to.
#
# WHAT IT CHECKS, and each one is a distinct failure it has to be able to see:
#   1. every EXPECTED result directory exists and holds at least one JUnit XML.
#      A module that silently stops running its tests is a MISSING DIRECTORY,
#      never a zero, and must never be read as one.
#   2. the totals meet a floor, per directory and overall. A partial discovery
#      passes every other check in this repository.
#   3. no failure and no error is recorded in any suite. Gradle's exit code
#      already covers this; it is asserted here as well because this script must
#      be able to fail on its own evidence rather than on somebody else's.
#   4. with --newer-than FILE, every XML is newer than FILE. That closes the
#      one hole a count cannot see: RESULTS LEFT OVER FROM AN EARLIER RUN.
#      Without the flag the check is skipped and SAYS SO out loud, because a
#      check that quietly did not happen is the thing this file is written
#      against.
#
#      CI DELETES THE RESULTS DIRECTORIES BEFORE THE RUN AND TOUCHES THE MARKER
#      AFTER, and the order is deliberate. Deleting a task's OUTPUT is what
#      makes Gradle consider it out of date, so the delete does not merely clear
#      stale files, it forces the tests to execute; the marker then covers the
#      one case the delete cannot, a build-cache hit that restores outputs
#      without running anything.
#
#      LOCALLY, EXPECT THIS TO FIRE ON AN INCREMENTAL RUN and do not read that
#      as a defect. `./gradlew test` with nothing changed reports UP-TO-DATE and
#      writes no new XML, and this check will correctly refuse to count the old
#      one. Either omit --newer-than, or delete ./*/build/test-results first,
#      which is what CI does.
#
# RAISE THE FLOORS WHEN YOU ADD TESTS, so they keep meaning something. If you
# deliberately remove tests and a floor fires, lower it here and say in the
# commit why the new, lower count is correct. Do not delete this check to make a
# red gate green.
#
# Usage: tools/verify-test-counts.sh [--newer-than FILE]
# Exit status: 0 every expected suite ran and is at/above floor;
#              1 a suite is missing, below floor, stale, or reported a failure;
#              2 usage or environment error.
#
# SPDX-License-Identifier: MIT

set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)" || exit 2
cd "$REPO_ROOT" || exit 2

# THE VALUES ARE QUOTED ON PURPOSE, exactly as the constants gate's floors are:
# unquoted, a bare three-digit number is a decimal byte sitting where a byte
# value sits, and several in a row reassemble over the scanner's rolling window
# into a byte run that guardByteRun reports against this very file.
#
# THE TWO DIRECTORIES BELOW ARE REQUIRED. They are the ones `./gradlew test`
# produces on this project: eidkit-core is a plain Kotlin/JVM module, and
# eidkit-android's unit tests run under testDebugUnitTest — which is what
# eidkit-android/build.gradle.kts says in its own words, beside the dependency
# block that declares them.
#
# ANY OTHER RESULTS DIRECTORY THAT APPEARS IS DISCOVERED, PRINTED AND COUNTED,
# never ignored. If the toolchain starts running a second variant, its tests
# join the total rather than vanishing into an unlisted directory; if one of the
# two required ones stops appearing, that is a hard failure and not a zero.
# Raised 290 -> 294 with the nine tests the signing-floor pass added, on the
# same bar the constants gate's floors use: about fifteen per cent below the
# count the suite last printed. The total floor is already above that bar for
# the new total and was left where it is; the android-debug floor did not move
# because no test was added under it.
# Raised 294 -> 319 and 385 -> 402 with the warning-status suite, and BOTH were
# re-measured to the stated bar rather than nudged: the core floor had trailed
# the suite by two whole review rounds, which is exactly the drift the bar
# exists to stop. The android-debug floor did not move; no test was added under
# it and a floor is never lowered.
CORE_TEST_FLOOR="319"
ANDROID_DEBUG_TEST_FLOOR="88"
TOTAL_TEST_FLOOR="402"

REQUIRED_DIRS=(
    "eidkit-core/build/test-results/test:$CORE_TEST_FLOOR"
    "eidkit-android/build/test-results/testDebugUnitTest:$ANDROID_DEBUG_TEST_FLOOR"
)

NEWER_THAN=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --newer-than) shift; NEWER_THAN="${1:-}"; [[ -n "$NEWER_THAN" ]] || { echo "verify-test-counts: --newer-than needs a file" >&2; exit 2; }; shift ;;
        *) echo "usage: $0 [--newer-than FILE]" >&2; exit 2 ;;
    esac
done

if [[ -n "$NEWER_THAN" && ! -e "$NEWER_THAN" ]]; then
    echo "verify-test-counts: --newer-than names '$NEWER_THAN', which does not exist. Refusing to skip the staleness check." >&2
    exit 2
fi

command -v awk >/dev/null 2>&1 || { echo "verify-test-counts: awk is required" >&2; exit 2; }

FAIL=0
TOTAL_TESTS=0
TOTAL_BAD=0

# Every results directory that actually exists, required or not.
DISCOVERED=()
while IFS= read -r d; do
    DISCOVERED+=("$d")
done < <(find . -type d -path '*/build/test-results/*' -mindepth 4 -maxdepth 4 2>/dev/null | sed 's|^\./||' | sort)

SPECS=("${REQUIRED_DIRS[@]}")
for d in "${DISCOVERED[@]:-}"; do
    [[ -n "$d" ]] || continue
    known=0
    for spec in "${REQUIRED_DIRS[@]}"; do
        [[ "${spec%%:*}" == "$d" ]] && known=1
    done
    if [[ "$known" -eq 0 ]]; then
        echo "verify-test-counts: also found $d — counted, with no floor of its own."
        SPECS+=("$d:0")
    fi
done

for spec in "${SPECS[@]}"; do
    dir="${spec%%:*}"
    floor="${spec##*:}"

    if [[ ! -d "$dir" ]]; then
        echo "verify-test-counts: FAILED — no results directory at $dir." >&2
        echo "  That is a whole test task that produced nothing. Its absence is NOT zero tests passing;" >&2
        echo "  it means the task never ran, was filtered, or was skipped, and Gradle's exit code alone" >&2
        echo "  cannot tell that apart from a suite with no tests in it." >&2
        FAIL=1
        continue
    fi

    files="$(find "$dir" -name 'TEST-*.xml' -type f 2>/dev/null | wc -l | tr -d ' ')"
    if [[ "$files" -lt 1 ]]; then
        echo "verify-test-counts: FAILED — $dir exists but holds no TEST-*.xml. Same failure, one level down." >&2
        FAIL=1
        continue
    fi

    if [[ -n "$NEWER_THAN" ]]; then
        stale="$(find "$dir" -name 'TEST-*.xml' -type f ! -newer "$NEWER_THAN" 2>/dev/null | wc -l | tr -d ' ')"
        if [[ "$stale" -gt 0 ]]; then
            echo "verify-test-counts: FAILED — $stale result file(s) in $dir are not newer than $NEWER_THAN." >&2
            echo "  Those are results from an EARLIER run. A task skipped as UP-TO-DATE leaves its old" >&2
            echo "  XML in place, and counting it is counting a run that did not happen." >&2
            FAIL=1
            continue
        fi
    fi

    read -r tests bad <<<"$(
        grep -ho '<testsuite [^>]*' $(find "$dir" -name 'TEST-*.xml' -type f) 2>/dev/null \
        | awk '
            {
                t = 0; f = 0; e = 0
                if (match($0, /tests="[0-9]+"/))    { t = substr($0, RSTART+7, RLENGTH-8) + 0 }
                if (match($0, /failures="[0-9]+"/)) { f = substr($0, RSTART+10, RLENGTH-11) + 0 }
                if (match($0, /errors="[0-9]+"/))   { e = substr($0, RSTART+8, RLENGTH-9) + 0 }
                T += t; B += f + e
            }
            END { printf "%d %d\n", T, B }'
    )"

    TOTAL_TESTS=$((TOTAL_TESTS + tests))
    TOTAL_BAD=$((TOTAL_BAD + bad))
    echo "verify-test-counts: $dir — $files suite file(s), $tests test(s), $bad failure(s)/error(s) (floor $floor)"

    if [[ "$tests" -lt "$floor" ]]; then
        echo "verify-test-counts: FAILED — $dir ran $tests tests, below the floor of $floor." >&2
        echo "  A partial discovery passes every other check in this repository. If tests were removed" >&2
        echo "  deliberately, lower the floor in this script and say why." >&2
        FAIL=1
    fi
done

if [[ "$TOTAL_BAD" -ne 0 ]]; then
    echo "verify-test-counts: FAILED — $TOTAL_BAD failure(s)/error(s) recorded across the suite." >&2
    FAIL=1
fi

if [[ "$TOTAL_TESTS" -lt "$TOTAL_TEST_FLOOR" ]]; then
    echo "verify-test-counts: FAILED — $TOTAL_TESTS tests in total, below the floor of $TOTAL_TEST_FLOOR." >&2
    FAIL=1
fi

if [[ -z "$NEWER_THAN" ]]; then
    echo "verify-test-counts: NOTE — no --newer-than marker was given, so results left over from an"
    echo "verify-test-counts:        earlier run would not be detected. CI always passes one."
fi

if [[ "$FAIL" -ne 0 ]]; then
    echo "verify-test-counts: at least one test task is missing, stale or below floor — this is exactly the 'silence reads as success' gap Gradle's exit code cannot see. Failing." >&2
    exit 1
fi

echo "verify-test-counts: every expected suite ran and is at/above floor ($TOTAL_TESTS tests in total, floor $TOTAL_TEST_FLOOR)."
exit 0
