#!/bin/sh
# swifttap.sh runs the approver's XCTest suite and prints TAP, one line per test
# (ruling R2 keeps XCTest so this adapter is the only runner the replay needs).
# Extra arguments go to swift test, for example --filter PlanTests.
# SWIFT_TEST_FLAGS adds flags to swift test, for example --disable-sandbox on a
# host that forbids sandbox-exec. It is empty by default, so SwiftPM keeps its
# build sandbox.
set -u

package=macos/Approver
log=$(mktemp "${TMPDIR:-/tmp}/swifttap.XXXXXX") || exit 1
trap 'rm -f "$log"' EXIT

# shellcheck disable=SC2086 # SWIFT_TEST_FLAGS is a list of flags, split on purpose
swift test --package-path "$package" ${SWIFT_TEST_FLAGS:-} "$@" >"$log" 2>&1
status=$?

if ! grep -q '^Test Case ' "$log"; then
    printf 'not ok 1 - swift test produced no test lines (exit %d)\n' "$status"
    printf '1..1\n'
    sed -n '1,200p' "$log" >&2
    exit 1
fi

# A crash (a trap or a force-unwrap) ends swift test mid-suite: the test that
# was running has no result line, so a non-zero exit with no failed line is
# reported as one more failed test, never as a pass.
awk -v status="$status" '
    /^Test Case / {
        line = $0
        if ($0 ~ / passed \(/) {
            verdict = "ok"
        } else if ($0 ~ / failed \(/) {
            verdict = "not ok"
            failed = 1
        } else {
            next
        }
        sub(/^Test Case .-\[/, "", line)
        sub(/\].*$/, "", line)
        sub(/^ApproverCoreTests\./, "", line)
        sub(/ /, ".", line)
        count += 1
        printf "%s %d - %s\n", verdict, count, line
        next
    }
    END {
        if (count == 0) {
            print "not ok 1 - swift test produced no test lines"
            print "1..1"
            exit 1
        }
        if (status != 0 && !failed) {
            count += 1
            printf "not ok %d - swift test exited %d after the last finished test\n", count, status
            failed = 1
        }
        printf "1..%d\n", count
        exit failed ? 1 : 0
    }
' "$log"
exit $?
