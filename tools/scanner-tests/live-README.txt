live-fire/ and live-pass/ drive the REAL rules file, tools/card-constants.rules,
rather than the invented rule set in rules.test.

WHY BOTH CORPORA EXIST. rules.test proves the matching ENGINE works — every
spelling, the rolling window, the allowlist, the citation marker. It cannot
prove that THIS repository's rules fire, because it does not use them. The iOS
twin learned the difference the expensive way on a different gate: a five-
fixture synthetic corpus passed for weeks while the real scan, pointed at a
directory that did not exist, read zero files and reported a clean bill of
health.

Every value here is INVENTED. The filename is
    <expected rule>__<scope>__<description>.txt
and <scope> selects the synthetic path the record is scanned under, because
several real rules are scoped by path:
    src    eidkit-core/src/main/kotlin/Fixture.kt
    msg    COMMIT_MSG
    doc    docs/Fixture.md
    other  build.gradle.kts
