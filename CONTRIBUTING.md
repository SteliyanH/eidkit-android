# Contributing to EIDKit for Android

Thanks for looking. EIDKit is pre-release and maintained by one person, so the
public API can still break between commits, and a short issue describing what
you want to change is the fastest way to find out whether it will land.

Security problems do not go in issues. See [`SECURITY.md`](SECURITY.md).

## The one rule that is not negotiable: no card constants

This repository is public and card-agnostic. Nothing committed here may carry
knowledge of a particular card: no file identifiers, directory paths, key
references, application identifiers or card-specific status-word meanings. That
covers code, tests, fixtures, docs, comments **and commit messages**, and it
covers issues and pull request descriptions too.

- **Use invented values.** Every example value in the schema, the template
  profile and the tests is made up. Reuse that vocabulary rather than adding a
  second one.
- **Standard protocol values are fine, with a citation.** A value that comes
  from ISO/IEC 7816-4, ISO/IEC 7816-8, ICAO Doc 9303, BSI TR-03110 or the USB
  CCID specification carries an inline `spec-cite` marker naming the clause, or
  an entry in [`tools/constants-allowlist.txt`](tools/constants-allowlist.txt)
  naming the exact path, the exact value and the reason.
- **Do not widen a rule or exempt a file** to make a hit go away, and never add
  a value to `tools/card-constants.rules`. That file forbids shapes and must
  name no constant itself; the comment at its top explains why.
- **No recorded transcripts.** Fixtures are synthesised. A transcript captured
  from a real card encodes exactly what this rule forbids.
- **Never paste a real card's traffic, profile, PIN, PUK or CAN** into an
  issue, a pull request or a commit, even redacted. Describe the shape instead
  ("a protected response whose DO'99' carries a warning").

[`README.md`](README.md#no-card-constants) has the full reasoning.

## Gates

CI runs these in [`.github/workflows/gates.yml`](.github/workflows/gates.yml).
Run them locally before you open a pull request:

```bash
tools/no-card-constants.sh   # first, always: scans the tree AND the full history
./gradlew analyze            # ktlint, plus explicitApi and warnings-as-errors
./gradlew test
./gradlew assemble
```

A green CI run is not proof against a card and must never be described as one.
If a change is about how a real card or reader behaves, say in the pull request
how that was established, without the card's values.

## The iOS twin

[`eidkit-ios`](https://github.com/SteliyanH/eidkit-ios) is the same library for
iOS, and the two are meant to read as translations of each other.

- **Type names are identical on both platforms.** Where a platform genuinely
  cannot match, the divergence is recorded in
  [`docs/API-NAMES.md`](docs/API-NAMES.md) on both sides. USB CCID readers are
  Android-only and are modelled as a capability, not as a difference in the
  shared types.
- **The schema and the template profile are byte-identical.**
  `SharedArtefactParityTest` pins their SHA-256, so a change to
  `Schema/card-profile.schema.json` or the template profile lands in both
  repositories, with the pin, together.
- **Core crypto and protocol changes land on both platforms.** A fix to PACE,
  secure messaging or the profile loader that exists on one side only is a
  divergence, and in that code a divergence is worse than the defect.

## Commits and pull requests

- Commit subjects use a type prefix — `feat`, `fix`, `docs`, `test`,
  `refactor`, `ci`, `chore`, with `!` for a breaking change — and state what is
  now true: `fix(profile)!: a reference name with an empty dotted component is
  refused at load`.
- The body says why. If a test was watched to fail before the fix, say so.
- Keep a pull request to one change. Pull requests go into `develop`. `main`
  moves only by a release pull request from `develop`, once CI is green.
- New behaviour comes with tests. A fix comes with a test that fails without it.

## Licence

By contributing you agree that your contribution is licensed under the MIT
License, as the rest of the repository is. See [`NOTICE`](NOTICE) for the
third-party code it builds on.
