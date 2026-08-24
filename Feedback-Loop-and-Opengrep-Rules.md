# Feedback Loop and Opengrep Rules

The book and its opengrep rule set live in two repositories but move together.
This page expands on the README's [_"The opengrep rules, and how reader feedback
becomes book content"_](https://github.com/stephanww/rn-dev-security-guide#the-opengrep-rules-and-how-reader-feedback-becomes-book-content)
section with the concrete mechanics: what a rule file looks like, how a chapter
maps to a rule, and the five steps a report goes through.

## The two repositories

| | Repo | What lives there |
|---|---|---|
| Book | [stephanww/rn-dev-security-guide](https://github.com/stephanww/rn-dev-security-guide) | Chapters in [`book/`](https://github.com/stephanww/rn-dev-security-guide/tree/main/book), each a dated, sourced claim about an attack technique |
| Rules | [stephanww/rn-dev-security-guide-opengrep](https://github.com/stephanww/rn-dev-security-guide-opengrep) | ~119 [opengrep](https://opengrep.dev/) rules across 20 YAML files, each rule keyed back to the chapter that explains the attack it detects |

The rules are the book's `rg`/`grep` "HOW YOU CATCH IT" callouts turned into
something you can point at a whole repository, wire into CI, or run as a
pre-commit hook.

## What a rule file looks like

Every YAML file in the rules repo opens with a comment naming the chapter it
codifies, and every individual rule carries a `metadata.book-reference` field
pointing back to the same chapter. From
[`02-lockfile-integrity.yaml`](https://github.com/stephanww/rn-dev-security-guide-opengrep/blob/main/02-lockfile-integrity.yaml):

```yaml
# Book reference: Chapter 9 -- "What lockfiles do and do not protect" (09-lockfiles-and-registries.md)
rules:
  - id: rn-security-override-redirects-source
    languages: [generic]
    severity: ERROR
    message: >
      package.json "overrides" / "resolutions" points a dependency at a non-registry
      source (npm: alias, github:, git+, file:, link:). ...
    metadata:
      book-reference: "Chapter 9 -- What lockfiles do and do not protect (09-lockfiles-and-registries.md)"
      confidence: HIGH
      category: security
    patterns:
      - pattern-regex: '"(overrides|resolutions)"\s*:\s*\{[^}]*(npm:|github:|git\+|file:|link:)[^}]*\}'
    paths:
      include:
        - "package.json"
```

Every rule `id` is prefixed `rn-security-`, every `message` names the attacker
technique rather than just flagging "this looks risky," and `confidence` /
`category` are set honestly rather than optimistically — see the rules repo's
[README § Extending this rule set](https://github.com/stephanww/rn-dev-security-guide-opengrep#extending-this-rule-set)
for the full pattern to follow when adding one.

## Chapter → rule file map

Rule files are numbered by when they were added, not by book chapter, so the
mapping isn't 1:1 by number — it's declared per-file in the header comment and
per-rule in `book-reference`. As of this writing:

| Rule file | Book chapter |
|---|---|
| [`01-install-scripts.yaml`](https://github.com/stephanww/rn-dev-security-guide-opengrep/blob/main/01-install-scripts.yaml) | Ch. 5 — npm install is remote code execution |
| [`02-lockfile-integrity.yaml`](https://github.com/stephanww/rn-dev-security-guide-opengrep/blob/main/02-lockfile-integrity.yaml) | Ch. 9 — What lockfiles do and do not protect |
| [`03-js-config-execution.yaml`](https://github.com/stephanww/rn-dev-security-guide-opengrep/blob/main/03-js-config-execution.yaml) | Ch. 10 — JavaScript config files are programs |
| [`04-package-manager-plumbing.yaml`](https://github.com/stephanww/rn-dev-security-guide-opengrep/blob/main/04-package-manager-plumbing.yaml) | Ch. 11 — Package manager plumbing: npm, Yarn 4.x, and pnpm |
| [`05-git-attack-surface.yaml`](https://github.com/stephanww/rn-dev-security-guide-opengrep/blob/main/05-git-attack-surface.yaml) | Ch. 12 — Git itself is an attack surface |
| [`06-editor-agent-config.yaml`](https://github.com/stephanww/rn-dev-security-guide-opengrep/blob/main/06-editor-agent-config.yaml) | Ch. 13 — Your editor and your AI agent |
| [`07-ruby-ios.yaml`](https://github.com/stephanww/rn-dev-security-guide-opengrep/blob/main/07-ruby-ios.yaml) | Ch. 14 — There is Ruby in your React Native repo |
| [`08-cocoapods.yaml`](https://github.com/stephanww/rn-dev-security-guide-opengrep/blob/main/08-cocoapods.yaml) | Ch. 15 — CocoaPods |
| [`09-xcode-build.yaml`](https://github.com/stephanww/rn-dev-security-guide-opengrep/blob/main/09-xcode-build.yaml) | Ch. 16 — Xcode: build phases, schemes, and XCSSET |
| [`10-signing-material.yaml`](https://github.com/stephanww/rn-dev-security-guide-opengrep/blob/main/10-signing-material.yaml) | Ch. 17 — Signing material |
| [`11-gradle-config.yaml`](https://github.com/stephanww/rn-dev-security-guide-opengrep/blob/main/11-gradle-config.yaml) | Ch. 18 — Gradle executes when you *open* the project |
| [`12-gradle-wrapper.yaml`](https://github.com/stephanww/rn-dev-security-guide-opengrep/blob/main/12-gradle-wrapper.yaml) | Ch. 19 — gradle-wrapper.jar: the binary in your repository |
| [`13-android-secrets.yaml`](https://github.com/stephanww/rn-dev-security-guide-opengrep/blob/main/13-android-secrets.yaml) | Ch. 20 — Keystores and Android secrets |
| [`14-dev-server-binding.yaml`](https://github.com/stephanww/rn-dev-security-guide-opengrep/blob/main/14-dev-server-binding.yaml) | Ch. 21 — Your dev server is listening: CVE-2025-11953 |
| [`15-ci-workflows.yaml`](https://github.com/stephanww/rn-dev-security-guide-opengrep/blob/main/15-ci-workflows.yaml) | Ch. 23 — CI is your workstation, extended |
| [`16-invisible-unicode.yaml`](https://github.com/stephanww/rn-dev-security-guide-opengrep/blob/main/16-invisible-unicode.yaml) | Ch. 7 — Worms: Shai-Hulud and GlassWorm |
| [`17-obfuscation.yaml`](https://github.com/stephanww/rn-dev-security-guide-opengrep/blob/main/17-obfuscation.yaml) | Ch. 29 — Detection: what to grep for, Check 4 |
| [`18-known-iocs.yaml`](https://github.com/stephanww/rn-dev-security-guide-opengrep/blob/main/18-known-iocs.yaml) | Multiple chapters — published indicators of compromise |
| [`19-hardening-config-present.yaml`](https://github.com/stephanww/rn-dev-security-guide-opengrep/blob/main/19-hardening-config-present.yaml) | Ch. 27 — Hardening installs |
| [`20-malicious-assets.yaml`](https://github.com/stephanww/rn-dev-security-guide-opengrep/blob/main/20-malicious-assets.yaml) | Ch. 32 — Malicious code in assets: fonts, images, and the files that carry them |

Don't hardcode this table into tooling — read `book-reference` off the rule
itself. This page can drift; the metadata field can't.

## How a reader report becomes book content and a rule

When a reader reports something — a new technique, a false positive, a
correction, a case a rule should have caught and didn't — it goes through the
same loop every time:

1. **Triage.** Is this a narrative gap (the chapter is wrong, outdated, or
   missing the technique), a detection gap (a rule fires on the wrong thing,
   or should exist and doesn't), or both? Most real incidents reported this
   way turn out to be both.
2. **Fix the chapter first.** Every factual claim in the book is dated and
   sourced — a correction lands in the relevant chapter, or a new one if the
   technique doesn't fit an existing one, backed by a primary source, not a
   blog post. This happens in `stephanww/rn-dev-security-guide`.
3. **Fix or add the rule.** Follow the pattern in the rules repo's
   [README § Extending this rule set](https://github.com/stephanww/rn-dev-security-guide-opengrep#extending-this-rule-set):
   `id` prefixed `rn-security-`, a `message` that names the attacker technique,
   a `book-reference` back to the chapter, `confidence`/`category` set
   honestly. This happens in `stephanww/rn-dev-security-guide-opengrep`.
4. **Test the rule against a fixture, both directions.** Every new or changed
   rule gets validated against something that should trip it _and_ something
   legitimate that shouldn't, before it's trusted.
5. **Log the change.** Substantive edits get a line noting the chapter, what
   changed, and why, so the reasoning doesn't have to be re-derived on the
   next pass.

## Where to send what

- Book corrections, new techniques, missing context → issue or PR against
  [stephanww/rn-dev-security-guide](https://github.com/stephanww/rn-dev-security-guide/issues)
- False positives, missed detections, new rules → issue or PR against
  [stephanww/rn-dev-security-guide-opengrep](https://github.com/stephanww/rn-dev-security-guide-opengrep/issues)

If you're not sure which, open it against the book repo — triage (step 1
above) is part of the loop.
