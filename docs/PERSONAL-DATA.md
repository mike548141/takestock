# Personal data takestock holds: the one list

takestock is a public repository. This file is the only place that lists the
personal data it holds on purpose. If a piece of personal data is not here, the
repository does not hold it, and finding some is a breach to fix, not an
oversight to document around.

**The list is closed.** In a public repository a personal-data exception is the
owner's alone to grant, in his own words. Nobody adds an entry on their own
judgement: they stop, ask him, and write his answer here only when it is a
grant.

**What counts.** Real people's names, contact details and addresses; health,
family and financial detail; identifiers that point at one person, such as an
account name. Not counted, so not listed: invented example people and addresses
in fixtures and examples (`example.test` addresses, documentation-range IP
addresses), which describe no one.

**Granted by.** Each entry says how it was granted: *the owner's words* means a
quotation of him; *the owner's call* means a decision of his that the repository
shows, not necessarily in his exact words. Neither is a session's own choice.

**Records.** The session logs are append-only history. They are listed as stores
because rewriting history is not remediation on a public repository; a new
record may repeat a listed string and may not add an unlisted one.

## PD1 — the hosting account name

- **Data:** `mike548141`
- **Why held:** it is the repository's own address. The clone and issue links,
  the security advisory link in `SECURITY.md`, the package metadata URLs, the
  contributor guide's link to the house doctrine and the CI workflow that calls
  the shared checks all name it, and a reader cannot reach the repository
  without it.
  Purpose test: replacing it with a placeholder would break the command or link
  it sits in.
- **Granted by:** the owner's words, 2026-10-03, recorded in the repo standard of
  atelier, the house doctrine this repository follows: there will be exceptions
  "like my github account".
- **May stand in:** `.github/workflows/floor.yml`, `CLAUDE.md`, `CONTRIBUTING.md`,
  `SECURITY.md`, `pyproject.toml`, `docs/PERSONAL-DATA.md`, and the record store
  `docs/sessions/*.md`.

## PD2 — the author's full name

- **Data:** `Mike Clements` <!-- leakscan:allow:local-term: declared here -->
- **Why held:** attribution. `NOTICE` carries it as the copyright holder and
  `pyproject.toml` as the package author, which package indexes display.
  Purpose test: attribution fails if the author is anonymous.
- **Granted by:** the owner's call, 2026-12-13. Asked whether his full name may
  stay in this repository as author and copyright holder, he chose the answer
  "Yes, keep it".
- **May stand in:** `NOTICE`, `pyproject.toml`, `docs/PERSONAL-DATA.md`.

## PD3 — the git author identity on every commit

- **Data:** the author and committer name and address recorded in the commit
  headers (not pinned: no file holds it; the name is PD2, and the address is
  GitHub's no-reply form, not a mailbox).
- **Why held:** git writes it, and no marker can live in a commit header.
  History already published cannot be recalled.
- **Granted by:** the owner's call: every commit has been made under it.
- **May stand in:** commit headers only. It is not a licence for the same
  details in a commit message body.
