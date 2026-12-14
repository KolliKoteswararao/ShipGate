# Scan policy: `.shipgateignore`

A repository can tell ShipGate about two kinds of known, explained exceptions by putting a
file called `.shipgateignore` at its root. Nothing is ever hidden: every rule in the file
is printed on the Full Audit report (check 19), and the live scan log counts every finding
the policy excluded or accepted.

## Format

One rule per line. Blank lines and lines starting with `#` are comments.

```text
# Test fixtures that are vulnerable on purpose.
exclude fixtures/vulnerable-app/**

# Listed in Cargo.lock only through an optional driver that is never compiled.
accept CVE-2023-49092 rsa is only in Cargo.lock via sqlx-mysql, which is not enabled
```

### `exclude <glob>`

Findings whose file lies under the glob are not scored.

- The glob is relative to the repository root: no leading `/`, no `..`.
- `*` matches characters inside one folder name, `?` one character, `**` any number of
  folders. A pattern without `/` matches that name at any depth (like `.gitignore`), and
  a folder pattern also covers everything below it.
- A pattern that would match every file (`**`, `*/**`, ...) is refused, so the policy
  can never switch the scan off.
- Findings that have no file, such as the live URL checks (headers, CORS, exposed files,
  rate limiting, the cross-user test), are never excluded.

### `accept <advisory-id> <reason>`

A dependency finding is not scored when **every** vulnerability it lists is accepted.
A vulnerability counts as accepted when any of its ids matches: the RUSTSEC, GHSA and CVE
ids of one flaw are aliases of each other, so one line covers all of them.

- The id is the advisory's id as the scanner reports it (`CVE-...`, `GHSA-...`,
  `RUSTSEC-...`), 3 to 64 characters.
- The reason is required and must be at least 10 characters, so the exception explains
  itself to whoever reads the report.

## Limits and errors

- At most 50 rules. Lines that are not understood are named on the report (by line
  number) as ignored and are never applied.
- The Full Audit lists every excluded path and every accepted advisory with its reason.
  The live log says how many findings were excluded and how many were accepted.

## When to use it

Use `exclude` for code that is deliberately insecure and never shipped (test fixtures,
the rule files of a scanner). Use `accept` only after you have checked that the vulnerable
code is unreachable, and write down how you checked (for example `cargo tree -i rsa`
prints nothing). Re-check whenever dependencies change. ShipGate's own policy file is at
the root of this repository.
