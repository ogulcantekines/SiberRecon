# Contributing to SiberRecon

Thanks for taking the time to help. Bug reports, ideas, documentation fixes and code are all
welcome. This guide explains how to report a problem, set up a development copy and get a
change merged.

## Ground rules

- **Scan only what you may scan.** Develop and test against the built-in lab
  (`siberrecon-lab`), and scan other systems only if you own them or have explicit written
  permission to test them. The test suite connects only to the loopback interface; the other
  addresses in it are sample data. New tests must keep it that way.
- **Report vulnerabilities privately.** A security problem in SiberRecon itself goes through
  GitHub's private reporting, as described in [SECURITY.md](SECURITY.md), never into a public
  issue or pull request.
- **Keep other people's data out.** Before you paste a command, its output or a report, remove
  real hostnames, IP addresses, banners and anything else you may not publish. The docs use
  `demo-host` and `192.0.2.10`, an address reserved for documentation, instead.

## Issues

Search the [existing issues](https://github.com/ogulcantekines/SiberRecon/issues) first, then
open a new one with the bug report or feature request form. For a larger change, such as a new
protocol probe or report format, please open an issue before you write code, so that the
approach can be agreed first. The [roadmap](README.md#roadmap) lists what is already planned.

## Development setup

You need Python 3.11 or newer and Git. The `openssl` command-line tool is optional: the lab
uses it to create a throwaway certificate for its TLS services. Without it, those services do
not start and the tests that need them are skipped.

Fork the repository on GitHub, then:

```bash
git clone https://github.com/<your-account>/SiberRecon.git
cd SiberRecon
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
python -m pip install -e ".[dev]"
```

The editable install (`-e`) puts the `siberrecon` and `siberrecon-lab` commands on your path
and picks up your edits without reinstalling. `[dev]` adds pytest, pytest-cov, ruff and mypy,
pinned to the versions that CI uses.

To see a change in action, start the lab in one terminal and scan it from another:

```bash
siberrecon-lab
siberrecon -t 127.0.0.1 -p 2121,2222,2323,2375,3306,6379,8080,8443,9443
```

## Checks

CI runs these on every pull request. Run them before you push:

```bash
ruff check .            # lint, including bandit security rules
ruff format --check .   # formatting; `ruff format .` fixes it
mypy                    # strict type checking
mypy --platform win32   # the Windows-only code too
pytest --cov            # the test suite, with coverage
```

The test run fails if coverage drops below 95%. CI runs the tests on Linux with Python 3.11 to
3.15, and on macOS and Windows with Python 3.11 and 3.15. CodeQL scans every pull request too,
and a new security alert of high or critical severity blocks the merge.

## Writing code

- Match the existing style. Ruff formats the code to 100-character lines, and the `siberrecon`
  package is fully typed and checked by mypy in strict mode.
- Treat everything a scanned service sends as hostile: bound every read, give every exchange a
  deadline, and sanitise text before it is shown or stored. The scope section of
  [SECURITY.md](SECURITY.md) lists these guarantees.
- Keep probes read-only. They may ask a service what it is, but never change anything on it.
- Give every new check or probe tests. If no lab service shows the behaviour yet, add one to
  `siberrecon/lab.py`.
- A new entry in the CVE list of `siberrecon/cves.py` takes its affected versions and its
  CVSS v3.1 score from the CVE's NVD page. Keep the list to well-known flaws that can be
  reached over the network, and test the first affected and the first fixed version.
- SiberRecon depends only on the standard library and `rich`. Please discuss a new dependency
  in an issue first.
- Write comments that explain why the code does something, not what it does.

## Commits and pull requests

- Branch from `main`, one topic per branch, for example `feat/ssh-audit` or
  `fix/tls-minimum-version`.
- Write commit messages in the [Conventional Commits](https://www.conventionalcommits.org/)
  style, in the imperative mood: `feat:`, `fix:`, `docs:`, `test:`, `ci:` or `chore:`, as in
  `fix: require TLS 1.2 explicitly in the TLS contexts`.
- Add user-visible changes to [CHANGELOG.md](CHANGELOG.md) under `[Unreleased]`, and update the
  README when usage or output changes. Leave the samples in `docs/` alone; they are regenerated
  for each release.
- Open the pull request against `main` and fill in the template. `main` is protected: changes
  reach it only through pull requests whose checks have passed.

## License

By contributing, you agree that your contributions are licensed under the project's
[MIT License](LICENSE).
