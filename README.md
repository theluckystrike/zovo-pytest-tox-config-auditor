# Pytest & Tox Config Auditor for VS Code

Inspect `pytest.ini`, `tox.ini`, `setup.cfg`, `.coveragerc`, `pip.conf` and `pip.ini` files in VS Code with zero network calls. Python test and packaging INI configs often hide `passenv = *` secret leaks, `allowlist_externals` shell commands, `sitepackages = true` isolation gaps, `trusted-host` TLS bypasses, cleartext `http://` package indexes, embedded registry credentials, `--pdb` flags in `addopts`, blanket `filterwarnings = ignore` rules and omitted security paths in coverage configs. This extension parses Python INI test and pip configs statically in plain JavaScript without running Python or cloud services.

![Pytest & Tox Config Auditor showing test environments, options, coverage settings and security findings](https://github.com/theluckystrike/zovo-pytest-tox-config-auditor/raw/HEAD/images/screenshot.png)

## What it opens

- Pytest and test runner configs (`pytest.ini`, `setup.cfg`).
- Tox automation configs (`tox.ini`).
- Coverage and pip configs (`.coveragerc`, `pip.conf`, `pip.ini`).

## The free part

- Summary bar: shows config format, section count, testenv count, option count and security findings.
- Config table: lists every parsed section, testenv, option and coverage or pip rule with value and risk status.
- Environments view: lists Tox environments and Pytest or coverage sections with base Python, commands and isolation status.
- Options & Coverage view: lists `addopts`, `passenv`, `deps`, `index-url`, `trusted-host` and coverage threshold settings.
- Hygiene & Findings view: flags `passenv = *` wildcard leaks, risky `allowlist_externals` binaries, `sitepackages = true`, `trusted-host` TLS bypasses, cleartext `http://` indexes, embedded credentials in URLs, `--pdb` or `-s` in `addopts`, blanket `filterwarnings = ignore`, low or missing `fail_under` thresholds and hardcoded user paths.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps: generate a Markdown security and CI hygiene audit for one config or a folder, compare two Python test or pip configs in Markdown, or export Markdown and CSV setting inventories locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Multi-environment Python repositories often pack Tox matrix definitions, Pytest options, coverage exclusions and pip index overrides into long INI files. A local auditor puts environment isolation, pip TLS bypasses, warning suppression and coverage gates on one screen without spawning Python.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-pytest-tox-config-auditor/](https://vscode.zovo.one/extensions/zovo-pytest-tox-config-auditor/), browse Open VSX builds at [vscode.zovo.one/open-vsx/](https://vscode.zovo.one/open-vsx/), check team licensing at [vscode.zovo.one/enterprise/](https://vscode.zovo.one/enterprise/), or view [Zovo Pro](https://vscode.zovo.one/pro/).

Related offline Zovo tools: [PyProject & Ruff Config View](https://open-vsx.org/extension/zovo/zovo-pyproject-poetry-viewer), [Ruff, Flake8 & Bandit Auditor](https://open-vsx.org/extension/zovo/zovo-ruff-bandit-auditor), [Pyright & Mypy Config Auditor](https://open-vsx.org/extension/zovo/zovo-pyright-mypy-auditor).
