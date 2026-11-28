# Changelog

## 0.1.0 - 2026-11-28

- Initial release of Pytest & Tox Config Auditor for VS Code.
- Offline static parser for `pytest.ini`, `tox.ini`, `setup.cfg`, `.coveragerc`, `pip.conf` and `pip.ini`.
- Security and hygiene checks for `passenv = *`, risky `allowlist_externals`, `sitepackages = true`, `trusted-host` TLS bypasses, cleartext `http://` pip indexes, embedded URL credentials, `--pdb` in `addopts`, blanket `filterwarnings = ignore`, low coverage `fail_under` thresholds and hardcoded user paths.
- Local Pro tools (1 free try each): Markdown security audit, config diff and Markdown/CSV inventory export.
