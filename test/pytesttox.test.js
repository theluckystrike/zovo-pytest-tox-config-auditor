'use strict';
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const {
  parsePytestToxConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
} = require('../src/pytesttox');
const { PytestToxViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

const sampleTox = fs.readFileSync(path.join(__dirname, '..', 'samples', 'tox.ini'), 'utf8');
const samplePip = fs.readFileSync(path.join(__dirname, '..', 'samples', 'pip.conf'), 'utf8');

describe('Pytest & Tox Config Auditor parser and security checks', () => {
  it('parses sample tox.ini with sections, testenvs, options and findings', () => {
    const parsed = parsePytestToxConfig(sampleTox, 'tox.ini');
    assert.equal(parsed.meta.format, 'Tox INI');
    assert.equal(parsed.stats.sectionCount, 5);
    assert.equal(parsed.stats.testenvCount, 1);
    assert.ok(parsed.stats.optionCount >= 10);
    assert.ok(parsed.stats.findingErrors >= 3);
    assert.ok(parsed.stats.findingWarnings >= 5);
  });

  it('flags passenv wildcard, risky externals, sitepackages, cleartext http, pdb, blanket ignore and low coverage', () => {
    const parsed = parsePytestToxConfig(sampleTox, 'tox.ini');
    const rules = new Set(parsed.findings.map((f) => f.rule));
    assert.ok(rules.has('tox-passenv-wildcard'));
    assert.ok(rules.has('tox-risky-externals'));
    assert.ok(rules.has('tox-sitepackages-enabled'));
    assert.ok(rules.has('pip-cleartext-http-index'));
    assert.ok(rules.has('pytest-addopts-pdb'));
    assert.ok(rules.has('pytest-addopts-nocov'));
    assert.ok(rules.has('pytest-blanket-ignore-warnings'));
    assert.ok(rules.has('coverage-omit-sensitive'));
    assert.ok(rules.has('coverage-low-threshold'));
    assert.ok(rules.has('python-hardcoded-user-path'));
  });

  it('parses sample pip.conf and flags trusted-host, embedded URL credentials, cleartext http and extra-index-url', () => {
    const parsed = parsePytestToxConfig(samplePip, 'pip.conf');
    assert.equal(parsed.meta.format, 'Pip Config');
    const rules = new Set(parsed.findings.map((f) => f.rule));
    assert.ok(rules.has('pip-trusted-host'));
    assert.ok(rules.has('python-embedded-url-secret'));
    assert.ok(rules.has('pip-cleartext-http-index'));
    assert.ok(rules.has('pip-extra-index-url'));
  });

  it('reports zero findings on strict tox.ini and pytest.ini', () => {
    const clean = [
      '[tox]',
      'envlist = py312',
      'isolated_build = true',
      '',
      '[testenv]',
      'passenv = CI, GITHUB_ACTIONS',
      'sitepackages = false',
      'deps = pytest',
      'commands = pytest -q',
      '',
      '[pytest]',
      'addopts = -ra --strict-markers',
      'filterwarnings = error',
      '',
      '[coverage:report]',
      'fail_under = 90',
    ].join('\n');
    const parsed = parsePytestToxConfig(clean, 'tox.ini');
    assert.equal(parsed.stats.findingErrors, 0);
    assert.equal(parsed.stats.findingWarnings, 0);
    assert.equal(parsed.meta.isolationStatus, 'Clean');
  });

  it('supports view model filtering, pagination and detail lookup', () => {
    const parsed = parsePytestToxConfig(sampleTox, 'tox.ini');
    const vm = new PytestToxViewModel(parsed, 'tox.ini', sampleTox.length);
    assert.equal(vm.totalCount(), parsed.rows.length);
    const fCount = vm.setFilter({ kind: 'findings' });
    assert.ok(fCount > 0 && fCount <= vm.totalCount());
    const tCount = vm.setFilter({ text: 'passenv' });
    assert.equal(tCount, 1);
    const page = vm.rows(0, 5);
    assert.ok(page.length >= 1);
    const detail = vm.detail(page[0].index);
    assert.ok(detail && detail.name);
  });

  it('builds Markdown audit, diff, inventory and CSV reports', () => {
    const p1 = parsePytestToxConfig(sampleTox, 'tox.ini');
    const p2 = parsePytestToxConfig(samplePip, 'pip.conf');
    const audit = buildAuditMarkdown([{ fileName: 'tox.ini', parsed: p1 }]);
    assert.ok(audit.includes('Python Test & Pip Config Security Audit'));
    const diff = buildDiffMarkdown('tox.ini', p1, 'pip.conf', p2);
    assert.ok(diff.includes('Python Test & Pip Config Diff'));
    const invMd = buildInventoryMarkdown(p1, 'tox.ini');
    assert.ok(invMd.includes('Python Test & Pip Config Inventory'));
    const invCsv = buildInventoryCsv(p1);
    assert.ok(invCsv.startsWith('name,scope,kind,value,security,risk,line\n'));
  });

  it('produces strict CSP in editorHtml', () => {
    const html = editorHtml({ cspSource: 'vscode-webview://x', script: 'v.js', styleUri: 'v.css', title: 'tox.ini', nonce: 'abc123' });
    assert.ok(html.includes("default-src 'none'"));
    assert.ok(csp('vscode-webview://x', 'abc123').includes("script-src 'nonce-abc123'"));
  });
});
