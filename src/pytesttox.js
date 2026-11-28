'use strict';
// Offline static parser and security/hygiene auditor for pytest.ini, tox.ini, setup.cfg, .coveragerc, pip.conf and pip.ini.

const RISKY_EXTERNALS = new Set(['sh', 'bash', 'zsh', 'csh', 'cmd', 'powershell', 'pwsh', 'sudo', 'su', 'curl', 'wget', 'ssh', 'rm', '*']);
const SENSITIVE_OMIT_RE = /(auth|security|crypto|token|secret|perm|admin|login|payment|billing|\*\*\/\*)/i;
const URL_CRED_RE = /https?:\/\/[^/\s:@]+:[^/\s@]+@/i;
const ABS_USER_PATH_RE = /(\/Users\/|\/home\/|[A-Za-z]:\\Users\\)/;

function detectFormat(fileName, text) {
  const lower = String(fileName || '').toLowerCase();
  if (lower === 'pytest.ini') return 'Pytest INI';
  if (lower === 'tox.ini') return 'Tox INI';
  if (lower === 'setup.cfg') return 'setup.cfg INI';
  if (lower === '.coveragerc') return 'Coverage INI';
  if (lower === 'pip.conf' || lower === 'pip.ini') return 'Pip Config';
  if (/\[tox\]/i.test(text)) return 'Tox INI';
  if (/\[pytest\]|\[tool:pytest\]/i.test(text)) return 'Pytest INI';
  if (/\[coverage:/i.test(text)) return 'Coverage INI';
  if (/\[global\]/i.test(text) && /index-url|trusted-host/i.test(text)) return 'Pip Config';
  return 'Python INI Config';
}

function parseIniSections(text) {
  const lines = text.split(/\r?\n/);
  const sections = [];
  let cur = null;
  let lastKey = null;

  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i];
    const lineNo = i + 1;
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith(';')) continue;

    const secMatch = trimmed.match(/^\[([^\]]+)\]\s*(?:[#;].*)?$/);
    if (secMatch) {
      cur = { name: secMatch[1].trim(), line: lineNo, entries: [], rawLines: [raw] };
      sections.push(cur);
      lastKey = null;
      continue;
    }

    if (!cur) {
      cur = { name: '(global)', line: lineNo, entries: [], rawLines: [] };
      sections.push(cur);
    }
    cur.rawLines.push(raw);

    if (/^[ \t]+/.test(raw) && lastKey) {
      lastKey.value = lastKey.value ? `${lastKey.value}\n${trimmed}` : trimmed;
      lastKey.raw = `${lastKey.raw}\n${raw}`;
      continue;
    }

    const kvMatch = raw.match(/^\s*([^=:\s][^=:]*?)\s*([=:])\s*(.*)$/);
    if (kvMatch) {
      const key = kvMatch[1].trim();
      const val = kvMatch[3].trim();
      const entry = { key, value: val, line: lineNo, raw };
      cur.entries.push(entry);
      lastKey = entry;
    }
  }
  return { lines, sections };
}

function splitTokens(val) {
  return String(val || '')
    .split(/[\n,\s]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function parsePytestToxConfig(input, fileName = 'tox.ini') {
  const text = Buffer.isBuffer(input) ? input.toString('utf8') : String(input || '');
  const format = detectFormat(fileName, text);
  const { lines, sections } = parseIniSections(text);

  const findings = [];
  const hygieneItems = [];
  const rows = [];
  const environments = [];
  const options = [];
  let rowIdx = 0;

  function addFinding(severity, category, rule, target, message, line) {
    const f = { severity, category, rule, target, message, line: line || 1 };
    findings.push(f);
    hygieneItems.push({ target, check: rule, status: severity, detail: message, line: line || 1 });
    return f;
  }

  for (const sec of sections) {
    const secLower = sec.name.toLowerCase();
    const isTestenv = secLower === 'testenv' || secLower.startsWith('testenv:');
    const isPytest = secLower === 'pytest' || secLower === 'tool:pytest';
    const isCoverage = secLower === 'run' || secLower === 'report' || secLower.startsWith('coverage:');
    const isPip = secLower === 'global' || secLower === 'install' || secLower === 'freeze' || secLower === 'wheel' || format === 'Pip Config';

    const envRecord = {
      name: sec.name,
      kind: isTestenv ? 'testenv' : (isPytest ? 'pytest' : (isCoverage ? 'coverage' : (isPip ? 'pip' : 'section'))),
      basepython: '-',
      isolated: true,
      line: sec.line,
      optionCount: sec.entries.length,
    };

    const secFindings = [];
    for (const entry of sec.entries) {
      const k = entry.key.toLowerCase();
      const v = entry.value;
      const itemFindings = [];

      // 1. passenv wildcard secret leak
      if (k === 'passenv' || k === 'pass_env') {
        const toks = splitTokens(v);
        if (toks.some((t) => t === '*' || t === '**' || t === '.*')) {
          itemFindings.push(addFinding(
            'error',
            'Secrets',
            'tox-passenv-wildcard',
            `${sec.name}.${entry.key}`,
            'Wildcard passenv exports all host environment variables and secrets into test environments.',
            entry.line,
          ));
          envRecord.isolated = false;
        }
      }

      // 2. allowlist_externals / whitelist_externals shell binaries
      if (k === 'allowlist_externals' || k === 'whitelist_externals') {
        const toks = splitTokens(v).map((t) => t.replace(/^.*[/\\]/, '').toLowerCase());
        const risky = toks.filter((t) => RISKY_EXTERNALS.has(t));
        if (risky.length) {
          itemFindings.push(addFinding(
            'warning',
            'Isolation',
            'tox-risky-externals',
            `${sec.name}.${entry.key}`,
            `Risky external binary allowed in Tox (${risky.join(', ')}), bypassing virtualenv isolation.`,
            entry.line,
          ));
        }
      }

      // 3. sitepackages = true breaks test isolation
      if (k === 'sitepackages' && /^(true|1|yes)$/i.test(v.trim())) {
        itemFindings.push(addFinding(
          'warning',
          'Isolation',
          'tox-sitepackages-enabled',
          `${sec.name}.${entry.key}`,
          'sitepackages = true exposes system-wide Python packages and weakens reproducible CI runs.',
          entry.line,
        ));
        envRecord.isolated = false;
      }

      // 4. pip trusted-host disables TLS verification
      if (k === 'trusted-host' || k === 'trusted_host') {
        itemFindings.push(addFinding(
          'error',
          'TLS',
          'pip-trusted-host',
          `${sec.name}.${entry.key}`,
          `trusted-host (${v}) disables TLS certificate verification when downloading packages.`,
          entry.line,
        ));
      }

      // 5. Cleartext http:// package index or URL
      if ((k === 'index-url' || k === 'extra-index-url' || k === 'find-links' || k === 'deps' || k === 'install_command') && /\bhttp:\/\//i.test(v)) {
        itemFindings.push(addFinding(
          'error',
          'Transport',
          'pip-cleartext-http-index',
          `${sec.name}.${entry.key}`,
          'Cleartext http:// package source allows MITM package tampering.',
          entry.line,
        ));
      }

      // 6. Dependency confusion: extra-index-url without private index pinning
      if (k === 'extra-index-url' && /https?:\/\//i.test(v)) {
        itemFindings.push(addFinding(
          'warning',
          'Supply Chain',
          'pip-extra-index-url',
          `${sec.name}.${entry.key}`,
          'extra-index-url searches public PyPI alongside private indexes and can trigger dependency confusion.',
          entry.line,
        ));
      }

      // 7. Embedded credentials in URLs or pip/tox options
      if (URL_CRED_RE.test(v)) {
        itemFindings.push(addFinding(
          'error',
          'Credentials',
          'python-embedded-url-secret',
          `${sec.name}.${entry.key}`,
          'Embedded username/password or token detected in URL; use keyring or CI secret injection.',
          entry.line,
        ));
      }

      // 8. Pytest addopts interactive/CI-hanging flags (--pdb, -s, --capture=no, --no-cov)
      if (k === 'addopts') {
        if (/(^|\s)(--pdb|--pdbcls|--trace)(\s|$|=)/.test(v)) {
          itemFindings.push(addFinding(
            'error',
            'CI Hygiene',
            'pytest-addopts-pdb',
            `${sec.name}.${entry.key}`,
            'Interactive debugger flag (pdb or trace) in addopts will hang non-interactive CI pipelines.',
            entry.line,
          ));
        }
        if (/(^|\s)(--no-cov)(\s|$)/.test(v)) {
          itemFindings.push(addFinding(
            'warning',
            'Coverage',
            'pytest-addopts-nocov',
            `${sec.name}.${entry.key}`,
            'The no-cov option in addopts disables coverage collection by default.',
            entry.line,
          ));
        }
      }

      // 9. Blanket filterwarnings = ignore
      if (k === 'filterwarnings') {
        const wLines = v.split(/\r?\n/).map((s) => s.trim().toLowerCase());
        if (wLines.some((wl) => wl === 'ignore' || wl.startsWith('ignore::') && wl === 'ignore::')) {
          itemFindings.push(addFinding(
            'warning',
            'Hygiene',
            'pytest-blanket-ignore-warnings',
            `${sec.name}.${entry.key}`,
            'Blanket filterwarnings = ignore suppresses security, deprecation and runtime warnings.',
            entry.line,
          ));
        }
      }

      // 10. Coverage fail_under below 80 or 0
      if (k === 'fail_under') {
        const num = Number(v.trim());
        if (!Number.isNaN(num) && num < 80) {
          itemFindings.push(addFinding(
            'warning',
            'Coverage',
            'coverage-low-threshold',
            `${sec.name}.${entry.key}`,
            `Coverage fail_under is ${num}%, below the recommended 80% gate.`,
            entry.line,
          ));
        }
      }

      // 11. Coverage omit hiding security-sensitive paths
      if (k === 'omit' && SENSITIVE_OMIT_RE.test(v)) {
        itemFindings.push(addFinding(
          'warning',
          'Coverage',
          'coverage-omit-sensitive',
          `${sec.name}.${entry.key}`,
          'Coverage omit pattern excludes security-sensitive or wildcard paths.',
          entry.line,
        ));
      }

      // 12. Hardcoded local user paths
      if (ABS_USER_PATH_RE.test(v)) {
        itemFindings.push(addFinding(
          'warning',
          'Portability',
          'python-hardcoded-user-path',
          `${sec.name}.${entry.key}`,
          'Hardcoded local user directory path breaks portability across developer machines and CI.',
          entry.line,
        ));
      }

      if (k === 'basepython' || k === 'base_python') envRecord.basepython = v;

      const errCount = itemFindings.filter((f) => f.severity === 'error').length;
      const warnCount = itemFindings.filter((f) => f.severity === 'warning').length;
      const kind = isTestenv ? 'testenv' : (isPytest ? 'pytest' : (isCoverage ? 'coverage' : (isPip ? 'pip' : 'option')));
      const flatVal = v.replace(/\s+/g, ' ').trim();
      const shortVal = flatVal.length > 90 ? `${flatVal.slice(0, 87)}...` : flatVal;

      options.push({
        section: sec.name,
        key: entry.key,
        value: shortVal,
        kind,
        line: entry.line,
      });

      rows.push({
        index: rowIdx++,
        line: entry.line,
        name: entry.key,
        scope: sec.name,
        kind,
        value: shortVal || '(empty)',
        security: errCount > 0 ? 'high-risk' : (warnCount > 0 ? 'review' : 'ok'),
        badge: kind,
        risk: errCount > 0 ? `${errCount} error(s)` : (warnCount > 0 ? `${warnCount} warning(s)` : 'ok'),
        errorCount: errCount,
        warningCount: warnCount,
        raw: entry.raw,
        findings: itemFindings,
        attrs: [
          { key: 'Section', value: sec.name },
          { key: 'Option', value: entry.key },
          { key: 'Category', value: kind },
          { key: 'Line', value: String(entry.line) },
          { key: 'Value', value: flatVal || '(empty)' },
        ],
      });
      secFindings.push(...itemFindings);
    }

    environments.push(envRecord);
  }

  const findingErrors = findings.filter((f) => f.severity === 'error').length;
  const findingWarnings = findings.filter((f) => f.severity === 'warning').length;
  const testenvCount = environments.filter((e) => e.kind === 'testenv').length;
  const isolatedCount = environments.filter((e) => e.isolated).length;

  return {
    meta: {
      format,
      sectionCount: sections.length,
      isolationStatus: findingErrors > 0 ? 'Hardening Required' : (findingWarnings > 0 ? 'Review Needed' : 'Clean'),
    },
    totalLines: lines.length,
    rows,
    environments,
    options,
    hygieneItems,
    findings,
    stats: {
      rowCount: rows.length,
      sectionCount: sections.length,
      testenvCount,
      optionCount: options.length,
      isolatedCount,
      hygieneCount: hygieneItems.length,
      findingErrors,
      findingWarnings,
    },
  };
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildAuditMarkdown(entries) {
  const out = ['# Python Test & Pip Config Security Audit', ''];
  let totalErrors = 0;
  let totalWarnings = 0;
  for (const { parsed } of entries) {
    totalErrors += parsed.stats.findingErrors;
    totalWarnings += parsed.stats.findingWarnings;
  }
  out.push(`- **Files audited:** ${entries.length}`);
  out.push(`- **Errors:** ${totalErrors}`);
  out.push(`- **Warnings:** ${totalWarnings}`);
  out.push('');

  for (const { fileName, parsed } of entries) {
    out.push(`## ${fileName} (${parsed.meta.format})`);
    out.push('');
    out.push(`- Sections: ${parsed.stats.sectionCount}, Testenvs: ${parsed.stats.testenvCount}, Options: ${parsed.stats.optionCount}`);
    out.push(`- Findings: ${parsed.stats.findingErrors} error(s), ${parsed.stats.findingWarnings} warning(s)`);
    out.push('');
    if (parsed.findings.length) {
      out.push('| Severity | Category | Rule | Target | Line | Finding |');
      out.push('| --- | --- | --- | --- | ---: | --- |');
      for (const f of parsed.findings) {
        out.push(`| ${f.severity.toUpperCase()} | ${f.category} | \`${f.rule}\` | \`${f.target}\` | ${f.line} | ${f.message} |`);
      }
      out.push('');
    } else {
      out.push('No security or CI hygiene findings.');
      out.push('');
    }
  }
  return out.join('\n');
}

function buildDiffMarkdown(leftName, leftParsed, rightName, rightParsed) {
  const out = [
    '# Python Test & Pip Config Diff',
    '',
    `- **Baseline:** \`${leftName}\` (${leftParsed.meta.format})`,
    `- **Target:** \`${rightName}\` (${rightParsed.meta.format})`,
    '',
    '| Metric | Baseline | Target |',
    '| --- | ---: | ---: |',
    `| Sections | ${leftParsed.stats.sectionCount} | ${rightParsed.stats.sectionCount} |`,
    `| Testenvs | ${leftParsed.stats.testenvCount} | ${rightParsed.stats.testenvCount} |`,
    `| Options | ${leftParsed.stats.optionCount} | ${rightParsed.stats.optionCount} |`,
    `| Errors | ${leftParsed.stats.findingErrors} | ${rightParsed.stats.findingErrors} |`,
    `| Warnings | ${leftParsed.stats.findingWarnings} | ${rightParsed.stats.findingWarnings} |`,
    '',
  ];

  const leftMap = new Map(leftParsed.rows.map((r) => [`${r.scope}.${r.name}`, r.value]));
  const rightMap = new Map(rightParsed.rows.map((r) => [`${r.scope}.${r.name}`, r.value]));
  const keys = Array.from(new Set([...leftMap.keys(), ...rightMap.keys()])).sort();
  const diffs = keys.filter((k) => leftMap.get(k) !== rightMap.get(k));

  out.push('## Changed Options');
  out.push('');
  if (diffs.length) {
    out.push('| Setting | Baseline | Target |');
    out.push('| --- | --- | --- |');
    for (const k of diffs) {
      out.push(`| \`${k}\` | \`${leftMap.get(k) || '(absent)'}\` | \`${rightMap.get(k) || '(absent)'}\` |`);
    }
  } else {
    out.push('No option differences detected.');
  }
  out.push('');
  return out.join('\n');
}

function buildInventoryMarkdown(parsed, fileName) {
  const out = [
    `# Python Test & Pip Config Inventory: ${fileName}`,
    '',
    `- Format: ${parsed.meta.format}`,
    `- Sections: ${parsed.stats.sectionCount}`,
    `- Options: ${parsed.stats.optionCount}`,
    `- Findings: ${parsed.stats.findingErrors} error(s), ${parsed.stats.findingWarnings} warning(s)`,
    '',
    '| Option | Section | Category | Value | Posture | Status | Line |',
    '| --- | --- | --- | --- | --- | --- | ---: |',
  ];
  for (const r of parsed.rows) {
    out.push(`| \`${r.name}\` | \`${r.scope}\` | \`${r.kind}\` | \`${r.value}\` | \`${r.security}\` | ${r.risk} | ${r.line} |`);
  }
  out.push('');
  return out.join('\n');
}

function buildInventoryCsv(parsed) {
  const lines = ['name,scope,kind,value,security,risk,line'];
  for (const r of parsed.rows) {
    lines.push([r.name, r.scope, r.kind, r.value, r.security, r.risk, r.line].map(csvCell).join(','));
  }
  return `${lines.join('\n')}\n`;
}

module.exports = {
  parsePytestToxConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
};
