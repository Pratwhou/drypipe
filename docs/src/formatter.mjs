const SEVERITY_ICON = {
  critical: 'CRITICAL',
  high: 'HIGH    ',
  medium: 'MEDIUM  ',
  low: 'LOW     ',
};

const SARIF_LEVEL = {
  critical: 'error',
  high: 'error',
  medium: 'warning',
  low: 'note',
};

export function formatReceiptText(report) {
  const lines = [
    `DRYPIPE PERMISSION RECEIPT — ${report.fileName}`,
    `Grade: ${report.grade}   Risk Score: ${report.riskScore}/100   Findings: ${report.totalFindings}`,
    '------------------------------------------------------------',
    `Network:     ${report.capabilities.network ? `YES (${report.capabilities.network})` : 'no'}`,
    `Secrets:     ${report.capabilities.secrets ? `YES (${report.capabilities.secrets})` : 'no'}`,
    `Privilege:   ${report.capabilities.privilege ? `YES (${report.capabilities.privilege})` : 'no'}`,
    `Persistence: ${report.capabilities.persistence ? `YES (${report.capabilities.persistence})` : 'no'}`,
    `Obfuscation: ${report.capabilities.obfuscation ? `YES (${report.capabilities.obfuscation})` : 'no'}`,
    `Docker:      ${report.capabilities.docker ? `YES (${report.capabilities.docker})` : 'no'}`,
  ];

  if (report.decodedPayloads.length > 0) {
    lines.push('', 'DECODED PAYLOADS:');
    for (const p of report.decodedPayloads) {
      lines.push(`  [${p.encoding}] line ${p.line}: ${p.decoded.replace(/\r?\n/g, ' | ').slice(0, 120)}`);
    }
  }

  lines.push('', 'FINDINGS:');
  if (report.findings.length === 0) {
    lines.push('  No risky capabilities detected.');
  } else {
    for (const f of report.findings) {
      lines.push(`  [${SEVERITY_ICON[f.severity]}] ${f.source}:${f.line} (${f.ruleId}) — ${f.title}`);
      if (f.snippet) lines.push(`             ${f.snippet}`);
    }
  }

  return lines.join('\n');
}

export function formatMarkdown(report) {
  const rows = report.findings.length
    ? report.findings
        .map((f) => `| \`${f.severity.toUpperCase()}\` | \`${f.category}\` | \`${f.source}:${f.line}\` | ${f.title} |`)
        .join('\n')
    : '| `CLEAR` | — | — | No risky capabilities detected. |';

  const decoded = report.decodedPayloads.length
    ? `\n### Decoded Payloads (${report.decodedPayloads.length})\n` +
      report.decodedPayloads
        .map((p) => `- **${p.encoding}** (line ${p.line}): \`${p.decoded.replace(/`/g, "'").replace(/\r?\n/g, ' ')}\``)
        .join('\n')
    : '';

  return [
    `## DryPipe Permission Receipt — \`${report.fileName}\``,
    `**Grade:** \`${report.grade}\` · **Risk Score:** \`${report.riskScore}/100\` · **Findings:** \`${report.totalFindings}\``,
    '',
    '| Severity | Category | Location | Finding |',
    '| :--- | :--- | :--- | :--- |',
    rows,
    decoded,
  ]
    .filter(Boolean)
    .join('\n');
}

export function formatSarif(report) {
  const ruleMap = new Map();
  for (const f of report.findings) {
    if (!ruleMap.has(f.ruleId)) {
      ruleMap.set(f.ruleId, {
        id: f.ruleId,
        shortDescription: { text: f.title },
        fullDescription: { text: f.note },
        defaultConfiguration: { level: SARIF_LEVEL[f.severity] || 'warning' },
      });
    }
  }

  return JSON.stringify(
    {
      $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
      version: '2.1.0',
      runs: [
        {
          tool: {
            driver: {
              name: 'drypipe',
              version: '1.0.0',
              informationUri: 'https://github.com/Pratwhou/drypipe',
              rules: [...ruleMap.values()],
            },
          },
          results: report.findings.map((f) => ({
            ruleId: f.ruleId,
            level: SARIF_LEVEL[f.severity] || 'warning',
            message: { text: `${f.title} — ${f.note}` },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: f.source || report.fileName },
                  region: { startLine: Math.max(1, Number(f.line) || 1) },
                },
              },
            ],
          })),
        },
      ],
    },
    null,
    2
  );
}
