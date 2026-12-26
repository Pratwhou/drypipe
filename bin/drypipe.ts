#!/usr/bin/env node
import fs from 'node:fs';
import process from 'node:process';
import { SEVERITY_RANK, analyzeInput } from '../docs/src/analyzer.mjs';
import { formatMarkdown, formatReceiptText, formatSarif } from '../docs/src/formatter.mjs';

const VERSION = '1.0.0';

function printHelp(): void {
  process.stdout.write(`drypipe v${VERSION} — Before-you-run static Permission Receipt

Usage:
  node ./bin/drypipe.ts inspect <file> [options]
  cat install.sh | node ./bin/drypipe.ts --stdin [options]

Options:
  --stdin               Read script or package.json from stdin
  --format <fmt>        Output format: receipt | json | md | sarif (default: receipt)
  --fail-on <level>     Exit 1 if max severity >= low | medium | high | critical
  -v, --version         Show version
  -h, --help            Show help
`);
}

function readStdin(): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    process.stdin.on('data', (chunk: Buffer) => chunks.push(chunk));
    process.stdin.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    process.stdin.on('error', reject);
  });
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  if (args.length === 0 || args.includes('-h') || args.includes('--help')) {
    printHelp();
    return;
  }
  if (args.includes('-v') || args.includes('--version')) {
    process.stdout.write(`${VERSION}\n`);
    return;
  }

  let useStdin = false;
  let format = 'receipt';
  let failOn = '';
  let filePath = '';

  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === 'inspect' && args[i + 1] && !args[i + 1].startsWith('-')) {
      filePath = args[++i];
    } else if (a === '--stdin') {
      useStdin = true;
    } else if (a === '--format' && args[i + 1]) {
      format = args[++i].toLowerCase();
    } else if (a === '--fail-on' && args[i + 1]) {
      failOn = args[++i].toLowerCase();
    } else if (!a.startsWith('-') && !filePath) {
      filePath = a;
    } else {
      process.stderr.write(`Unknown argument: ${a}\n`);
      process.exitCode = 2;
      return;
    }
  }

  if (!['receipt', 'json', 'md', 'sarif'].includes(format)) {
    process.stderr.write(`Invalid --format "${format}". Use receipt, json, md, or sarif.\n`);
    process.exitCode = 2;
    return;
  }
  if (failOn && !(failOn in SEVERITY_RANK)) {
    process.stderr.write(`Invalid --fail-on "${failOn}". Use low, medium, high, or critical.\n`);
    process.exitCode = 2;
    return;
  }

  let raw = '';
  let label = 'stdin';
  if (useStdin || (!filePath && !process.stdin.isTTY)) {
    raw = await readStdin();
  } else if (filePath) {
    raw = fs.readFileSync(filePath, 'utf8');
    label = filePath;
  } else {
    printHelp();
    process.exitCode = 2;
    return;
  }

  const report = analyzeInput(raw, { fileName: label });

  if (format === 'json') {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } else if (format === 'md') {
    process.stdout.write(`${formatMarkdown(report)}\n`);
  } else if (format === 'sarif') {
    process.stdout.write(`${formatSarif(report)}\n`);
  } else {
    process.stdout.write(`${formatReceiptText(report)}\n`);
  }

  if (failOn && report.maxSeverity !== 'none') {
    const threshold = SEVERITY_RANK[failOn as keyof typeof SEVERITY_RANK];
    const actual = SEVERITY_RANK[report.maxSeverity as keyof typeof SEVERITY_RANK] ?? 0;
    if (actual >= threshold) {
      process.exitCode = 1;
    }
  }
}

main().catch((err: unknown) => {
  process.stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exitCode = 2;
});
