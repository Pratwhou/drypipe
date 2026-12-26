import { CATEGORIES, analyzeInput } from './src/analyzer.mjs';
import { formatMarkdown, formatSarif } from './src/formatter.mjs';
import { PRESETS } from './src/presets.mjs';

const inputEl = document.getElementById('script-input');
const nameEl = document.getElementById('file-name');
const fileUpload = document.getElementById('file-upload');
const presetsEl = document.getElementById('presets');
const gradeBadge = document.getElementById('grade-badge');
const riskScoreEl = document.getElementById('risk-score');
const findingCountEl = document.getElementById('finding-count');
const capGrid = document.getElementById('cap-grid');
const decodedSection = document.getElementById('decoded-section');
const decodedList = document.getElementById('decoded-list');
const findingsList = document.getElementById('findings-list');
const codePreview = document.getElementById('code-preview');
const copyStatus = document.getElementById('copy-status');
const themeBtn = document.getElementById('theme-toggle');

let lastReport = null;

function setTheme(next) {
  if (next === 'light' || next === 'dark') {
    document.documentElement.dataset.theme = next;
    try { localStorage.setItem('drypipe-theme', next); } catch {}
  } else {
    delete document.documentElement.dataset.theme;
    try { localStorage.removeItem('drypipe-theme'); } catch {}
  }
}

try {
  const saved = localStorage.getItem('drypipe-theme');
  if (saved === 'light' || saved === 'dark') setTheme(saved);
} catch {}

themeBtn.addEventListener('click', () => {
  const cur = document.documentElement.dataset.theme;
  const sysDark = window.matchMedia('(prefers-color-scheme: dark)').matches;
  const isDark = cur === 'dark' || (!cur && sysDark);
  setTheme(isDark ? 'light' : 'dark');
});

function renderReport() {
  const report = analyzeInput(inputEl.value, { fileName: nameEl.value.trim() || 'snippet.sh' });
  lastReport = report;

  gradeBadge.textContent = report.grade;
  gradeBadge.className = 'grade-badge';
  if (report.riskScore === 0) gradeBadge.classList.add('is-safe');
  else if (report.riskScore <= 45) gradeBadge.classList.add('is-warn');
  else gradeBadge.classList.add('is-bad');

  riskScoreEl.textContent = String(report.riskScore);
  findingCountEl.textContent = `${report.totalFindings} finding${report.totalFindings === 1 ? '' : 's'} · ${report.kind}`;

  capGrid.replaceChildren(
    ...CATEGORIES.map((cat) => {
      const count = report.capabilities[cat] || 0;
      const box = document.createElement('div');
      if (count > 0) box.className = 'is-hit';
      const dt = document.createElement('dt');
      dt.textContent = cat;
      const dd = document.createElement('dd');
      dd.textContent = count > 0 ? `YES (${count})` : 'NO';
      box.append(dt, dd);
      return box;
    })
  );

  if (report.decodedPayloads.length > 0) {
    decodedSection.hidden = false;
    decodedList.replaceChildren(
      ...report.decodedPayloads.map((p) => {
        const card = document.createElement('div');
        card.className = 'decoded-item';
        const meta = document.createElement('div');
        meta.textContent = `${p.encoding.toUpperCase()} · line ${p.line} (${p.source})`;
        const pre = document.createElement('pre');
        pre.textContent = p.decoded;
        card.append(meta, pre);
        return card;
      })
    );
  } else {
    decodedSection.hidden = true;
    decodedList.replaceChildren();
  }

  if (report.findings.length === 0) {
    const li = document.createElement('li');
    li.className = 'finding';
    li.textContent = 'No risky capabilities detected in this snippet.';
    findingsList.replaceChildren(li);
  } else {
    findingsList.replaceChildren(
      ...report.findings.map((f) => {
        const li = document.createElement('li');
        li.className = 'finding';
        const top = document.createElement('div');
        top.className = 'finding-top';
        const sev = document.createElement('span');
        sev.className = `sev-tag sev-${f.severity}`;
        sev.textContent = f.severity;
        const loc = document.createElement('span');
        loc.textContent = `${f.source}:${f.line} · ${f.ruleId}`;
        const title = document.createElement('strong');
        title.textContent = f.title;
        top.append(sev, title, loc);
        const note = document.createElement('p');
        note.textContent = f.note;
        li.append(top, note);
        return li;
      })
    );
  }

  const flaggedLines = new Set(
    report.findings.filter((f) => f.source === report.fileName).map((f) => f.line)
  );
  const rawLines = inputEl.value.split(/\r?\n/);
  codePreview.replaceChildren(
    ...rawLines.map((line, i) => {
      const num = i + 1;
      const span = document.createElement('span');
      span.className = `code-line${flaggedLines.has(num) ? ' is-hit' : ''}`;
      const ln = document.createElement('span');
      ln.className = 'ln';
      ln.textContent = String(num).padStart(2, ' ');
      span.append(ln, document.createTextNode(line || ' '));
      return span;
    })
  );
}

for (const [key, preset] of Object.entries(PRESETS)) {
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = `btn-ghost${key === 'base64' ? ' is-active' : ''}`;
  btn.textContent = preset.label;
  btn.addEventListener('click', () => {
    presetsEl.querySelectorAll('button').forEach((b) => b.classList.toggle('is-active', b === btn));
    nameEl.value = preset.fileName;
    inputEl.value = preset.content;
    renderReport();
  });
  presetsEl.appendChild(btn);
}

inputEl.addEventListener('input', renderReport);
nameEl.addEventListener('input', renderReport);

fileUpload.addEventListener('change', async () => {
  const file = fileUpload.files?.[0];
  if (!file) return;
  nameEl.value = file.name;
  inputEl.value = await file.text();
  renderReport();
});

async function copyText(text, label) {
  try {
    await navigator.clipboard.writeText(text);
    copyStatus.textContent = `${label} copied to clipboard.`;
  } catch {
    copyStatus.textContent = 'Clipboard unavailable in this browser context.';
  }
  setTimeout(() => { copyStatus.textContent = ''; }, 2400);
}

document.getElementById('copy-md').addEventListener('click', () => {
  if (lastReport) copyText(formatMarkdown(lastReport), 'Markdown report');
});
document.getElementById('copy-sarif').addEventListener('click', () => {
  if (lastReport) copyText(formatSarif(lastReport), 'SARIF 2.1.0 JSON');
});

nameEl.value = PRESETS.base64.fileName;
inputEl.value = PRESETS.base64.content;
renderReport();
