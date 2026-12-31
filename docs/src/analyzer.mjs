/**
 * DryPipe static Permission Receipt analyzer.
 * Zero runtime dependencies; runs identically in Node.js and browsers.
 */

export const CATEGORIES = [
  'network',
  'secrets',
  'privilege',
  'persistence',
  'obfuscation',
  'docker',
];

const SEVERITY_WEIGHT = {
  low: 6,
  medium: 14,
  high: 26,
  critical: 40,
};

export const SEVERITY_RANK = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export const RULES = [
  // --- Network ---
  {
    id: 'net-pipe-exec',
    category: 'network',
    severity: 'critical',
    title: 'Remote script piped directly to interpreter',
    regex: /\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|fish|python3?|node|perl)\b|\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|]*\|\s*(?:iex|Invoke-Expression)\b/i,
    note: 'Executes uninspected remote bytes immediately. Download, inspect, and checksum first.',
  },
  {
    id: 'net-download-exec',
    category: 'network',
    severity: 'high',
    title: 'Downloads from URL inside script',
    regex: /\b(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod|fetch)\b[^\n]*https?:\/\/[^\s'"`)]+/i,
    note: 'Performs outbound HTTP/HTTPS requests. Verify the destination host and TLS pin.',
  },
  {
    id: 'net-raw-ip',
    category: 'network',
    severity: 'high',
    title: 'Direct connection to raw IP address',
    regex: /https?:\/\/(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?|\bnc(?:at)?\b[^\n]*\s(?:\d{1,3}\.){3}\d{1,3}\b|\/dev\/tcp\/[^\s'"]+/i,
    note: 'Contacts a bare IP or raw TCP socket, commonly used to bypass DNS auditing or open reverse shells.',
  },
  {
    id: 'net-url-shortener',
    category: 'network',
    severity: 'medium',
    title: 'URL shortener hides final destination',
    regex: /https?:\/\/(?:bit\.ly|tinyurl\.com|t\.co|is\.gd|rb\.gy|cutt\.ly|shorturl\.at)\/\S+/i,
    note: 'Shortened links obscure the actual script host and can be swapped after review.',
  },

  // --- Filesystem & Secrets ---
  {
    id: 'sec-ssh-keys',
    category: 'secrets',
    severity: 'critical',
    title: 'Accesses SSH private keys or config',
    regex: /(?:~|\$HOME|%USERPROFILE%|\$env:USERPROFILE)[\\/]\.ssh\b|id_rsa|id_ed25519|authorized_keys/i,
    note: 'Touches SSH key material or authorized_keys; installers rarely need this.',
  },
  {
    id: 'sec-cloud-creds',
    category: 'secrets',
    severity: 'critical',
    title: 'Reads cloud, GPG, or Kubernetes credentials',
    regex: /(?:~|\$HOME|%USERPROFILE%|\$env:USERPROFILE)[\\/]\.(?:aws|gnupg|kube|docker[\\/]config\.json|npmrc|pypirc)\b|\.aws[\\/]credentials/i,
    note: 'References credential stores that grant remote cloud or package-publishing access.',
  },
  {
    id: 'sec-dotenv',
    category: 'secrets',
    severity: 'high',
    title: 'Reads .env or sensitive system auth files',
    regex: /(?:^|[\s'"/\\])\.env(?:\.\w+)?\b|\/etc\/shadow\b|\/etc\/passwd\b/i,
    note: 'Accesses environment secrets or OS user/password databases.',
  },
  {
    id: 'sec-browser-keychain',
    category: 'secrets',
    severity: 'critical',
    title: 'Accesses browser profiles or OS keychain',
    regex: /\bsecurity\s+find-(?:generic|internet)-password\b|Login Data|Cookies|keychain|Chrome[\\/]User Data|Firefox[\\/]Profiles/i,
    note: 'Matches common session-cookie and credential-theft targets.',
  },
  {
    id: 'sec-shell-rc',
    category: 'secrets',
    severity: 'medium',
    title: 'Modifies shell startup profile',
    regex: /(?:>>?|\b(?:tee|Add-Content|Set-Content|Out-File)\b)[^\n]*(?:\.bashrc|\.zshrc|\.profile|\.bash_profile|Microsoft\.PowerShell_profile\.ps1)/i,
    note: 'Writes to shell startup files, affecting every future terminal session.',
  },

  // --- Privilege Escalation ---
  {
    id: 'priv-sudo',
    category: 'privilege',
    severity: 'medium',
    title: 'Requests elevated privileges (sudo / doas / RunAs)',
    regex: /\b(?:sudo|doas|pkexec)\b|-Verb\s+RunAs\b/i,
    note: 'Runs commands as root/Administrator, expanding the blast radius of any bug or payload.',
  },
  {
    id: 'priv-chmod-suid',
    category: 'privilege',
    severity: 'critical',
    title: 'Sets SUID/SGID, setcap, or world-writable permissions',
    regex: /\bchmod\s+(?:[ugoa]*\+s|4[0-7]{3}|2[0-7]{3}|0?777)\b|\bsetcap\b/i,
    note: 'Grants persistent privilege escalation or unrestricted write access on disk.',
  },
  {
    id: 'priv-ps-bypass',
    category: 'privilege',
    severity: 'high',
    title: 'Bypasses PowerShell execution policy',
    regex: /Set-ExecutionPolicy\s+Bypass|-ExecutionPolicy\s+Bypass|-ep\s+bypass/i,
    note: 'Disables Windows script-signing protections for the current or system scope.',
  },

  // --- Persistence ---
  {
    id: 'pers-cron-systemd',
    category: 'persistence',
    severity: 'high',
    title: 'Installs cron job, systemd unit, or LaunchAgent',
    regex: /\bcrontab\b|\/etc\/cron|\bsystemctl\s+enable\b|LaunchAgents|LaunchDaemons|\bschtasks\s+\/create\b/i,
    note: 'Schedules commands to survive reboots and run automatically in the background.',
  },
  {
    id: 'pers-win-registry',
    category: 'persistence',
    severity: 'critical',
    title: 'Writes Windows Registry Run key',
    regex: /\\CurrentVersion\\Run(?:Once)?\b|\breg\s+add\b[^\n]*\\Run/i,
    note: 'Configures automatic execution at Windows user sign-in.',
  },

  // --- Obfuscation & Unicode ---
  {
    id: 'obf-eval-exec',
    category: 'obfuscation',
    severity: 'high',
    title: 'Dynamic code evaluation (eval / iex)',
    regex: /\beval(?:\s+["'`$(]|\s*\()|\biex\s+|\bInvoke-Expression\b|\bexec\s*\(\s*atob/i,
    note: 'Executes strings constructed at runtime, hiding the real behavior from quick reading.',
  },
  {
    id: 'obf-base64-decode',
    category: 'obfuscation',
    severity: 'high',
    title: 'Decodes Base64 payload at runtime',
    regex: /base64\s+(?:-d|--decode)|\[Convert\]::FromBase64String|-(?:enc|e|EncodedCommand)\s+[A-Za-z0-9+/=]{12,}/i,
    note: 'Hides script text inside Base64; DryPipe attempts static decoding below.',
  },
  {
    id: 'obf-hex-escapes',
    category: 'obfuscation',
    severity: 'medium',
    title: 'Contains hex-escaped command string',
    regex: /(?:\\x[0-9a-fA-F]{2}){4,}/,
    note: 'Sequences of \\xNN escapes can conceal readable commands or URLs.',
  },
  {
    id: 'obf-trojan-bidi',
    category: 'obfuscation',
    severity: 'critical',
    title: 'Trojan Source bidirectional Unicode control character',
    regex: /[\u202A-\u202E\u2066-\u2069]/,
    note: 'Visual display order can differ from what the interpreter executes.',
  },
  {
    id: 'obf-zero-width',
    category: 'obfuscation',
    severity: 'high',
    title: 'Hidden zero-width Unicode character',
    regex: /[\u200B-\u200D\uFEFF]/,
    note: 'Invisible characters can disguise identifiers, URLs, or injected text.',
  },
  {
    id: 'obf-unicode-tag',
    category: 'obfuscation',
    severity: 'critical',
    title: 'Invisible Unicode Tag smuggling character',
    regex: /[\u{E0000}-\u{E007F}]/u,
    note: 'Unicode Tag block characters render invisible in editors and terminals.',
  },

  // --- Docker Escape ---
  {
    id: 'dkr-privileged',
    category: 'docker',
    severity: 'critical',
    title: 'Docker container runs --privileged',
    regex: /--privileged\b/,
    note: 'Disables container isolation and grants full host device/kernel access.',
  },
  {
    id: 'dkr-host-root-mount',
    category: 'docker',
    severity: 'critical',
    title: 'Mounts host root filesystem or Docker socket',
    regex: /(?:-v|--volume)\s+["']?(?:\/:(?:\/[\w.-]+)|\/var\/run\/docker\.sock)/i,
    note: 'Gives the container full control over host files or the host Docker daemon.',
  },
  {
    id: 'dkr-host-ns',
    category: 'docker',
    severity: 'high',
    title: 'Shares host PID/network namespace or adds SYS_ADMIN',
    regex: /--pid=host\b|--net(?:work)?=host\b|--cap-add=(?:ALL|SYS_ADMIN)\b/i,
    note: 'Breaks key container namespace or capability boundaries.',
  },
];

function decodeBase64Utf8(b64) {
  try {
    const clean = b64.replace(/\s+/g, '');
    if (clean.length < 8 || clean.length % 4 === 1) return '';
    let bytes;
    if (typeof Buffer !== 'undefined') {
      bytes = Buffer.from(clean, 'base64');
    } else {
      const bin = atob(clean);
      bytes = Uint8Array.from(bin, (ch) => ch.charCodeAt(0));
    }
    if (!bytes.length) return '';
    const text = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
    return isMostlyPrintable(text) ? text : '';
  } catch {
    return '';
  }
}

function decodeBase64Utf16Le(b64) {
  try {
    const clean = b64.replace(/\s+/g, '');
    if (clean.length < 8) return '';
    let bytes;
    if (typeof Buffer !== 'undefined') {
      bytes = Buffer.from(clean, 'base64');
    } else {
      const bin = atob(clean);
      bytes = Uint8Array.from(bin, (ch) => ch.charCodeAt(0));
    }
    if (bytes.length < 2 || bytes.length % 2 !== 0) return '';
    const text = new TextDecoder('utf-16le', { fatal: false }).decode(bytes);
    return isMostlyPrintable(text) ? text : '';
  } catch {
    return '';
  }
}

function decodeHexEscapes(seq) {
  try {
    const bytes = [];
    const re = /\\x([0-9a-fA-F]{2})/g;
    let m;
    while ((m = re.exec(seq)) !== null) {
      bytes.push(parseInt(m[1], 16));
    }
    if (bytes.length < 4) return '';
    const text = new TextDecoder('utf-8', { fatal: false }).decode(Uint8Array.from(bytes));
    return isMostlyPrintable(text) ? text : '';
  } catch {
    return '';
  }
}

function isMostlyPrintable(str) {
  if (!str || !str.trim()) return false;
  let printable = 0;
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code === 9 || code === 10 || code === 13 || (code >= 32 && code <= 126)) {
      printable++;
    }
  }
  return printable / str.length >= 0.8;
}

export function extractEncodedPayloads(text) {
  const found = [];
  const seen = new Set();

  const pushUnique = (encoding, encoded, decoded, line) => {
    const trimmed = decoded.trim();
    if (!trimmed || trimmed.length < 4 || seen.has(trimmed)) return;
    seen.add(trimmed);
    found.push({
      encoding,
      line,
      encodedPreview: encoded.length > 48 ? `${encoded.slice(0, 48)}…` : encoded,
      decoded: trimmed.slice(0, 600),
    });
  };

  const lines = text.split(/\r?\n/);
  lines.forEach((lineText, idx) => {
    const lineNum = idx + 1;

    // PowerShell UTF-16LE -EncodedCommand
    const psEncRe = /-(?:enc|e|EncodedCommand)\s+["']?([A-Za-z0-9+/=]{12,})["']?/gi;
    let m;
    while ((m = psEncRe.exec(lineText)) !== null) {
      const dec = decodeBase64Utf16Le(m[1]) || decodeBase64Utf8(m[1]);
      if (dec) pushUnique('base64-utf16le', m[1], dec, lineNum);
    }

    // Standard Base64 strings piped or inside FromBase64String(...) / atob(...)
    const b64CallRe = /(?:FromBase64String|atob)\(\s*['"]([A-Za-z0-9+/=]{12,})['"]\s*\)|echo\s+['"]?([A-Za-z0-9+/=]{12,})['"]?\s*\|\s*base64\s+(?:-d|--decode)/gi;
    while ((m = b64CallRe.exec(lineText)) !== null) {
      const token = m[1] || m[2];
      const dec = decodeBase64Utf8(token);
      if (dec) pushUnique('base64-utf8', token, dec, lineNum);
    }

    // Hex escape runs (\x63\x75\x72\x6c...)
    const hexRe = /(?:\\x[0-9a-fA-F]{2}){4,}/g;
    while ((m = hexRe.exec(lineText)) !== null) {
      const dec = decodeHexEscapes(m[0]);
      if (dec) pushUnique('hex-escape', m[0], dec, lineNum);
    }
  });

  return found;
}

function detectPackageJsonScripts(rawText) {
  const trimmed = rawText.trim();
  if (!trimmed.startsWith('{') || !trimmed.endsWith('}')) return null;
  try {
    const parsed = JSON.parse(trimmed);
    if (!parsed || typeof parsed !== 'object' || !parsed.scripts || typeof parsed.scripts !== 'object') {
      return null;
    }
    const hooks = ['preinstall', 'install', 'postinstall', 'preuninstall', 'postuninstall', 'prepare'];
    const entries = [];
    for (const hook of hooks) {
      if (typeof parsed.scripts[hook] === 'string' && parsed.scripts[hook].trim()) {
        entries.push({ hook, command: parsed.scripts[hook].trim() });
      }
    }
    return {
      packageName: typeof parsed.name === 'string' ? parsed.name : 'package.json',
      entries,
    };
  } catch {
    return null;
  }
}

// Extract the supported subset of GitHub Actions workflow YAML while preserving
// original physical line numbers. Return null on unfamiliar syntax: callers
// then scan the original document rather than silently skipping it.
function extractWorkflowScript(text, fileName) {
  if (!/(?:^|[\\/])\.github[\\/]workflows[\\/][^\\/]+\.ya?ml$/i.test(fileName)) return null;
  const lines = text.split(/\r?\n/);
  const script = lines.map(() => '');
  const stack = [];
  let stepsIndent = null;
  let stepIndent = null;
  let fieldIndent = null;
  let foundSteps = false;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!line.trim() || line.trimStart().startsWith('#')) continue;
    // Only block mappings/sequences with ordinary keys. Flow collections,
    // aliases, quoted keys, and directives require a full YAML parser.
    const match = /^( *)(- +)?([A-Za-z0-9_.$-]+):(?: +|$)(.*)$/.exec(line);
    if (!match) return null;
    const [, spaces, dash, key, rawValue] = match;
    const value = rawValue.trimStart().startsWith('#') ? '' : rawValue;
    const indent = spaces.length;
    const position = indent + (dash?.length ?? 0);

    if (stepsIndent !== null && (indent < stepsIndent ||
        (indent === stepsIndent && !dash))) {
      stepsIndent = stepIndent = fieldIndent = null;
    }

    if (stepsIndent === null) {
      while (stack.length && stack.at(-1).indent >= indent) stack.pop();
      if (!dash && key === 'steps' && stack.length === 2 &&
          stack[0].key === 'jobs' && stack[0].indent === 0 && !value.trim()) {
        stepsIndent = indent;
        foundSteps = true;
        continue;
      }
      if (!dash && !value.trim()) stack.push({ key, indent });
    } else if (dash && (stepIndent === null || indent === stepIndent)) {
      stepIndent = indent;
      fieldIndent = position;
    }

    const isRun = stepsIndent !== null && stepIndent !== null &&
      position === fieldIndent && key === 'run' && (!dash || indent === stepIndent);

    // Skip literal scalar bodies, including YAML-looking content inside a script.
    const block = /^([|>])([+-]?)(?: +#.*)?$/.exec(value.trim());
    if (block) {
      if (isRun && block[1] !== '|') return null;
      let end = i + 1;
      while (end < lines.length && (!lines[end].trim() ||
          lines[end].match(/^ */)[0].length > position)) {
        if (isRun) script[end] = lines[end];
        end++;
      }
      i = end - 1;
    } else if (isRun) {
      if (!value.trim() || /^[&*!{[>'"|]/.test(value.trim())) return null;
      // Multiline plain scalars are outside the supported subset.
      if (i + 1 < lines.length && lines[i + 1].trim() &&
          lines[i + 1].match(/^ */)[0].length > position) return null;
      script[i] = value;
    } else if (/^[&*!]/.test(value.trim()) ||
        (/^[{[]/.test(value.trim()) && /(?:run|steps|jobs)\s*:/.test(value)) ||
        (key === 'jobs' && value.trim()) ||
        (key === 'steps' && stepsIndent === null)) {
      return null;
    }
  }

  return foundSteps ? script.join('\n') : null;
}

function scanLines(text, sourceLabel, findings, seenKeys) {
  const lines = text.split(/\r?\n/);
  lines.forEach((lineText, idx) => {
    const lineNum = idx + 1;
    for (const rule of RULES) {
      if (!rule.regex.test(lineText)) continue;
      const key = `${sourceLabel}:${lineNum}:${rule.id}`;
      if (seenKeys.has(key)) continue;
      seenKeys.add(key);
      findings.push({
        ruleId: rule.id,
        category: rule.category,
        severity: rule.severity,
        title: rule.title,
        note: rule.note,
        line: lineNum,
        source: sourceLabel,
        snippet: lineText.trim().slice(0, 140),
      });
    }
  });
}

function scoreToGrade(score) {
  if (score === 0) return 'A+';
  if (score <= 10) return 'A';
  if (score <= 25) return 'B';
  if (score <= 45) return 'C';
  if (score <= 70) return 'D';
  return 'F';
}

export function analyzeInput(rawInput, { fileName = 'stdin' } = {}) {
  const text = String(rawInput ?? '');
  const findings = [];
  const seenKeys = new Set();
  const decodedPayloads = [];
  const pkgInfo = detectPackageJsonScripts(text);
  const workflow = extractWorkflowScript(text, fileName);

  if (pkgInfo) {
    if (pkgInfo.entries.length > 0) {
      for (const { hook, command } of pkgInfo.entries) {
        const hookSeverity = ['preinstall', 'install', 'postinstall'].includes(hook) ? 'medium' : 'low';
        findings.push({
          ruleId: `pkg-hook-${hook}`,
          category: 'persistence',
          severity: hookSeverity,
          title: `Package lifecycle script: ${hook}`,
          note: `Runs automatically during npm/pnpm install in ${pkgInfo.packageName}.`,
          line: 1,
          source: `package.json#${hook}`,
          snippet: command.slice(0, 140),
        });
        scanLines(command, `package.json#${hook}`, findings, seenKeys);
        const nested = extractEncodedPayloads(command);
        for (const p of nested) {
          decodedPayloads.push({ ...p, source: `package.json#${hook}` });
          scanLines(p.decoded, `decoded(${p.encoding})`, findings, seenKeys);
        }
      }
    }
  } else {
    const script = workflow ?? text;
    scanLines(script, fileName, findings, seenKeys);

    // Recursive static decoding up to depth 2
    const queue = [{ content: script, depth: 0, parent: fileName }];
    const visited = new Set([script]);
    while (queue.length > 0) {
      const current = queue.shift();
      if (current.depth >= 2) continue;
      const payloads = extractEncodedPayloads(current.content);
      for (const p of payloads) {
        if (visited.has(p.decoded)) continue;
        visited.add(p.decoded);
        decodedPayloads.push({ ...p, source: current.parent });
        scanLines(p.decoded, `decoded(${p.encoding})`, findings, seenKeys);
        queue.push({ content: p.decoded, depth: current.depth + 1, parent: `decoded(${p.encoding})` });
      }
    }
  }

  findings.sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || a.line - b.line);

  // Sum unique rule weights (cap at 100)
  const uniqueRules = new Map();
  for (const f of findings) {
    if (!uniqueRules.has(f.ruleId)) uniqueRules.set(f.ruleId, f.severity);
  }
  let riskScore = 0;
  for (const sev of uniqueRules.values()) {
    riskScore += SEVERITY_WEIGHT[sev] || 10;
  }
  riskScore = Math.min(100, riskScore);

  const capabilities = {};
  for (const cat of CATEGORIES) capabilities[cat] = 0;
  for (const f of findings) {
    if (capabilities[f.category] !== undefined) capabilities[f.category] += 1;
  }

  const maxSeverity = findings.length > 0 ? findings[0].severity : 'none';
  const grade = scoreToGrade(riskScore);

  return {
    fileName,
    kind: pkgInfo ? 'package.json' : workflow !== null ? 'github-workflow' : 'script',
    grade,
    riskScore,
    maxSeverity,
    totalFindings: findings.length,
    capabilities,
    decodedPayloads,
    findings,
  };
}
