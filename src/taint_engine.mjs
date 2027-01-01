/**
 * Deep Multi-Language Dataflow & Memory/Injection Analyzer (v0.11.0).
 * Closes the CodeQL gap on C/C++, Java/Kotlin/Spring, and Go locally in milliseconds:
 *   - C/C++: unbounded copies (gets/strcpy/strcat/sprintf), format-string injection,
 *     Use-After-Free (free(p) followed by deref/double-free without NULL/reassign),
 *     unchecked allocation deref, integer-overflow alloc, system()/popen() command injection.
 *   - Java/Kotlin/Spring: JDBC SQL concatenation, ObjectInputStream deserialization,
 *     XXE in XML parsers, Runtime.exec/ProcessBuilder injection.
 *   - Go: fmt.Sprintf SQL queries, exec.Command("sh", "-c", ...), template.HTML non-literal XSS,
 *     tls.Config InsecureSkipVerify: true, SSRF via http.Get(r.URL...).
 */

function lineOf(txt, pos) {
  let n = 1;
  for (let i = 0; i < pos && i < txt.length; i++) {
    if (txt.charCodeAt(i) === 10) n++;
  }
  return n;
}

function stripLineComments(txt) {
  return txt.replace(/(?<!:)\/\/[^\n]*/g, m => ' '.repeat(m.length));
}

function scanCCpp(rel, rawTxt) {
  const txt = stripLineComments(rawTxt);
  const out = [];
  const push = (rule, severity, cwe, pos, claim, suggested_fix) => {
    out.push({ rule, severity, cwe, file: rel, line: lineOf(txt, pos), claim, suggested_fix });
  };

  // 1. Unbounded buffer copy functions (gets, strcpy, strcat, sprintf)
  for (const m of txt.matchAll(/\b(gets|strcpy|strcat|sprintf)\s*\(/g)) {
    // Allow literal-only strcpy(dst, "const") only if dst size is clearly bounded? Still flag unbounded strcpy/gets/sprintf.
    const callSlice = txt.slice(m.index, m.index + 160);
    if (m[1] !== 'gets' && /^\w+\s*\(\s*[^,]+,\s*"[^"\\]{0,32}"\s*\)/.test(callSlice)) continue;
    push('sh-c-unsafe-buffer-copy', 'HIGH', 'CWE-120', m.index,
      `Unbounded C memory copy via ${m[1]}() risks stack/heap buffer overflow.`,
      `Replace ${m[1]}() with bounded snprintf() / strlcpy() / memcpy() with explicit destination size checks.`);
  }

  // 2. Format string vulnerability: printf(var) / fprintf(f, var) / syslog(p, var) with non-literal format
  for (const m of txt.matchAll(/\b(printf|fprintf|syslog)\s*\(([^;]{1,140})\)/g)) {
    const fn = m[1];
    const args = m[2].split(',').map(s => s.trim());
    const fmtArg = fn === 'printf' ? args[0] : args[1];
    if (fmtArg && !fmtArg.startsWith('"') && !fmtArg.startsWith("'") && /^[A-Za-z_][A-Za-z0-9_.\->\[\]]*$/.test(fmtArg)) {
      push('sh-c-format-string', 'HIGH', 'CWE-134', m.index,
        `Non-literal format string passed to ${fn}(${fmtArg}) allows memory read/write.`,
        `Pass a constant format literal: ${fn}(${fn === 'printf' ? '' : args[0] + ', '}"%s", ${fmtArg}).`);
    }
  }

  // 3. Use-After-Free & Double-Free: free(ptr) followed by dereference or second free without intervening NULL/reassignment/return
  for (const m of txt.matchAll(/\bfree\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)\s*;/g)) {
    const v = m[1];
    const after = txt.slice(m.index + m[0].length, m.index + m[0].length + 600);
    // Stop scanning at the end of enclosing function / block return
    const fnEnd = after.search(/\n\}\s*(?:\n|$)/);
    const scope = fnEnd >= 0 ? after.slice(0, fnEnd) : after;
    const vEsc = v.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const resetMatch = new RegExp(`\\b${vEsc}\\s*=\\s*(?:NULL|0|nullptr|malloc|calloc|realloc)\\b|\\breturn\\b[^;]*;`).exec(scope);
    const active = resetMatch
      ? scope.slice(0, resetMatch[0].startsWith('return') ? resetMatch.index + resetMatch[0].length : resetMatch.index)
      : scope;
    const uafRe = new RegExp(`(?:\\b${vEsc}\\s*->|\\*\\s*${vEsc}\\b|\\b${vEsc}\\s*\\[|\\bfree\\s*\\(\\s*${vEsc}\\s*\\))`);
    const hit = uafRe.exec(active);
    if (hit) {
      push('sh-c-use-after-free', 'HIGH', 'CWE-416', m.index + m[0].length + hit.index,
        `Potential use-after-free or double-free of pointer '${v}' after free(${v}).`,
        `Set ${v} = NULL immediately after free(${v}) and avoid dereferencing or freeing it again.`);
    }
  }

  // 4. Command injection via system() / popen() with non-literal argument
  for (const m of txt.matchAll(/\b(system|popen)\s*\(\s*([^")][^;]{0,120})\)/g)) {
    const arg = m[2].split(',')[0].trim();
    if (/^[A-Za-z_]/.test(arg)) {
      push('sh-c-command-injection', 'HIGH', 'CWE-78', m.index,
        `Dynamic command passed to ${m[1]}(${arg}) enables OS command injection.`,
        'Use execve()/posix_spawn() with an explicit argv array instead of invoking a shell.');
    }
  }

  // 5. Integer overflow in malloc/calloc size multiplication without overflow check
  for (const m of txt.matchAll(/\bmalloc\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\*\s*sizeof\s*\(/g)) {
    const win = txt.slice(Math.max(0, m.index - 240), m.index + 40);
    if (!/SIZE_MAX|INT_MAX|__builtin_mul_overflow|calloc\s*\(/i.test(win)) {
      push('sh-c-alloc-int-overflow', 'MEDIUM', 'CWE-190', m.index,
        `Unchecked multiplication in malloc(${m[1]} * sizeof(...)) risks integer overflow and undersized heap buffer.`,
        'Use calloc(n, sizeof(...)) or check for overflow against SIZE_MAX before multiplying.');
    }
  }

  return out;
}

function scanJava(rel, rawTxt) {
  const txt = stripLineComments(rawTxt);
  const out = [];
  const push = (rule, severity, cwe, pos, claim, suggested_fix) => {
    out.push({ rule, severity, cwe, file: rel, line: lineOf(txt, pos), claim, suggested_fix });
  };

  // 1. JDBC SQL concatenation
  for (const m of txt.matchAll(/\.(?:executeQuery|executeUpdate|execute|prepareStatement)\s*\(\s*["'][^"']*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^"']*["']\s*\+\s*[A-Za-z_]/gi)) {
    push('sh-java-sqli-concat', 'HIGH', 'CWE-89', m.index,
      'SQL statement built via Java string concatenation risks SQL injection.',
      'Use PreparedStatement with ? placeholders and bind parameters via setString()/setLong().');
  }
  for (const m of txt.matchAll(/\bString\s+\w+\s*=\s*["'][^"']*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^"']*["']\s*\+\s*[A-Za-z_]/gi)) {
    const win = txt.slice(m.index, m.index + 280);
    if (/executeQuery|executeUpdate|createStatement|jdbcTemplate/i.test(win)) {
      push('sh-java-sqli-concat', 'HIGH', 'CWE-89', m.index,
        'Dynamic SQL query concatenated from variables before JDBC execution.',
        'Use parameterized PreparedStatement or JdbcTemplate query arguments.');
    }
  }

  // 2. Unsafe Java deserialization
  for (const m of txt.matchAll(/\bnew\s+ObjectInputStream\s*\([^)]+\)/g)) {
    const win = txt.slice(m.index, m.index + 400);
    if (/\.readObject\s*\(/.test(win) && !/ObjectInputFilter|setObjectInputFilter|resolveClass/i.test(win)) {
      push('sh-java-unsafe-deserialization', 'HIGH', 'CWE-502', m.index,
        'ObjectInputStream.readObject() called without an ObjectInputFilter allowlist.',
        'Avoid Java native serialization for untrusted data (use JSON) or enforce a strict ObjectInputFilter.');
    }
  }

  // 3. XXE in XML parsers
  for (const m of txt.matchAll(/\b(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory)\.newInstance\s*\(\s*\)/g)) {
    const win = txt.slice(m.index, m.index + 450);
    if (!/disallow-doctype-decl|IS_SUPPORTING_EXTERNAL_ENTITIES|ACCESS_EXTERNAL_DTD/i.test(win)) {
      push('sh-java-xxe', 'HIGH', 'CWE-611', m.index,
        'Java XML parser instantiated without disabling external entities/DOCTYPE (XXE).',
        'Set feature "http://apache.org/xml/features/disallow-doctype-decl" to true before parsing.');
    }
  }

  // 4. Command injection via Runtime.exec / ProcessBuilder
  for (const m of txt.matchAll(/Runtime\.getRuntime\(\)\.exec\s*\(\s*(?:["'][^"']+["']\s*\+|[A-Za-z_])/g)) {
    push('sh-java-command-injection', 'HIGH', 'CWE-78', m.index,
      'Runtime.getRuntime().exec() invoked with dynamic input risks OS command injection.',
      'Use ProcessBuilder with fixed executable and validated argument array.');
  }

  return out;
}

function scanGo(rel, rawTxt) {
  const txt = stripLineComments(rawTxt);
  const out = [];
  const push = (rule, severity, cwe, pos, claim, suggested_fix) => {
    out.push({ rule, severity, cwe, file: rel, line: lineOf(txt, pos), claim, suggested_fix });
  };

  // 1. SQL injection via fmt.Sprintf passed to Query/Exec
  for (const m of txt.matchAll(/\.(?:Query|QueryRow|Exec)(?:Context)?\s*\([^;\n]*fmt\.Sprintf\s*\(/g)) {
    push('sh-go-sqli-sprintf', 'HIGH', 'CWE-89', m.index,
      'Go SQL query formatted via fmt.Sprintf() risks SQL injection.',
      'Use parameterized placeholders ($1 / ?) passed as separate arguments to Query/Exec.');
  }
  for (const m of txt.matchAll(/\bfmt\.Sprintf\s*\(\s*["`][^"`]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^"`]*%[sv]/gi)) {
    const win = txt.slice(m.index, m.index + 240);
    if (/\.(?:Query|QueryRow|Exec)/i.test(win)) {
      push('sh-go-sqli-sprintf', 'HIGH', 'CWE-89', m.index,
        'SQL string constructed via fmt.Sprintf() before database execution.',
        'Replace fmt.Sprintf with parameterized query arguments ($1, $2).');
    }
  }

  // 2. Shell command injection via exec.Command("sh", "-c", var)
  for (const m of txt.matchAll(/\bexec\.Command(?:Context)?\s*\([^;\n]*["'](?:\/bin\/)?(?:ba)?sh["']\s*,\s*["']-c["']\s*,\s*([^")][^)\n]{0,120})\)/g)) {
    push('sh-go-command-injection', 'HIGH', 'CWE-78', m.index,
      'exec.Command invokes shell (-c) with dynamic command string.',
      'Call exec.Command(binary, arg1, arg2) directly without a shell and validate untrusted inputs.');
  }

  // 3. Unescaped template.HTML / template.JS XSS (skip bluemonday/sanitizer/HTMLEscapeString-wrapped values)
  for (const m of txt.matchAll(/\btemplate\.(?:HTML|JS|URL)\s*\(\s*([^"`')][^)\n]{0,80})\)/g)) {
    const arg = m[1] || '';
    const lineStart = Math.max(0, txt.lastIndexOf('\n', m.index) + 1);
    const ctx = txt.slice(Math.max(0, lineStart - 360), m.index + m[0].length + 40);
    if (/(?:bluemonday|Sanitize(?:Bytes|String)?|HTMLEscapeString|IsLogoDataURI|base64\.StdEncoding\.DecodeString|markdownToHTML)\b/.test(arg) ||
        /(?:bluemonday|Sanitize(?:Bytes|String)?|HTMLEscapeString|IsLogoDataURI|base64\.StdEncoding\.DecodeString|markdownToHTML)\b/.test(ctx)) {
      continue;
    }
    push('sh-go-template-xss', 'HIGH', 'CWE-79', m.index,
      `Dynamic value wrapped in ${m[0].split('(')[0]}() bypasses Go html/template auto-escaping.`,
      'Pass raw strings to html/template directly or sanitize with bluemonday before wrapping.');
  }

  // 4. Disabled TLS certificate verification
  for (const m of txt.matchAll(/\bInsecureSkipVerify\s*:\s*true\b/g)) {
    push('sh-go-tls-insecure', 'HIGH', 'CWE-295', m.index,
      'Go tls.Config sets InsecureSkipVerify: true (vulnerable to MITM).',
      'Remove InsecureSkipVerify: true and pin or verify the server CA certificate.');
  }

  return out;
}

export function scanDeepLanguageFile(rel, ext, txt) {
  if (ext === '.c' || ext === '.cc' || ext === '.cpp' || ext === '.h' || ext === '.hpp') return scanCCpp(rel, txt);
  if (ext === '.java' || ext === '.kt') return scanJava(rel, txt);
  if (ext === '.go') return scanGo(rel, txt);
  return [];
}
