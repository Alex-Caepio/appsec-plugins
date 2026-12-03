# Polyglot Sinks & Sanitizer-Bypass Reference

Use this checklist alongside `taint-sink-audit` to confirm sink reachability and spot context-mismatch or bypassable sanitizers across Node/TS, Python, Go, Rust, Java, Ruby, and PHP.

## 1. Dangerous Sinks by Category

- **SQL / NoSQL Injection (`CWE-89`, `CWE-943`)**:
  - String-interpolated/concatenated queries: `query()`, `execute()`, `$queryRawUnsafe`, `DB::raw`, `sequelize.query`, `f"SELECT ... {x}"`, `fmt.Sprintf("SELECT ... %s", x)`, `sqlx::query(&format!(...))`, `Statement.executeQuery(sql)`.
  - Note **ORDER BY / column / table identifier** interpolation: parameterization does not bind SQL identifiers; requires strict compile-time/enum allowlist mapping (`"created_at" => "created_at"`).
  - NoSQL: MongoDB `$where`, `$regex` ReDoS/injection, unvalidated object body passed directly into `findOne(req.body)` (`$ne`, `$gt` operator injection).
- **OS Command & Code Execution (`CWE-78`, `CWE-94`, `CWE-502`)**:
  - Shell invocation: `child_process.exec`/`execSync`, `spawn(..., {shell: true})`, `subprocess.run(..., shell=True)`, `os.system`, `os.popen`, `exec.Command("sh", "-c", ...)`, `ProcessBuilder("sh", "-c", ...)`, `system`/`exec`/`shell_exec`/`proc_open`.
  - **Argument injection** even without `shell: true`: passing untrusted `--flag` values to tools like `git`, `tar`, `curl`, `ssh`, `rsync` without `--` separator or allowlist (`--upload-pack=...`, `-oProxyCommand=...`).
  - Dynamic eval & unsafe deserialization: `eval`, `new Function`, `vm.runInNewContext`, `pickle.loads`, `yaml.load`/`unsafe_load` (instead of `safe_load`), `ObjectInputStream.readObject`, Java Kryo/XStream without allowlist, PHP `unserialize()`, Ruby `Marshal.load`/`YAML.load`.
- **SSRF & Open Redirect (`CWE-918`, `CWE-601`)**:
  - Outbound HTTP/webhook/PDF/image fetchers (`fetch`, `axios`, `requests`, `httpx`, `http.Client`, `reqwest`, `curl_exec`).
  - Common bypasses: string prefix check `url.startsWith("https://trusted.com")` (`https://trusted.com.evil.com`), IPv4/IPv6 alternate notations (`0x7f000001`, `127.1`, `[::ffff:127.0.0.1]`), DNS rebinding (checking DNS before connecting via separate TCP lookup), and `302` redirect to `http://169.254.169.254/`.
- **Filesystem Path Traversal & Archive Extraction (`CWE-22`)**:
  - `path.join(base, userInput)` / `os.path.join` / `filepath.Join` without canonical containment check after resolving symlinks (`realpath`/`fs::canonicalize` + `startsWith(canonBase + sep)` — note `path.join(base, "/etc/passwd")` in Python `os.path.join` discards `base` completely!).
  - Zip-Slip / Tar-Slip: extracting archive entries without rejecting `..`, absolute paths, or symlink entries pointing outside destination root.
- **XSS, SSTI & XML/Prototype Parsers (`CWE-79`, `CWE-1336`, `CWE-611`, `CWE-1321`)**:
  - DOM/Template sinks: `dangerouslySetInnerHTML`, `v-html`, `innerHTML`/`outerHTML`, `document.write`, `{!! $x !!}`, `|safe`, `|raw`, `template.HTML`, `Markup()`.
  - Context mismatch: HTML-escaping values injected into `<script>` JS strings, `href`/`src` (`javascript:` URI), CSS `style`, or unquoted HTML attributes remains exploitable.
  - SSTI: rendering user-controlled strings as template source (`jinja2.Template(user_str).render()`, `ejs.render(user_str)`, Pug/Handlebars compile).
  - XXE (`CWE-611`): `DocumentBuilderFactory`, `SAXParserFactory`, `lxml.etree`, `xml.etree`, `libxml` without disabling external entities/DTDs (`FEATURE_SECURE_PROCESSING` / `disallow-doctype-decl`).
  - Prototype pollution (`CWE-1321`): recursive object merge/clone/set-by-path (`__proto__`, `constructor`, `prototype` keys).
