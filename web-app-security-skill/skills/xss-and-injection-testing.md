# Injection & Input Validation Testing (Obscura)

Test **every** discovered form field, query parameter, path parameter, header, and JSON API body for all major injection classes—never stop after checking only one input or only XSS.

## 1. Cross-Site Scripting (Reflected, Stored, DOM-Based)
1. **DOM & Query Reflection via Obscura:**
   ```bash
   # Test query parameter reflection
   obscura fetch "<TARGET_URL>/search?q=probe123<testTag>" \
     --eval "document.body.innerHTML.includes('probe123<testTag>')" \
     --storage-dir ./session-<runId>/obscura_storage
   ```
2. **Interactive Form & Stored XSS via `obscura serve` + CDP:**
   - Fill every form input (`search`, `comment`, `profile`, `bio`, `title`) with unique traceable probes (`probe123<testTag>`, `"><img src=x onerror=console.log('XSS')>`), submit, and inspect `document.body.innerHTML` and console/dialog events.
   - Check DOM sinks (`innerHTML`, `outerHTML`, `document.write`, `eval`, `dangerouslySetInnerHTML`) via `obscura fetch --eval`.
3. **False-Positive Check:** Verify whether output is HTML-entity encoded (`&lt;testTag&gt;`) or blocked by a strict `Content-Security-Policy` with nonces.

## 2. SQL Injection & NoSQL Injection
- Test query/body parameters with syntax-breaking probes (`'`, `"`, `' OR '1'='1`, `1' AND SLEEP(3)--`, `{"$ne": null}`).
- Look for database error messages, boolean response length/status differences, or measurable time delays.

## 3. Server-Side Template Injection (SSTI)
- Submit polyglot math expressions (`{{7*7}}`, `${7*7}`, `<%= 7*7 %>`) into template-rendered fields (names, emails, error pages, PDF/export generators) and check if `49` is evaluated in the rendered DOM/response.

## 4. Command Injection, Path Traversal & SSRF
- **Command Injection:** Test file/host/diagnostic parameters with `; id`, `| whoami`, `` `id` `` (non-destructive) and inspect output/timing.
- **Path Traversal / LFI:** Test file/download/template parameters (`?file=`, `?path=`, `?doc=`) with `../../../../etc/passwd` or `..%2f..%2fetc%2fpasswd`.
- **SSRF:** Test URL/webhook/import/avatar parameters for internal metadata (`http://169.254.169.254/latest/meta-data/`) or internal port responses.

## 5. Offensive Injection Expansion (`hunt-dom`, `hunt-sqli`, `hunt-xxe`, `hunt-deserialization`, `hunt-file-upload`)
- **DOM XSS & HTML Injection (`hunt-dom`, `hunt-html-injection`):** Use `obscura fetch --eval` to trace `location.hash`, `location.search`, `document.referrer`, and `postMessage` handlers flowing into `innerHTML`, `outerHTML`, or `eval`.
- **12-Class SQLi Marker Discipline (`hunt-sqli`):** Test error-based, boolean-blind (`AND 1=1` vs `AND 1=2`), time-based (`SLEEP(3)`/`pg_sleep(3)`), UNION, stacked, JSON-wrapped, and header-based (`User-Agent`, `X-Forwarded-For`) SQLi—never stop after 1 probe per parameter.
- **XXE (`hunt-xxe`):** Test XML/SOAP/SVG uploads with `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>` or blind OOB DTDs.
- **Insecure Deserialization (`hunt-deserialization`):** Check cookies/hidden fields/APIs for Java `rO0AB`, Python `gASV`, PHP `O:`, or unsigned `.NET __VIEWSTATE`.
- **Unrestricted File Upload (`hunt-file-upload`):** Test extension bypasses (`.php5`, `.phtml`, `.svg` with `<script>`, double extensions `shell.php.jpg`), Content-Type spoofing, and path-traversal filenames (`../../shell.svg`).
