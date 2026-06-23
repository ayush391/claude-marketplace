# Domain: Injection, Uploads, SSRF, Path Traversal, Deserialization

All variants of "untrusted input reaches a dangerous interpreter or resource".
Trace input from an attacker-controlled entrypoint to the sink before flagging.

## SQL / NoSQL / ORM injection
- Flag: string-built queries — `f"SELECT ... {x}"`, `` `... ${x}` ``, concatenation.
- Safe: parameterized (`%s` params, prepared statements), ORM filter methods,
  GraphQL variables. Flag ORM escape hatches with interpolation: `.raw()`,
  `.extra()`, `RawSQL`, `queryRaw` with template values, Mongo `$where` with input.
- NoSQL: object injection (`{ $gt: '' }`) when query objects come from req body.

## OS command injection
- Flag: `child_process.exec`/`execSync`, `os.system`, `subprocess(..., shell=True)`,
  backticks, `Runtime.exec` with concatenated user input.
- Safe: arg-array exec without a shell (`execFile`, `subprocess([...], shell=False)`),
  fully constant commands.

## Template / SSTI / expression injection
- User input rendered as a template (`render_template_string`, Jinja/Handlebars
  from input), or into an expression evaluator. Flag `eval`/`new Function`/`vm`.

## File upload
- **MIME/type enforcement must be server-side AND bound to the stored object.**
  Classic bug: validate the *client-declared* content-type but the actual write
  (e.g. an S3 presigned PUT) doesn't pin `Content-Type` → attacker uploads any
  bytes. Also: validation skipped entirely when the type field is absent.
- Extension taken from the user's filename instead of from a validated type →
  store `.svg`/`.html`/`.js` with active content.
- Served inline (no `Content-Disposition: attachment`) from a trusted/CDN origin
  → stored XSS or arbitrary file hosting (malware/phishing).
- No size limit → DoS. No re-encode/scan of images.
- Object key/path derived from client input → see path traversal below.
- **Check both ends**: the presign/validation handler AND how files are served.

## Path traversal / arbitrary file access
- Flag: `open(req.x)`, `fs.readFile(join(base, userInput))`, object key built from
  client `file_path` with only superficial cleaning (stripping a leading `/` is
  NOT enough — `../` survives).
- Safe: path fixed server-side, or validated against an allowlist / canonicalized
  and confirmed within base dir, or key = `prefix/<serverId>.<safeExt>`.

## SSRF (server-side request forgery)
- Flag: server fetches a URL derived from user input (`fetch(req.body.url)`,
  image/webhook/callback URLs, "import from URL", PDF/OCR from a user URL).
- Impact tiers: read internal services (RFC1918), cloud metadata
  (`169.254.169.254`), or blind SSRF (response not returned). All reportable.
- Safe: URL from server config; or validated against an allowlist of expected
  hosts/origins **before** the request, with redirects disabled.
- Common subtle case: a value stored from one request (e.g. `file_url` on a row)
  is fetched later by a worker/pipeline — validate at write time.

## Deserialization
- Flag: `pickle.loads`, `yaml.load` (not `safe_load`), Java `ObjectInputStream`,
  PHP `unserialize`, `node-serialize`, on attacker-controlled bytes.

## XXE
- XML parsers with external entities enabled on user-supplied XML. Disable DTDs /
  external entities.

## LLM prompt injection (AI features)
- Flag: attacker-controlled text concatenated into a model prompt where the model
  output then drives an action (tool/function call, SQL, shell, an email send, a
  DB write) or is shown to other users. Direct (user types it) or **indirect**
  (the model ingests an uploaded doc, a fetched web page, a DB row written by
  another user) — indirect is the higher-severity, easier-to-miss case.
- Impact is whatever the model is wired to do: exfiltrate other context/secrets in
  the prompt, trigger an unintended tool call, or emit stored XSS into a page.
- Treat the model output as untrusted: don't grant it ambient authority, validate/
  constrain tool args server-side, escape it before rendering. Sanitizing the
  input string is weak defense — flag designs that rely on it alone.

## Reporting
Show the full path: entrypoint (role) → transform → sink. If any link is server-
controlled/validated, it's not exploitable — say why. Quote the sink line.
