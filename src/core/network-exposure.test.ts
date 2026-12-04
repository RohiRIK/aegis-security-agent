import { describe, expect, test } from "bun:test";
import { scanContent } from "./builtin-scan.ts";
import { PATTERN_RULES, rulesForScanner } from "./patterns.ts";

/** Findings from the `network-exposure` family, as `[ruleId, severity]` pairs. */
function hits(path: string, content: string): [string, string][] {
  return scanContent(path, content)
    .filter((f) => f.scanner === "network-exposure")
    .map((f) => [f.ruleId.replace("network-exposure/", ""), f.severity]);
}

function ids(path: string, content: string): string[] {
  return hits(path, content).map(([id]) => id);
}

describe("network-exposure catalog", () => {
  test("lists every rule id", () => {
    expect(rulesForScanner("network-exposure").sort()).toEqual(
      [
        "bind-all-interfaces",
        "cleartext-http-request",
        "cookie-flag-disabled",
        "cors-any-origin-with-credentials",
        "cors-header-any-origin-with-credentials",
        "django-cors-allow-all-with-credentials",
        "django-debug-true",
        "express-errorhandler-middleware",
        "flask-cors-any-origin-with-credentials",
        "flask-debug-enabled",
        "go-cookie-flag-disabled",
        "go-cors-any-origin-with-credentials",
        "python-cookie-flag-disabled",
        "ssrf-request-input-dotnet",
        "ssrf-request-input-go",
        "ssrf-request-input-js",
        "ssrf-request-input-python",
        "starlette-cors-any-origin-with-credentials",
      ].sort(),
    );
  });

  test("file-level gates are never global (test() must not carry lastIndex)", () => {
    for (const rule of PATTERN_RULES) {
      if (rule.requiresInFile) expect(rule.requiresInFile.flags).not.toContain("g");
      if (rule.unlessInFile) expect(rule.unlessInFile.flags).not.toContain("g");
    }
  });

  test("the family can be turned off like any other", () => {
    const content = `app.listen(3000, "0.0.0.0");`;
    expect(ids("src/server.js", content)).toContain("bind-all-interfaces");
    const off = scanContent("src/server.js", content, { scanners: ["weak-crypto"] });
    expect(off.filter((f) => f.scanner === "network-exposure")).toHaveLength(0);
  });
});

describe("bind-all-interfaces", () => {
  test.each<[string, string]>([
    ["src/server.js", `server.listen(port, "0.0.0.0", () => log("up"));`],
    ["src/server.ts", `await app.listen({ port: 3000, host: '0.0.0.0' });`],
    ["app.py", `    app.run(host="0.0.0.0", port=5000)`],
    ["main.py", `uvicorn.run(app, host="0.0.0.0", port=8000)`],
    ["Makefile", `\tuvicorn main:app --host 0.0.0.0 --port 8000`],
    ["scripts/serve.sh", `exec gunicorn -b 0.0.0.0:8000 app:app`],
    ["package.json", `    "serve": "hypercorn app:app --bind 0.0.0.0:8000",`],
    ["run.sh", `python manage.py runserver 0.0.0.0:8000`],
    ["main.go", `log.Fatal(http.ListenAndServe(":8080", mux))`],
    ["main.go", `ln, err := net.Listen("tcp", "0.0.0.0:9000")`],
    ["main.go", `r.Run(":8080")`],
  ])("flags %s: %p", (path, line) => {
    expect(hits(path, line)).toContainEqual(["bind-all-interfaces", "low"]);
  });

  test.each<[string, string]>([
    ["Dockerfile", `CMD ["uvicorn", "main:app", "--host", "0.0.0.0"]`],
    ["Dockerfile", `CMD uvicorn main:app --host 0.0.0.0 --port 80`],
    ["api/Dockerfile.prod", `CMD gunicorn -b 0.0.0.0:8000 app:app`],
    ["docker-compose.yml", `    command: uvicorn main:app --host 0.0.0.0 --reload`],
    ["compose.yaml", `    command: gunicorn -b 0.0.0.0:8000 app:app`],
    ["docker-entrypoint.sh", `exec gunicorn -b 0.0.0.0:8000 app:app`],
    ["Procfile", `web: gunicorn -b 0.0.0.0:$PORT app:app`],
    ["k8s/deployment.yaml", `          args: ["--host", "0.0.0.0"]`],
    ["charts/api/templates/deploy.yaml", `command: uvicorn app:app --host 0.0.0.0`],
    [".github/workflows/ci.yml", `      - run: uvicorn app:app --host 0.0.0.0 &`],
    ["tests/test_server.py", `app.run(host="0.0.0.0")`],
    ["src/server.test.ts", `server.listen(0, "0.0.0.0");`],
    ["README.md", `    uvicorn main:app --host 0.0.0.0 --port 8000`],
  ])("skips container, deploy and test path %s", (path, line) => {
    expect(ids(path, line)).not.toContain("bind-all-interfaces");
  });

  test.each<[string, string]>([
    ["src/server.js", `server.listen(3000, "127.0.0.1");`],
    ["src/server.js", `server.listen(port, host);`],
    ["app.py", `app.run(host="127.0.0.1")`],
    ["app.py", `app.run(host=os.environ.get("HOST", "127.0.0.1"))`],
    ["Makefile", `uvicorn main:app --host 127.0.0.1`],
    ["main.go", `http.ListenAndServe("127.0.0.1:8080", nil)`],
    ["main.go", `http.ListenAndServe(addr, nil)`],
    ["src/server.js", `// server.listen(3000, "0.0.0.0");`],
    ["src/cfg.ts", `const ANY = "0.0.0.0";`],
  ])("does not flag a loopback, configured or commented bind: %s %p", (path, line) => {
    expect(ids(path, line)).not.toContain("bind-all-interfaces");
  });
});

describe("flask-debug-enabled", () => {
  test("debug=True is medium", () => {
    expect(hits("app.py", `    app.run(debug=True)`)).toContainEqual(["flask-debug-enabled", "medium"]);
    expect(hits("app.py", `app.debug = True`)).toContainEqual(["flask-debug-enabled", "medium"]);
    expect(hits("app.py", `app.config["DEBUG"] = True`)).toContainEqual(["flask-debug-enabled", "medium"]);
  });

  test("debug=True on 0.0.0.0 is high", () => {
    expect(hits("app.py", `app.run(host="0.0.0.0", port=5000, debug=True)`)).toContainEqual([
      "flask-debug-enabled",
      "high",
    ]);
  });

  test.each<[string, string]>([
    ["app.py", `app.run(debug=False)`],
    ["app.py", `app.run(debug=os.environ.get("FLASK_DEBUG") == "1")`],
    ["app.py", `asyncio.run(main(), debug=True)`],
    ["app.py", `# app.run(debug=True)`],
    ["app.js", `app.run(debug=True)`],
    ["tests/test_app.py", `app.run(debug=True)`],
    ["config/development.py", `app.config["DEBUG"] = True`],
  ])("does not flag %s %p", (path, line) => {
    expect(ids(path, line)).not.toContain("flask-debug-enabled");
  });
});

describe("django-debug-true", () => {
  test.each(["mysite/settings.py", "settings.py", "mysite/settings/production.py", "mysite/settings/base.py", "mysite/settings_prod.py"])(
    "flags DEBUG = True in %p",
    (path) => {
      expect(hits(path, `DEBUG = True`)).toContainEqual(["django-debug-true", "medium"]);
    },
  );

  test.each([
    "mysite/settings/local.py",
    "mysite/settings/dev.py",
    "mysite/settings/development.py",
    "mysite/settings/test.py",
    "mysite/settings_local.py",
    "mysite/local_settings.py",
    "mysite/settings/ci.py",
    "tests/settings.py",
    "mysite/views.py",
    "src/config.py",
  ])("skips DEBUG = True in non-production module %p", (path) => {
    expect(ids(path, `DEBUG = True`)).not.toContain("django-debug-true");
  });

  test.each([`DEBUG = False`, `DEBUG = env.bool("DEBUG", default=False)`, `TEMPLATE_DEBUG = True`, `# DEBUG = True`])(
    "does not flag %p",
    (line) => {
      expect(ids("mysite/settings.py", line)).not.toContain("django-debug-true");
    },
  );
});

describe("express-errorhandler-middleware", () => {
  test("flags an unguarded errorhandler()", () => {
    const content = `const errorhandler = require("errorhandler");\napp.use(errorhandler());`;
    expect(hits("src/app.js", content)).toContainEqual(["express-errorhandler-middleware", "low"]);
  });

  test("skips a file that guards on the environment", () => {
    const content = `if (process.env.NODE_ENV === "development") {\n  app.use(errorhandler());\n}`;
    expect(ids("src/app.js", content)).not.toContain("express-errorhandler-middleware");
    const getEnv = `if (app.get("env") === 'development') {\n  app.use(errorhandler());\n}`;
    expect(ids("src/app.js", getEnv)).not.toContain("express-errorhandler-middleware");
  });

  test("a project's own errorHandler is not the package", () => {
    expect(ids("src/app.js", `app.use(errorHandler());`)).not.toContain("express-errorhandler-middleware");
    expect(ids("src/app.js", `app.use(errorHandler);`)).not.toContain("express-errorhandler-middleware");
  });
});

describe("CORS with credentials", () => {
  test("cors({ origin: true, credentials: true }) is high", () => {
    expect(hits("src/app.ts", `app.use(cors({ origin: true, credentials: true }));`)).toContainEqual([
      "cors-any-origin-with-credentials",
      "high",
    ]);
  });

  test("a multi-line options object with origin '*' is medium", () => {
    const content = `const corsOptions = {\n  origin: '*',\n  credentials: true,\n};\napp.use(cors(corsOptions));`;
    expect(hits("src/app.ts", content)).toContainEqual(["cors-any-origin-with-credentials", "medium"]);
  });

  test.each([
    `app.use(cors());`,
    `app.use(cors({ origin: "*" }));`,
    `app.use(cors({ origin: true }));`,
    `app.use(cors({ origin: ["https://app.acme.io"], credentials: true }));`,
    `app.use(cors({ origin: process.env.ORIGIN, credentials: true }));`,
  ])("does not flag %p", (line) => {
    expect(ids("src/app.ts", line)).not.toContain("cors-any-origin-with-credentials");
  });

  test("raw headers: reflected Origin is high, wildcard is medium, wildcard alone is skipped", () => {
    const reflected = `res.setHeader("Access-Control-Allow-Origin", req.headers.origin);\nres.setHeader("Access-Control-Allow-Credentials", "true");`;
    expect(hits("src/mw.js", reflected)).toContainEqual(["cors-header-any-origin-with-credentials", "high"]);
    const wildcard = `res.header('Access-Control-Allow-Origin', '*');\nres.header('Access-Control-Allow-Credentials', 'true');`;
    expect(hits("src/mw.js", wildcard)).toContainEqual(["cors-header-any-origin-with-credentials", "medium"]);
    const alone = `res.header('Access-Control-Allow-Origin', '*');`;
    expect(ids("src/mw.js", alone)).not.toContain("cors-header-any-origin-with-credentials");
    const allowlisted = `res.setHeader("Access-Control-Allow-Origin", allowed);\nres.setHeader("Access-Control-Allow-Credentials", "true");`;
    expect(ids("src/mw.js", allowlisted)).not.toContain("cors-header-any-origin-with-credentials");
  });

  test("raw headers in Flask and nginx", () => {
    const flask = `resp.headers["Access-Control-Allow-Origin"] = request.headers.get("Origin")\nresp.headers["Access-Control-Allow-Credentials"] = "true"`;
    expect(hits("app.py", flask)).toContainEqual(["cors-header-any-origin-with-credentials", "high"]);
    const nginx = `add_header Access-Control-Allow-Origin $http_origin;\nadd_header Access-Control-Allow-Credentials true;`;
    expect(hits("nginx.conf", nginx)).toContainEqual(["cors-header-any-origin-with-credentials", "high"]);
  });

  test.each([
    `CORS(app, supports_credentials=True)`,
    `CORS(app, origins="*", supports_credentials=True)`,
    `CORS(app, origins=["*"], supports_credentials=True)`,
    `@cross_origin(supports_credentials=True)`,
  ])("Flask-CORS: flags %p", (line) => {
    expect(hits("app.py", line)).toContainEqual(["flask-cors-any-origin-with-credentials", "high"]);
  });

  test.each([
    `CORS(app)`,
    `CORS(app, origins="*")`,
    `CORS(app, origins=["https://app.acme.io"], supports_credentials=True)`,
    `CORS(app, resources={r"/api/*": {"origins": ALLOWED}}, supports_credentials=True)`,
    `CORS(app, supports_credentials=False)`,
  ])("Flask-CORS: does not flag %p", (line) => {
    expect(ids("app.py", line)).not.toContain("flask-cors-any-origin-with-credentials");
  });

  test("FastAPI CORSMiddleware across lines", () => {
    const content = `app.add_middleware(\n    CORSMiddleware,\n    allow_origins=["*"],\n    allow_credentials=True,\n)`;
    expect(hits("main.py", content)).toContainEqual(["starlette-cors-any-origin-with-credentials", "high"]);
    const noCreds = `app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"])`;
    expect(ids("main.py", noCreds)).not.toContain("starlette-cors-any-origin-with-credentials");
    const listed = `app.add_middleware(CORSMiddleware, allow_origins=ORIGINS, allow_credentials=True)`;
    expect(ids("main.py", listed)).not.toContain("starlette-cors-any-origin-with-credentials");
  });

  test("django-cors-headers allow-all with credentials", () => {
    const content = `CORS_ALLOW_ALL_ORIGINS = True\nCORS_ALLOW_CREDENTIALS = True`;
    expect(hits("mysite/settings.py", content)).toContainEqual(["django-cors-allow-all-with-credentials", "high"]);
    expect(ids("mysite/settings.py", `CORS_ORIGIN_ALLOW_ALL = True\nCORS_ALLOW_CREDENTIALS = True`)).toContain(
      "django-cors-allow-all-with-credentials",
    );
    expect(ids("mysite/settings.py", `CORS_ALLOW_ALL_ORIGINS = True`)).not.toContain(
      "django-cors-allow-all-with-credentials",
    );
    expect(ids("mysite/settings/dev.py", content)).not.toContain("django-cors-allow-all-with-credentials");
  });

  test("Go: rs/cors wildcard is high, gin AllowAllOrigins is medium, both need AllowCredentials", () => {
    const rs = `c := cors.New(cors.Options{\n\tAllowedOrigins:   []string{"*"},\n\tAllowCredentials: true,\n})`;
    expect(hits("main.go", rs)).toContainEqual(["go-cors-any-origin-with-credentials", "high"]);
    const gin = `r.Use(cors.New(cors.Config{\n\tAllowAllOrigins:  true,\n\tAllowCredentials: true,\n}))`;
    expect(hits("main.go", gin)).toContainEqual(["go-cors-any-origin-with-credentials", "medium"]);
    const noCreds = `r.Use(cors.New(cors.Config{AllowAllOrigins: true}))`;
    expect(ids("main.go", noCreds)).not.toContain("go-cors-any-origin-with-credentials");
  });
});

describe("cleartext-http-request", () => {
  test.each<[string, string]>([
    ["src/api.ts", `const res = await fetch("http://api.acme-payments.com/v1/charge", opts);`],
    ["src/api.ts", `axios.get('http://partner.acme.io/orders')`],
    ["src/api.ts", `const api = axios.create({ baseURL: "http://api.acme.io" });`],
    ["client.py", `r = requests.post("http://billing.acme.io/hook", json=payload)`],
    ["client.py", `urlopen("http://feeds.acme.io/rss")`],
    ["client.go", `resp, err := http.Get("http://status.acme.io/health")`],
    ["client.go", `req, _ := http.NewRequest("POST", "http://hooks.acme.io/x", body)`],
    ["config.yaml", `api_base_url: http://api.acme.io/v2`],
    ["src/config.ts", `export const API_URL = "http://api.acme.io";`],
    ["settings.json", `  "webhookUrl": "http://hooks.acme.io/in",`],
  ])("flags %s %p", (path, line) => {
    expect(hits(path, line)).toContainEqual(["cleartext-http-request", "medium"]);
  });

  test.each<[string, string]>([
    ["src/api.ts", `fetch("https://api.acme.io/v1")`],
    ["src/api.ts", `fetch("http://localhost:3000/api")`],
    ["src/api.ts", `fetch("http://127.0.0.1:8080/")`],
    ["src/api.ts", `fetch("http://[::1]:8080/")`],
    ["src/api.ts", `fetch("http://10.0.0.5/metrics")`],
    ["src/api.ts", `fetch("http://api:8080/users")`],
    ["src/api.ts", `fetch("http://printer.local/status")`],
    ["src/api.ts", `fetch("http://metadata.google.internal/computeMetadata/v1/")`],
    ["src/api.ts", `fetch("http://orders.default.svc.cluster.local/x")`],
    ["src/api.ts", `fetch("http://api.example.com/v1")`],
    ["src/api.ts", `fetch("http://www.example.org/")`],
    ["src/api.ts", `fetch("http://app.test/")`],
    ["src/api.ts", `fetch(\`http://\${host}/api\`)`],
    ["src/api.ts", `fetch("http://" + host + "/api")`],
    ["src/api.ts", `// fetch("http://api.acme.io/v1")`],
    ["src/api.ts", `if (url.startsWith("http://")) warn();`],
    ["src/api.ts", `const link = "http://acme.io/docs";`],
    ["src/svg.ts", `const ns = "http://www.w3.org/2000/svg";`],
    ["schema.json", `  "$schema": "http://json-schema.org/draft-07/schema#",`],
    ["pom.xml", `<project xmlns="http://maven.apache.org/POM/4.0.0">`],
    ["README.md", `Set \`API_URL=http://api.acme.io\` to point at staging.`],
    ["tests/api.test.ts", `fetch("http://api.acme.io/v1")`],
    ["src/api.spec.ts", `nock("http://api.acme.io").get("/v1")`],
  ])("does not flag %s %p", (path, line) => {
    expect(ids(path, line)).not.toContain("cleartext-http-request");
  });
});

describe("cookie flags", () => {
  test("express-session with secure: false (multi-line) is medium; httpOnly: false is low", () => {
    const content = `app.use(session({\n  secret: process.env.SESSION_SECRET,\n  cookie: {\n    secure: false,\n    httpOnly: false,\n  },\n}));`;
    const found = hits("src/app.ts", content);
    expect(found).toContainEqual(["cookie-flag-disabled", "medium"]);
    expect(found).toContainEqual(["cookie-flag-disabled", "low"]);
  });

  test("res.cookie(..., { secure: false }) on one line", () => {
    expect(hits("src/auth.ts", `res.cookie("sid", sid, { secure: false });`)).toContainEqual([
      "cookie-flag-disabled",
      "medium",
    ]);
  });

  test.each([
    `const transport = nodemailer.createTransport({ host, port: 587, secure: false });`,
    `const opts = { secure: false };`,
  ])("secure: false outside a cookie file is not flagged: %p", (line) => {
    expect(ids("src/mailer.ts", line)).not.toContain("cookie-flag-disabled");
  });

  test("an SMTP or CSRF line in a cookie file is not flagged", () => {
    const content = `app.use(cookieParser());\nconst t = createTransport({ host: smtpHost, secure: false });\nres.cookie("XSRF-TOKEN", t, { httpOnly: false });`;
    expect(ids("src/app.ts", content)).not.toContain("cookie-flag-disabled");
  });

  test("secure: true is not flagged", () => {
    expect(ids("src/app.ts", `res.cookie("sid", sid, { secure: true, httpOnly: true });`)).not.toContain(
      "cookie-flag-disabled",
    );
  });

  test.each<[string, string, string]>([
    ["mysite/settings.py", `SESSION_COOKIE_SECURE = False`, "medium"],
    ["mysite/settings.py", `SESSION_COOKIE_HTTPONLY = False`, "low"],
    ["mysite/settings.py", `CSRF_COOKIE_SECURE = False`, "medium"],
    ["app.py", `app.config["SESSION_COOKIE_SECURE"] = False`, "medium"],
    ["views.py", `resp.set_cookie("sid", sid, secure=False)`, "medium"],
    ["views.py", `resp.set_cookie("sid", sid, httponly=False)`, "low"],
  ])("Python: flags %s %p as %s", (path, line, severity) => {
    expect(hits(path, line)).toContainEqual(["python-cookie-flag-disabled", severity]);
  });

  test.each<[string, string]>([
    ["mysite/settings.py", `SESSION_COOKIE_SECURE = True`],
    ["mysite/settings/local.py", `SESSION_COOKIE_SECURE = False`],
    ["mysite/settings/dev.py", `CSRF_COOKIE_SECURE = False`],
    ["tests/settings.py", `SESSION_COOKIE_SECURE = False`],
    ["views.py", `resp.set_cookie("sid", sid, secure=True, httponly=True)`],
    ["mysite/settings.py", `CSRF_COOKIE_HTTPONLY = False`],
  ])("Python: does not flag %s %p", (path, line) => {
    expect(ids(path, line)).not.toContain("python-cookie-flag-disabled");
  });

  test("Go http.Cookie with Secure: false", () => {
    const content = `http.SetCookie(w, &http.Cookie{\n\tName:     "sid",\n\tSecure:   false,\n\tHttpOnly: true,\n})`;
    expect(hits("auth.go", content)).toContainEqual(["go-cookie-flag-disabled", "medium"]);
    const tls = `cfg := Config{Secure: false}`;
    expect(ids("db.go", tls)).not.toContain("go-cookie-flag-disabled");
  });
});

describe("SSRF shapes", () => {
  test.each<[string, string, string]>([
    ["src/proxy.ts", `const r = await fetch(req.query.url);`, "ssrf-request-input-js"],
    ["src/proxy.ts", `const { data } = await axios.get(req.body.target);`, "ssrf-request-input-js"],
    ["src/proxy.ts", `axios({ url: req.query.url, method: "get" })`, "ssrf-request-input-js"],
    ["src/proxy.ts", `got(String(req.query.u)).pipe(res)`, "ssrf-request-input-js"],
    ["src/proxy.ts", `fetch(new URL(req.params.target))`, "ssrf-request-input-js"],
    ["src/proxy.ts", "fetch(`${req.query.base}/v1/items`)", "ssrf-request-input-js"],
    ["src/proxy.ts", `https.get(ctx.request.query.u, cb)`, "ssrf-request-input-js"],
    ["app.py", `r = requests.get(request.args.get("url"))`, "ssrf-request-input-python"],
    ["app.py", `r = requests.get(url=request.args["url"], timeout=5)`, "ssrf-request-input-python"],
    ["views.py", `body = urlopen(request.GET["u"]).read()`, "ssrf-request-input-python"],
    ["app.py", `httpx.post(request.json["callback"], json=evt)`, "ssrf-request-input-python"],
    ["h.go", `resp, err := http.Get(r.URL.Query().Get("url"))`, "ssrf-request-input-go"],
    ["h.go", `req, _ := http.NewRequest("GET", r.FormValue("u"), nil)`, "ssrf-request-input-go"],
    ["h.go", `resp, _ := client.Get(c.Query("target"))`, "ssrf-request-input-go"],
    ["Proxy.cs", `var body = await _httpClient.GetStringAsync(Request.Query["url"]);`, "ssrf-request-input-dotnet"],
  ])("flags %s %p", (path, line, id) => {
    expect(hits(path, line)).toContainEqual([id, "high"]);
  });

  test.each<[string, string]>([
    ["src/api.ts", "fetch(`/api/items/${req.params.id}`)"],
    ["src/api.ts", "fetch(`https://api.acme.io/items?q=${req.query.q}`)"],
    ["src/api.ts", `fetch(API_BASE + req.query.path)`],
    ["src/api.ts", `const u = req.query.url;`],
    ["src/api.ts", `res.json(req.body)`],
    ["src/api.ts", `// fetch(req.query.url)`],
    ["app.py", `requests.get(UPSTREAM, params=request.args)`],
    ["app.py", `value = session.get(request.args["key"])`],
    ["h.go", `resp, err := http.Get(upstream + "/v1")`],
    ["tests/proxy.test.ts", `await fetch(req.query.url)`],
  ])("does not flag %s %p", (path, line) => {
    expect(ids(path, line).filter((id) => id.startsWith("ssrf-"))).toHaveLength(0);
  });
});
