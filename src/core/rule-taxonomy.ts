/**
 * CWE and OWASP Top 10 mapping for every built-in rule (`core/patterns.ts`).
 *
 * Keyed by the full ruleId (`<scanner>/<id>`) so the table lives beside the
 * rules without touching their definitions. `rule-taxonomy.test.ts` fails when
 * a built-in rule has no entry, or an entry names a rule that no longer exists.
 *
 * Conventions:
 * - CWE ids are `CWE-<n>`, the same form `extractCweIds` produces for Semgrep,
 *   Trivy and njsscan, so cross-tool de-duplication (`core/dedupe.ts`) can match
 *   a built-in hit with an external tool's hit on the same line by CWE.
 * - OWASP labels use the Top 10:2021 names in Semgrep's own format
 *   (`A03:2021 - Injection`), so a merged finding does not carry two spellings
 *   of the same category. A rule with no honest Top 10 category has none.
 * - CWE-798 (hard-coded credentials) is reserved for the secret family
 *   (`gitleaks-replacement`). `core/path-context.ts` treats CWE-798 as "this is
 *   a secret" and keeps such findings at full severity in prose documents, so
 *   other families use the narrower CWE-259 for a literal password instead.
 */

export type RuleTaxonomy = {
  cwe: string[];
  owasp: string[];
};

/** OWASP Top 10:2021 category labels, as Semgrep writes them. */
export const OWASP_2021 = {
  A01: "A01:2021 - Broken Access Control",
  A02: "A02:2021 - Cryptographic Failures",
  A03: "A03:2021 - Injection",
  A04: "A04:2021 - Insecure Design",
  A05: "A05:2021 - Security Misconfiguration",
  A06: "A06:2021 - Vulnerable and Outdated Components",
  A07: "A07:2021 - Identification and Authentication Failures",
  A08: "A08:2021 - Software and Data Integrity Failures",
  A09: "A09:2021 - Security Logging and Monitoring Failures",
  A10: "A10:2021 - Server-Side Request Forgery",
} as const;

const { A01, A02, A03, A04, A05, A07, A08, A10 } = OWASP_2021;

function t(cwe: string[], owasp: string[] = []): RuleTaxonomy {
  return { cwe, owasp };
}

/** Hard-coded credential in source (CWE-798). */
const SECRET = t(["CWE-798"], [A07]);
/** Hard-coded key material: a credential and a hard-coded cryptographic key. */
const SECRET_KEY = t(["CWE-798", "CWE-321"], [A02, A07]);
/** A credential-bearing file committed to the repository. */
const COMMITTED_SECRET_FILE = t(["CWE-798", "CWE-540"], [A07]);
const PATH_TRAVERSAL = t(["CWE-22"], [A01]);
const XSS = t(["CWE-79"], [A03]);
const OS_COMMAND = t(["CWE-78"], [A03]);
const CODE_EVAL = t(["CWE-95"], [A03]);
const DESERIALIZATION = t(["CWE-502"], [A08]);
const UNVERIFIED_DOWNLOAD = t(["CWE-494"], [A08]);
const PREDICTABLE_TEMP = t(["CWE-377"], [A01]);
const WEAK_HASH = t(["CWE-328", "CWE-327"], [A02]);
const BROKEN_CIPHER = t(["CWE-327"], [A02]);
const WEAK_RANDOM = t(["CWE-338"], [A02]);
const TLS_UNVERIFIED = t(["CWE-295"], [A07]);
const HARDCODED_PASSWORD = t(["CWE-259"], [A07]);
const HARDCODED_NETWORK_CONFIG = t(["CWE-1051"]);

export const RULE_TAXONOMY: Readonly<Record<string, RuleTaxonomy>> = {
  // --- gitleaks-replacement: hard-coded credentials -------------------------
  "gitleaks-replacement/aws-access-key-id": SECRET,
  "gitleaks-replacement/aws-secret-access-key": SECRET,
  "gitleaks-replacement/github-token": SECRET,
  "gitleaks-replacement/github-fine-grained-token": SECRET,
  "gitleaks-replacement/gitlab-token": SECRET,
  "gitleaks-replacement/npm-token": SECRET,
  "gitleaks-replacement/npmrc-auth-token": SECRET,
  "gitleaks-replacement/slack-token": SECRET,
  "gitleaks-replacement/slack-webhook": SECRET,
  "gitleaks-replacement/stripe-live-key": SECRET,
  "gitleaks-replacement/stripe-test-key": SECRET,
  "gitleaks-replacement/google-api-key": SECRET,
  "gitleaks-replacement/gcp-service-account-key": SECRET_KEY,
  "gitleaks-replacement/openai-api-key": SECRET,
  "gitleaks-replacement/anthropic-api-key": SECRET,
  "gitleaks-replacement/huggingface-token": SECRET,
  "gitleaks-replacement/sendgrid-api-key": SECRET,
  "gitleaks-replacement/twilio-api-key": SECRET,
  "gitleaks-replacement/azure-storage-account-key": SECRET,
  "gitleaks-replacement/private-key-block": SECRET_KEY,
  "gitleaks-replacement/docker-config-auth": SECRET,
  // Also visible to every user of the machine via the process list.
  "gitleaks-replacement/docker-login-password": t(["CWE-798", "CWE-214"], [A07]),
  "gitleaks-replacement/basic-auth-in-url": SECRET,
  "gitleaks-replacement/jwt-token": SECRET,
  "gitleaks-replacement/generic-api-key-assignment": SECRET,
  "gitleaks-replacement/generic-api-key-hex-assignment": SECRET,
  "gitleaks-replacement/hardcoded-hmac-key": SECRET_KEY,
  "gitleaks-replacement/hardcoded-hex-private-key": SECRET_KEY,
  "gitleaks-replacement/generic-password-assignment": t(["CWE-798", "CWE-259"], [A07]),
  "gitleaks-replacement/config-file-secret-assignment": SECRET,
  "gitleaks-replacement/config-file-password-assignment": t(["CWE-798", "CWE-259"], [A07]),
  "gitleaks-replacement/env-lookup-literal-default": SECRET,
  "gitleaks-replacement/high-entropy-string-assignment": SECRET,
  "gitleaks-replacement/committed-private-key-file": t(["CWE-798", "CWE-321", "CWE-540"], [A02, A07]),
  "gitleaks-replacement/committed-env-file": COMMITTED_SECRET_FILE,
  "gitleaks-replacement/committed-credentials-file": COMMITTED_SECRET_FILE,

  // --- custom-patterns: language sinks and risky constructs -----------------
  "custom-patterns/python-eval-exec": CODE_EVAL,
  "custom-patterns/python-pickle-load": DESERIALIZATION,
  "custom-patterns/python-os-system": OS_COMMAND,
  "custom-patterns/python-subprocess-shell-true": OS_COMMAND,
  "custom-patterns/python-yaml-unsafe-load": DESERIALIZATION,
  "custom-patterns/python-fstring-sql": t(["CWE-89"], [A03]),
  // `python -O` strips the check: an improper check of an exceptional condition.
  "custom-patterns/python-assert-as-validation": t(["CWE-703"]),
  "custom-patterns/python-tempfile-mktemp": PREDICTABLE_TEMP,
  "custom-patterns/js-innerhtml-from-input": XSS,
  "custom-patterns/js-document-write": XSS,
  "custom-patterns/angular-bypass-security-trust": XSS,
  "custom-patterns/nosql-where-injection": t(["CWE-943"], [A03]),
  "custom-patterns/express-serve-index": t(["CWE-548"], [A01]),
  // XXE moved into Security Misconfiguration in the 2021 list.
  "custom-patterns/xml-external-entities-enabled": t(["CWE-611"], [A05]),
  "custom-patterns/react-dangerously-set-inner-html": XSS,
  "custom-patterns/js-eval-on-runtime-value": CODE_EVAL,
  "custom-patterns/js-child-process-template-string": OS_COMMAND,
  "custom-patterns/powershell-invoke-expression": CODE_EVAL,
  "custom-patterns/powershell-download-execute": UNVERIFIED_DOWNLOAD,
  "custom-patterns/powershell-skip-certificate-check": TLS_UNVERIFIED,
  "custom-patterns/powershell-plaintext-secure-string": HARDCODED_PASSWORD,
  "custom-patterns/powershell-plaintext-password-variable": HARDCODED_PASSWORD,
  "custom-patterns/powershell-assembly-load": t(["CWE-829"], [A08]),
  "custom-patterns/powershell-runkey-persistence": t(["CWE-506"]),
  "custom-patterns/shell-pipe-to-interpreter": UNVERIFIED_DOWNLOAD,
  "custom-patterns/shell-eval-command-substitution": OS_COMMAND,
  "custom-patterns/shell-predictable-temp-file": PREDICTABLE_TEMP,
  // An unquoted or empty variable decides which tree is deleted.
  "custom-patterns/shell-recursive-force-remove-root": t(["CWE-73"], [A04]),
  "custom-patterns/shell-world-writable-chmod": t(["CWE-732"], [A01]),
  "custom-patterns/long-base64-blob": t(["CWE-506"]),
  "custom-patterns/security-todo-marker": t(["CWE-546"]),
  "custom-patterns/disabled-security-control": t(["CWE-693"]),
  "custom-patterns/macos-hardened-runtime-exception": t(["CWE-693"], [A05]),
  "custom-patterns/macos-sandbox-temporary-exception": t(["CWE-250"], [A05]),
  "custom-patterns/swift-keychain-accessible-always": t(["CWE-922"], [A01]),

  // --- path-traversal ---------------------------------------------------------
  "path-traversal/fs-read-from-request": PATH_TRAVERSAL,
  "path-traversal/path-join-request-input": PATH_TRAVERSAL,
  "path-traversal/python-open-request-input": PATH_TRAVERSAL,
  "path-traversal/encoded-traversal-sequence": PATH_TRAVERSAL,
  "path-traversal/literal-traversal-path": PATH_TRAVERSAL,
  "path-traversal/archive-entry-path-join": PATH_TRAVERSAL,
  "path-traversal/path-build-from-ctx-input": PATH_TRAVERSAL,
  "path-traversal/go-file-open-from-request": PATH_TRAVERSAL,
  "path-traversal/ruby-file-read-from-params": PATH_TRAVERSAL,
  "path-traversal/java-file-from-request-parameter": PATH_TRAVERSAL,
  "path-traversal/php-file-read-from-superglobal": PATH_TRAVERSAL,

  // --- hardcoded-ip -----------------------------------------------------------
  "hardcoded-ip/hardcoded-ipv4": HARDCODED_NETWORK_CONFIG,
  "hardcoded-ip/hardcoded-ipv6": HARDCODED_NETWORK_CONFIG,

  // --- weak-crypto ------------------------------------------------------------
  "weak-crypto/weak-hash-md5": WEAK_HASH,
  "weak-crypto/weak-hash-sha1": WEAK_HASH,
  "weak-crypto/weak-hash-md5-broad": WEAK_HASH,
  "weak-crypto/weak-hash-sha1-broad": WEAK_HASH,
  "weak-crypto/weak-cipher-des": BROKEN_CIPHER,
  "weak-crypto/weak-cipher-rc4": BROKEN_CIPHER,
  "weak-crypto/ecb-mode": BROKEN_CIPHER,
  "weak-crypto/deprecated-create-cipher": BROKEN_CIPHER,
  "weak-crypto/insecure-random-for-secret": WEAK_RANDOM,
  "weak-crypto/pseudo-random-bytes": WEAK_RANDOM,
  "weak-crypto/tls-verification-disabled": TLS_UNVERIFIED,
  "weak-crypto/jwt-algorithm-none": t(["CWE-347", "CWE-327"], [A02]),
  "weak-crypto/weak-rsa-key-size": t(["CWE-326"], [A02]),
  "weak-crypto/static-initialization-vector": t(["CWE-329", "CWE-1204"], [A02]),
  "weak-crypto/hardcoded-crypto-salt": t(["CWE-760"], [A02]),
  "network-exposure/bind-all-interfaces": t(["CWE-1327"], [A05]),
  "network-exposure/flask-debug-enabled": t(["CWE-489", "CWE-94"], [A05]),
  "network-exposure/django-debug-true": t(["CWE-489", "CWE-215"], [A05]),
  "network-exposure/express-errorhandler-middleware": t(["CWE-209"], [A05]),
  "network-exposure/cors-any-origin-with-credentials": t(["CWE-942"], [A05]),
  "network-exposure/cors-header-any-origin-with-credentials": t(["CWE-942"], [A05]),
  "network-exposure/flask-cors-any-origin-with-credentials": t(["CWE-942"], [A05]),
  "network-exposure/starlette-cors-any-origin-with-credentials": t(["CWE-942"], [A05]),
  "network-exposure/django-cors-allow-all-with-credentials": t(["CWE-942"], [A05]),
  "network-exposure/go-cors-any-origin-with-credentials": t(["CWE-942"], [A05]),
  "network-exposure/cleartext-http-request": t(["CWE-319"], [A02]),
  "network-exposure/cookie-flag-disabled": t(["CWE-614", "CWE-1004"], [A05]),
  "network-exposure/python-cookie-flag-disabled": t(["CWE-614", "CWE-1004"], [A05]),
  "network-exposure/go-cookie-flag-disabled": t(["CWE-614", "CWE-1004"], [A05]),
  "network-exposure/ssrf-request-input-js": t(["CWE-918"], [A10]),
  "network-exposure/ssrf-request-input-python": t(["CWE-918"], [A10]),
  "network-exposure/ssrf-request-input-go": t(["CWE-918"], [A10]),
  "network-exposure/ssrf-request-input-dotnet": t(["CWE-918"], [A10]),
};

/**
 * CWE and OWASP labels for a built-in finding, as fields to spread into a
 * `NormalizedFinding`. Empty lists are left out, so an unmapped rule (only
 * possible for a rule the taxonomy test has not caught yet) adds nothing.
 */
export function taxonomyFor(ruleId: string): { cwe?: string[]; owasp?: string[] } {
  const entry = RULE_TAXONOMY[ruleId];
  if (!entry) return {};
  return {
    ...(entry.cwe.length > 0 ? { cwe: [...entry.cwe] } : {}),
    ...(entry.owasp.length > 0 ? { owasp: [...entry.owasp] } : {}),
  };
}
