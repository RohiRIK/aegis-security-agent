When to run an Aegis scan (`aegis scan`) and share the report. Aegis only reports findings; it does not block or approve anything.

| Trigger | Condition |
|---------|-----------|
| **New dependency** | A dependency was added to `package.json`/`pyproject.toml` or a lockfile changed |
| **Auth/crypto code** | A file written contains auth/crypto patterns (`jwt`, `bcrypt`, `oauth`, `cipher`, `private_key`) |
| **Infrastructure** | Dockerfile, docker-compose, k8s manifests, or terraform files were modified |
| **Before a large merge** | A branch changes more than ~500 lines |
| **User request** | The user says "security review", "audit", "check security" |

Skip the scan for routine edits with no security surface and for read-only operations.
