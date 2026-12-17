# Offline npm evidence contract

The staged check recognizes the shape of npm lockfiles without installing
packages, resolving URLs, or acting on their contents. It captures the Git
object and content hash from the same staged read as the built-in check. This
is not proof that a dependency or lockfile is safe. The advisory pack remains
not run; the hook still runs only the built-in profile.

A separate future preparation step can supply a bounded offline advisory
payload and its versioned manifest. The cache verifier accepts only bytes
matching an independently authenticated manifest digest from operator-owned
configuration. The manifest binds payload size, SHA-256 and expiry.
A digest shipped alongside the cache or selected by the target repo is not
an authenticity check. Missing, stale, future-dated or mismatched bytes
are never grounds for a passing required advisory pack.

The current verifier is a tested, pure contract. No cache provisioning,
payload interpretation, scanner invocation, freshness update, or runtime
advisory evidence is wired up. The next implementation must prove that a
verified engine actually completed its defensive check on the captured
staged lockfile against the verified cache before changing the coverage
state. No downloading during a commit.
