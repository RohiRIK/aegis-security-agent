import { expect, test } from "bun:test";
import { join } from "node:path";

const pkg = await Bun.file(join(import.meta.dir, "..", "package.json")).json();

// npm trusted publishing rejects a repository.url that does not match the GitHub
// repository, and npm resolves the README's relative links and images against it.
test("package.json links to the GitHub repository", () => {
  expect(pkg.repository).toEqual({
    type: "git",
    url: "git+https://github.com/RohiRIK/aegis-security-agent.git",
  });
  expect(pkg.homepage).toBe("https://github.com/RohiRIK/aegis-security-agent#readme");
  expect(pkg.bugs).toEqual({ url: "https://github.com/RohiRIK/aegis-security-agent/issues" });
});
