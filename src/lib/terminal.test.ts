import { expect, test } from "bun:test";

import { escapeMdCell } from "../report/markdown.ts";
import { stripControls } from "./terminal.ts";

test("control and bidirectional characters are replaced; text, tabs and newlines stay", () => {
  expect(stripControls("a\u001b[2Jb\rc\u009bd\u202ee")).toBe("a\ufffd[2Jb\ufffdc\ufffdd\ufffde");
  expect(stripControls("שלום\tx\n")).toBe("שלום\tx\n");
});

test("the Markdown report does not carry escape sequences from a file name", () => {
  expect(escapeMdCell("a\u001b]0;title\u0007.js\nb")).toBe("a\ufffd\\]0;title\ufffd.js b");
});
