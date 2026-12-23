// C0 and C1 controls except tab and newline, plus the bidirectional overrides
// that can make a path read as something else.
const UNSAFE_CONTROLS = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g;

/**
 * Makes untrusted text (file names, tool stderr) safe to print: an escape
 * sequence in a file name must not clear the screen or retitle the window.
 */
export function stripControls(text: string): string {
  return text.replace(UNSAFE_CONTROLS, "\ufffd");
}
