/** A shell script for RexMachine.guestExec(); `args` become $1, $2, … */
export interface GuestExecRequest {
  script: string;
  args?: Array<string>;
  /** Working directory in the guest. Default /home/user. */
  cwd?: string;
  /** Written to stdin, then EOF. */
  input?: string;
  /** Kill the script after this long. Default 120 s, at most 15 min. */
  timeoutMs?: number;
  /** Keep only the last this many bytes of stdout and of stderr. Default 64 KiB. */
  maxOutputBytes?: number;
}

export interface GuestExecResult {
  /** null when a signal ended the script or it did not run. */
  exitCode: number | null;
  signal: number | null;
  stdout: string;
  stderr: string;
  durationMs: number;
  timedOut: boolean;
}

/** The last `maxBytes` (as UTF-16 code units, close enough for output caps) of `text`. */
export function tail(text: string, maxBytes: number): string {
  if (text.length <= maxBytes) {
    return text;
  }
  return `[… ${text.length - maxBytes} earlier characters omitted …]\n${text.slice(-maxBytes)}`;
}
