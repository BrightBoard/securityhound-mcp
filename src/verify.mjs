import { execFile } from 'node:child_process';
import path from 'node:path';
import { promisify } from 'node:util';
import { scanRepository } from './scanner.mjs';

const execFileAsync = promisify(execFile);

// Strict command runner allowlist (no shell=true; only known test runners)
const ALLOWED_RUNNERS = new Set(['npm', 'pnpm', 'yarn', 'node', 'pytest', 'python3', 'swift', 'go', 'cargo']);

export async function verifyFix({ repoPath, changedFiles = null, testCommand = null, useLocalJudge = false }) {
  const root = path.resolve(repoPath);
  const scan = await scanRepository({
    repoPath: root,
    subpaths: changedFiles?.length ? changedFiles : null,
    useLocalJudge,
  });

  let testRan = false;
  let testPassed = null;
  let testSummary = null;

  if (testCommand && typeof testCommand === 'string' && testCommand.trim()) {
    const parts = testCommand.trim().split(/\s+/);
    const bin = parts[0];
    if (!ALLOWED_RUNNERS.has(bin)) {
      throw new Error(`Unsupported test runner "${bin}". Allowed runners: ${[...ALLOWED_RUNNERS].join(', ')}`);
    }
    testRan = true;
    try {
      const { stdout, stderr } = await execFileAsync(bin, parts.slice(1), {
        cwd: root,
        timeout: 60_000,
        maxBuffer: 2 * 1024 * 1024,
      });
      testPassed = true;
      testSummary = (stdout || stderr || 'ok').trim().split('\n').slice(-6).join('\n');
    } catch (err) {
      testPassed = false;
      const tail = ((err.stdout || '') + '\n' + (err.stderr || err.message || '')).trim().split('\n').slice(-8).join('\n');
      testSummary = tail;
    }
  }

  const remaining = scan.summary.active_findings;
  const status = remaining === 0 && (testPassed === null || testPassed === true) ? 'FIXED' : 'STILL_OPEN';

  return {
    repo: scan.repo,
    status,
    remaining_findings: remaining,
    findings: scan.findings,
    test_ran: testRan,
    test_passed: testPassed,
    test_summary: testSummary,
  };
}
