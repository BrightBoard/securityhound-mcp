#!/usr/bin/env node
import { startStdioServer } from '../src/server.mjs';
import { runCli } from '../src/cli.mjs';

const args = process.argv.slice(2);
if (args.length === 0 || args[0] === 'mcp') {
  startStdioServer();
} else {
  const res = await runCli(args);
  if (res.mode === 'mcp') {
    startStdioServer();
  } else {
    process.exitCode = res.exitCode ?? 0;
  }
}
