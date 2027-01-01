import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import { scanRepository } from '../src/scanner.mjs';
import { verifyExploitSurface, isBlockedInternalIp } from '../src/active_verify.mjs';

test('v0.11.0 Cloud IaC catches Terraform, Kubernetes, and Dockerfile risks with 0 FPs on hardened controls', async () => {
  const td = fs.mkdtempSync(path.join(os.tmpdir(), 'sh-v011-iac-'));
  try {
    fs.writeFileSync(path.join(td, 'vuln.tf'), `
resource "aws_s3_bucket" "data" {
  bucket = "acme-data"
  acl    = "public-read"
}
resource "aws_security_group" "ssh" {
  ingress {
    from_port   = 22
    to_port     = 22
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_iam_policy" "admin" {
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })
}
resource "aws_db_instance" "main" {
  publicly_accessible = true
  storage_encrypted   = false
}
`);
    fs.writeFileSync(path.join(td, 'safe.tf'), `
resource "aws_s3_bucket" "private" {
  bucket = "acme-private"
  acl    = "private"
}
resource "aws_security_group" "web" {
  ingress {
    from_port   = 443
    to_port     = 443
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`);
    fs.writeFileSync(path.join(td, 'vuln-k8s.yaml'), `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      hostNetwork: true
      containers:
        - name: app
          securityContext:
            privileged: true
            runAsUser: 0
      volumes:
        - name: dockersock
          hostPath:
            path: /var/run/docker.sock
`);
    fs.writeFileSync(path.join(td, 'safe-k8s.yaml'), `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web-safe
spec:
  template:
    spec:
      containers:
        - name: app
          securityContext:
            privileged: false
            runAsNonRoot: true
            runAsUser: 10001
            allowPrivilegeEscalation: false
`);
    fs.writeFileSync(path.join(td, 'Dockerfile'), `
FROM node:22-alpine
RUN curl -sSL https://example.com/install.sh | sh
USER root
CMD ["node", "server.js"]
`);

    const res = await scanRepository({ repoPath: td, useLocalJudge: false });
    const rules = new Set(res.findings.map(f => f.rule));
    assert.ok(rules.has('sh-iac-tf-s3-public'));
    assert.ok(rules.has('sh-iac-tf-open-sg-ingress'));
    assert.ok(rules.has('sh-iac-tf-iam-wildcard'));
    assert.ok(rules.has('sh-iac-tf-public-db'));
    assert.ok(rules.has('sh-iac-k8s-privileged'));
    assert.ok(rules.has('sh-iac-k8s-host-namespace'));
    assert.ok(rules.has('sh-iac-k8s-hostpath-sensitive'));
    assert.ok(rules.has('sh-iac-docker-pipe-shell'));
    assert.ok(rules.has('sh-iac-docker-root-user'));
    assert.equal(res.findings.filter(f => f.file === 'safe.tf').length, 0);
    assert.equal(res.findings.filter(f => f.file === 'safe-k8s.yaml').length, 0);
  } finally {
    fs.rmSync(td, { recursive: true, force: true });
  }
});

test('v0.11.0 Deep multi-language checks catch C/C++ UAF, Java SQLi/XXE, Go exec/SQLi, and 3-hop JS taint with 0 FPs on safe controls', async () => {
  const td = fs.mkdtempSync(path.join(os.tmpdir(), 'sh-v011-lang-'));
  try {
    fs.writeFileSync(path.join(td, 'vuln.c'), `
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
typedef struct { int code; } Item;
int bad(Item *it, char *user_in) {
  char buf[32];
  strcpy(buf, user_in);
  printf(user_in);
  free(it);
  return it->code;
}
`);
    fs.writeFileSync(path.join(td, 'safe.c'), `
#include <stdlib.h>
typedef struct { int code; } Item;
int good(Item *it, int flag) {
  if (!it) return -1;
  int code = it->code;
  if (flag) { free(it); it = NULL; }
  return code;
}
`);
    fs.writeFileSync(path.join(td, 'Vuln.java'), `
import java.sql.*;
import javax.xml.parsers.DocumentBuilderFactory;
public class Vuln {
  void run(Connection c, String id) throws Exception {
    c.createStatement().executeQuery("SELECT * FROM users WHERE id=" + id);
    DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
    dbf.newDocumentBuilder();
  }
}
`);
    fs.writeFileSync(path.join(td, 'Safe.java'), `
import java.sql.*;
public class Safe {
  void run(Connection c, String id) throws Exception {
    PreparedStatement ps = c.prepareStatement("SELECT * FROM users WHERE id=?");
    ps.setString(1, id);
    ps.executeQuery();
  }
}
`);
    fs.writeFileSync(path.join(td, 'vuln.go'), `
package main
import ("fmt"; "os/exec"; "crypto/tls")
func bad(db any, user string) {
  _ = db.Query(fmt.Sprintf("SELECT * FROM users WHERE name='%s'", user))
  _ = exec.Command("sh", "-c", user).Run()
  _ = &tls.Config{InsecureSkipVerify: true}
}
`);
    // 3-hop cross-file JS taint: route.mjs -> service.mjs -> repo.mjs
    fs.writeFileSync(path.join(td, 'repo.mjs'), `
export function runRawQuery(sqlId) {
  return db.query(\`SELECT * FROM orders WHERE id = \${sqlId}\`);
}
`);
    fs.writeFileSync(path.join(td, 'service.mjs'), `
import { runRawQuery } from './repo.mjs';
export function fetchOrder(orderId) {
  return runRawQuery(orderId);
}
`);
    fs.writeFileSync(path.join(td, 'route.mjs'), `
import { fetchOrder } from './service.mjs';
export function handler(req) {
  const id = req.query.id;
  return fetchOrder(id);
}
`);

    const res = await scanRepository({ repoPath: td, useLocalJudge: false });
    const rules = new Set(res.findings.map(f => f.rule));
    assert.ok(rules.has('sh-c-unsafe-buffer-copy'));
    assert.ok(rules.has('sh-c-format-string'));
    assert.ok(rules.has('sh-c-use-after-free'));
    assert.ok(rules.has('sh-java-sqli-concat'));
    assert.ok(rules.has('sh-java-xxe'));
    assert.ok(rules.has('sh-go-sqli-sprintf'));
    assert.ok(rules.has('sh-go-command-injection'));
    assert.ok(rules.has('sh-go-tls-insecure'));
    assert.ok(res.findings.some(f => f.rule === 'sh-crossfile-taint-sink' && f.file === 'route.mjs'), 'Expected 3-hop cross-file taint in route.mjs');
    assert.equal(res.findings.filter(f => f.file === 'safe.c').length, 0);
    assert.equal(res.findings.filter(f => f.file === 'Safe.java').length, 0);
  } finally {
    fs.rmSync(td, { recursive: true, force: true });
  }
});

test('v0.11.0 Safe proof-of-exploit verifier proves localhost vulns and blocks unauthorized/internal/Tailscale targets', async () => {
  // Verify Lesson #44 IP guards
  assert.equal(isBlockedInternalIp('169.254.169.254'), true);
  assert.equal(isBlockedInternalIp('100.100.100.100'), true);
  assert.equal(isBlockedInternalIp('10.0.0.5'), true);
  assert.equal(isBlockedInternalIp('1.1.1.1'), false);

  await assert.rejects(
    () => verifyExploitSurface({ baseUrl: 'https://example.com', authorized: false }),
    /Refused active probe/
  );
  await assert.rejects(
    () => verifyExploitSurface({ baseUrl: 'http://100.100.100.100:8080', authorized: true }),
    /Blocked internal/
  );

  // Spin up local vulnerable test server
  const srv = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://127.0.0.1');
    const origin = req.headers.origin;
    if (origin) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Access-Control-Allow-Credentials', 'true');
    }
    if (u.pathname === '/search') {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end(`<p>Results for ${u.searchParams.get('q') || ''}</p>`);
      return;
    }
    if (u.pathname === '/login' && u.searchParams.get('next')) {
      res.writeHead(302, { Location: u.searchParams.get('next') });
      res.end();
      return;
    }
    if (u.pathname === '/.env') {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('APP_MODE=prod\nDATABASE_URL=postgres://x\n');
      return;
    }
    if (u.pathname === '/api/me' && (req.headers.authorization || '').startsWith('Bearer ')) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
      return;
    }
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end('ok');
  });

  await new Promise(resolve => srv.listen(0, '127.0.0.1', resolve));
  const port = srv.address().port;
  try {
    const res = await verifyExploitSurface({ baseUrl: `http://127.0.0.1:${port}`, authPath: '/api/me' });
    const rules = new Set(res.findings.map(f => f.rule));
    assert.ok(rules.has('sh-verify-cors-credentials'));
    assert.ok(rules.has('sh-verify-reflected-xss'));
    assert.ok(rules.has('sh-verify-open-redirect'));
    assert.ok(rules.has('sh-verify-exposed-env'));
    assert.ok(rules.has('sh-verify-jwt-alg-none'));
    assert.equal(res.summary.verdict, 'EXPLOITABLE_PROOFS_FOUND');
  } finally {
    srv.close();
  }
});
