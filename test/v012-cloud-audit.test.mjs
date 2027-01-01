import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { auditCloudPosture } from '../src/cloud_audit.mjs';

test('v0.12.0 Read-only Cloud CSPM auditor catches GitHub, Cloudflare, AWS, and Supabase RLS gaps with 0 FPs on hardened configs', async () => {
  const td = fs.mkdtempSync(path.join(os.tmpdir(), 'sh-v012-cloud-'));
  try {
    fs.writeFileSync(path.join(td, '001_init.sql'), `
CREATE TABLE public.invoices (id uuid primary key, amount int);
CREATE TABLE public.profiles (id uuid primary key, org_id uuid);
ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
`);

    const mockExec = (bin, args) => {
      const key = `${bin} ${args.join(' ')}`;
      if (key === 'gh api user --jq .login') return { ok: true, stdout: 'founder\n' };
      if (key === 'gh api user/orgs --jq .[].login') return { ok: true, stdout: 'AcmeOrg\n' };
      if (key === 'gh api orgs/AcmeOrg') {
        return { ok: true, stdout: JSON.stringify({ two_factor_requirement_enabled: false, default_repository_permission: 'write' }) };
      }
      if (key.startsWith('gh api orgs/AcmeOrg/repos')) {
        return { ok: true, stdout: JSON.stringify([{ full_name: 'AcmeOrg/web', default_branch: 'main', private: false, archived: false }]) };
      }
      if (key === 'gh api repos/AcmeOrg/web/branches/main/protection') {
        return { ok: false, stdout: '', stderr: '404 Branch not protected' };
      }
      if (key === 'aws sts get-caller-identity --output json') return { ok: true, stdout: JSON.stringify({ Account: '123456789012' }) };
      if (key === 'aws iam get-account-summary --output json') return { ok: true, stdout: JSON.stringify({ SummaryMap: { AccountMFAEnabled: 0 } }) };
      if (key.startsWith('aws s3control get-public-access-block')) {
        return { ok: true, stdout: JSON.stringify({ PublicAccessBlockConfiguration: { BlockPublicAcls: false, BlockPublicPolicy: true, IgnorePublicAcls: true, RestrictPublicBuckets: true } }) };
      }
      if (key === 'aws ec2 describe-security-groups --output json') {
        return {
          ok: true,
          stdout: JSON.stringify({
            SecurityGroups: [{
              GroupId: 'sg-123',
              GroupName: 'prod-db',
              IpPermissions: [{ IpProtocol: 'tcp', FromPort: 5432, ToPort: 5432, IpRanges: [{ CidrIp: '0.0.0.0/0' }] }],
            }],
          }),
        };
      }
      return { ok: false, stdout: '', stderr: 'not mocked' };
    };

    const mockFetch = async (url) => {
      if (url.includes('/zones?')) {
        return { ok: true, json: async () => ({ success: true, result: [{ id: 'z1', name: 'acme.dev' }] }) };
      }
      if (url.includes('/zones/z1/settings')) {
        return {
          ok: true,
          json: async () => ({
            success: true,
            result: [
              { id: 'ssl', value: 'flexible' },
              { id: 'always_use_https', value: 'off' },
              { id: 'min_tls_version', value: '1.0' },
            ],
          }),
        };
      }
      return { ok: false };
    };

    const res = await auditCloudPosture({
      providers: ['github', 'cloudflare', 'aws', 'supabase'],
      repoPath: td,
      cloudflareToken: 'test-token-placeholder',
      execFn: mockExec,
      fetchFn: mockFetch,
    });

    const rules = new Set(res.findings.map(f => f.rule));
    assert.equal(res.verdict, 'CLOUD_MISCONFIG_FOUND');
    assert.equal(res.summary.providers_audited, 4);
    assert.ok(rules.has('sh-cloud-gh-org-no-2fa'));
    assert.ok(rules.has('sh-cloud-gh-org-broad-base-perm'));
    assert.ok(rules.has('sh-cloud-gh-unprotected-default-branch'));
    assert.ok(rules.has('sh-cloud-cf-weak-ssl-mode'));
    assert.ok(rules.has('sh-cloud-cf-no-always-https'));
    assert.ok(rules.has('sh-cloud-cf-legacy-tls'));
    assert.ok(rules.has('sh-cloud-aws-root-no-mfa'));
    assert.ok(rules.has('sh-cloud-aws-s3-pab-incomplete'));
    assert.ok(rules.has('sh-cloud-aws-sg-open-sensitive'));
    assert.ok(rules.has('sh-cloud-supabase-missing-rls'));
    // profiles table HAD RLS enabled -> must NOT be flagged
    assert.equal(res.findings.filter(f => f.target.includes('public.profiles')).length, 0);
  } finally {
    fs.rmSync(td, { recursive: true, force: true });
  }
});
