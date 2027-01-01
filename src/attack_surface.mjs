import { execFileSync } from 'node:child_process';

export const CRITICAL_SERVICE_CATALOG = [
  // Tier 1 — Keys to the Kingdom (compromise = total takeover of identity, domains, code, cloud, or money)
  { id: 'google', name: 'Google / Gmail', tier: 1, category: 'Email & Identity', domains: ['google.com', 'accounts.google.com', 'gmail.com'], supports_passkey: true, direct_2fa_url: 'https://myaccount.google.com/security', blast_radius: 'Resets passwords for nearly every other account tied to your inbox.' },
  { id: 'apple', name: 'Apple Account / iCloud', tier: 1, category: 'Email & Identity', domains: ['apple.com', 'icloud.com', 'id.apple.com'], supports_passkey: true, direct_2fa_url: 'https://account.apple.com/account/manage', blast_radius: 'Access to Keychain passwords, devices, Find My, and recovery.' },
  { id: 'cloudflare', name: 'Cloudflare', tier: 1, category: 'DNS & Edge', domains: ['cloudflare.com'], supports_passkey: true, direct_2fa_url: 'https://dash.cloudflare.com/profile/authentication', blast_radius: 'Full DNS hijack, email rerouting, and live website/Worker takeover.' },
  { id: 'github', name: 'GitHub', tier: 1, category: 'Code & Supply Chain', domains: ['github.com'], supports_passkey: true, direct_2fa_url: 'https://github.com/settings/security', blast_radius: 'Push malicious code to every repository and CI/CD pipeline.' },
  { id: 'npm', name: 'npm Registry', tier: 1, category: 'Code & Supply Chain', domains: ['npmjs.com', 'npmjs.org'], supports_passkey: true, direct_2fa_url: 'https://www.npmjs.com/settings/~/tfa', blast_radius: 'Publish trojanized packages to all downstream users.' },
  { id: 'pypi', name: 'PyPI', tier: 1, category: 'Code & Supply Chain', domains: ['pypi.org'], supports_passkey: true, direct_2fa_url: 'https://pypi.org/manage/account/#two-factor', blast_radius: 'Supply-chain takeover of published Python packages.' },
  { id: 'aws', name: 'Amazon Web Services (AWS)', tier: 1, category: 'Cloud Infra', domains: ['aws.amazon.com', 'amazonaws.com', 'amazon.com'], supports_passkey: true, direct_2fa_url: 'https://console.aws.amazon.com/iam/home#/security_credentials', blast_radius: 'Full production cloud, databases, and unbounded billing abuse.' },
  { id: 'gcp', name: 'Google Cloud (GCP)', tier: 1, category: 'Cloud Infra', domains: ['cloud.google.com'], supports_passkey: true, direct_2fa_url: 'https://myaccount.google.com/security', blast_radius: 'Production servers, secrets, and unbounded cloud spend.' },
  { id: 'supabase', name: 'Supabase', tier: 1, category: 'Database & Auth', domains: ['supabase.com', 'supabase.io'], supports_passkey: false, direct_2fa_url: 'https://supabase.com/dashboard/account/security', blast_radius: 'Direct read/write to customer databases and auth users.' },
  { id: 'vercel', name: 'Vercel', tier: 1, category: 'Cloud Infra', domains: ['vercel.com'], supports_passkey: true, direct_2fa_url: 'https://vercel.com/account/security', blast_radius: 'Production web deploy takeover and env-var secret exfiltration.' },
  { id: 'stripe', name: 'Stripe', tier: 1, category: 'Payments & Banking', domains: ['stripe.com'], supports_passkey: true, direct_2fa_url: 'https://dashboard.stripe.com/settings/user', blast_radius: 'Payout rerouting, refunds, and customer billing data.' },
  { id: 'wise', name: 'Wise', tier: 1, category: 'Payments & Banking', domains: ['wise.com', 'transferwise.com'], supports_passkey: true, direct_2fa_url: 'https://wise.com/user/account/security', blast_radius: 'Direct business bank transfers.' },
  { id: 'paypal', name: 'PayPal', tier: 1, category: 'Payments & Banking', domains: ['paypal.com'], supports_passkey: true, direct_2fa_url: 'https://www.paypal.com/myaccount/security/', blast_radius: 'Direct unauthorized payments.' },
  { id: 'dnb', name: 'DNB / Norwegian BankID', tier: 1, category: 'Payments & Banking', domains: ['dnb.no', 'nordea.no', 'sparebank1.no', 'bankid.no'], supports_passkey: false, direct_2fa_url: 'https://www.dnb.no', blast_radius: 'Direct corporate & personal bank accounts.' },
  { id: 'fiken', name: 'Fiken / Tripletex', tier: 1, category: 'Payments & Banking', domains: ['fiken.no', 'tripletex.no'], supports_passkey: false, direct_2fa_url: 'https://fiken.no', blast_radius: 'Company accounting, payroll, and bank integrations.' },
  { id: 'namecheap', name: 'Namecheap', tier: 1, category: 'DNS & Edge', domains: ['namecheap.com'], supports_passkey: true, direct_2fa_url: 'https://ap.www.namecheap.com/Profile/Security', blast_radius: 'Domain transfer theft and DNS hijacking.' },
  { id: 'porkbun', name: 'Porkbun', tier: 1, category: 'DNS & Edge', domains: ['porkbun.com'], supports_passkey: true, direct_2fa_url: 'https://porkbun.com/account/security', blast_radius: 'Domain transfer theft and DNS hijacking.' },
  { id: 'domeneshop', name: 'Domeneshop', tier: 1, category: 'DNS & Edge', domains: ['domeneshop.no', 'domainnameshop.com'], supports_passkey: false, direct_2fa_url: 'https://www.domeneshop.no/login', blast_radius: '.no domain ownership and DNS takeover.' },
  { id: 'godaddy', name: 'GoDaddy', tier: 1, category: 'DNS & Edge', domains: ['godaddy.com'], supports_passkey: true, direct_2fa_url: 'https://account.godaddy.com/security', blast_radius: 'Domain theft and DNS hijacking.' },
  { id: '1password', name: '1Password / Bitwarden', tier: 1, category: 'Password Vault', domains: ['1password.com', 'bitwarden.com'], supports_passkey: true, direct_2fa_url: 'https://my.1password.com/profile', blast_radius: 'Master vault containing all credentials.' },
  { id: 'tailscale', name: 'Tailscale', tier: 1, category: 'Private Network', domains: ['tailscale.com'], supports_passkey: true, direct_2fa_url: 'https://login.tailscale.com/admin/settings/general', blast_radius: 'Direct SSH/network access into Mac Studio & internal servers.' },

  // Tier 2 — AI Platforms, Compute & SaaS Secrets
  { id: 'anthropic', name: 'Anthropic / Claude', tier: 2, category: 'AI & API Keys', domains: ['anthropic.com', 'claude.ai'], supports_passkey: false, direct_2fa_url: 'https://console.anthropic.com/settings/account', blast_radius: 'API billing abuse and access to private work conversations.' },
  { id: 'openai', name: 'OpenAI / ChatGPT', tier: 2, category: 'AI & API Keys', domains: ['openai.com', 'chatgpt.com'], supports_passkey: true, direct_2fa_url: 'https://platform.openai.com/settings/profile/security', blast_radius: 'API key drain, org admin takeover, and chat history exposure.' },
  { id: 'huggingface', name: 'Hugging Face', tier: 2, category: 'AI & API Keys', domains: ['huggingface.co'], supports_passkey: true, direct_2fa_url: 'https://huggingface.co/settings/security', blast_radius: 'Private model weight exfiltration or poisoned repo uploads.' },
  { id: 'modal', name: 'Modal', tier: 2, category: 'Cloud Compute', domains: ['modal.com'], supports_passkey: false, direct_2fa_url: 'https://modal.com/settings', blast_radius: 'GPU billing abuse and access to mounted volumes/secrets.' },
  { id: 'kaggle', name: 'Kaggle', tier: 2, category: 'Cloud Compute', domains: ['kaggle.com'], supports_passkey: true, direct_2fa_url: 'https://www.kaggle.com/settings/account', blast_radius: 'Private datasets and notebooks exposure.' },
  { id: 'cursor', name: 'Cursor', tier: 2, category: 'Developer Tools', domains: ['cursor.com', 'cursor.sh'], supports_passkey: false, direct_2fa_url: 'https://www.cursor.com/settings', blast_radius: 'Team seat billing and code context access.' },
  { id: 'linear', name: 'Linear', tier: 2, category: 'Developer Tools', domains: ['linear.app'], supports_passkey: true, direct_2fa_url: 'https://linear.app/settings/account/security', blast_radius: 'Roadmap, customer issues, and linked GitHub workflows.' },
  { id: 'railway', name: 'Railway / Render / Fly.io', tier: 2, category: 'Cloud Infra', domains: ['railway.app', 'render.com', 'fly.io'], supports_passkey: true, direct_2fa_url: 'https://railway.app/account/security', blast_radius: 'Production container and env secret takeover.' },
  { id: 'resend', name: 'Resend / Postmark / SendGrid', tier: 2, category: 'Email Sending', domains: ['resend.com', 'postmarkapp.com', 'sendgrid.com'], supports_passkey: false, direct_2fa_url: 'https://resend.com/settings', blast_radius: 'Send authenticated phishing emails from your own domain.' },
  { id: 'sentry', name: 'Sentry', tier: 2, category: 'Observability', domains: ['sentry.io'], supports_passkey: true, direct_2fa_url: 'https://sentry.io/settings/account/security/', blast_radius: 'Stack traces, source maps, and user PII exposure.' },
  { id: 'docker', name: 'Docker Hub', tier: 2, category: 'Code & Supply Chain', domains: ['docker.com'], supports_passkey: false, direct_2fa_url: 'https://app.docker.com/settings/security', blast_radius: 'Supply-chain container image poisoning.' },

  // Tier 3 — Identity, Brand & Social Engineering Surface
  { id: 'linkedin', name: 'LinkedIn', tier: 3, category: 'Social & Brand', domains: ['linkedin.com'], supports_passkey: true, direct_2fa_url: 'https://www.linkedin.com/mypreferences/d/categories/sign-in-and-security', blast_radius: 'Founder impersonation, investor/customer phishing, and brand damage.' },
  { id: 'x', name: 'X (Twitter)', tier: 3, category: 'Social & Brand', domains: ['x.com', 'twitter.com'], supports_passkey: true, direct_2fa_url: 'https://x.com/settings/account/login_verification', blast_radius: 'Crypto scam hijacking and public brand impersonation.' },
  { id: 'slack', name: 'Slack', tier: 3, category: 'Team Comms', domains: ['slack.com'], supports_passkey: false, direct_2fa_url: 'https://my.slack.com/account/settings', blast_radius: 'Internal secrets, customer channels, and social engineering.' },
  { id: 'notion', name: 'Notion', tier: 3, category: 'Knowledge Base', domains: ['notion.so', 'makenotion.com'], supports_passkey: true, direct_2fa_url: 'https://www.notion.so/my-account', blast_radius: 'Company docs, board decks, and investor materials.' },
  { id: 'figma', name: 'Figma', tier: 3, category: 'Design', domains: ['figma.com'], supports_passkey: false, direct_2fa_url: 'https://www.figma.com/settings', blast_radius: 'Unreleased product designs and brand assets.' },
  { id: 'discord', name: 'Discord', tier: 3, category: 'Community', domains: ['discord.com'], supports_passkey: true, direct_2fa_url: 'https://discord.com/channels/@me', blast_radius: 'Community phishing links and token theft.' },
];

function normalizeDomain(raw) {
  let s = String(raw || '').trim().toLowerCase();
  if (s.includes('@')) s = s.split('@').pop();
  s = s.replace(/^https?:\/\//, '').split('/')[0].replace(/\.$/, '');
  const parts = s.split('.').filter(Boolean);
  if (parts.length <= 2) return s;
  // Keep 2-label apex unless common ccTLD second-level (co.uk, com.au)
  const last2 = parts.slice(-2).join('.');
  if (['co.uk', 'com.au', 'co.jp', 'com.br'].includes(last2) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return last2;
}

function matchCatalogService(domain) {
  const norm = normalizeDomain(domain);
  for (const svc of CRITICAL_SERVICE_CATALOG) {
    if (svc.domains.some(d => norm === d || norm.endsWith(`.${d}`) || d.endsWith(`.${norm}`))) {
      return svc;
    }
  }
  return null;
}

function safeExecJson(bin, args, timeout = 4000) {
  try {
    const out = execFileSync(bin, args, { encoding: 'utf8', timeout, stdio: ['ignore', 'pipe', 'pipe'] }).trim();
    return out ? JSON.parse(out) : null;
  } catch {
    return null;
  }
}

export function runLocalCliAccountChecks() {
  const checks = [];
  const orgFindings = [];

  // 1. GitHub CLI (read-only user + orgs 2FA enforcement)
  const ghUser = safeExecJson('gh', ['api', 'user']);
  if (ghUser && ghUser.login) {
    const orgs = safeExecJson('gh', ['api', 'user/orgs']) || [];
    let orgEnforces2fa = false;
    for (const o of Array.isArray(orgs) ? orgs : []) {
      const detail = safeExecJson('gh', ['api', `orgs/${o.login}`]);
      if (!detail) continue;
      if (detail.two_factor_requirement_enabled === true) {
        orgEnforces2fa = true;
      } else if (detail.two_factor_requirement_enabled === false) {
        orgFindings.push({
          severity: 'HIGH',
          rule: 'sh-acct-github-org-no-2fa-req',
          target: `GitHub org: ${o.login}`,
          cwe: 'CWE-308',
          claim: `GitHub organization "${o.login}" does NOT require 2FA for all members`,
          fix: `Enable "Require two-factor authentication for everyone" at https://github.com/organizations/${o.login}/settings/security.`,
        });
      }
      if (detail.members_can_create_public_repositories === true) {
        orgFindings.push({
          severity: 'LOW',
          rule: 'sh-acct-github-org-public-repos-open',
          target: `GitHub org: ${o.login}`,
          cwe: 'CWE-200',
          claim: `GitHub organization "${o.login}" allows any member to create public repositories`,
          fix: `Restrict public repository creation to owners at https://github.com/organizations/${o.login}/settings/member_privileges if not needed.`,
        });
      }
    }
    const status = ghUser.two_factor_authentication === true || orgEnforces2fa ? 'verified_api' : 'unverified';
    checks.push({
      service_id: 'github',
      source: 'gh_cli',
      account: ghUser.login,
      status,
      detail: orgEnforces2fa ? '2FA required by org membership (verified via GitHub API)' : (ghUser.two_factor_authentication === true ? '2FA enabled (verified via GitHub API)' : 'GitHub CLI token lacks user 2FA read scope'),
    });
  }

  // 2. npm CLI (read-only profile 2FA mode if logged in)
  const npmProfile = safeExecJson('npm', ['profile', 'get', '--json']);
  if (npmProfile && npmProfile.name) {
    const mode = npmProfile.tfa?.mode || 'disabled';
    checks.push({
      service_id: 'npm',
      source: 'npm_cli',
      account: npmProfile.name,
      status: mode === 'auth-and-writes' ? 'verified_api' : (mode === 'auth-only' ? 'weak_auth_only' : 'disabled_alert'),
      detail: `npm 2FA mode: ${mode}`,
    });
  }

  // 3. Tailscale CLI (read-only status check)
  const ts = safeExecJson('tailscale', ['status', '--json']);
  if (ts && ts.Self) {
    checks.push({
      service_id: 'tailscale',
      source: 'tailscale_cli',
      account: ts.CurrentTailnet?.Name || ts.Self.HostName || 'tailnet',
      status: 'connected_via_idp',
      detail: 'Tailscale inherits MFA from your identity provider (Google/GitHub/Apple); verify Tailnet Lock and key expiry.',
    });
  }

  return { checks, orgFindings };
}

export function auditAttackSurface({
  observedDomains = [],
  mfaEvidence = [],
  runLocalCliChecks = false,
} = {}) {
  const t0 = Date.now();
  const discovered = new Map(); // service_id -> record
  const uncatalogedDomains = new Set();
  const findings = [];

  // Map observed domains (e.g. from email headers/senders or user inventory)
  for (const raw of observedDomains || []) {
    const svc = matchCatalogService(raw);
    if (svc) {
      if (!discovered.has(svc.id)) {
        discovered.set(svc.id, {
          ...svc,
          status: 'unverified',
          evidence: [],
          sources: ['email_or_inventory'],
        });
      }
    } else {
      const norm = normalizeDomain(raw);
      if (norm && norm.includes('.')) uncatalogedDomains.add(norm);
    }
  }

  // Apply MFA / security-alert evidence (e.g. email subject/metadata matches from AI host's mail connector)
  const rank = {
    disabled_alert: 6,
    suspicious_login: 5,
    passkey: 4,
    verified_api: 4,
    totp: 3,
    connected_via_idp: 3,
    sms: 2,
    oauth_app_grant: 1,
    unverified: 0,
  };

  for (const ev of mfaEvidence || []) {
    const targetDomain = ev.domain || ev.service || '';
    const svc = CRITICAL_SERVICE_CATALOG.find(s => s.id === String(ev.service || '').toLowerCase()) || matchCatalogService(targetDomain);
    if (!svc) continue;
    if (!discovered.has(svc.id)) {
      discovered.set(svc.id, { ...svc, status: 'unverified', evidence: [], sources: ['mfa_evidence'] });
    }
    const rec = discovered.get(svc.id);
    const st = String(ev.status || 'unverified').toLowerCase();
    rec.evidence.push({ status: st, date: ev.date || null, detail: ev.detail || null });
    if ((rank[st] ?? 0) > (rank[rec.status] ?? 0)) {
      rec.status = st;
    }
  }

  // Optional live local CLI checks (read-only)
  let cliChecked = 0;
  if (runLocalCliChecks) {
    const { checks, orgFindings } = runLocalCliAccountChecks();
    cliChecked = checks.length;
    findings.push(...orgFindings);
    for (const c of checks) {
      const svc = CRITICAL_SERVICE_CATALOG.find(s => s.id === c.service_id);
      if (!svc) continue;
      if (!discovered.has(svc.id)) {
        discovered.set(svc.id, { ...svc, status: 'unverified', evidence: [], sources: [c.source] });
      }
      const rec = discovered.get(svc.id);
      rec.sources.push(c.source);
      rec.evidence.push({ status: c.status, detail: c.detail });
      if ((rank[c.status] ?? 0) > (rank[rec.status] ?? 0)) {
        rec.status = c.status;
      }
    }
  }

  // Score every discovered critical service by blast radius + 2FA posture
  const accounts = [...discovered.values()].sort((a, b) => a.tier - b.tier || a.name.localeCompare(b.name));
  const counts = { total: accounts.length, passkey_or_api: 0, totp: 0, sms_weak: 0, unverified: 0, alerts: 0 };

  for (const a of accounts) {
    if (a.status === 'disabled_alert' || a.status === 'suspicious_login') {
      counts.alerts++;
      findings.push({
        severity: 'CRITICAL',
        rule: a.status === 'disabled_alert' ? 'sh-acct-2fa-disabled-alert' : 'sh-acct-suspicious-login',
        target: a.name,
        tier: a.tier,
        cwe: 'CWE-308',
        claim: `${a.name} (Tier ${a.tier}) shows a ${a.status.replace('_', ' ')} signal — ${a.blast_radius}`,
        fix: `Immediately review active sessions, rotate password, and enable ${a.supports_passkey ? 'Passkey / FIDO2' : 'Authenticator 2FA'}: ${a.direct_2fa_url}`,
        direct_2fa_url: a.direct_2fa_url,
      });
    } else if (a.status === 'sms' || a.status === 'weak_auth_only') {
      counts.sms_weak++;
      findings.push({
        severity: a.tier === 1 ? 'HIGH' : 'MEDIUM',
        rule: 'sh-acct-weak-sms-2fa',
        target: a.name,
        tier: a.tier,
        cwe: 'CWE-308',
        claim: `${a.name} (Tier ${a.tier}) uses SMS or partial 2FA (vulnerable to SIM-swap and AiTM phishing)`,
        fix: `Upgrade to ${a.supports_passkey ? 'Passkey / hardware security key (stops AiTM phishing)' : 'an Authenticator app (TOTP)'}: ${a.direct_2fa_url}`,
        direct_2fa_url: a.direct_2fa_url,
      });
    } else if (a.status === 'passkey' || a.status === 'verified_api') {
      counts.passkey_or_api++;
    } else if (a.status === 'totp') {
      counts.totp++;
      if (a.tier === 1 && a.supports_passkey) {
        findings.push({
          severity: 'LOW',
          rule: 'sh-acct-upgrade-to-passkey',
          target: a.name,
          tier: a.tier,
          cwe: 'CWE-308',
          claim: `${a.name} (Tier 1) has TOTP 2FA, which protects against stolen passwords but not AiTM phishing proxies`,
          fix: `Add a Passkey / Touch ID / hardware key for phishing-resistant login: ${a.direct_2fa_url}`,
          direct_2fa_url: a.direct_2fa_url,
        });
      }
    } else if (a.status === 'connected_via_idp') {
      counts.totp++;
    } else {
      counts.unverified++;
      findings.push({
        severity: a.tier === 1 ? 'HIGH' : (a.tier === 2 ? 'MEDIUM' : 'LOW'),
        rule: 'sh-acct-unverified-2fa',
        target: a.name,
        tier: a.tier,
        cwe: 'CWE-308',
        claim: `${a.name} (Tier ${a.tier} · ${a.category}) was found in your attack surface with NO verified 2FA/Passkey evidence — ${a.blast_radius}`,
        fix: `Verify and enable ${a.supports_passkey ? 'Passkey / FIDO2' : 'Authenticator 2FA'} directly here: ${a.direct_2fa_url}`,
        direct_2fa_url: a.direct_2fa_url,
      });
    }
  }

  const tier1 = accounts.filter(a => a.tier === 1);
  const tier1Verified = tier1.filter(a => ['passkey', 'verified_api', 'totp', 'connected_via_idp'].includes(a.status)).length;
  const bySeverity = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const f of findings) bySeverity[f.severity] = (bySeverity[f.severity] || 0) + 1;

  return {
    elapsed_ms: Date.now() - t0,
    verdict: bySeverity.CRITICAL || bySeverity.HIGH ? 'EXPOSED_TIER1_GAPS' : (bySeverity.MEDIUM ? 'HARDEN_RECOMMENDED' : 'PROTECTED_FOR_OBSERVED_ACCOUNTS'),
    summary: {
      active_findings: findings.length,
      by_severity: bySeverity,
      accounts_mapped: counts.total,
      tier1_verified: `${tier1Verified}/${tier1.length}`,
      passkey_or_api_verified: counts.passkey_or_api,
      totp_verified: counts.totp,
      weak_sms_or_partial: counts.sms_weak,
      unverified_2fa: counts.unverified,
      security_alerts: counts.alerts,
      local_cli_checks_run: cliChecked,
    },
    accounts: accounts.map(a => ({
      id: a.id,
      name: a.name,
      tier: a.tier,
      category: a.category,
      status: a.status,
      supports_passkey: a.supports_passkey,
      direct_2fa_url: a.direct_2fa_url,
      blast_radius: a.blast_radius,
      sources: [...new Set(a.sources)],
    })),
    uncataloged_domains: [...uncatalogedDomains].slice(0, 50),
    findings,
    blind_spots: [
      'Unverified means no 2FA confirmation email or API signal was provided — you may already have 2FA enabled (e.g., via an older email or deleted confirmation).',
      'Security Hound never asks for passwords or reads your mailbox directly; your AI client passes only anonymized domain and 2FA-status metadata.',
      'Only Passkeys / FIDO2 hardware keys fully stop real-time Adversary-in-the-Middle (AiTM) phishing proxies; TOTP/SMS codes can still be phished.',
    ],
  };
}
