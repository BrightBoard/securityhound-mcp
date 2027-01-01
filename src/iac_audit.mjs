/**
 * Cloud IaC, Kubernetes & Container Security Scanner (v0.11.0).
 * Closes the Wiz/Aikido CSPM gap 100 % locally with 0 external dependencies:
 *   - Terraform (.tf): public S3, wildcard IAM, 0.0.0.0/0 sensitive ingress, unencrypted RDS/EBS, public DB
 *   - Kubernetes (*.yaml/*.yml with apiVersion+kind): privileged pods, hostNetwork/hostPID/hostIPC,
 *     runAsUser: 0, dangerous Linux caps, hostPath sensitive mounts, wildcard RBAC ClusterRole/Role
 *   - Dockerfile & docker-compose*.yml: root/missing USER, privileged, docker.sock mount,
 *     remote pipe-to-shell in RUN, plaintext ENV secrets, unpinned :latest images
 */

function lineOf(txt, pos) {
  let n = 1;
  for (let i = 0; i < pos && i < txt.length; i++) {
    if (txt.charCodeAt(i) === 10) n++;
  }
  return n;
}

export function isIacYamlFile(rel, txt) {
  const base = rel.split('/').pop()?.toLowerCase() || '';
  if (/^docker-compose(\.[a-z0-9_-]+)?\.ya?ml$|^compose(\.[a-z0-9_-]+)?\.ya?ml$/.test(base)) return true;
  if (/^\s*apiVersion:\s*\S+/m.test(txt) && /^\s*kind:\s*[A-Z][A-Za-z]+/m.test(txt)) return true;
  if (/^\s*AWSTemplateFormatVersion\s*:/m.test(txt)) return true;
  return false;
}

function scanTerraform(rel, txt) {
  const out = [];
  const push = (rule, severity, cwe, pos, claim, suggested_fix) => {
    out.push({ rule, severity, cwe, file: rel, line: lineOf(txt, pos), claim, suggested_fix });
  };

  // 1. Public S3 ACL or disabled public access block
  for (const m of txt.matchAll(/\bacl\s*=\s*["'](public-read|public-read-write|authenticated-read)["']/gi)) {
    push('sh-iac-tf-s3-public', 'HIGH', 'CWE-732', m.index,
      `Terraform S3 bucket configured with public ACL (${m[1]}).`,
      'Set acl = "private" and attach aws_s3_bucket_public_access_block with all four block_* flags = true.');
  }
  for (const m of txt.matchAll(/\b(block_public_acls|block_public_policy|ignore_public_acls|restrict_public_buckets)\s*=\s*false\b/gi)) {
    push('sh-iac-tf-s3-public-block-off', 'HIGH', 'CWE-732', m.index,
      `Terraform disables S3 public access block (${m[1]} = false).`,
      'Set all four aws_s3_bucket_public_access_block flags to true unless serving explicit public static assets.');
  }

  // 2. Wildcard IAM policy ("Action": "*", Action = "*", or actions = ["*"] alongside Resource = "*")
  for (const m of txt.matchAll(/(?:["']?Action["']?|actions)\s*[:=]\s*(?:\[\s*)?["']\*["']/gi)) {
    const win = txt.slice(Math.max(0, m.index - 220), m.index + 320);
    if (/(?:["']?Resource["']?|resources)\s*[:=]\s*(?:\[\s*)?["']\*["']/i.test(win) && !/["']?Effect["']?\s*[:=]\s*["']Deny["']/i.test(win)) {
      push('sh-iac-tf-iam-wildcard', 'HIGH', 'CWE-269', m.index,
        'Terraform IAM policy grants wildcard Action "*" on Resource "*".',
        'Scope IAM actions and resource ARNs to least-privilege prefixes and specific resources.');
    }
  }

  // 3. Open Security Group ingress 0.0.0.0/0 or ::/0 on sensitive ports (SSH/RDP/DB/all-ports)
  for (const m of txt.matchAll(/\b(?:cidr_blocks|ipv6_cidr_blocks)\s*=\s*\[[^\]]*["'](?:0\.0\.0\.0\/0|::\/0)["'][^\]]*\]/gi)) {
    const win = txt.slice(Math.max(0, m.index - 320), m.index + 240);
    if (/\begress\b/i.test(win) && !/\bingress\b/i.test(win)) continue;
    const portMatch = /\bfrom_port\s*=\s*(\d+)/i.exec(win);
    const toMatch = /\bto_port\s*=\s*(\d+)/i.exec(win);
    const fromP = portMatch ? Number(portMatch[1]) : null;
    const toP = toMatch ? Number(toMatch[1]) : null;
    const isWebOnly = (fromP === 80 && toP === 80) || (fromP === 443 && toP === 443);
    if (!isWebOnly) {
      push('sh-iac-tf-open-sg-ingress', 'HIGH', 'CWE-284', m.index,
        `Terraform security group opens non-HTTP ingress (${fromP ?? 'any'}–${toP ?? 'any'}) to the entire internet (0.0.0.0/0).`,
        'Restrict cidr_blocks to VPN/Tailscale/bastion IPs or load-balancer security group IDs.');
    }
  }

  // 4. Publicly accessible RDS or unencrypted storage
  for (const m of txt.matchAll(/\bpublicly_accessible\s*=\s*true\b/gi)) {
    push('sh-iac-tf-public-db', 'HIGH', 'CWE-284', m.index,
      'Terraform database instance is publicly accessible from the internet.',
      'Set publicly_accessible = false and place databases inside private subnets.');
  }
  for (const m of txt.matchAll(/\b(storage_encrypted|encrypted)\s*=\s*false\b/gi)) {
    push('sh-iac-tf-unencrypted-storage', 'MEDIUM', 'CWE-311', m.index,
      `Terraform disables encryption at rest (${m[1]} = false).`,
      'Set storage_encrypted = true / encrypted = true with a KMS key.');
  }

  // 5. CIS AWS Terraform hardening checks (S3, KMS, ALB/ELB, ECR, EKS, ES/OpenSearch, RDS, EC2 IMDSv1)
  for (const m of txt.matchAll(/\bresource\s+"aws_s3_bucket"\s+"([^"]+)"\s*\{/gi)) {
    const block = txt.slice(m.index, m.index + 1600);
    if (/versioning\s*\{[^}]*enabled\s*=\s*false/i.test(block)) {
      push('sh-iac-tf-s3-no-versioning', 'MEDIUM', 'CWE-693', m.index,
        `Terraform S3 bucket "${m[1]}" explicitly disables versioning.`,
        'Enable bucket versioning to protect against accidental deletion and ransomware overwrites.');
    }
    if (/force_destroy\s*=\s*true/i.test(block) && !/aws_s3_bucket_public_access_block/i.test(txt)) {
      push('sh-iac-tf-s3-no-public-block', 'MEDIUM', 'CWE-732', m.index,
        `Terraform S3 bucket "${m[1]}" has force_destroy = true without an aws_s3_bucket_public_access_block.`,
        'Attach aws_s3_bucket_public_access_block and restrict destructive deletion on production buckets.');
    }
  }
  for (const m of txt.matchAll(/["']Principal["']\s*:\s*(?:\{\s*["']AWS["']\s*:\s*)?["']\*["']/gi)) {
    const win = txt.slice(Math.max(0, m.index - 220), m.index + 260);
    if (!/["']Effect["']\s*:\s*["']Deny["']/i.test(win)) {
      push('sh-iac-tf-wildcard-principal', 'HIGH', 'CWE-732', m.index,
        'Terraform resource policy allows wildcard Principal "*" without Deny.',
        'Restrict Principal to specific AWS account ARNs or IAM roles.');
    }
  }
  for (const m of txt.matchAll(/\bresource\s+"aws_kms_key"\s+"([^"]+)"\s*\{/gi)) {
    const block = txt.slice(m.index, m.index + 900);
    if (/enable_key_rotation\s*=\s*false/i.test(block) || !/enable_key_rotation\s*=\s*true/i.test(block)) {
      push('sh-iac-tf-kms-no-rotation', 'MEDIUM', 'CWE-324', m.index,
        `Terraform KMS key "${m[1]}" does not enable automatic annual key rotation.`,
        'Set enable_key_rotation = true on aws_kms_key.');
    }
  }
  for (const m of txt.matchAll(/\bresource\s+"aws_(?:alb|lb)_listener"\s+"([^"]+)"\s*\{/gi)) {
    const block = txt.slice(m.index, m.index + 900);
    if (/\bprotocol\s*=\s*["']HTTP["']/i.test(block) && !/\btype\s*=\s*["']redirect["']/i.test(block)) {
      push('sh-iac-tf-alb-http-plaintext', 'HIGH', 'CWE-319', m.index,
        `Terraform load balancer listener "${m[1]}" serves unencrypted HTTP without redirecting to HTTPS.`,
        'Use protocol = "HTTPS" with a modern TLS policy or redirect port 80 to 443.');
    }
  }
  for (const m of txt.matchAll(/\bresource\s+"aws_ecr_repository"\s+"([^"]+)"\s*\{/gi)) {
    const block = txt.slice(m.index, m.index + 900);
    if (/scan_on_push\s*=\s*false/i.test(block) || !/scan_on_push\s*=\s*true/i.test(block)) {
      push('sh-iac-tf-ecr-no-scan', 'MEDIUM', 'CWE-693', m.index,
        `Terraform ECR repository "${m[1]}" does not enable image scanning on push.`,
        'Set image_scanning_configuration { scan_on_push = true } and image_tag_mutability = "IMMUTABLE".');
    }
  }
  for (const m of txt.matchAll(/\bresource\s+"aws_eks_cluster"\s+"([^"]+)"\s*\{/gi)) {
    const block = txt.slice(m.index, m.index + 1400);
    if (!/endpoint_public_access\s*=\s*false/i.test(block) || !/enabled_cluster_log_types/i.test(block)) {
      push('sh-iac-tf-eks-public-or-unlogged', 'HIGH', 'CWE-284', m.index,
        `Terraform EKS cluster "${m[1]}" exposes public control-plane access or omits audit logging.`,
        'Set endpoint_public_access = false (or restrict public_access_cidrs) and enable enabled_cluster_log_types.');
    }
  }
  for (const m of txt.matchAll(/\bresource\s+"aws_(?:elasticsearch|opensearch)_domain"\s+"([^"]+)"\s*\{/gi)) {
    const block = txt.slice(m.index, m.index + 1400);
    if (/enabled\s*=\s*false/i.test(block) || !/encrypt_at_rest/i.test(block) || !/node_to_node_encryption/i.test(block)) {
      push('sh-iac-tf-es-unencrypted', 'HIGH', 'CWE-311', m.index,
        `Terraform Elasticsearch/OpenSearch domain "${m[1]}" disables or omits encryption at rest / node-to-node TLS.`,
        'Enable encrypt_at_rest, node_to_node_encryption, and enforce_https = true.');
    }
  }
  for (const m of txt.matchAll(/\bresource\s+"aws_db_instance"\s+"([^"]+)"\s*\{/gi)) {
    const block = txt.slice(m.index, m.index + 1600);
    if (!/storage_encrypted\s*=\s*true/i.test(block)) {
      push('sh-iac-tf-rds-unencrypted', 'HIGH', 'CWE-311', m.index,
        `Terraform RDS instance "${m[1]}" does not set storage_encrypted = true.`,
        'Set storage_encrypted = true and configure automated backups.');
    }
  }
  for (const m of txt.matchAll(/\bresource\s+"aws_iam_policy(?:_attachment)?"|\bresource\s+"aws_iam_role_policy"\s+"([^"]+)"|\bdata\s+"aws_iam_policy_document"\s+"([^"]+)"/gi)) {
    const block = txt.slice(m.index, m.index + 1400);
    if (/(?:["']Action["']|actions)\s*[:=]\s*(?:\[\s*)?["'](?:[a-z0-9_-]+:\*|\*)["']/i.test(block) && /(?:["']Resource["']|resources)\s*[:=]\s*(?:\[\s*)?["']\*["']/i.test(block)) {
      push('sh-iac-tf-iam-overprivileged', 'HIGH', 'CWE-269', m.index,
        'Terraform IAM policy grants broad wildcard service actions (e.g. s3:* / iam:* / *) on Resource "*".',
        'Restrict IAM actions and resource ARNs to least privilege.');
    }
  }
  for (const m of txt.matchAll(/\bhttp_tokens\s*=\s*["']optional["']/gi)) {
    push('sh-iac-tf-ec2-imdsv1', 'HIGH', 'CWE-918', m.index,
      'Terraform EC2 instance allows IMDSv1 (http_tokens = "optional"), increasing SSRF credential-theft blast radius.',
      'Set metadata_options { http_tokens = "required" } to enforce IMDSv2.');
  }

  return out;
}

function scanKubernetes(rel, txt) {
  const out = [];
  const push = (rule, severity, cwe, pos, claim, suggested_fix) => {
    out.push({ rule, severity, cwe, file: rel, line: lineOf(txt, pos), claim, suggested_fix });
  };

  for (const m of txt.matchAll(/^\s*privileged\s*:\s*true\b/gim)) {
    push('sh-iac-k8s-privileged', 'HIGH', 'CWE-250', m.index,
      'Kubernetes container runs with privileged: true (full host root escape capability).',
      'Set securityContext.privileged: false and drop ALL Linux capabilities.');
  }
  for (const m of txt.matchAll(/^\s*(hostNetwork|hostPID|hostIPC)\s*:\s*true\b/gim)) {
    push('sh-iac-k8s-host-namespace', 'HIGH', 'CWE-250', m.index,
      `Kubernetes pod shares host namespace (${m[1]}: true).`,
      `Remove ${m[1]}: true so the pod remains isolated inside its own kernel namespaces.`);
  }
  for (const m of txt.matchAll(/^\s*runAsUser\s*:\s*0\b/gim)) {
    push('sh-iac-k8s-root-user', 'HIGH', 'CWE-250', m.index,
      'Kubernetes container explicitly runs as UID 0 (root).',
      'Set runAsNonRoot: true and runAsUser to an unprivileged UID (e.g. 10001).');
  }
  for (const m of txt.matchAll(/^\s*allowPrivilegeEscalation\s*:\s*true\b/gim)) {
    push('sh-iac-k8s-priv-escalation', 'MEDIUM', 'CWE-250', m.index,
      'Kubernetes container allows privilege escalation.',
      'Set securityContext.allowPrivilegeEscalation: false.');
  }
  for (const m of txt.matchAll(/^\s*-\s*["']?(SYS_ADMIN|NET_ADMIN|SYS_PTRACE|SYS_MODULE|ALL)["']?\s*$/gim)) {
    const win = txt.slice(Math.max(0, m.index - 120), m.index + 20);
    if (/\badd\s*:/i.test(win) && !/\bdrop\s*:/i.test(win.slice(win.lastIndexOf('add')))) {
      push('sh-iac-k8s-dangerous-cap', 'HIGH', 'CWE-250', m.index,
        `Kubernetes container adds dangerous Linux capability (${m[1]}).`,
        'Drop ALL capabilities and add only minimal required runtime capabilities.');
    }
  }
  for (const m of txt.matchAll(/path\s*:\s*["']?(\/|\/etc|\/root|\/var\/run\/docker\.sock|\/proc)["']?\s*$/gim)) {
    const win = txt.slice(Math.max(0, m.index - 100), m.index + 40);
    if (/hostPath/i.test(win)) {
      push('sh-iac-k8s-hostpath-sensitive', 'HIGH', 'CWE-250', m.index,
        `Kubernetes hostPath mounts sensitive host filesystem path (${m[1]}).`,
        'Remove sensitive hostPath mounts; use ephemeral volumes or scoped PVCs.');
    }
  }
  // Wildcard RBAC ClusterRole / Role
  if (/^\s*kind\s*:\s*(?:ClusterRole|Role)\b/m.test(txt)) {
    for (const m of txt.matchAll(/^\s*(verbs|resources)\s*:\s*\[\s*["']\*["']\s*\]/gim)) {
      push('sh-iac-k8s-rbac-wildcard', 'HIGH', 'CWE-269', m.index,
        `Kubernetes RBAC grants wildcard ${m[1]}: ["*"].`,
        'Enumerate only the exact API resources and read/write verbs required by the workload.');
    }
  }

  return out;
}

function scanDockerCompose(rel, txt) {
  const out = [];
  const push = (rule, severity, cwe, pos, claim, suggested_fix) => {
    out.push({ rule, severity, cwe, file: rel, line: lineOf(txt, pos), claim, suggested_fix });
  };
  for (const m of txt.matchAll(/^\s*privileged\s*:\s*true\b/gim)) {
    push('sh-iac-compose-privileged', 'HIGH', 'CWE-250', m.index,
      'Docker Compose service runs in privileged mode.',
      'Remove privileged: true and grant only minimal Linux capabilities.');
  }
  for (const m of txt.matchAll(/\/var\/run\/docker\.sock/g)) {
    push('sh-iac-compose-docker-sock', 'HIGH', 'CWE-250', m.index,
      'Docker Compose mounts /var/run/docker.sock into container (trivial host root escape).',
      'Remove the docker.sock bind mount or use a restricted Docker socket proxy.');
  }
  for (const m of txt.matchAll(/^\s*network_mode\s*:\s*["']?host["']?\b/gim)) {
    push('sh-iac-compose-host-net', 'MEDIUM', 'CWE-284', m.index,
      'Docker Compose service shares host network namespace.',
      'Use an isolated bridge network and publish only required ports on 127.0.0.1.');
  }
  return out;
}

function scanDockerfile(rel, txt) {
  const out = [];
  const push = (rule, severity, cwe, pos, claim, suggested_fix) => {
    out.push({ rule, severity, cwe, file: rel, line: lineOf(txt, pos), claim, suggested_fix });
  };
  // Remote pipe to shell in RUN
  for (const m of txt.matchAll(/^\s*RUN\b[^\n]*(?:curl|wget)[^\n|]*\|\s*(?:ba|z|da)?sh\b/gim)) {
    push('sh-iac-docker-pipe-shell', 'HIGH', 'CWE-829', m.index,
      'Dockerfile RUN pipes remote script directly into a shell without checksum verification.',
      'Download the artifact, verify its SHA-256 digest, and then execute or install it.');
  }
  // Explicit final USER root or missing USER on non-scratch Dockerfile
  const userMatches = [...txt.matchAll(/^\s*USER\s+(\S+)/gim)];
  const fromMatch = /^\s*FROM\s+(\S+)/im.exec(txt);
  if (fromMatch && !/^scratch$/i.test(fromMatch[1])) {
    if (userMatches.length === 0) {
      push('sh-iac-docker-missing-user', 'MEDIUM', 'CWE-250', fromMatch.index,
        'Dockerfile never switches to a non-root USER (container runs as root by default).',
        'Create and switch to a dedicated non-root USER (e.g. USER 10001) before CMD/ENTRYPOINT.');
    } else {
      const lastUser = userMatches[userMatches.length - 1];
      if (/^(?:root|0(?::0)?)$/i.test(lastUser[1])) {
        push('sh-iac-docker-root-user', 'HIGH', 'CWE-250', lastUser.index,
          'Dockerfile final USER is root (UID 0).',
          'Switch to an unprivileged non-root USER before running the container entrypoint.');
      }
    }
  }
  // Plaintext secrets in ENV/ARG (word-bounded so TIKTOKEN_CACHE_DIR / *_PATH / *_DIR never false-positive)
  for (const m of txt.matchAll(/^\s*(?:ENV|ARG)\s+((?:[A-Z0-9_]+_)?(?:SECRET|TOKEN|PASSWORD|API_KEY|PRIVATE_KEY)(?:_[A-Z0-9_]+)?)\s*[=\s]\s*["']?([^\s"'$]{8,})/gim)) {
    if (/(?:_DIR|_PATH|_FILE|_URL|_HOST|_PORT|_NAME|_ENABLED|_MODE)$/i.test(m[1])) continue;
    if (/^(?:changeme|example|placeholder|dummy|test|\/)/i.test(m[2])) continue;
    push('sh-iac-docker-secret-env', 'HIGH', 'CWE-798', m.index,
      `Dockerfile embeds secret value in build layer (${m[1]}).`,
      'Pass secrets at runtime via environment/secret mounts or BuildKit --mount=type=secret.');
  }
  // Unpinned :latest base image
  for (const m of txt.matchAll(/^\s*FROM\s+([^\s:@]+):latest\b/gim)) {
    push('sh-iac-docker-latest-tag', 'LOW', 'CWE-829', m.index,
      `Dockerfile base image uses mutable :latest tag (${m[1]}:latest).`,
      'Pin base images to an explicit version tag and immutable @sha256 digest.');
  }
  return out;
}

export function scanIacFile(rel, ext, txt) {
  if (ext === '.tf' || ext === '.tfvars') return scanTerraform(rel, txt);
  if (ext === 'dockerfile' || ext.startsWith('dockerfile.')) return scanDockerfile(rel, txt);
  if (ext === '.yml' || ext === '.yaml') {
    const base = rel.split('/').pop()?.toLowerCase() || '';
    if (/^docker-compose(\.[a-z0-9_-]+)?\.ya?ml$|^compose(\.[a-z0-9_-]+)?\.ya?ml$/.test(base)) {
      return scanDockerCompose(rel, txt);
    }
    if (/^\s*apiVersion:\s*\S+/m.test(txt) && /^\s*kind:\s*[A-Z][A-Za-z]+/m.test(txt)) {
      return scanKubernetes(rel, txt);
    }
  }
  return [];
}
