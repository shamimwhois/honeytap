/**
 * HoneyTap Core Secret Detectors, Sensitive File Rules & Placeholder Filters
 *
 * Zero external dependencies (Node 22+ ESM).
 * Every detector declares:
 * - id: stable rule identifier (HT-*)
 * - name: human-readable secret class
 * - category: cloud | git | ai | payment | comms | crypto | database | license | generic
 * - confidence: 'high' (deny in balanced/strict) | 'medium' (force_ask in balanced, deny in strict)
 * - regex: RegExp (global flag)
 * - group: optional capture group index for secret value extraction/redaction
 * - minEntropy: optional Shannon entropy threshold for generic/contextual rules
 * - suggestion: actionable remediation guidance
 */

/**
 * Redact any matched secret so HoneyTap NEVER leaks raw credentials into logs,
 * terminal output, hook messages, JSON reports, or SARIF artifacts.
 *
 * @param {string} raw
 * @returns {string}
 */
export function maskSecret(raw) {
  const value = String(raw ?? '').trim();
  if (value.length === 0) {
    return '[REDACTED]';
  }
  if (value.includes('BEGIN') && value.includes('PRIVATE KEY')) {
    return `${value.slice(0, 28)}...[REDACTED_PRIVATE_KEY]`;
  }
  if (value.length <= 8) {
    return `[REDACTED:${value.length}c]`;
  }
  if (value.length <= 16) {
    return `${value.slice(0, 3)}****${value.slice(-2)}`;
  }
  return `${value.slice(0, 6)}****${value.slice(-4)}`;
}

/**
 * Compute Shannon entropy (bits per character) to separate real random keys
 * from human words or repetitive placeholders.
 *
 * @param {string} str
 * @returns {number}
 */
export function shannonEntropy(str) {
  if (!str || str.length === 0) {
    return 0;
  }
  /** @type {Map<string, number>} */
  const counts = new Map();
  for (const ch of str) {
    counts.set(ch, (counts.get(ch) || 0) + 1);
  }
  let entropy = 0;
  const len = str.length;
  for (const count of counts.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

const PLACEHOLDER_TOKENS = [
  'your_',
  'your-',
  'replace_me',
  'replace-me',
  'changeme',
  'change_me',
  'change-me',
  'placeholder',
  'example',
  'sample',
  'dummy',
  'fake_',
  'fake-',
  'mock_',
  'test_key',
  'test-key',
  'insert_',
  'todo',
  'redacted',
  'xxxxxxxx',
  '00000000',
  '11111111',
  '12345678',
  'abcdefgh',
  'sk_test_',
  'pk_test_',
  'rk_test_',
  'rzp_test_',
];

/**
 * Determine whether a matched candidate value is clearly a safe placeholder,
 * template variable, or environment variable lookup rather than a live secret.
 *
 * @param {string} value
 * @param {string} fullLine
 * @returns {boolean}
 */
export function isLikelyPlaceholder(value, fullLine = '') {
  const lower = String(value ?? '').toLowerCase().trim();
  const lineLower = String(fullLine ?? '').toLowerCase();

  if (!lower) {
    return true;
  }
  if (lineLower.includes('honeytap:ignore') || lineLower.includes('gitleaks:allow')) {
    return true;
  }
  if (
    /^\$\{[^}]+\}$/.test(lower) ||
    /^\{\{[^}]+\}\}$/.test(lower) ||
    /^<[^>]+>$/.test(lower) ||
    /^env\(['"]/.test(lower) ||
    /^process\.env\./.test(lower) ||
    /^os\.getenv\(/.test(lower) ||
    /^config\(['"]/.test(lower)
  ) {
    return true;
  }
  // Already sanitized by HoneyTap (star or SHA-256 hash) -> 100% idempotent
  if (
    /^ht_sha256:[a-f0-9]{16,64}$/i.test(lower) ||
    /^\*{6,}$/.test(lower) ||
    lower.includes('****') ||
    lower.includes('honeytap_redacted') ||
    lower.includes('removed_by_honeytap')
  ) {
    return true;
  }
  // Repeated single character (e.g. "aaaaaaaaaaaaaaaa")
  if (/^(.)\1{7,}$/.test(lower)) {
    return true;
  }
  for (const token of PLACEHOLDER_TOKENS) {
    if (lower.includes(token)) {
      return true;
    }
  }
  return false;
}

/**
 * 65 High-Precision Secret, Traditional Token, Modern Cloud/AI & Laravel Detectors.
 */
export const SECRET_RULES = [
  // --- Cloud & Infrastructure (10) ---
  {
    id: 'HT-CLOUD-001',
    name: 'AWS Access Key ID',
    category: 'cloud',
    confidence: 'high',
    regex: /\b((?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16})\b/g,
    group: 1,
    suggestion: 'Move AWS credentials to IAM roles / OIDC or local ~/.aws/credentials; never commit access keys.',
  },
  {
    id: 'HT-CLOUD-002',
    name: 'AWS Secret Access Key',
    category: 'cloud',
    confidence: 'high',
    regex: /(?<![A-Za-z0-9])(?:aws_secret_access_key|aws_secret_key|AWS_SECRET_ACCESS_KEY)\s*[:=]\s*['"]?([A-Za-z0-9/+=]{40})['"]?/g,
    group: 1,
    minEntropy: 3.8,
    suggestion: 'Store AWS_SECRET_ACCESS_KEY in a gitignored .env or secrets manager and rotate immediately if exposed.',
  },
  {
    id: 'HT-CLOUD-003',
    name: 'Google Cloud / Firebase API Key',
    category: 'cloud',
    confidence: 'high',
    regex: /\b(AIza[0-9A-Za-z\-_]{35})\b/g,
    group: 1,
    suggestion: 'Move Google API key to environment variables and enforce HTTP referrer / IP / API restrictions.',
  },
  {
    id: 'HT-CLOUD-004',
    name: 'GCP Service Account Private Key JSON',
    category: 'cloud',
    confidence: 'high',
    regex: /"type"\s*:\s*"service_account"[\s\S]{0,600}?"private_key"\s*:\s*"(-----BEGIN[^"]+)"/g,
    group: 1,
    suggestion: 'Never commit service account JSON keys. Add *service-account*.json to .gitignore and use Workload Identity Federation.',
  },
  {
    id: 'HT-CLOUD-005',
    name: 'Azure Storage Account Connection Key',
    category: 'cloud',
    confidence: 'high',
    regex: /AccountKey=([A-Za-z0-9+/=]{60,96})/g,
    group: 1,
    minEntropy: 4.0,
    suggestion: 'Move Azure Storage connection strings to Key Vault or gitignored .env.',
  },
  {
    id: 'HT-CLOUD-006',
    name: 'DigitalOcean Personal / OAuth / Refresh Token',
    category: 'cloud',
    confidence: 'high',
    regex: /\b(do[por]_v1_[a-f0-9]{64})\b/g,
    group: 1,
    suggestion: 'Store DigitalOcean tokens in environment variables or CI secrets.',
  },
  {
    id: 'HT-CLOUD-007',
    name: 'Cloudflare Global / API Token',
    category: 'cloud',
    confidence: 'high',
    regex: /(?<![A-Za-z0-9])(?:CLOUDFLARE_API_TOKEN|CF_API_TOKEN|cloudflare_api_key)\s*[:=]\s*['"]?([A-Za-z0-9_-]{37,48})['"]?/gi,
    group: 1,
    minEntropy: 3.7,
    suggestion: 'Move Cloudflare tokens to gitignored .env or GitHub Actions secrets.',
  },
  {
    id: 'HT-CLOUD-008',
    name: 'HashiCorp Vault Service / Batch Token',
    category: 'cloud',
    confidence: 'high',
    regex: /\b(hv[sb]\.[A-Za-z0-9_-]{24,120})\b/g,
    group: 1,
    suggestion: 'Never commit Vault tokens; authenticate with AppRole, Kubernetes, or OIDC.',
  },
  {
    id: 'HT-CLOUD-009',
    name: 'Terraform Cloud / Enterprise API Token',
    category: 'cloud',
    confidence: 'high',
    regex: /\b([A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_-]{60,72})\b/g,
    group: 1,
    suggestion: 'Store Terraform Cloud tokens in TFE_TOKEN or ~/.terraform.d/credentials.tfrc.json (gitignored).',
  },
  {
    id: 'HT-CLOUD-010',
    name: 'Supabase Personal Access Token',
    category: 'cloud',
    confidence: 'high',
    regex: /\b(sbp_[a-f0-9]{40})\b/g,
    group: 1,
    suggestion: 'Keep Supabase access tokens in gitignored .env or CI secrets.',
  },

  // --- Git & Package Registries (7) ---
  {
    id: 'HT-GIT-001',
    name: 'GitHub Classic / OAuth / App Token',
    category: 'git',
    confidence: 'high',
    regex: /\b(gh[pousr]_[A-Za-z0-9_]{36,255})\b/g,
    group: 1,
    suggestion: 'Revoke at github.com/settings/tokens and use gh auth / GITHUB_TOKEN in CI.',
  },
  {
    id: 'HT-GIT-002',
    name: 'GitHub Fine-Grained Personal Access Token',
    category: 'git',
    confidence: 'high',
    regex: /\b(github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59})\b/g,
    group: 1,
    suggestion: 'Revoke immediately in GitHub Fine-Grained PAT settings and move to env secrets.',
  },
  {
    id: 'HT-GIT-003',
    name: 'GitLab Personal / Project / Deploy Token',
    category: 'git',
    confidence: 'high',
    regex: /\b(gl(?:pat|ptt|dt)-[A-Za-z0-9_-]{20,64})\b/g,
    group: 1,
    suggestion: 'Revoke in GitLab settings and use CI/CD masked variables.',
  },
  {
    id: 'HT-PKG-001',
    name: 'npm Access Token',
    category: 'git',
    confidence: 'high',
    regex: /\b(npm_[A-Za-z0-9]{36})\b/g,
    group: 1,
    suggestion: 'Revoke at npmjs.com and use npm Trusted Publishing (OIDC) or gitignored ~/.npmrc.',
  },
  {
    id: 'HT-PKG-002',
    name: 'npmrc Auth Token Line',
    category: 'git',
    confidence: 'high',
    regex: /_authToken\s*=\s*([^\s$\r\n]{16,})/g,
    group: 1,
    minEntropy: 3.4,
    suggestion: 'Use _authToken=${NPM_TOKEN} in .npmrc instead of a literal token.',
  },
  {
    id: 'HT-PKG-003',
    name: 'PyPI Upload API Token',
    category: 'git',
    confidence: 'high',
    regex: /\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,200})\b/g,
    group: 1,
    suggestion: 'Revoke on PyPI and use Trusted Publishers (OIDC).',
  },
  {
    id: 'HT-PKG-004',
    name: 'Docker Hub Personal Access Token',
    category: 'git',
    confidence: 'high',
    regex: /\b(dckr_pat_[A-Za-z0-9_-]{24,64})\b/g,
    group: 1,
    suggestion: 'Store Docker Hub PATs in CI secrets only.',
  },

  // --- AI & LLM Provider Keys (7) ---
  {
    id: 'HT-AI-001',
    name: 'OpenAI API Key',
    category: 'ai',
    confidence: 'high',
    regex: /\b(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,180})\b/g,
    group: 1,
    suggestion: 'Move OPENAI_API_KEY into a gitignored .env and load via config()/process.env.',
  },
  {
    id: 'HT-AI-002',
    name: 'Anthropic Claude API Key',
    category: 'ai',
    confidence: 'high',
    regex: /\b(sk-ant-(?:api\d{2}|admin\d{2})-[A-Za-z0-9_-]{40,140})\b/g,
    group: 1,
    suggestion: 'Move ANTHROPIC_API_KEY into a gitignored .env and rotate if previously pushed.',
  },
  {
    id: 'HT-AI-003',
    name: 'OpenRouter API Key',
    category: 'ai',
    confidence: 'high',
    regex: /\b(sk-or-v1-[a-f0-9]{64})\b/g,
    group: 1,
    suggestion: 'Move OPENROUTER_API_KEY into a gitignored .env.',
  },
  {
    id: 'HT-AI-004',
    name: 'Hugging Face Access Token',
    category: 'ai',
    confidence: 'high',
    regex: /\b(hf_[A-Za-z0-9]{30,60})\b/g,
    group: 1,
    suggestion: 'Move HF_TOKEN into a gitignored .env or huggingface-cli login cache.',
  },
  {
    id: 'HT-AI-005',
    name: 'Groq API Key',
    category: 'ai',
    confidence: 'high',
    regex: /\b(gsk_[A-Za-z0-9]{48,64})\b/g,
    group: 1,
    suggestion: 'Move GROQ_API_KEY into a gitignored .env.',
  },
  {
    id: 'HT-AI-006',
    name: 'Replicate API Token',
    category: 'ai',
    confidence: 'high',
    regex: /\b(r8_[A-Za-z0-9]{35,50})\b/g,
    group: 1,
    suggestion: 'Move REPLICATE_API_TOKEN into a gitignored .env.',
  },
  {
    id: 'HT-AI-007',
    name: 'Perplexity / xAI API Key',
    category: 'ai',
    confidence: 'high',
    regex: /\b((?:pplx|xai)-[A-Za-z0-9]{32,120})\b/g,
    group: 1,
    suggestion: 'Move AI provider key into a gitignored .env.',
  },

  // --- Payments & Fintech (6) ---
  {
    id: 'HT-PAY-001',
    name: 'Stripe Live Secret or Restricted API Key',
    category: 'payment',
    confidence: 'high',
    regex: /\b([sr]k_live_[0-9a-zA-Z]{24,107})\b/g,
    group: 1,
    suggestion: 'CRITICAL: Never commit live Stripe keys. Move STRIPE_SECRET to gitignored .env and roll the key in Stripe Dashboard.',
  },
  {
    id: 'HT-PAY-002',
    name: 'Stripe Webhook Signing Secret',
    category: 'payment',
    confidence: 'high',
    regex: /\b(whsec_[0-9a-zA-Z]{32,100})\b/g,
    group: 1,
    suggestion: 'Move STRIPE_WEBHOOK_SECRET to gitignored .env.',
  },
  {
    id: 'HT-PAY-003',
    name: 'Razorpay Live Key Secret',
    category: 'payment',
    confidence: 'high',
    regex: /\b(rzp_live_[A-Za-z0-9]{14,32})\b/g,
    group: 1,
    suggestion: 'Move live Razorpay credentials to gitignored .env.',
  },
  {
    id: 'HT-PAY-004',
    name: 'Shopify Admin / Storefront / App Secret',
    category: 'payment',
    confidence: 'high',
    regex: /\b(shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32,64})\b/g,
    group: 1,
    suggestion: 'Store Shopify tokens in gitignored .env or encrypted app secrets.',
  },
  {
    id: 'HT-PAY-005',
    name: 'Square OAuth / Access Token',
    category: 'payment',
    confidence: 'high',
    regex: /\b(sq0(?:csp|atp)-[A-Za-z0-9_-]{22,64})\b/g,
    group: 1,
    suggestion: 'Move Square secrets to gitignored .env.',
  },
  {
    id: 'HT-PAY-006',
    name: 'Payment Gateway Secret Assignment (PayPal / bKash / Binance / Adyen)',
    category: 'payment',
    confidence: 'medium',
    regex: /(?<![A-Za-z0-9])(?:PAYPAL_CLIENT_SECRET|BKASH_APP_SECRET|BKASH_PASSWORD|BINANCE_PAY_SECRET|ADYEN_API_KEY|SSLCOMMERZ_STORE_PASSWORD|PADDLE_API_KEY)\s*[:=]\s*['"]?([A-Za-z0-9_+=/.-]{16,128})['"]?/gi,
    group: 1,
    minEntropy: 3.4,
    suggestion: 'Keep payment gateway secrets strictly in gitignored .env or secret vaults.',
  },

  // --- Comms & SaaS Integrations (6) ---
  {
    id: 'HT-COMMS-001',
    name: 'Slack Bot / User / App Token',
    category: 'comms',
    confidence: 'high',
    regex: /\b(xox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{20,36}|xapp-\d-[A-Z0-9]+-\d+-[a-z0-9]{32,64})\b/g,
    group: 1,
    suggestion: 'Revoke in Slack App settings and move to gitignored .env.',
  },
  {
    id: 'HT-COMMS-002',
    name: 'Slack or Discord Incoming Webhook URL',
    category: 'comms',
    confidence: 'high',
    regex: /(https:\/\/(?:hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]+|discord(?:app)?\.com\/api\/webhooks\/\d+\/[A-Za-z0-9_-]+))/g,
    group: 1,
    suggestion: 'Move webhook URLs into gitignored .env or CI secrets.',
  },
  {
    id: 'HT-COMMS-003',
    name: 'SendGrid API Key',
    category: 'comms',
    confidence: 'high',
    regex: /\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b/g,
    group: 1,
    suggestion: 'Store SENDGRID_API_KEY in gitignored .env.',
  },
  {
    id: 'HT-COMMS-004',
    name: 'Resend / Linear / Notion Integration Token',
    category: 'comms',
    confidence: 'high',
    regex: /\b((?:re_[A-Za-z0-9_]{24,48}|lin_api_[A-Za-z0-9]{36,48}|ntn_[A-Za-z0-9]{40,60}))\b/g,
    group: 1,
    suggestion: 'Move SaaS integration token into gitignored .env.',
  },
  {
    id: 'HT-COMMS-005',
    name: 'Telegram Bot Token',
    category: 'comms',
    confidence: 'high',
    regex: /\b(\d{8,11}:AA[A-Za-z0-9_-]{33})\b/g,
    group: 1,
    suggestion: 'Revoke via @BotFather and store TELEGRAM_BOT_TOKEN in gitignored .env.',
  },
  {
    id: 'HT-COMMS-006',
    name: 'Twilio API Key Secret',
    category: 'comms',
    confidence: 'medium',
    regex: /(?<![A-Za-z0-9])(?:TWILIO_AUTH_TOKEN|TWILIO_API_SECRET)\s*[:=]\s*['"]?([a-f0-9]{32})['"]?/gi,
    group: 1,
    minEntropy: 3.2,
    suggestion: 'Move Twilio auth tokens into gitignored .env.',
  },

  // --- Cryptographic Keys, Databases & Auth (5) ---
  {
    id: 'HT-CRYPTO-001',
    name: 'Private Cryptographic Key Block (PEM / OpenSSH / PGP)',
    category: 'crypto',
    confidence: 'high',
    regex: /(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----)/g,
    group: 1,
    suggestion: 'Never commit private keys. Store outside the repo or in a gitignored path and add *.pem / *.key to .gitignore.',
  },
  {
    id: 'HT-DB-001',
    name: 'Database / Broker URI with Embedded Password',
    category: 'database',
    confidence: 'high',
    regex: /\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?):\/\/[^:\s'"`/@]+:([^@\s'"`/${}<>]{6,})@[^\s'"`]+)/gi,
    group: 1,
    suggestion: 'Remove inline password from connection URI and inject DATABASE_URL / REDIS_URL from gitignored .env.',
  },
  {
    id: 'HT-LARAVEL-001',
    name: 'Laravel APP_KEY Hardcoded Secret',
    category: 'crypto',
    confidence: 'high',
    regex: /\bAPP_KEY\s*[:=]\s*['"]?(base64:[A-Za-z0-9+/=]{40,64})['"]?/g,
    group: 1,
    minEntropy: 3.8,
    suggestion: 'Never commit a real APP_KEY. Leave APP_KEY= blank in .env.example and keep .env gitignored.',
  },
  {
    id: 'HT-AUTH-001',
    name: 'Hardcoded Signed JWT Token',
    category: 'crypto',
    confidence: 'medium',
    regex: /\b(eyJ[A-Za-z0-9_-]{12,}\.eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{20,})\b/g,
    group: 1,
    minEntropy: 4.0,
    suggestion: 'Do not commit live JWTs (such as Supabase service_role tokens). Inject via runtime auth or gitignored .env.',
  },
  {
    id: 'HT-AUTH-002',
    name: 'Hardcoded HTTP Basic Auth Credential in URL',
    category: 'crypto',
    confidence: 'high',
    regex: /\b(https?:\/\/[^:\s'"`/@]+:([^@\s'"`/${}<>]{10,})@(?:github\.com|gitlab\.com|bitbucket\.org|registry\.npmjs\.org|pypi\.org)[^\s'"`]*)/gi,
    group: 1,
    suggestion: 'Never embed tokens in Git/registry HTTPS URLs. Use credential helpers or SSH keys.',
  },

  // --- License Keys & Generic High-Entropy Secrets (4) ---
  {
    id: 'HT-LIC-001',
    name: 'Commercial License / Activation / Product Key Assignment',
    category: 'license',
    confidence: 'high',
    regex: /(?<![A-Za-z0-9])(?:LICENSE_KEY|LICENCE_KEY|ACTIVATION_KEY|PRODUCT_KEY|SERIAL_KEY|NOVA_LICENSE_KEY|FLUX_LICENSE_KEY|SPATIE_LICENSE_KEY|FONT_AWESOME_TOKEN)\s*[:=]\s*['"]?([A-Za-z0-9][A-Za-z0-9_-]{15,120})['"]?/gi,
    group: 1,
    minEntropy: 3.3,
    suggestion: 'Keep commercial license keys strictly in gitignored .env, auth.json, or CI secrets — never in tracked files.',
  },
  {
    id: 'HT-LIC-002',
    name: 'Segmented Software License Key Pattern',
    category: 'license',
    confidence: 'medium',
    regex: /(?<![A-Za-z0-9])(?:license|licence|serial|product|activation)[\w.-]*\s*[:=]\s*['"]?([A-Z0-9]{4,6}(?:-[A-Z0-9]{4,6}){3,5})['"]?/gi,
    group: 1,
    minEntropy: 3.0,
    suggestion: 'Store license keys in gitignored .env or encrypted secret storage.',
  },
  {
    id: 'HT-GEN-001',
    name: 'High-Entropy Secret / API Key Assignment',
    category: 'generic',
    confidence: 'medium',
    regex: /(?<![A-Za-z0-9])(?:api_key|apikey|api_secret|secret_key|client_secret|access_token|auth_token|private_key|signing_secret|webhook_secret|encryption_key|master_key|jwt_secret|bearer_token)\s*[:=]\s*['"]([A-Za-z0-9_+/=-]{20,160})['"]/gi,
    group: 1,
    minEntropy: 3.8,
    suggestion: 'Replace hardcoded secret with env()/config()/process.env lookup and ensure .env is in .gitignore.',
  },
  {
    id: 'HT-GEN-002',
    name: 'Database / Admin Password Literal Assignment',
    category: 'generic',
    confidence: 'medium',
    regex: /(?<![A-Za-z0-9])(?:db_password|database_password|mysql_root_password|postgres_password|redis_password|admin_password|smtp_password|mail_password)\s*[:=]\s*['"]([^'"\s${}<>]{12,128})['"]/gi,
    group: 1,
    minEntropy: 3.5,
    suggestion: 'Move password literals out of source code into gitignored .env or secret manager.',
  },

  // --- Traditional Tokens & Laravel Seeders / Factories / Database Literals (10) ---
  {
    id: 'HT-TRAD-001',
    name: 'HTTP Bearer Token Literal',
    category: 'traditional',
    confidence: 'high',
    regex: /\bAuthorization['"]?\s*(?::|=>|=)\s*['"]?Bearer\s+([A-Za-z0-9._~+/=-]{20,256})['"]?/gi,
    group: 1,
    minEntropy: 3.6,
    suggestion: 'Inject Bearer tokens from gitignored .env or runtime auth rather than hardcoding literals.',
  },
  {
    id: 'HT-TRAD-002',
    name: 'HTTP Basic Auth Base64 Credential',
    category: 'traditional',
    confidence: 'high',
    regex: /\bAuthorization['"]?\s*(?::|=>|=)\s*['"]?Basic\s+([A-Za-z0-9+/]{16,180}={0,2})['"]?/gi,
    group: 1,
    minEntropy: 3.5,
    suggestion: 'Never commit Basic auth Base64 credentials; construct at runtime from env secrets.',
  },
  {
    id: 'HT-TRAD-003',
    name: 'Traditional Token / Secret Key Assignment (PHP Array, JSON, YAML, Env)',
    category: 'traditional',
    confidence: 'medium',
    regex: /['"]?(?<![A-Za-z0-9])(?:[a-z0-9_]*_)?(?:api_token|access_token|refresh_token|auth_token|bearer_token|session_token|remember_token|webhook_token|bot_token|personal_access_token|oauth_token|secret_token|csrf_secret|session_secret|app_secret|client_token|service_token|integration_token|pat_token|deploy_token)['"]?\s*(?:=>|:|=)\s*['"]([A-Za-z0-9_.~+/=-]{16,200})['"]/gi,
    group: 1,
    minEntropy: 3.5,
    suggestion: 'Scrub or hash traditional tokens in tracked files (seeders/factories/configs) or load via env()/config().',
  },
  {
    id: 'HT-TRAD-004',
    name: 'Laravel Sanctum Plain-Text Personal Access Token',
    category: 'traditional',
    confidence: 'high',
    regex: /\b(\d{1,8}\|[A-Za-z0-9]{36,64})\b/g,
    group: 1,
    minEntropy: 3.8,
    suggestion: 'Never commit Laravel Sanctum plain-text tokens (id|token); issue at runtime or hash before seeding.',
  },
  {
    id: 'HT-TRAD-005',
    name: 'Laravel Seeder / Factory / OAuth Client Secret Assignment',
    category: 'traditional',
    confidence: 'high',
    regex: /['"](?:api_token|secret|client_secret|access_token|refresh_token|webhook_secret|signing_secret|private_token|license_key|activation_code)['"]\s*=>\s*['"]([A-Za-z0-9_.~+/=-]{20,200})['"]/gi,
    group: 1,
    minEntropy: 3.6,
    suggestion: 'In Laravel seeders/factories, generate dynamic tokens (Str::random(40)) or load from gitignored env instead of hardcoded literals.',
  },
  {
    id: 'HT-TRAD-006',
    name: 'Laravel Seeder / Factory Hardcoded Password Hash Input',
    category: 'traditional',
    confidence: 'medium',
    regex: /(?:Hash::make|bcrypt)\(\s*['"]([^'"\s]{12,128})['"]\s*\)/g,
    group: 1,
    minEntropy: 3.5,
    suggestion: 'Avoid hardcoding real high-entropy production passwords inside Laravel seeders/factories; read env("SEED_ADMIN_PASSWORD") or generate locally.',
  },
  {
    id: 'HT-TRAD-007',
    name: 'Traditional Hex / Base64 Secret Key Constant',
    category: 'traditional',
    confidence: 'medium',
    regex: /(?<![A-Za-z0-9])(?:SECRET|TOKEN|PRIVATE_TOKEN|SIGNING_KEY|HMAC_SECRET|SHARED_SECRET|PASSPHRASE|AUTH_SECRET|API_PASS|MASTER_SECRET)\s*(?:=>|:|=)\s*['"]([A-Za-z0-9_+/=-]{24,180})['"]/g,
    group: 1,
    minEntropy: 3.7,
    suggestion: 'Replace hardcoded secret constant with an environment lookup or run "honeytap sanitize" to star/hash it.',
  },
  {
    id: 'HT-TRAD-008',
    name: 'SQL Seed / Dump Embedded Token or Password Value',
    category: 'database',
    confidence: 'medium',
    regex: /\b(?:api_token|access_token|secret_key|client_secret|license_key|password_plain|auth_token)\s*=\s*'([A-Za-z0-9_.~+/=-]{18,200})'/gi,
    group: 1,
    minEntropy: 3.6,
    suggestion: 'Sanitize SQL seed/migration token literals with stars/hashes or move sensitive dumps into .gitignore.',
  },
  {
    id: 'HT-TRAD-009',
    name: 'Cookie / Session Secret Header Literal',
    category: 'traditional',
    confidence: 'medium',
    regex: /\b(?:X-Api-Key|X-Auth-Token|X-Secret-Key|X-Webhook-Secret|X-License-Key)['"]?\s*(?::|=>|=)\s*['"]([A-Za-z0-9_.~+/=-]{18,180})['"]/gi,
    group: 1,
    minEntropy: 3.6,
    suggestion: 'Never hardcode custom API/auth/license header values; inject via environment config.',
  },
  {
    id: 'HT-TRAD-010',
    name: 'SSH / Certificate Passphrase Literal',
    category: 'crypto',
    confidence: 'medium',
    regex: /(?<![A-Za-z0-9])(?:ssh_passphrase|key_passphrase|cert_passphrase|pkcs12_password|keystore_password|gpg_passphrase)\s*(?:=>|:|=)\s*['"]([^'"\s${}<>]{10,128})['"]/gi,
    group: 1,
    minEntropy: 3.4,
    suggestion: 'Keep key/certificate passphrases strictly in secret vaults or gitignored .env.',
  },

  // --- Modern Cloud, AI, Observability, Auth & Web3 Secrets (10) ---
  {
    id: 'HT-AI-008',
    name: 'Modern AI Provider Key Assignment (Gemini / Mistral / DeepSeek / Cohere / Together / Fireworks)',
    category: 'ai',
    confidence: 'high',
    regex: /(?<![A-Za-z0-9])(?:GEMINI_API_KEY|GOOGLE_GENERATIVE_AI_API_KEY|MISTRAL_API_KEY|DEEPSEEK_API_KEY|COHERE_API_KEY|TOGETHER_API_KEY|FIREWORKS_API_KEY|VOYAGE_API_KEY)\s*[:=]\s*['"]?([A-Za-z0-9_+/=-]{24,140})['"]?/gi,
    group: 1,
    minEntropy: 3.6,
    suggestion: 'Store AI provider API keys strictly in gitignored .env or CI/vault secrets.',
  },
  {
    id: 'HT-AI-009',
    name: 'Voice & Multimodal AI Key Assignment (ElevenLabs / Fal.ai / Deepgram / Cartesia)',
    category: 'ai',
    confidence: 'high',
    regex: /(?<![A-Za-z0-9])(?:ELEVENLABS_API_KEY|XI_API_KEY|FAL_KEY|DEEPGRAM_API_KEY|CARTESIA_API_KEY)\s*[:=]\s*['"]?([A-Za-z0-9_:+/=-]{24,140})['"]?/gi,
    group: 1,
    minEntropy: 3.6,
    suggestion: 'Keep media/voice AI provider credentials in gitignored .env and load via config().',
  },
  {
    id: 'HT-CLOUD-011',
    name: 'Vercel or Netlify Access Token',
    category: 'cloud',
    confidence: 'high',
    regex: /\b((?:vcp|vck|vca)_[A-Za-z0-9]{24,80}|nfp_[A-Za-z0-9]{36,64})\b/g,
    group: 1,
    suggestion: 'Revoke exposed Vercel/Netlify token and inject via CI OIDC or gitignored local credentials.',
  },
  {
    id: 'HT-CLOUD-012',
    name: 'Fly.io / Render / PlanetScale Platform Token',
    category: 'cloud',
    confidence: 'high',
    regex: /\b((?:fo1|fm1r|fm2)_[A-Za-z0-9_-]{32,120}|rnd_[A-Za-z0-9]{24,48}|pscale_(?:tkn|pw)_[A-Za-z0-9_.-]{32,80})\b/g,
    group: 1,
    suggestion: 'Revoke platform token in dashboard and move to gitignored .env or GitHub Actions secrets.',
  },
  {
    id: 'HT-CLOUD-013',
    name: 'Neon / Upstash / Turso Managed Database Token',
    category: 'database',
    confidence: 'high',
    regex: /(?:\b(napi_[a-z0-9]{48,80})\b|(?<![A-Za-z0-9])(?:UPSTASH_REDIS_REST_TOKEN|TURSO_AUTH_TOKEN|LIBSQL_AUTH_TOKEN|NEON_API_KEY)\s*[:=]\s*['"]?([A-Za-z0-9_./+=-]{24,256})['"]?)/gi,
    group: 1,
    minEntropy: 3.6,
    suggestion: 'Move managed database tokens into gitignored .env or deployment platform secrets.',
  },
  {
    id: 'HT-COMMS-007',
    name: 'Transactional Email Provider Key (Brevo / Mailgun / Postmark)',
    category: 'comms',
    confidence: 'high',
    regex: /(?:\b(xkeysib-[a-f0-9]{64}-[A-Za-z0-9]{16})\b|(?<![A-Za-z0-9])(?:MAILGUN_SECRET|MAILGUN_API_KEY|POSTMARK_TOKEN|POSTMARK_SERVER_TOKEN)\s*[:=]\s*['"]?([A-Za-z0-9-]{24,80})['"]?)/gi,
    group: 1,
    minEntropy: 3.5,
    suggestion: 'Revoke exposed email API key and store strictly in gitignored .env.',
  },
  {
    id: 'HT-COMMS-008',
    name: 'Observability Token (Sentry / Grafana / Datadog)',
    category: 'comms',
    confidence: 'high',
    regex: /\b((?:sntrys|sntryu)_[A-Za-z0-9+/=_-]{40,200}|gl(?:c|sa)_[A-Za-z0-9_+/=-]{32,120})\b/g,
    group: 1,
    suggestion: 'Store Sentry/Grafana/Datadog auth tokens in CI secrets only.',
  },
  {
    id: 'HT-GIT-004',
    name: 'Doppler Secret Manager or Atlassian API Token',
    category: 'git',
    confidence: 'high',
    regex: /\b(dp\.(?:pt|st|ct|audit)\.[A-Za-z0-9]{36,64}|ATATT3xFfGF0[A-Za-z0-9_=-]{40,200})\b/g,
    group: 1,
    suggestion: 'Revoke exposed Doppler/Atlassian token immediately and inject via environment secrets.',
  },
  {
    id: 'HT-AUTH-003',
    name: 'Identity / Auth Provider Secret (Clerk / Auth0 / NextAuth)',
    category: 'crypto',
    confidence: 'high',
    regex: /(?<![A-Za-z0-9])(?:CLERK_SECRET_KEY|AUTH0_CLIENT_SECRET|NEXTAUTH_SECRET|BETTER_AUTH_SECRET|SUPABASE_SERVICE_ROLE_KEY)\s*[:=]\s*['"]?([A-Za-z0-9_.+/=-]{24,256})['"]?/gi,
    group: 1,
    minEntropy: 3.6,
    suggestion: 'Keep identity and session-signing secrets exclusively in gitignored .env or secret vaults.',
  },
  {
    id: 'HT-CRYPTO-002',
    name: 'Blockchain / Web3 Wallet Private Key or Mnemonic Seed',
    category: 'crypto',
    confidence: 'high',
    regex: /(?<![A-Za-z0-9])(?:WALLET_PRIVATE_KEY|ETH_PRIVATE_KEY|DEPLOYER_PRIVATE_KEY|SIGNER_PRIVATE_KEY|MNEMONIC|SEED_PHRASE)\s*[:=]\s*['"]?((?:0x)?[a-fA-F0-9]{64}|(?:[a-z]{3,10}\s+){11,23}[a-z]{3,10})['"]?/gi,
    group: 1,
    minEntropy: 3.3,
    suggestion: 'CRITICAL: Never commit wallet private keys or seed phrases; transfer funds and rotate immediately if exposed.',
  },
];

/**
 * Files explicitly allowed even when their prefix looks like .env or LICENSE.
 */
const SAFE_FILE_ALLOWLIST = [
  /(?:^|\/)\.env\.(?:example|sample|template|dist|defaults?)$/i,
  /(?:^|\/)\.env\.testing\.example$/i,
  /(?:^|\/)(?:LICENSE|LICENCE|COPYING)(?:\.(?:md|txt|rst))?$/i,
  /\.pub$/i,
  /(?:^|\/)(?:schema|structure|seed)\.sql$/i,
];

/**
 * Sensitive file path detectors — files that should ALWAYS be ignored by Git.
 */
export const SENSITIVE_FILE_RULES = [
  {
    id: 'HT-FILE-001',
    category: 'env',
    confidence: 'high',
    pattern: /(?:^|\/)\.env(?:\.[^/]+)?$/i,
    reason: 'Environment file containing runtime secrets/API keys (.env*) must be gitignored (commit .env.example instead).',
  },
  {
    id: 'HT-FILE-002',
    category: 'crypto',
    confidence: 'high',
    pattern: /\.(?:pem|key|p12|pfx|jks|keystore|ppk|kdbx|agekey)$/i,
    reason: 'Private key, certificate keystore, or password vault file must never be tracked in Git.',
  },
  {
    id: 'HT-FILE-003',
    category: 'crypto',
    confidence: 'high',
    pattern: /(?:^|\/)(?:id_rsa|id_dsa|id_ecdsa|id_ed25519)(?:\.[^/]+)?$/i,
    reason: 'SSH private key file must never be committed to Git.',
  },
  {
    id: 'HT-FILE-004',
    category: 'cloud',
    confidence: 'high',
    pattern: /(?:^|\/)(?:.*service[-_]?account.*\.json|.*firebase-adminsdk.*\.json|gcp-key.*\.json|client_secret[^/]*\.json|credentials\.json|gcloud-credentials\.json)$/i,
    reason: 'Cloud provider service-account or OAuth credentials file must be gitignored.',
  },
  {
    id: 'HT-FILE-005',
    category: 'license',
    confidence: 'high',
    pattern: /(?:^|\/)(?:license\.key|licence\.key|.*\.lic|.*\.license|.*\.licx)$/i,
    reason: 'Commercial software license key file must be gitignored.',
  },
  {
    id: 'HT-FILE-006',
    category: 'auth',
    confidence: 'high',
    pattern: /(?:^|\/)(?:\.pypirc|\.netrc|\.htpasswd|auth\.json|\.aws\/credentials|kubeconfig|.*\.kubeconfig)$/i,
    reason: 'Authentication / registry credential file must be gitignored.',
  },
  {
    id: 'HT-FILE-007',
    category: 'infra',
    confidence: 'high',
    pattern: /(?:^|\/)(?:secrets\.(?:ya?ml|json|toml|php|env)|vault\.(?:ya?ml|json)|terraform\.tfstate(?:\.backup)?|.*\.tfvars(?:\.json)?)$/i,
    reason: 'Infrastructure state or secrets config file must be gitignored.',
  },
  {
    id: 'HT-FILE-008',
    category: 'database',
    confidence: 'medium',
    pattern: /(?:^|\/)(?:dump\.sql|backup[^/]*\.sql|.*\.sql\.gz|.*\.dump|.*\.sqlite3?)$/i,
    reason: 'Database dump or local SQLite file may expose credentials/PII and should be gitignored.',
  },
  {
    id: 'HT-FILE-009',
    category: 'auth',
    confidence: 'high',
    pattern: /(?:^|\/)(?:\.git-credentials|\.docker\/config\.json|id_ed25519_sk|id_ecdsa_sk|\.gh_token)$/i,
    reason: 'Git, Docker, or CLI credential store file must never be tracked in Git or read by AI tools.',
  },
  {
    id: 'HT-FILE-010',
    category: 'crypto',
    confidence: 'high',
    pattern: /(?:^|\/)(?:AuthKey_[A-Z0-9]{10}\.p8|.*\.mobileprovision|upload-keystore\.jks|key\.properties)$/i,
    reason: 'Apple/Android app-signing key or provisioning secret file must stay strictly local and gitignored.',
  },
];

/**
 * Evaluate whether a relative repository path is a sensitive file that should be gitignored.
 *
 * @param {string} rawPath
 * @returns {{ sensitive: boolean, id?: string, category?: string, confidence?: 'high' | 'medium', reason?: string }}
 */
export function classifySensitiveFile(rawPath) {
  const normalized = String(rawPath ?? '')
    .replace(/\\/g, '/')
    .replace(/^\.\//, '');

  for (const safeRe of SAFE_FILE_ALLOWLIST) {
    if (safeRe.test(normalized)) {
      return { sensitive: false };
    }
  }

  for (const rule of SENSITIVE_FILE_RULES) {
    if (rule.pattern.test(normalized)) {
      return {
        sensitive: true,
        id: rule.id,
        category: rule.category,
        confidence: rule.confidence,
        reason: rule.reason,
      };
    }
  }

  return { sensitive: false };
}

/**
 * Resolve enforcement decision from finding confidence + configured HoneyTap mode.
 *
 * @param {'high' | 'medium'} confidence
 * @param {'balanced' | 'strict' | 'advisory'} mode
 * @returns {'deny' | 'force_ask'}
 */
export function decisionForConfidence(confidence, mode = 'balanced') {
  if (mode === 'strict') {
    return 'deny';
  }
  if (mode === 'advisory') {
    return 'force_ask';
  }
  // Default: balanced
  return confidence === 'high' ? 'deny' : 'force_ask';
}
