#!/usr/bin/env node
/**
 * Playwright & Web QA Health Audit CLI (Zero-Dependency)
 * ------------------------------------------------------
 * Audits a live URL or local HTML file (Security Headers, SEO, WCAG A11y,
 * Performance hygiene) and/or a Playwright JSON report (Flake & Failure Triage),
 * producing a client-ready white-label HTML report, Markdown summary, and JSON
 * payload suitable for GitHub Actions quality gates.
 *
 * Usage:
 *   node audit-cli.mjs --url https://example.com --out-dir ./audit-output
 *   node audit-cli.mjs --html ./fixtures/sample-page.html --playwright-json ./fixtures/sample-playwright.json
 *   node audit-cli.mjs --html ./page.html --fail-under 80 --brand "Your QA Studio"
 */

import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const SEVERITY_WEIGHT = { critical: 16, high: 10, medium: 5, low: 2, info: 0 };
const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

export function parseArgs(argv) {
  const args = {
    url: null,
    html: null,
    headers: null,
    playwrightJson: null,
    outDir: './audit-output',
    prefix: 'audit-report',
    brand: 'Rohit Kumar QA & CI Engineering',
    email: 'rohitkumar5586@gmail.com',
    ctaUrl: 'https://www.linkedin.com/in/rohit-kumar-engineer',
    failUnder: null,
    timeoutMs: 12000,
    help: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    const next = () => {
      if (i + 1 >= argv.length) throw new Error(`Missing value for ${token}`);
      return argv[++i];
    };
    switch (token) {
      case '--url': args.url = next(); break;
      case '--html': args.html = next(); break;
      case '--headers': args.headers = next(); break;
      case '--playwright-json': args.playwrightJson = next(); break;
      case '--out-dir': args.outDir = next(); break;
      case '--prefix': args.prefix = next(); break;
      case '--brand': args.brand = next(); break;
      case '--email': args.email = next(); break;
      case '--cta-url': args.ctaUrl = next(); break;
      case '--fail-under': {
        const val = Number(next());
        if (!Number.isFinite(val) || val < 0 || val > 100) {
          throw new Error('--fail-under must be a number between 0 and 100');
        }
        args.failUnder = val;
        break;
      }
      case '--timeout-ms': {
        const val = Number(next());
        if (!Number.isFinite(val) || val < 500) {
          throw new Error('--timeout-ms must be >= 500');
        }
        args.timeoutMs = val;
        break;
      }
      case '-h':
      case '--help': args.help = true; break;
      default:
        throw new Error(`Unknown argument: ${token}`);
    }
  }
  return args;
}

export function escapeHtml(str) {
  return String(str ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

export function safeHref(url) {
  const s = String(url ?? '').trim();
  if (/^(https?:|mailto:)/i.test(s)) return escapeHtml(s);
  return '#';
}

export function scoreToGrade(score) {
  if (score >= 90) return 'A';
  if (score >= 80) return 'B';
  if (score >= 70) return 'C';
  if (score >= 55) return 'D';
  return 'F';
}

function getAttr(tag, name) {
  const re = new RegExp(`\\b${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s"'=<>` + '`' + `]+))`, 'i');
  const m = tag.match(re);
  if (!m) return null;
  return (m[1] ?? m[2] ?? m[3] ?? '').trim();
}

function hasAttr(tag, name) {
  const re = new RegExp(`\\b${name}(?=\\s|=|>|/)`, 'i');
  return re.test(tag);
}

function stripTags(html) {
  return html.replace(/<[^>]*>/g, '').replace(/\s+/g, ' ').trim();
}

function stripNonContentBlocks(html) {
  return html
    .replace(/<!--[\s\S]*?-->/g, ' ')
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, ' ');
}

function normalizeHeaders(raw) {
  const out = {};
  if (!raw || typeof raw !== 'object') return out;
  for (const [k, v] of Object.entries(raw)) {
    out[k.toLowerCase()] = String(v);
  }
  return out;
}

export function auditSecurityHeaders(rawHeaders) {
  const headers = normalizeHeaders(rawHeaders);
  const findings = [];
  if (Object.keys(headers).length === 0) {
    return {
      score: null,
      checked: false,
      findings: [
        {
          id: 'SEC-000',
          category: 'Security',
          severity: 'info',
          title: 'HTTP headers not provided',
          detail: 'Run with --url <https://...> or --headers <file.json> to audit response security headers.',
          remediation: 'node audit-cli.mjs --url https://your-site.com',
        },
      ],
    };
  }

  const required = [
    {
      id: 'SEC-001',
      header: 'strict-transport-security',
      severity: 'high',
      title: 'Missing Strict-Transport-Security (HSTS) header',
      detail: 'Browsers may allow downgraded HTTP connections on first visit, enabling MITM attacks.',
      remediation: 'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload',
    },
    {
      id: 'SEC-002',
      header: 'content-security-policy',
      severity: 'high',
      title: 'Missing Content-Security-Policy (CSP) header',
      detail: 'Without CSP, XSS and unauthorized third-party script injection carry higher blast radius.',
      remediation: "Content-Security-Policy: default-src 'self'; img-src 'self' https: data:; object-src 'none'; frame-ancestors 'none'",
    },
    {
      id: 'SEC-003',
      header: 'x-content-type-options',
      severity: 'medium',
      title: 'Missing X-Content-Type-Options header',
      detail: 'Allows MIME-type sniffing on older/edge clients.',
      remediation: 'X-Content-Type-Options: nosniff',
    },
    {
      id: 'SEC-004',
      header: 'x-frame-options',
      severity: 'medium',
      title: 'Missing X-Frame-Options (or CSP frame-ancestors)',
      detail: 'Pages may be embedded in hostile iframes (clickjacking risk).',
      remediation: 'X-Frame-Options: DENY',
      skipIf: () => /frame-ancestors/i.test(headers['content-security-policy'] || ''),
    },
    {
      id: 'SEC-005',
      header: 'referrer-policy',
      severity: 'low',
      title: 'Missing Referrer-Policy header',
      detail: 'Full URL paths (including tokens or IDs) may leak in outbound Referer headers.',
      remediation: 'Referrer-Policy: strict-origin-when-cross-origin',
    },
    {
      id: 'SEC-006',
      header: 'permissions-policy',
      severity: 'low',
      title: 'Missing Permissions-Policy header',
      detail: 'Browser APIs (camera, microphone, geolocation) are not explicitly restricted.',
      remediation: 'Permissions-Policy: camera=(), microphone=(), geolocation=()',
    },
  ];

  for (const rule of required) {
    if (rule.skipIf && rule.skipIf()) continue;
    if (!headers[rule.header]) {
      findings.push({
        id: rule.id,
        category: 'Security',
        severity: rule.severity,
        title: rule.title,
        detail: rule.detail,
        remediation: rule.remediation,
      });
    }
  }

  if (headers['x-powered-by']) {
    findings.push({
      id: 'SEC-007',
      category: 'Security',
      severity: 'low',
      title: `Tech stack disclosed via X-Powered-By (${headers['x-powered-by']})`,
      detail: 'Exposing framework versions helps attackers target known CVEs faster.',
      remediation: 'Disable X-Powered-By in your server/framework config (e.g. app.disable("x-powered-by")).',
    });
  }

  const penalty = findings.reduce((sum, f) => sum + (SEVERITY_WEIGHT[f.severity] ?? 0), 0);
  return { score: Math.max(0, 100 - penalty), checked: true, findings };
}

export function auditSeo(html) {
  const findings = [];
  const headMatch = html.match(/<head\b[^>]*>([\s\S]*?)<\/head>/i);
  const head = headMatch ? headMatch[1] : html;

  const titleMatch = head.match(/<title\b[^>]*>([\s\S]*?)<\/title>/i);
  const titleText = titleMatch ? stripTags(titleMatch[1]) : '';
  if (!titleText) {
    findings.push({
      id: 'SEO-001',
      category: 'SEO',
      severity: 'high',
      title: 'Missing <title> element',
      detail: 'Search engines and browser tabs rely on a descriptive title.',
      remediation: '<title>Your Product — Clear Value Proposition</title>',
    });
  } else if (titleText.length < 15 || titleText.length > 65) {
    findings.push({
      id: 'SEO-002',
      category: 'SEO',
      severity: 'low',
      title: `Suboptimal <title> length (${titleText.length} chars)`,
      detail: 'Recommended title length is 15–65 characters to avoid truncation in search results.',
      remediation: `Current title: "${titleText.slice(0, 80)}"`,
    });
  }

  const metaTags = [...head.matchAll(/<meta\b[^>]*>/gi)].map((m) => m[0]);
  const hasMetaName = (name) =>
    metaTags.find((t) => (getAttr(t, 'name') || '').toLowerCase() === name.toLowerCase());
  const hasMetaProp = (prop) =>
    metaTags.find((t) => (getAttr(t, 'property') || '').toLowerCase() === prop.toLowerCase());

  const descTag = hasMetaName('description');
  const descContent = descTag ? (getAttr(descTag, 'content') || '') : '';
  if (!descContent) {
    findings.push({
      id: 'SEO-003',
      category: 'SEO',
      severity: 'medium',
      title: 'Missing meta description',
      detail: 'Pages without a meta description lose control over search snippet CTR.',
      remediation: '<meta name="description" content="Concise 120–155 char summary of this page.">',
    });
  }

  if (!hasMetaName('viewport')) {
    findings.push({
      id: 'SEO-004',
      category: 'SEO',
      severity: 'high',
      title: 'Missing viewport meta tag',
      detail: 'Breaks mobile responsiveness and hurts Core Web Vitals / mobile ranking.',
      remediation: '<meta name="viewport" content="width=device-width, initial-scale=1">',
    });
  }

  const canonicalTag = (head.match(/<link\b[^>]*rel\s*=\s*["']?canonical["']?[^>]*>/i) || [''])[0];
  const canonicalHref = canonicalTag ? (getAttr(canonicalTag, 'href') || '') : '';
  if (!canonicalHref) {
    findings.push({
      id: 'SEO-005',
      category: 'SEO',
      severity: 'low',
      title: 'Missing canonical <link> tag',
      detail: 'Prevents duplicate-content dilution across query-string variants.',
      remediation: '<link rel="canonical" href="https://your-site.com/this-page">',
    });
  }

  const ogTitle = hasMetaProp('og:title');
  const ogDesc = hasMetaProp('og:description');
  const hasOgTitle = Boolean(ogTitle && (getAttr(ogTitle, 'content') || ''));
  const hasOgDesc = Boolean(ogDesc && (getAttr(ogDesc, 'content') || ''));
  if (!hasOgTitle || !hasOgDesc) {
    findings.push({
      id: 'SEO-006',
      category: 'SEO',
      severity: 'low',
      title: 'Incomplete Open Graph social tags (og:title / og:description)',
      detail: 'Shared links on LinkedIn, Slack, and X will render poorly without OG metadata.',
      remediation: '<meta property="og:title" content="...">\n<meta property="og:description" content="...">',
    });
  }

  const penalty = findings.reduce((sum, f) => sum + (SEVERITY_WEIGHT[f.severity] ?? 0), 0);
  return { score: Math.max(0, 100 - penalty), checked: true, findings };
}

export function auditAccessibility(html) {
  const cleanHtml = stripNonContentBlocks(html);
  const findings = [];
  const htmlTag = (cleanHtml.match(/<html\b[^>]*>/i) || [''])[0];
  if (!htmlTag || !getAttr(htmlTag, 'lang')) {
    findings.push({
      id: 'A11Y-001',
      category: 'Accessibility',
      severity: 'high',
      title: 'Missing lang attribute on <html> element',
      detail: 'Screen readers (JAWS, NVDA, VoiceOver) need lang to pick the correct pronunciation profile (WCAG 3.1.1).',
      remediation: '<html lang="en">',
    });
  }

  if (!/<main\b[^>]*>|role\s*=\s*["']main["']/i.test(cleanHtml)) {
    findings.push({
      id: 'A11Y-002',
      category: 'Accessibility',
      severity: 'medium',
      title: 'Missing <main> landmark',
      detail: 'Keyboard and screen-reader users rely on landmark navigation to skip repeated chrome.',
      remediation: 'Wrap the primary page content in <main>...</main>.',
    });
  }

  const imgs = [...cleanHtml.matchAll(/<img\b[^>]*>/gi)].map((m) => m[0]);
  const imgsMissingAlt = imgs.filter((t) => !hasAttr(t, 'alt'));
  if (imgsMissingAlt.length > 0) {
    findings.push({
      id: 'A11Y-003',
      category: 'Accessibility',
      severity: 'high',
      title: `${imgsMissingAlt.length} image(s) missing alt attribute`,
      detail: 'Non-text content must have descriptive alt text, or alt="" if decorative (WCAG 1.1.1).',
      remediation: '<img src="..." alt="Concise description of the image">',
    });
  }

  // Labels check: explicit for=, aria-label, aria-labelledby, title, OR wrapped inside <label>...</label>
  const forIds = new Set(
    [...cleanHtml.matchAll(/<label\b[^>]*>/gi)]
      .map((m) => getAttr(m[0], 'for'))
      .filter(Boolean)
  );
  const htmlWithoutWrappedLabels = cleanHtml.replace(/<label\b[^>]*>[\s\S]*?<\/label>/gi, (block) =>
    block.replace(/<(input|select|textarea)\b[^>]*>/gi, '')
  );
  const inputs = [...htmlWithoutWrappedLabels.matchAll(/<(input|select|textarea)\b[^>]*>/gi)].map((m) => m[0]);
  let unlabeledCount = 0;
  for (const tag of inputs) {
    const type = (getAttr(tag, 'type') || '').toLowerCase();
    if (['hidden', 'submit', 'button', 'reset', 'image'].includes(type)) continue;
    const id = getAttr(tag, 'id');
    const ariaLabel = getAttr(tag, 'aria-label');
    const ariaLabelledBy = getAttr(tag, 'aria-labelledby');
    const title = getAttr(tag, 'title');
    if (ariaLabel || ariaLabelledBy || title) continue;
    if (id && forIds.has(id)) continue;
    unlabeledCount++;
  }
  if (unlabeledCount > 0) {
    findings.push({
      id: 'A11Y-004',
      category: 'Accessibility',
      severity: 'critical',
      title: `${unlabeledCount} form control(s) missing accessible label`,
      detail: 'Screen-reader users cannot identify unlabeled inputs (WCAG 1.3.1 / 4.1.2).',
      remediation: '<label for="email">Work Email</label>\n<input id="email" type="email" name="email">',
    });
  }

  // Empty buttons (accept text, aria-label, aria-labelledby, title, <img alt="...">, <svg aria-label|title>)
  const buttons = [...cleanHtml.matchAll(/<button\b([^>]*)>([\s\S]*?)<\/button>/gi)];
  let emptyButtons = 0;
  for (const [, attrs, inner] of buttons) {
    const btnTag = `<button ${attrs}>`;
    const hasAria = Boolean(
      getAttr(btnTag, 'aria-label') ||
      getAttr(btnTag, 'aria-labelledby') ||
      getAttr(btnTag, 'title')
    );
    const hasAltImg = [...inner.matchAll(/<img\b[^>]*>/gi)].some((m) => Boolean(getAttr(m[0], 'alt')));
    const hasLabeledSvg = /<svg\b[^>]*\baria-label\s*=\s*["'][^"']+["']/i.test(inner) ||
      /<title\b[^>]*>\s*[^<\s][\s\S]*?<\/title>/i.test(inner);
    if (!hasAria && !hasAltImg && !hasLabeledSvg && stripTags(inner).length === 0) emptyButtons++;
  }
  if (emptyButtons > 0) {
    findings.push({
      id: 'A11Y-005',
      category: 'Accessibility',
      severity: 'high',
      title: `${emptyButtons} button(s) have no accessible name`,
      detail: 'Icon-only buttons without aria-label or text are announced simply as "button".',
      remediation: '<button type="button" aria-label="Close dialog">×</button>',
    });
  }

  // Heading hierarchy
  const headings = [...cleanHtml.matchAll(/<h([1-6])\b[^>]*>/gi)].map((m) => Number(m[1]));
  if (headings.length > 0 && !headings.includes(1)) {
    findings.push({
      id: 'A11Y-006',
      category: 'Accessibility',
      severity: 'medium',
      title: 'Page has headings but no <h1>',
      detail: 'Every page should have a single primary <h1> heading for semantic outline.',
      remediation: 'Use one <h1> for the primary page title.',
    });
  }
  let skippedLevel = false;
  for (let i = 1; i < headings.length; i++) {
    if (headings[i] - headings[i - 1] > 1) {
      skippedLevel = true;
      break;
    }
  }
  if (skippedLevel) {
    findings.push({
      id: 'A11Y-007',
      category: 'Accessibility',
      severity: 'low',
      title: 'Heading level jump detected (e.g., h1 → h3)',
      detail: 'Skipping heading levels makes document navigation confusing for assistive tech users.',
      remediation: 'Step headings sequentially: h1 → h2 → h3.',
    });
  }

  // Duplicate IDs (ignores comments, scripts, styles)
  const seenIds = new Set();
  const dupIds = new Set();
  for (const m of cleanHtml.matchAll(/\bid\s*=\s*(?:"([^"]+)"|'([^']+)')/gi)) {
    const id = (m[1] ?? m[2] ?? '').trim();
    if (!id) continue;
    if (seenIds.has(id)) dupIds.add(id);
    seenIds.add(id);
  }
  if (dupIds.size > 0) {
    findings.push({
      id: 'A11Y-008',
      category: 'Accessibility',
      severity: 'medium',
      title: `${dupIds.size} duplicate HTML id attribute(s) found`,
      detail: `Duplicate IDs break label associations and aria-labelledby references: ${[...dupIds].slice(0, 5).join(', ')}.`,
      remediation: 'Ensure every id value on the page is unique.',
    });
  }

  const penalty = findings.reduce((sum, f) => sum + (SEVERITY_WEIGHT[f.severity] ?? 0), 0);
  return { score: Math.max(0, 100 - penalty), checked: true, findings };
}

export function auditPerformance(html, rawHeaders = {}) {
  const headers = normalizeHeaders(rawHeaders);
  const findings = [];
  const bytes = Buffer.byteLength(html, 'utf8');
  const kb = Math.round((bytes / 1024) * 10) / 10;

  if (bytes > 250 * 1024) {
    findings.push({
      id: 'PERF-001',
      category: 'Performance',
      severity: 'high',
      title: `Large HTML payload (${kb} KB uncompressed)`,
      detail: 'Oversized HTML slows Time to First Byte and delays initial render on mobile networks.',
      remediation: 'Move large JSON hydration blobs or inline assets out of the initial HTML document.',
    });
  } else if (bytes > 100 * 1024) {
    findings.push({
      id: 'PERF-002',
      category: 'Performance',
      severity: 'medium',
      title: `Moderate HTML payload (${kb} KB uncompressed)`,
      detail: 'Keep initial HTML lean (<100 KB) for faster LCP.',
      remediation: 'Audit inline scripts/SVGs and enable Brotli/gzip compression.',
    });
  }

  const headMatch = html.match(/<head\b[^>]*>([\s\S]*?)<\/head>/i);
  const head = headMatch ? headMatch[1] : '';
  const blockingScripts = [...head.matchAll(/<script\b[^>]*>/gi)]
    .map((m) => m[0])
    .filter((tag) => {
      const src = getAttr(tag, 'src');
      const type = (getAttr(tag, 'type') || '').toLowerCase();
      if (!src) return false;
      if (type === 'module') return false;
      if (hasAttr(tag, 'defer') || hasAttr(tag, 'async')) return false;
      return true;
    });

  if (blockingScripts.length > 0) {
    findings.push({
      id: 'PERF-003',
      category: 'Performance',
      severity: 'high',
      title: `${blockingScripts.length} render-blocking <script> tag(s) in <head>`,
      detail: 'Synchronous external scripts pause HTML parsing and hurt First Contentful Paint / LCP.',
      remediation: 'Add defer or async, or use type="module": <script src="..." defer></script>',
    });
  }

  const cleanHtml = stripNonContentBlocks(html);
  const imgs = [...cleanHtml.matchAll(/<img\b[^>]*>/gi)].map((m) => m[0]);
  const imgsNoDims = imgs.filter((t) => !hasAttr(t, 'width') || !hasAttr(t, 'height'));
  if (imgsNoDims.length > 0) {
    findings.push({
      id: 'PERF-004',
      category: 'Performance',
      severity: 'medium',
      title: `${imgsNoDims.length} image(s) missing explicit width/height`,
      detail: 'Missing dimensions cause Cumulative Layout Shift (CLS) while images load.',
      remediation: '<img src="..." width="800" height="450" loading="lazy" alt="...">',
    });
  }

  const imgsNoLazy = imgs.length > 2
    ? imgs.slice(1).filter((t) => (getAttr(t, 'loading') || '').toLowerCase() !== 'lazy')
    : [];
  if (imgsNoLazy.length > 0) {
    findings.push({
      id: 'PERF-005',
      category: 'Performance',
      severity: 'low',
      title: `${imgsNoLazy.length} below-the-fold image(s) missing loading="lazy"`,
      detail: 'Lazy-loading non-hero images saves bandwidth and speeds up initial page load.',
      remediation: 'Add loading="lazy" to images below the first viewport.',
    });
  }

  if (Object.keys(headers).length > 0 && !headers['content-encoding']) {
    findings.push({
      id: 'PERF-006',
      category: 'Performance',
      severity: 'medium',
      title: 'No HTTP compression detected (missing Content-Encoding)',
      detail: 'Enable Brotli (br) or gzip on your CDN/reverse proxy to cut HTML transfer size by 60–80%.',
      remediation: 'Enable gzip/brotli in Nginx, Cloudflare, Vercel, or your edge proxy.',
    });
  }

  const penalty = findings.reduce((sum, f) => sum + (SEVERITY_WEIGHT[f.severity] ?? 0), 0);
  return { score: Math.max(0, 100 - penalty), checked: true, htmlKb: kb, findings };
}

function classifyPlaywrightError(errorMessage = '') {
  const msg = String(errorMessage).toLowerCase();
  if (/timeout|timed out|exceeded \d+ms/.test(msg)) {
    return {
      bucket: 'Timeout / Flake',
      advice: 'Check slow API responses, replace hard sleeps with web-first assertions, and trace network timing.',
    };
  }
  if (/locator|strict mode violation|waiting for (selector|getby|locator)|element is not (visible|enabled|attached)|detached from dom/.test(msg)) {
    return {
      bucket: 'Selector Drift',
      advice: 'Prefer resilient getByRole / getByLabel / data-testid locators over brittle CSS/XPath selectors.',
    };
  }
  if (/401|403|unauthorized|forbidden|login|auth|storageState|session/i.test(msg)) {
    return {
      bucket: 'Auth / Session',
      advice: 'Verify storageState freshness and token expiry; re-seed auth state per worker setup project.',
    };
  }
  if (/econnrefused|enotfound|err_connection|net::err|502|503|504|socket hang up/.test(msg)) {
    return {
      bucket: 'Network / Infra',
      advice: 'Check test environment readiness, container health checks, or mock unstable external services via WireMock/page.route.',
    };
  }
  if (/expect\(|tohave|tobe|toequal|assertion|received:|expected:/.test(msg)) {
    return {
      bucket: 'App Bug / Assertion',
      advice: 'Inspect screenshot & trace to confirm a product regression vs intentional copy/state change.',
    };
  }
  return {
    bucket: 'Unknown',
    advice: 'Review Playwright trace viewer artifact and full stack trace.',
  };
}

function walkPlaywrightSuites(suites, titlePath = [], out = []) {
  if (!Array.isArray(suites)) return out;
  for (const suite of suites) {
    const nextPath = suite.title ? [...titlePath, suite.title] : titlePath;
    if (Array.isArray(suite.specs)) {
      for (const spec of suite.specs) {
        const specTitle = [...nextPath, spec.title].filter(Boolean).join(' > ');
        const tests = Array.isArray(spec.tests) ? spec.tests : [];
        for (const test of tests) {
          const results = Array.isArray(test.results) ? test.results : [];
          const totalDuration = results.reduce((s, r) => s + (Number(r.duration) || 0), 0);
          const status = test.status || results[results.length - 1]?.status || 'unknown';
          const failedResult = results.find((r) => r.status === 'failed' || r.status === 'timedOut') || results[0];
          const errorMsg = failedResult?.error?.message || failedResult?.errors?.[0]?.message || '';
          out.push({
            title: test.projectName ? `[${test.projectName}] ${specTitle}` : specTitle,
            status,
            durationMs: totalDuration,
            retries: Math.max(0, results.length - 1),
            errorMessage: errorMsg,
          });
        }
      }
    }
    if (Array.isArray(suite.suites)) {
      walkPlaywrightSuites(suite.suites, nextPath, out);
    }
  }
  return out;
}

export function auditPlaywrightReport(reportJson) {
  if (!reportJson || typeof reportJson !== 'object') {
    return { checked: false, score: null, summary: null, findings: [] };
  }

  const cases = walkPlaywrightSuites(reportJson.suites || []);
  const total = cases.length;
  const passed = cases.filter((c) => c.status === 'expected' || c.status === 'passed').length;
  const flaky = cases.filter((c) => c.status === 'flaky').length;
  const failed = cases.filter((c) => c.status === 'unexpected' || c.status === 'failed' || c.status === 'timedOut').length;
  const skipped = cases.filter((c) => c.status === 'skipped').length;
  const executed = total - skipped;
  const passRate = executed > 0 ? Math.round(((passed + flaky) / executed) * 1000) / 10 : 100;
  const flakeRate = executed > 0 ? Math.round((flaky / executed) * 1000) / 10 : 0;
  const avgDurationMs = total > 0 ? Math.round(cases.reduce((s, c) => s + c.durationMs, 0) / total) : 0;

  const bucketCounts = {};
  const triagedFailures = [];
  for (const c of cases) {
    if (c.status === 'unexpected' || c.status === 'failed' || c.status === 'timedOut' || c.status === 'flaky') {
      const cls = classifyPlaywrightError(c.errorMessage);
      bucketCounts[cls.bucket] = (bucketCounts[cls.bucket] || 0) + 1;
      triagedFailures.push({
        title: c.title,
        status: c.status,
        durationMs: c.durationMs,
        retries: c.retries,
        bucket: cls.bucket,
        advice: cls.advice,
        errorSnippet: c.errorMessage.replace(/\u001b\[[0-9;]*m/g, '').slice(0, 220),
      });
    }
  }

  const slowest = [...cases]
    .sort((a, b) => b.durationMs - a.durationMs)
    .slice(0, 5)
    .map((c) => ({ title: c.title, durationMs: c.durationMs, status: c.status }));

  const findings = [];
  if (failed > 0) {
    findings.push({
      id: 'CI-001',
      category: 'Playwright CI',
      severity: failed >= 3 ? 'critical' : 'high',
      title: `${failed} failing test(s) detected (${passRate}% pass rate)`,
      detail: `Failure/flake buckets: ${Object.entries(bucketCounts).map(([k, v]) => `${k}: ${v}`).join(', ')}.`,
      remediation: 'Fix critical App Bug / Selector Drift items first and quarantine confirmed flaky tests with explicit issue links.',
    });
  }
  if (flaky > 0) {
    findings.push({
      id: 'CI-002',
      category: 'Playwright CI',
      severity: flakeRate >= 10 ? 'high' : 'medium',
      title: `${flaky} flaky test(s) required retries (${flakeRate}% flake rate)`,
      detail: 'Retries mask root causes and add wasted CI minutes on every pull request.',
      remediation: 'Eliminate hard timeouts, isolate test data via APIRequestContext, and enable trace: "on-first-retry".',
    });
  }
  const verySlow = cases.filter((c) => c.durationMs > 30000).length;
  if (verySlow > 0) {
    findings.push({
      id: 'CI-003',
      category: 'Playwright CI',
      severity: 'low',
      title: `${verySlow} test(s) exceed 30s runtime`,
      detail: 'Slow E2E specs inflate pipeline feedback time and increase timeout flakes.',
      remediation: 'Reuse storageState auth, seed state via API, and split suites using Playwright --shard=1/4.',
    });
  }

  const penalty = findings.reduce((sum, f) => sum + (SEVERITY_WEIGHT[f.severity] ?? 0), 0);
  return {
    checked: true,
    score: Math.max(0, 100 - penalty),
    summary: { total, passed, flaky, failed, skipped, passRate, flakeRate, avgDurationMs, bucketCounts, slowest, triagedFailures },
    findings,
  };
}

export function runAudit({ target, html = '', headers = {}, playwrightJson = null }) {
  const categories = {};
  const allFindings = [];

  if (html && html.trim().length > 0) {
    const sec = auditSecurityHeaders(headers);
    const seo = auditSeo(html);
    const a11y = auditAccessibility(html);
    const perf = auditPerformance(html, headers);

    if (sec.checked) categories.Security = sec.score;
    categories.SEO = seo.score;
    categories.Accessibility = a11y.score;
    categories.Performance = perf.score;

    allFindings.push(...sec.findings, ...seo.findings, ...a11y.findings, ...perf.findings);
  }

  const pw = auditPlaywrightReport(playwrightJson);
  if (pw.checked) {
    categories['Playwright CI'] = pw.score;
    allFindings.push(...pw.findings);
  }

  allFindings.sort((a, b) => (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9));

  const scoredValues = Object.values(categories).filter((v) => typeof v === 'number');
  const overallScore = scoredValues.length > 0
    ? Math.round(scoredValues.reduce((s, v) => s + v, 0) / scoredValues.length)
    : 0;

  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of allFindings) {
    if (f.severity in counts) counts[f.severity]++;
  }

  return {
    generatedAt: new Date().toISOString(),
    target,
    overallScore,
    grade: scoreToGrade(overallScore),
    categories,
    counts,
    findings: allFindings,
    playwright: pw.checked ? pw.summary : null,
  };
}

export function renderMarkdown(result, brand) {
  const lines = [
    `# QA, Accessibility & CI Health Audit — ${result.target}`,
    '',
    `**Prepared by:** ${brand} | **Date:** ${result.generatedAt.slice(0, 10)}`,
    `**Overall Score:** **${result.overallScore}/100 (Grade ${result.grade})**`,
    '',
    '## Category Scores',
    '',
    '| Category | Score | Grade |',
    '| --- | ---: | :---: |',
    ...Object.entries(result.categories).map(([k, v]) => `| ${k} | ${v}/100 | ${scoreToGrade(v)} |`),
    '',
    `**Findings Summary:** ${result.counts.critical} Critical · ${result.counts.high} High · ${result.counts.medium} Medium · ${result.counts.low} Low`,
    '',
  ];

  if (result.playwright) {
    const p = result.playwright;
    lines.push(
      '## Playwright CI Triage Summary',
      '',
      `- **Total tests:** ${p.total} (${p.passed} passed, ${p.flaky} flaky, ${p.failed} failed, ${p.skipped} skipped)`,
      `- **Pass rate:** ${p.passRate}% | **Flake rate:** ${p.flakeRate}% | **Avg duration:** ${(p.avgDurationMs / 1000).toFixed(2)}s`,
      ''
    );
    if (p.triagedFailures.length > 0) {
      lines.push('| Test | Status | Bucket | Retries |', '| --- | --- | --- | ---: |');
      for (const f of p.triagedFailures.slice(0, 15)) {
        lines.push(`| ${f.title.replaceAll('|', '\\|')} | ${f.status} | ${f.bucket} | ${f.retries} |`);
      }
      lines.push('');
    }
  }

  lines.push('## Prioritized Findings', '');
  for (const f of result.findings) {
    lines.push(`### [${f.severity.toUpperCase()}] ${f.id} — ${f.title} (${f.category})`);
    lines.push(f.detail);
    lines.push(`- **Fix:** \`${f.remediation.replaceAll('\n', ' ')}\``);
    lines.push('');
  }

  lines.push('---', `*Want help fixing these in 48 hours or wiring Playwright + sharded CI? Reply to this report.*`);
  return lines.join('\n');
}

export function renderHtml(result, opts) {
  const scoreColor = result.overallScore >= 85 ? '#10b981' : result.overallScore >= 70 ? '#f59e0b' : '#ef4444';
  const circumference = 2 * Math.PI * 52;
  const dashOffset = circumference * (1 - result.overallScore / 100);

  const categoryCards = Object.entries(result.categories)
    .map(([name, val]) => {
      const col = val >= 85 ? '#10b981' : val >= 70 ? '#f59e0b' : '#ef4444';
      return `<div class="cat-card">
        <div class="cat-top"><span>${escapeHtml(name)}</span><strong style="color:${col}">${val}/100</strong></div>
        <div class="bar"><div class="bar-fill" style="width:${val}%;background:${col}"></div></div>
      </div>`;
    })
    .join('\n');

  const findingRows = result.findings
    .map((f) => `<article class="finding sev-${escapeHtml(f.severity)}" data-sev="${escapeHtml(f.severity)}">
      <div class="finding-head">
        <span class="badge badge-${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span>
        <span class="fid">${escapeHtml(f.id)}</span>
        <span class="fcat">${escapeHtml(f.category)}</span>
      </div>
      <h3>${escapeHtml(f.title)}</h3>
      <p>${escapeHtml(f.detail)}</p>
      <pre><code>${escapeHtml(f.remediation)}</code></pre>
    </article>`)
    .join('\n');

  const pwSection = result.playwright
    ? `<section class="card">
        <h2>Playwright CI Flake &amp; Failure Triage</h2>
        <div class="kpi-grid">
          <div class="kpi"><span>Total Tests</span><strong>${result.playwright.total}</strong></div>
          <div class="kpi"><span>Pass Rate</span><strong>${result.playwright.passRate}%</strong></div>
          <div class="kpi"><span>Flaky Tests</span><strong>${result.playwright.flaky} (${result.playwright.flakeRate}%)</strong></div>
          <div class="kpi"><span>Failed Tests</span><strong>${result.playwright.failed}</strong></div>
          <div class="kpi"><span>Avg Runtime</span><strong>${(result.playwright.avgDurationMs / 1000).toFixed(2)}s</strong></div>
        </div>
        ${result.playwright.triagedFailures.length > 0 ? `
        <div class="table-wrap"><table>
          <thead><tr><th>Test</th><th>Status</th><th>Root-Cause Bucket</th><th>Retries</th><th>Recommended Action</th></tr></thead>
          <tbody>
            ${result.playwright.triagedFailures.map((t) => `<tr>
              <td>${escapeHtml(t.title)}</td>
              <td>${escapeHtml(t.status)}</td>
              <td><strong>${escapeHtml(t.bucket)}</strong></td>
              <td>${t.retries}</td>
              <td>${escapeHtml(t.advice)}</td>
            </tr>`).join('')}
          </tbody>
        </table></div>` : '<p class="muted">Zero failing or flaky tests in this report.</p>'}
      </section>`
    : '';

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>QA Health Audit — ${escapeHtml(result.target)}</title>
  <style>
    :root { --bg:#0b1020; --surface:#121a30; --border:#243052; --text:#eef2ff; --muted:#9fb0d0; --accent:#6366f1; }
    * { box-sizing:border-box; }
    body { margin:0; font-family:system-ui,-apple-system,Segoe UI,Roboto,Arial,sans-serif; background:var(--bg); color:var(--text); line-height:1.55; }
    .wrap { max-width:1040px; margin:0 auto; padding:32px 20px 64px; }
    .hero { display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:24px; background:var(--surface); border:1px solid var(--border); border-radius:16px; padding:28px; }
    .eyebrow { color:#a5b4fc; font-size:13px; letter-spacing:.04em; text-transform:uppercase; margin:0 0 6px; }
    h1 { margin:0 0 8px; font-size:26px; word-break:break-word; }
    h2 { margin:0 0 16px; font-size:20px; }
    h3 { margin:6px 0 6px; font-size:16px; }
    .muted { color:var(--muted); margin:0; font-size:14px; }
    .gauge { position:relative; width:132px; height:132px; flex:none; }
    .gauge svg { transform:rotate(-90deg); }
    .gauge-text { position:absolute; inset:0; display:flex; flex-direction:column; align-items:center; justify-content:center; }
    .gauge-text strong { font-size:32px; line-height:1; }
    .gauge-text span { font-size:13px; color:var(--muted); margin-top:4px; }
    .cat-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(190px,1fr)); gap:14px; margin:20px 0; }
    .cat-card, .card { background:var(--surface); border:1px solid var(--border); border-radius:14px; padding:18px 20px; margin-bottom:20px; }
    .cat-card { margin-bottom:0; }
    .cat-top { display:flex; justify-content:space-between; margin-bottom:10px; font-size:14px; }
    .bar { height:8px; border-radius:999px; background:#1e2948; overflow:hidden; }
    .bar-fill { height:100%; border-radius:999px; }
    .kpi-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(140px,1fr)); gap:12px; margin-bottom:18px; }
    .kpi { background:#0e1528; border:1px solid var(--border); border-radius:10px; padding:12px 14px; }
    .kpi span { display:block; color:var(--muted); font-size:12px; }
    .kpi strong { font-size:19px; }
    .filters { display:flex; flex-wrap:wrap; gap:8px; margin-bottom:16px; }
    .filters button { background:#182341; color:var(--text); border:1px solid var(--border); border-radius:999px; padding:6px 12px; cursor:pointer; font-size:13px; }
    .filters button.active { background:var(--accent); border-color:var(--accent); }
    .finding { background:#0e1528; border:1px solid var(--border); border-left:4px solid var(--border); border-radius:10px; padding:14px 16px; margin-bottom:12px; }
    .sev-critical { border-left-color:#ef4444; } .sev-high { border-left-color:#f97316; } .sev-medium { border-left-color:#f59e0b; } .sev-low { border-left-color:#38bdf8; }
    .finding-head { display:flex; gap:8px; align-items:center; font-size:12px; }
    .badge { padding:2px 8px; border-radius:999px; text-transform:uppercase; font-weight:700; font-size:11px; }
    .badge-critical { background:#450a0a; color:#fca5a5; } .badge-high { background:#431407; color:#fdba74; }
    .badge-medium { background:#451a03; color:#fcd34d; } .badge-low { background:#082f49; color:#7dd3fc; } .badge-info { background:#1e293b; color:#cbd5e1; }
    .fid, .fcat { color:var(--muted); }
    .finding p { margin:4px 0 10px; color:var(--muted); font-size:14px; }
    pre { margin:0; padding:10px 12px; background:#070b17; border:1px solid #1d2846; border-radius:8px; overflow-x:auto; font-size:12.5px; color:#c7d2fe; }
    .table-wrap { overflow-x:auto; }
    table { width:100%; border-collapse:collapse; font-size:13px; }
    th, td { text-align:left; padding:9px 10px; border-bottom:1px solid var(--border); vertical-align:top; }
    th { color:var(--muted); font-weight:600; }
    .cta { display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:16px; background:linear-gradient(135deg,#1e1b4b,#172554); border:1px solid #4338ca; border-radius:14px; padding:22px 24px; }
    .btn { display:inline-block; background:#6366f1; color:#fff; text-decoration:none; font-weight:600; padding:10px 18px; border-radius:10px; }
    @media print { body { background:#fff; color:#111; } .hero,.card,.cat-card,.finding,.kpi { background:#fff; border-color:#ddd; } pre { background:#f5f5f5; color:#111; } .filters { display:none; } }
  </style>
</head>
<body>
  <main class="wrap">
    <section class="hero">
      <div>
        <p class="eyebrow">${escapeHtml(opts.brand)}</p>
        <h1>QA, Accessibility &amp; CI Health Audit</h1>
        <p class="muted">Target: ${escapeHtml(result.target)} &middot; Generated ${escapeHtml(result.generatedAt.slice(0, 10))}</p>
        <p class="muted" style="margin-top:8px">${result.counts.critical} Critical &middot; ${result.counts.high} High &middot; ${result.counts.medium} Medium &middot; ${result.counts.low} Low findings</p>
      </div>
      <div class="gauge" aria-label="Overall score ${result.overallScore} out of 100">
        <svg width="132" height="132">
          <circle cx="66" cy="66" r="52" fill="none" stroke="#1e2948" stroke-width="12"/>
          <circle cx="66" cy="66" r="52" fill="none" stroke="${scoreColor}" stroke-width="12" stroke-linecap="round" stroke-dasharray="${circumference.toFixed(1)}" stroke-dashoffset="${dashOffset.toFixed(1)}"/>
        </svg>
        <div class="gauge-text"><strong>${result.overallScore}</strong><span>Grade ${result.grade}</span></div>
      </div>
    </section>

    <div class="cat-grid">${categoryCards}</div>

    ${pwSection}

    <section class="card">
      <h2>Prioritized Findings &amp; Remediation</h2>
      <div class="filters" role="group" aria-label="Filter findings by severity">
        <button class="active" data-filter="all">All (${result.findings.length})</button>
        <button data-filter="critical">Critical (${result.counts.critical})</button>
        <button data-filter="high">High (${result.counts.high})</button>
        <button data-filter="medium">Medium (${result.counts.medium})</button>
        <button data-filter="low">Low (${result.counts.low})</button>
        ${result.counts.info > 0 ? `<button data-filter="info">Info (${result.counts.info})</button>` : ''}
      </div>
      <div id="findings-list">${findingRows || '<p class="muted">No issues found. Nice work!</p>'}</div>
    </section>

    <section class="cta">
      <div>
        <h2 style="margin-bottom:4px">Want these fixed &amp; gated in GitHub Actions?</h2>
        <p class="muted">Book a 48-hour remediation sprint or Playwright + CI setup with ${escapeHtml(opts.brand)} (${escapeHtml(opts.email)}).</p>
      </div>
      <a class="btn" href="${safeHref(opts.ctaUrl)}">Book Follow-Up Review</a>
    </section>
  </main>
  <script>
    document.querySelectorAll('.filters button').forEach(btn => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.filters button').forEach(b => b.classList.remove('active'));
        btn.classList.add('active');
        const filter = btn.dataset.filter;
        document.querySelectorAll('#findings-list .finding').forEach(card => {
          card.style.display = (filter === 'all' || card.dataset.sev === filter) ? '' : 'none';
        });
      });
    });
  </script>
</body>
</html>`;
}

async function fetchUrl(url, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      signal: controller.signal,
      redirect: 'follow',
      headers: { 'user-agent': 'playwright-qa-audit-kit/1.0 (+https://github.com/ROHITKUMAR59/playwright-qa-audit-kit)' },
    });
    const html = await res.text();
    if (res.status >= 400) {
      console.warn(`Warning: ${url} returned HTTP ${res.status}`);
    }
    const headers = {};
    res.headers.forEach((v, k) => { headers[k] = v; });
    return { html, headers, status: res.status };
  } finally {
    clearTimeout(timer);
  }
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help || (!args.url && !args.html && !args.playwrightJson)) {
    console.log(`Usage:
  node audit-cli.mjs --url <https://...> [options]
  node audit-cli.mjs --html <file.html> [--headers <headers.json>] [--playwright-json <report.json>] [options]

Options:
  --out-dir <dir>         Output directory (default: ./audit-output)
  --prefix <name>         Output filename prefix (default: audit-report)
  --brand <name>          White-label brand name for report
  --email <email>         Contact email for report CTA
  --cta-url <url>         Booking/purchase URL for report CTA
  --fail-under <0-100>    Exit code 1 if overall score is below threshold (CI gate)
  --timeout-ms <ms>       Fetch timeout for --url (default: 12000)`);
    process.exit(args.help ? 0 : 1);
  }

  let html = '';
  let headers = {};
  let target = args.url || args.html || args.playwrightJson;

  if (args.url) {
    let parsed;
    try {
      parsed = new URL(args.url);
    } catch {
      throw new Error(`Invalid URL: ${args.url}`);
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throw new Error(`Unsupported URL scheme: ${parsed.protocol} (use http:// or https://)`);
    }
    const fetched = await fetchUrl(parsed.href, args.timeoutMs);
    html = fetched.html;
    headers = fetched.headers;
  } else if (args.html) {
    html = fs.readFileSync(args.html, 'utf8');
    if (args.headers) {
      headers = JSON.parse(fs.readFileSync(args.headers, 'utf8'));
    }
  }

  const playwrightJson = args.playwrightJson
    ? JSON.parse(fs.readFileSync(args.playwrightJson, 'utf8'))
    : null;

  const result = runAudit({ target, html, headers, playwrightJson });

  const safePrefix = path.basename(args.prefix).replace(/[^a-zA-Z0-9._-]/g, '-') || 'audit-report';
  fs.mkdirSync(args.outDir, { recursive: true });
  const jsonPath = path.join(args.outDir, `${safePrefix}.json`);
  const mdPath = path.join(args.outDir, `${safePrefix}.md`);
  const htmlPath = path.join(args.outDir, `${safePrefix}.html`);

  fs.writeFileSync(jsonPath, JSON.stringify(result, null, 2));
  fs.writeFileSync(mdPath, renderMarkdown(result, args.brand));
  fs.writeFileSync(htmlPath, renderHtml(result, args));

  console.log(`Audit complete: ${result.overallScore}/100 (Grade ${result.grade})`);
  console.log(`  HTML: ${path.resolve(htmlPath)}`);
  console.log(`  MD:   ${path.resolve(mdPath)}`);
  console.log(`  JSON: ${path.resolve(jsonPath)}`);

  if (args.failUnder !== null && result.overallScore < args.failUnder) {
    console.error(`FAIL: Score ${result.overallScore} is below --fail-under ${args.failUnder}`);
    process.exit(1);
  }
}

const isDirectRun = process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;
if (isDirectRun) {
  main().catch((err) => {
    console.error(`Error: ${err.message}`);
    process.exit(1);
  });
}
