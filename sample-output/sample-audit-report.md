# QA, Accessibility & CI Health Audit — output/income-engine/playwright-qa-audit-kit/fixtures/sample-page.html

**Prepared by:** Rohit Kumar QA & CI Engineering | **Date:** 2026-12-25
**Overall Score:** **70/100 (Grade C)**

## Category Scores

| Category | Score | Grade |
| --- | ---: | :---: |
| Security | 71/100 | C |
| SEO | 79/100 | C |
| Accessibility | 42/100 | F |
| Performance | 78/100 | C |
| Playwright CI | 78/100 | C |

**Findings Summary:** 1 Critical · 9 High · 6 Medium · 8 Low

## Playwright CI Triage Summary

- **Total tests:** 5 (2 passed, 1 flaky, 2 failed, 0 skipped)
- **Pass rate:** 60% | **Flake rate:** 20% | **Avg duration:** 13.30s

| Test | Status | Bucket | Retries |
| --- | --- | --- | ---: |
| [chromium] checkout.spec.ts > completes card checkout end-to-end | flaky | Timeout / Flake | 1 |
| [chromium] checkout.spec.ts > applies valid promo code | unexpected | Selector Drift | 0 |
| [firefox] auth.spec.ts > redirects expired session to login | unexpected | Auth / Session | 0 |

## Prioritized Findings

### [CRITICAL] A11Y-004 — 1 form control(s) missing accessible label (Accessibility)
Screen-reader users cannot identify unlabeled inputs (WCAG 1.3.1 / 4.1.2).
- **Fix:** `<label for="email">Work Email</label> <input id="email" type="email" name="email">`

### [HIGH] SEC-001 — Missing Strict-Transport-Security (HSTS) header (Security)
Browsers may allow downgraded HTTP connections on first visit, enabling MITM attacks.
- **Fix:** `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`

### [HIGH] SEC-002 — Missing Content-Security-Policy (CSP) header (Security)
Without CSP, XSS and unauthorized third-party script injection carry higher blast radius.
- **Fix:** `Content-Security-Policy: default-src 'self'; img-src 'self' https: data:; object-src 'none'; frame-ancestors 'none'`

### [HIGH] SEO-004 — Missing viewport meta tag (SEO)
Breaks mobile responsiveness and hurts Core Web Vitals / mobile ranking.
- **Fix:** `<meta name="viewport" content="width=device-width, initial-scale=1">`

### [HIGH] A11Y-001 — Missing lang attribute on <html> element (Accessibility)
Screen readers (JAWS, NVDA, VoiceOver) need lang to pick the correct pronunciation profile (WCAG 3.1.1).
- **Fix:** `<html lang="en">`

### [HIGH] A11Y-003 — 1 image(s) missing alt attribute (Accessibility)
Non-text content must have descriptive alt text, or alt="" if decorative (WCAG 1.1.1).
- **Fix:** `<img src="..." alt="Concise description of the image">`

### [HIGH] A11Y-005 — 1 button(s) have no accessible name (Accessibility)
Icon-only buttons without aria-label or text are announced simply as "button".
- **Fix:** `<button type="button" aria-label="Close dialog">×</button>`

### [HIGH] PERF-003 — 1 render-blocking <script> tag(s) in <head> (Performance)
Synchronous external scripts pause HTML parsing and hurt First Contentful Paint / LCP.
- **Fix:** `Add defer or async, or use type="module": <script src="..." defer></script>`

### [HIGH] CI-001 — 2 failing test(s) detected (60% pass rate) (Playwright CI)
Primary failure buckets: Timeout / Flake: 1, Selector Drift: 1, Auth / Session: 1.
- **Fix:** `Fix critical App Bug / Selector Drift items first and quarantine confirmed flaky tests with explicit issue links.`

### [HIGH] CI-002 — 1 flaky test(s) required retries (20% flake rate) (Playwright CI)
Retries mask root causes and add wasted CI minutes on every pull request.
- **Fix:** `Eliminate hard timeouts, isolate test data via APIRequestContext, and enable trace: "on-first-retry".`

### [MEDIUM] SEC-004 — Missing X-Frame-Options (or CSP frame-ancestors) (Security)
Pages may be embedded in hostile iframes (clickjacking risk).
- **Fix:** `X-Frame-Options: DENY`

### [MEDIUM] SEO-003 — Missing meta description (SEO)
Pages without a meta description lose control over search snippet CTR.
- **Fix:** `<meta name="description" content="Concise 120–155 char summary of this page.">`

### [MEDIUM] A11Y-002 — Missing <main> landmark (Accessibility)
Keyboard and screen-reader users rely on landmark navigation to skip repeated chrome.
- **Fix:** `Wrap the primary page content in <main>...</main>.`

### [MEDIUM] A11Y-008 — 1 duplicate HTML id attribute(s) found (Accessibility)
Duplicate IDs break label associations and aria-labelledby references: work-email.
- **Fix:** `Ensure every id value on the page is unique.`

### [MEDIUM] PERF-004 — 3 image(s) missing explicit width/height (Performance)
Missing dimensions cause Cumulative Layout Shift (CLS) while images load.
- **Fix:** `<img src="..." width="800" height="450" loading="lazy" alt="...">`

### [MEDIUM] PERF-006 — No HTTP compression detected (missing Content-Encoding) (Performance)
Enable Brotli (br) or gzip on your CDN/reverse proxy to cut HTML transfer size by 60–80%.
- **Fix:** `Enable gzip/brotli in Nginx, Cloudflare, Vercel, or your edge proxy.`

### [LOW] SEC-006 — Missing Permissions-Policy header (Security)
Browser APIs (camera, microphone, geolocation) are not explicitly restricted.
- **Fix:** `Permissions-Policy: camera=(), microphone=(), geolocation=()`

### [LOW] SEC-007 — Tech stack disclosed via X-Powered-By (Express) (Security)
Exposing framework versions helps attackers target known CVEs faster.
- **Fix:** `Disable X-Powered-By in your server/framework config (e.g. app.disable("x-powered-by")).`

### [LOW] SEO-002 — Suboptimal <title> length (9 chars) (SEO)
Recommended title length is 15–65 characters to avoid truncation in search results.
- **Fix:** `Current title: "Acme SaaS"`

### [LOW] SEO-005 — Missing canonical <link> tag (SEO)
Prevents duplicate-content dilution across query-string variants.
- **Fix:** `<link rel="canonical" href="https://your-site.com/this-page">`

### [LOW] SEO-006 — Incomplete Open Graph social tags (og:title / og:description) (SEO)
Shared links on LinkedIn, Slack, and X will render poorly without OG metadata.
- **Fix:** `<meta property="og:title" content="..."> <meta property="og:description" content="...">`

### [LOW] A11Y-007 — Heading level jump detected (e.g., h1 → h3) (Accessibility)
Skipping heading levels makes document navigation confusing for assistive tech users.
- **Fix:** `Step headings sequentially: h1 → h2 → h3.`

### [LOW] PERF-005 — 2 below-the-fold image(s) missing loading="lazy" (Performance)
Lazy-loading non-hero images saves bandwidth and speeds up initial page load.
- **Fix:** `Add loading="lazy" to images below the first viewport.`

### [LOW] CI-003 — 1 test(s) exceed 30s runtime (Playwright CI)
Slow E2E specs inflate pipeline feedback time and increase timeout flakes.
- **Fix:** `Reuse storageState auth, seed state via API, and split suites using Playwright --shard=1/4.`

---
*Want help fixing these in 48 hours or wiring Playwright + sharded CI? Reply to this report.*