# Playwright QA, Accessibility & CI Health Audit Kit

Zero-dependency Node.js toolkit to audit web pages (Security Headers, SEO, WCAG 2.2 AA static checks, Performance hygiene) **and** triage Playwright JSON test reports—built both as a **GitHub Actions CI gate** and a **productized client audit service**.

## Quick Start (No `npm install` needed!)

```bash
# 1. Run against the included sample fixtures
node audit-cli.mjs \
  --html ./fixtures/sample-page.html \
  --headers ./fixtures/sample-headers.json \
  --playwright-json ./fixtures/sample-playwright.json \
  --out-dir ./sample-output \
  --prefix sample-audit-report

# 2. Run against a live public URL you own or have permission to test
node audit-cli.mjs \
  --url https://your-site.com \
  --brand "Your QA Studio" \
  --email "you@domain.com" \
  --cta-url "https://cal.com/you/audit" \
  --out-dir ./client-audits

# 3. Enforce as a CI quality gate (exits 1 if score < 80)
node audit-cli.mjs \
  --playwright-json ./playwright-report/results.json \
  --fail-under 80
```

## Run Automated Tests

```bash
node --test audit-cli.test.mjs
```

## GitHub Actions CI Gate Snippet

```yaml
- name: Run QA & Flake Triage Audit
  run: |
    node audit-cli.mjs \
      --playwright-json playwright-report/results.json \
      --out-dir audit-output \
      --fail-under 75
- name: Publish Summary to Job Page
  if: always()
  run: cat audit-output/audit-report.md >> $GITHUB_STEP_SUMMARY
```

## Files

- `audit-cli.mjs` — Zero-dependency audit & report generator CLI
- `audit-cli.test.mjs` — Automated unit + CLI integration test suite
- `storefront.html` — Ready-to-deploy landing page with pricing & CI ROI Calculator
- `fixtures/` — Sample HTML, response headers, and Playwright JSON report
- `sample-output/` — Pre-generated HTML, Markdown, and JSON audit reports
- `go-to-market/outreach-templates.md` — Cold email, LinkedIn, and Upwork templates
- `go-to-market/gumroad-listing.md` — Ready-to-paste digital product listing copy
