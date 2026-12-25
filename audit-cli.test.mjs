import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  auditSecurityHeaders,
  auditSeo,
  auditAccessibility,
  auditPerformance,
  auditPlaywrightReport,
  runAudit,
  escapeHtml,
  safeHref,
  renderHtml,
} from './audit-cli.mjs';

const CLI_PATH = path.resolve(import.meta.dirname, 'audit-cli.mjs');

test('security headers flags missing HSTS/CSP and X-Powered-By leak', () => {
  const res = auditSecurityHeaders({
    'X-Powered-By': 'Express',
    'X-Content-Type-Options': 'nosniff',
  });
  assert.equal(res.checked, true);
  assert.ok(res.score < 100);
  const ids = res.findings.map((f) => f.id);
  assert.ok(ids.includes('SEC-001'));
  assert.ok(ids.includes('SEC-002'));
  assert.ok(ids.includes('SEC-007'));
  assert.ok(!ids.includes('SEC-003'));
});

test('security headers accepts CSP frame-ancestors instead of X-Frame-Options', () => {
  const res = auditSecurityHeaders({
    'Strict-Transport-Security': 'max-age=31536000',
    'Content-Security-Policy': "default-src 'self'; frame-ancestors 'none'",
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    'Permissions-Policy': 'camera=()',
  });
  assert.equal(res.score, 100);
  assert.equal(res.findings.length, 0);
});

test('accessibility catches missing lang, alt, unlabeled input, empty button, dup id', () => {
  const html = `<html><body>
    <h1>Hello</h1><h3>Jump</h3>
    <img src="a.png">
    <input type="text" id="dup">
    <button type="button" id="dup"></button>
  </body></html>`;
  const res = auditAccessibility(html);
  const ids = res.findings.map((f) => f.id);
  assert.ok(ids.includes('A11Y-001'));
  assert.ok(ids.includes('A11Y-002'));
  assert.ok(ids.includes('A11Y-003'));
  assert.ok(ids.includes('A11Y-004'));
  assert.ok(ids.includes('A11Y-005'));
  assert.ok(ids.includes('A11Y-007'));
  assert.ok(ids.includes('A11Y-008'));
});

test('seo and performance detect blocking script and missing meta', () => {
  const html = `<html><head><title>Hi</title><script src="/sync.js"></script></head><body><img src="/x.png"></body></html>`;
  const seo = auditSeo(html);
  const perf = auditPerformance(html, {});
  assert.ok(seo.findings.some((f) => f.id === 'SEO-003'));
  assert.ok(seo.findings.some((f) => f.id === 'SEO-004'));
  assert.ok(perf.findings.some((f) => f.id === 'PERF-003'));
  assert.ok(perf.findings.some((f) => f.id === 'PERF-004'));
});

test('playwright triage classifies timeout, selector drift, and auth errors', () => {
  const fixture = JSON.parse(
    fs.readFileSync(path.join(import.meta.dirname, 'fixtures', 'sample-playwright.json'), 'utf8')
  );
  const pw = auditPlaywrightReport(fixture);
  assert.equal(pw.checked, true);
  assert.equal(pw.summary.total, 5);
  assert.equal(pw.summary.flaky, 1);
  assert.equal(pw.summary.failed, 2);
  assert.equal(pw.summary.bucketCounts['Timeout / Flake'], 1);
  assert.equal(pw.summary.bucketCounts['Selector Drift'], 1);
  assert.equal(pw.summary.bucketCounts['Auth / Session'], 1);
});

test('escapeHtml and safeHref block XSS payloads', () => {
  assert.equal(escapeHtml('<script>alert("x")</script>'), '&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;');
  assert.equal(safeHref('javascript:alert(1)'), '#');
  assert.equal(safeHref('https://example.com'), 'https://example.com');
  const html = renderHtml(
    runAudit({ target: '<img src=x onerror=alert(1)>', html: '<html lang="en"><head><title>Safe Page Title Here</title></head><body><main><h1>OK</h1></main></body></html>' }),
    { brand: '<b>Brand</b>', email: 'a@b.com', ctaUrl: 'javascript:evil()' }
  );
  assert.ok(!html.includes('<img src=x onerror=alert(1)>'));
  assert.ok(html.includes('href="#"'));
});

test('CLI generates HTML/MD/JSON outputs and enforces --fail-under exit code', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'qa-audit-test-'));
  try {
    const htmlFixture = path.join(import.meta.dirname, 'fixtures', 'sample-page.html');
    const hdrFixture = path.join(import.meta.dirname, 'fixtures', 'sample-headers.json');
    const pwFixture = path.join(import.meta.dirname, 'fixtures', 'sample-playwright.json');

    let exitCode = 0;
    try {
      execFileSync(process.execPath, [
        CLI_PATH,
        '--html', htmlFixture,
        '--headers', hdrFixture,
        '--playwright-json', pwFixture,
        '--out-dir', tmpDir,
        '--prefix', 'test-report',
        '--fail-under', '99',
      ], { stdio: 'pipe' });
    } catch (err) {
      exitCode = err.status;
    }

    assert.equal(exitCode, 1);
    assert.ok(fs.existsSync(path.join(tmpDir, 'test-report.html')));
    assert.ok(fs.existsSync(path.join(tmpDir, 'test-report.md')));
    assert.ok(fs.existsSync(path.join(tmpDir, 'test-report.json')));

    const json = JSON.parse(fs.readFileSync(path.join(tmpDir, 'test-report.json'), 'utf8'));
    assert.ok(json.overallScore >= 0 && json.overallScore < 99);
    assert.ok(json.findings.length >= 10);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('accessibility avoids false positives for wrapped labels, labeled icon buttons, and comments/scripts', () => {
  const html = `<html lang="en"><body><main>
    <h1>Accessible Page</h1>
    <!-- <div id="dup"></div> <img src="commented.png"> -->
    <script>const tpl = '<div id="dup"></div><input type="text">';</script>
    <div id="dup">Real</div>
    <label>Email <input type="email" name="email"></label>
    <button type="button"><img src="/icon.png" alt="Search"></button>
    <button type="button"><svg aria-label="Menu"></svg></button>
  </main></body></html>`;
  const res = auditAccessibility(html);
  assert.equal(res.score, 100);
  assert.equal(res.findings.length, 0);
});

test('seo flags empty canonical href and empty og:title content', () => {
  const html = `<html><head>
    <title>Valid Long Enough Title Here</title>
    <meta name="description" content="Good description">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <link rel="canonical" href="">
    <meta property="og:title" content="">
    <meta property="og:description" content="Present">
  </head></html>`;
  const seo = auditSeo(html);
  assert.ok(seo.findings.some((f) => f.id === 'SEO-005'));
  assert.ok(seo.findings.some((f) => f.id === 'SEO-006'));
});

test('playwright passRate excludes skipped tests from denominator', () => {
  const pw = auditPlaywrightReport({
    suites: [{
      title: 's.spec.ts',
      specs: [
        { title: 'a', tests: [{ status: 'expected', results: [{ status: 'passed', duration: 100 }] }] },
        { title: 'b', tests: [{ status: 'skipped', results: [] }] },
      ],
    }],
  });
  assert.equal(pw.summary.passRate, 100);
  assert.equal(pw.summary.skipped, 1);
});

test('CLI rejects invalid URL scheme cleanly', () => {
  let exitCode = 0;
  try {
    execFileSync(process.execPath, [CLI_PATH, '--url', 'file:///etc/passwd'], { stdio: 'pipe' });
  } catch (err) {
    exitCode = err.status;
  }
  assert.equal(exitCode, 1);
});
