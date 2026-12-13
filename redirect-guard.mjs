#!/usr/bin/env node
import { chromium, devices } from 'playwright';
import fs from 'fs';

// Usage: node redirect-guard.mjs <url1> [url2 ...] [--reloads=5] [--allow=trusted-cdn.com,analytics.com]
const args = process.argv.slice(2);
const targetUrls = args.filter((a) => a.startsWith('http://') || a.startsWith('https://'));

if (targetUrls.length === 0) {
  console.error('Usage: node redirect-guard.mjs <url1> [url2 ...] [--reloads=5] [--allow=domain1,domain2]');
  process.exit(1);
}

const reloadsArg = args.find((a) => a.startsWith('--reloads='));
const reloadCount = reloadsArg ? parseInt(reloadsArg.split('=')[1], 10) : 5;

const allowArg = args.find((a) => a.startsWith('--allow='));
const customAllowed = allowArg ? allowArg.split('=')[1].split(',').map((s) => s.trim()) : [];

// Automatically trust the root domains of the target URLs plus user-supplied allowlist
const targetRootDomains = targetUrls.map((u) => {
  const parts = new URL(u).hostname.split('.');
  return parts.slice(-2).join('.');
});

const ALLOWED_DOMAIN_SUFFIXES = [...new Set([...targetRootDomains, ...customAllowed])];

function isAllowedHost(hostname) {
  if (!hostname) return true;
  return ALLOWED_DOMAIN_SUFFIXES.some(
    (suffix) => hostname === suffix || hostname.endsWith('.' + suffix)
  );
}

const findings = [];
function logFinding(severity, category, detail) {
  const entry = { timestamp: new Date().toISOString(), severity, category, ...detail };
  findings.push(entry);
  const badge = severity === 'CRITICAL' ? '[CRITICAL]' : '[WARNING]';
  console.log(`${badge} ${category}: ${JSON.stringify(detail)}`);
}

function buildOpenRedirectProbes(baseUrl) {
  const origin = new URL(baseUrl).origin;
  const params = ['redirect', 'url', 'next', 'returnUrl', 'dest', 'to'];
  return params.map((param) => `${origin}/?${param}=https://evil.example.com`);
}

async function auditProfile(label, contextOptions) {
  console.log(`\n=== Auditing Profile: ${label} ===`);

  const browser = await chromium.launch({
    channel: 'chrome',
    headless: false,
    args: ['--disable-blink-features=AutomationControlled'],
  });

  const context = await browser.newContext(contextOptions);

  // Mask webdriver flag and hook client-side navigation sinks
  await context.addInitScript(() => {
    Object.defineProperty(navigator, 'webdriver', { get: () => undefined });

    window.__redirectAuditEvents = [];
    const record = (type, url) => {
      window.__redirectAuditEvents.push({ type, url: String(url || ''), stack: new Error().stack });
    };

    const origOpen = window.open;
    window.open = function (...fnArgs) {
      record('window.open', fnArgs[0]);
      return origOpen.apply(this, fnArgs);
    };

    const origAssign = window.location.assign.bind(window.location);
    window.location.assign = function (url) {
      record('location.assign', url);
      return origAssign(url);
    };

    const origReplace = window.location.replace.bind(window.location);
    window.location.replace = function (url) {
      record('location.replace', url);
      return origReplace(url);
    };
  });

  const page = await context.newPage();

  page.on('framenavigated', (frame) => {
    const url = frame.url();
    let host = '';
    try { host = new URL(url).hostname; } catch {}
    if (host && !isAllowedHost(host)) {
      logFinding('CRITICAL', 'UNEXPECTED_FRAME_NAVIGATION', {
        profile: label,
        isMainFrame: frame === page.mainFrame(),
        destinationUrl: url,
      });
    }
  });

  page.on('response', (res) => {
    const status = res.status();
    if (status >= 300 && status < 400 && status !== 304) {
      const loc = res.headers()['location'] || '';
      let destHost = '';
      try { destHost = new URL(loc, res.url()).hostname; } catch {}
      if (destHost && !isAllowedHost(destHost)) {
        logFinding('CRITICAL', 'HTTP_REDIRECT_TO_EXTERNAL_DOMAIN', {
          profile: label,
          status,
          from: res.url(),
          to: loc,
        });
      }
    }
  });

  page.on('request', (req) => {
    const url = req.url();
    let host = '';
    try { host = new URL(url).hostname; } catch {}
    if (host && !isAllowedHost(host)) {
      logFinding('WARNING', 'EXTERNAL_RESOURCE_REQUEST', {
        profile: label,
        resourceType: req.resourceType(),
        url,
        referer: req.headers()['referer'] || 'none',
      });
    }
  });

  // 1. Open-Redirect Parameter Probes
  console.log('  [1/2] Testing open-redirect query parameters...');
  const probes = buildOpenRedirectProbes(targetUrls[0]);
  for (const probe of probes) {
    try {
      await page.goto(probe, { waitUntil: 'domcontentloaded', timeout: 15000 });
      await page.waitForTimeout(800);
      const landedHost = new URL(page.url()).hostname;
      if (landedHost === 'evil.example.com' || !isAllowedHost(landedHost)) {
        logFinding('CRITICAL', 'OPEN_REDIRECT_VULNERABILITY', {
          profile: label,
          probe,
          landedUrl: page.url(),
        });
      }
    } catch {}
  }

  // 2. Page Load, DOM Inspection & Reload Loop
  console.log('  [2/2] Auditing DOM, Service Workers, inline scripts, and reload behavior...');
  for (const targetUrl of targetUrls) {
    console.log(`    -> Visiting: ${targetUrl}`);
    try {
      await page.goto(targetUrl, {
        waitUntil: 'domcontentloaded',
        referer: 'https://www.google.com/',
        timeout: 20000,
      });
      await page.waitForTimeout(2500);

      const domAudit = await page.evaluate(async () => {
        const swRegs = navigator.serviceWorker
          ? (await navigator.serviceWorker.getRegistrations()).map((r) => r.scope)
          : [];

        const externalScripts = Array.from(document.querySelectorAll('script[src]')).map((s) => s.src);
        const iframes = Array.from(document.querySelectorAll('iframe[src]')).map((f) => f.src);
        const metaRefresh = Array.from(document.querySelectorAll('meta[http-equiv="refresh" i]')).map(
          (m) => m.getAttribute('content')
        );

        const suspiciousInline = [];
        document.querySelectorAll('script:not([src])').forEach((s, idx) => {
          const code = s.textContent || '';
          if (/(eval\(|fromCharCode|atob\(|document\.write\(|window\.location\s*=|location\.href\s*=)/i.test(code)) {
            suspiciousInline.push({
              index: idx,
              snippet: code.trim().slice(0, 200),
            });
          }
        });

        return {
          swRegs,
          externalScripts,
          iframes,
          metaRefresh,
          suspiciousInline,
          hookedEvents: window.__redirectAuditEvents || [],
        };
      });

      if (domAudit.swRegs.length > 0) {
        logFinding('WARNING', 'ACTIVE_SERVICE_WORKER', {
          profile: label,
          url: targetUrl,
          scopes: domAudit.swRegs,
        });
      }

      if (domAudit.metaRefresh.length > 0) {
        logFinding('CRITICAL', 'META_REFRESH_FOUND', {
          profile: label,
          url: targetUrl,
          metaRefresh: domAudit.metaRefresh,
        });
      }

      for (const sUrl of domAudit.externalScripts) {
        let host = '';
        try { host = new URL(sUrl).hostname; } catch {}
        if (host && !isAllowedHost(host)) {
          logFinding('CRITICAL', 'UNLISTED_SCRIPT_TAG', { profile: label, url: targetUrl, scriptSrc: sUrl });
        }
      }

      for (const fUrl of domAudit.iframes) {
        let host = '';
        try { host = new URL(fUrl).hostname; } catch {}
        if (host && !isAllowedHost(host)) {
          logFinding('CRITICAL', 'UNLISTED_IFRAME_TAG', { profile: label, url: targetUrl, iframeSrc: fUrl });
        }
      }

      for (const inline of domAudit.suspiciousInline) {
        logFinding('WARNING', 'INLINE_SCRIPT_PATTERN', {
          profile: label,
          url: targetUrl,
          ...inline,
        });
      }

      for (const ev of domAudit.hookedEvents) {
        let host = '';
        try { host = new URL(ev.url, targetUrl).hostname; } catch {}
        if (host && !isAllowedHost(host)) {
          logFinding('CRITICAL', 'JS_REDIRECT_HOOKED', {
            profile: label,
            url: targetUrl,
            ...ev,
          });
        }
      }

      for (let r = 1; r <= reloadCount; r++) {
        await page.reload({ waitUntil: 'domcontentloaded', timeout: 20000 });
        await page.waitForTimeout(1500);
        const nowHost = new URL(page.url()).hostname;
        if (!isAllowedHost(nowHost)) {
          logFinding('CRITICAL', 'REDIRECT_ON_RELOAD', {
            profile: label,
            reloadAttempt: r,
            fromUrl: targetUrl,
            landedUrl: page.url(),
          });
          break;
        }
      }
    } catch (err) {
      console.log(`    [Nav Interrupted/Timeout] ${targetUrl} -> Current URL: ${page.url()} (${err.message.split('\n')[0]})`);
    }
  }

  await browser.close();
}

(async () => {
  await auditProfile('Desktop Chrome', {
    userAgent:
      'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
    viewport: { width: 1440, height: 900 },
  });

  await auditProfile('Mobile iPhone', {
    ...devices['iPhone 14'],
  });

  fs.writeFileSync('audit-report.json', JSON.stringify(findings, null, 2));
  console.log(`\nAudit complete. Total findings: ${findings.length}`);
  console.log('Report saved to: ./audit-report.json');
})();
