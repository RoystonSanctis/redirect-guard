import { chromium, devices } from 'playwright';
import fs from 'fs';

// 1. Add any old blog/help URLs you and your colleague refreshed here:
const TARGET_URLS = [
  'https://viasocket.com/',
  'https://viasocket.com/features',
  'https://viasocket.com/pricing',
  'https://viasocket.com/integrations',
  'https://viasocket.com/blogs/viasocket-mcp-vs-zapier-mcp',
  'https://flow.viasocket.com/integrations?_gl=1*1756v75*_gcl_au*MTExNjkyMDY1MC4xNzk3MTQ4Njg1',
  'https://flow.viasocket.com/',
];

// 2. Open-redirect vulnerability probes on common auth/routing endpoints:
const OPEN_REDIRECT_PROBES = [
  'https://viasocket.com/login?redirect=https://evil.example.com',
  'https://viasocket.com/signup?redirect=https://evil.example.com',
  'https://viasocket.com/auth?next=https://evil.example.com',
  'https://flow.viasocket.com/login?redirect=https://evil.example.com',
  'https://flow.viasocket.com/integrations?redirect=https://evil.example.com',
  'https://flow.viasocket.com/integrations?url=https://evil.example.com',
  'https://flow.viasocket.com/integrations?returnUrl=https://evil.example.com',
];

// 3. Known legitimate domains for viaSocket / Walkover / MSG91 / analytics:
const KNOWN_DOMAIN_SUFFIXES = [
  'viasocket.com',
  'msg91.com',
  'walkover.in',
  'gtwy.ai',
  'sokt.io',
  'embarko.app',
  '36blocks.com',
  'thingsofbrand.com',
  'google.com',
  'google.co.in',
  'google.ch',
  'googleapis.com',
  'gstatic.com',
  'googletagmanager.com',
  'google-analytics.com',
  'googleadservices.com',
  'doubleclick.net',
  'googlesyndication.com',
  'youtube.com',
  'youtube-nocookie.com',
  'linkedin.com',
  'twitter.com',
  'ads-twitter.com',
  'clarity.ms',
  'bing.com',
  'openai.com',
  'redditstatic.com',
  'cloudflare.com',
  'cloudflareinsights.com',
  'sentry.io',
  'sentry-cdn.com',
  'cdnjs.cloudflare.com',
  'wikimedia.org',
  'flaticon.com',
  'hugeicons.com',
  'uxwing.com',
  'cal.id',
  'g2.com',
  'capterra.com',
  'discord.com'
];

function isKnownHost(hostname) {
  if (!hostname) return true;
  return KNOWN_DOMAIN_SUFFIXES.some(
    (suffix) => hostname === suffix || hostname.endsWith('.' + suffix)
  );
}

const findings = [];
function logFinding(severity, category, detail) {
  const entry = { time: new Date().toISOString(), severity, category, ...detail };
  findings.push(entry);
  const icon = severity === 'CRITICAL' ? '🚨' : '⚠️';
  console.log(`${icon} [${severity}] ${category}: ${JSON.stringify(detail)}`);
}

async function auditProfile(label, contextOptions) {
  console.log(`\n======================================================`);
  console.log(`🔍 Auditing Profile: ${label}`);
  console.log(`======================================================`);

  // Launch visible Chrome (headless: false) to bypass headless-evading malware
  const browser = await chromium.launch({
    channel: 'chrome',
    headless: false,
    args: ['--disable-blink-features=AutomationControlled'],
  });

  const context = await browser.newContext(contextOptions);

  // Mask navigator.webdriver & hook client-side navigation/injection sinks
  await context.addInitScript(() => {
    Object.defineProperty(navigator, 'webdriver', { get: () => undefined });

    // Hook window.open
    const origOpen = window.open;
    window.open = function (...args) {
      window.__auditEvents = window.__auditEvents || [];
      window.__auditEvents.push({ type: 'window.open', url: String(args[0] || ''), stack: new Error().stack });
      return origOpen.apply(this, args);
    };

    // Hook location.assign / location.replace
    const origAssign = window.location.assign.bind(window.location);
    window.location.assign = function (url) {
      window.__auditEvents = window.__auditEvents || [];
      window.__auditEvents.push({ type: 'location.assign', url: String(url), stack: new Error().stack });
      return origAssign(url);
    };

    const origReplace = window.location.replace.bind(window.location);
    window.location.replace = function (url) {
      window.__auditEvents = window.__auditEvents || [];
      window.__auditEvents.push({ type: 'location.replace', url: String(url), stack: new Error().stack });
      return origReplace(url);
    };
  });

  const page = await context.newPage();

  // Monitor all top-level and subframe navigations
  page.on('framenavigated', (frame) => {
    const url = frame.url();
    let host = '';
    try { host = new URL(url).hostname; } catch { }
    if (host && !isKnownHost(host)) {
      logFinding('CRITICAL', 'UNEXPECTED_NAVIGATION', {
        profile: label,
        isMainFrame: frame === page.mainFrame(),
        destinationUrl: url,
      });
    }
  });

  // Monitor all HTTP 3xx redirects
  page.on('response', (res) => {
    const status = res.status();
    if (status >= 300 && status < 400) {
      const loc = res.headers()['location'] || '';
      let destHost = '';
      try { destHost = new URL(loc, res.url()).hostname; } catch { }
      if (destHost && !isKnownHost(destHost)) {
        logFinding('CRITICAL', 'HTTP_REDIRECT_TO_UNKNOWN_DOMAIN', {
          profile: label,
          status,
          from: res.url(),
          to: loc,
        });
      }
    }
  });

  // Monitor every outbound network request for unknown third-party scripts/domains
  page.on('request', (req) => {
    const url = req.url();
    let host = '';
    try { host = new URL(url).hostname; } catch { }
    if (host && !isKnownHost(host)) {
      logFinding('WARNING', 'UNKNOWN_THIRD_PARTY_REQUEST', {
        profile: label,
        resourceType: req.resourceType(),
        url,
        referer: req.headers()['referer'] || 'none',
      });
    }
  });

  // Step A: Test Open Redirect Probes
  console.log(`\n  [1/3] Testing Open-Redirect Query Parameters...`);
  for (const probe of OPEN_REDIRECT_PROBES) {
    try {
      await page.goto(probe, { waitUntil: 'domcontentloaded', timeout: 15000 });
      await page.waitForTimeout(1000);
      const landedHost = new URL(page.url()).hostname;
      if (landedHost === 'evil.example.com' || !isKnownHost(landedHost)) {
        logFinding('CRITICAL', 'OPEN_REDIRECT_VULNERABILITY', {
          profile: label,
          probe,
          landedUrl: page.url(),
        });
      }
    } catch { }
  }

  // Step B: Visit pages with Google Referer, inspect DOM/ServiceWorkers, and reload repeatedly
  console.log(`\n  [2/3] Scanning Pages, Service Workers, Injected Scripts & Reload Behavior...`);
  for (const targetUrl of TARGET_URLS) {
    console.log(`    -> Visiting: ${targetUrl}`);
    try {
      await page.goto(targetUrl, {
        waitUntil: 'domcontentloaded',
        referer: 'https://www.google.com/',
        timeout: 20000,
      });
      await page.waitForTimeout(2500);

      // Check Service Workers & DOM for suspicious scripts/iframes/meta-refresh
      const domAudit = await page.evaluate(async () => {
        const swRegs = navigator.serviceWorker
          ? (await navigator.serviceWorker.getRegistrations()).map((r) => r.scope)
          : [];

        const externalScripts = Array.from(document.querySelectorAll('script[src]')).map((s) => s.src);
        const iframes = Array.from(document.querySelectorAll('iframe[src]')).map((f) => f.src);
        const metaRefresh = Array.from(document.querySelectorAll('meta[http-equiv="refresh" i]')).map(
          (m) => m.getAttribute('content')
        );

        // Scan inline scripts for obfuscation or dynamic location jumps
        const suspiciousInline = [];
        document.querySelectorAll('script:not([src])').forEach((s, idx) => {
          const code = s.textContent || '';
          if (/(eval\(|fromCharCode|atob\(|document\.write\(|window\.location\s*=|location\.href\s*=)/i.test(code)) {
            suspiciousInline.push({
              index: idx,
              snippet: code.trim().slice(0, 220),
            });
          }
        });

        return {
          swRegs,
          externalScripts,
          iframes,
          metaRefresh,
          suspiciousInline,
          hookedEvents: window.__auditEvents || [],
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
        logFinding('CRITICAL', 'META_REFRESH_TAG_FOUND', {
          profile: label,
          url: targetUrl,
          metaRefresh: domAudit.metaRefresh,
        });
      }

      for (const sUrl of domAudit.externalScripts) {
        let host = '';
        try { host = new URL(sUrl).hostname; } catch { }
        if (host && !isKnownHost(host)) {
          logFinding('CRITICAL', 'UNKNOWN_SCRIPT_TAG', { profile: label, url: targetUrl, scriptSrc: sUrl });
        }
      }

      for (const fUrl of domAudit.iframes) {
        let host = '';
        try { host = new URL(fUrl).hostname; } catch { }
        if (host && !isKnownHost(host)) {
          logFinding('CRITICAL', 'UNKNOWN_IFRAME_TAG', { profile: label, url: targetUrl, iframeSrc: fUrl });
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
        try { host = new URL(ev.url, targetUrl).hostname; } catch { }
        if (host && !isKnownHost(host)) {
          logFinding('CRITICAL', 'JS_REDIRECT_INTERCEPTED', {
            profile: label,
            url: targetUrl,
            ...ev,
          });
        }
      }

      // Reload 5 times to catch reload-gated scripts
      for (let r = 1; r <= 5; r++) {
        await page.reload({ waitUntil: 'domcontentloaded', timeout: 20000 });
        await page.waitForTimeout(1500);
        const nowHost = new URL(page.url()).hostname;
        if (!isKnownHost(nowHost)) {
          logFinding('CRITICAL', 'REDIRECT_TRIGGERED_ON_RELOAD', {
            profile: label,
            reloadAttempt: r,
            fromUrl: targetUrl,
            landedUrl: page.url(),
          });
          break;
        }
      }
    } catch (err) {
      console.log(`    (Timeout/nav note on ${targetUrl}: ${err.message.split('\n')[0]})`);
    }
  }

  await browser.close();
}

(async () => {
  await auditProfile('Desktop Chrome (Non-Headless)', {
    userAgent:
      'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
    viewport: { width: 1440, height: 900 },
  });

  await auditProfile('Mobile iPhone (Non-Headless)', {
    ...devices['iPhone 14'],
  });

  fs.writeFileSync('audit-report.json', JSON.stringify(findings, null, 2));
  console.log(`\n======================================================`);
  console.log(`✅ Audit Complete. Total Findings: ${findings.length}`);
  console.log(`📄 Full JSON saved to: ./audit-report.json`);
  console.log(`======================================================`);
})();
