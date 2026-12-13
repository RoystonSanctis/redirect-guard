# redirect-guard

Playwright-based runtime security auditor for detecting cloaked redirects, open-redirect query parameters, suspicious inline scripts, active service workers, and unauthorized third-party script or iframe injections.

## Features

- **Dual-Profile Auditing**: Runs checks in non-headless Desktop Chrome and Mobile iPhone (`iPhone 14`) contexts with `navigator.webdriver` masked to catch user-agent- or headless-evading redirects.
- **Open-Redirect Probes**: Tests common query parameters (`redirect`, `url`, `next`, `returnUrl`, `dest`, `to`) against `https://evil.example.com`.
- **Network & Navigation Monitoring**: Flags unexpected frame navigations, HTTP 3xx redirects to unlisted domains, and outbound requests to non-allowlisted hosts.
- **Client-Side Sink Hooks**: Intercepts `window.open`, `location.assign`, and `location.replace` calls.
- **DOM & Reload Inspection**: Scans for `<meta http-equiv="refresh">`, unlisted `<script src>` / `<iframe src>` tags, suspicious inline script patterns (`eval(`, `fromCharCode`, `atob(`, `document.write(`, `location` assignments), active Service Workers, and reload-gated redirects across repeated reloads.
- **JSON Reporting**: Writes all findings to `./audit-report.json` (excluded from Git via `.gitignore`).

## Setup

```bash
npm install
npx playwright install chromium
```

## Usage

```bash
node redirect-guard.mjs <url1> [url2 ...] [--reloads=5] [--allow=trusted-cdn.com,analytics.com]
```

### Options

- `<url1> [url2 ...]`: One or more `http://` or `https://` URLs to audit. Root domains of the target URLs are automatically allowlisted.
- `--reloads=<n>`: Number of times to reload each page to detect reload-gated redirects (default: `5`).
- `--allow=<domains>`: Comma-separated list of additional trusted domain suffixes (e.g. CDNs or analytics providers).

### Example

```bash
npm run audit -- https://example.com https://example.com/pricing --reloads=5 --allow=googletagmanager.com,google-analytics.com
```

## Custom Site Example

See [`examples/audit-viasocket.mjs`](examples/audit-viasocket.mjs) for an example of a tailored audit script with custom target URLs, auth/routing open-redirect probes, and an expanded domain allowlist.

```bash
node examples/audit-viasocket.mjs
```
