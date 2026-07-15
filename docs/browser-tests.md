# Real-browser extension tests

PhishLens includes Playwright smoke tests that load `extension/dist` as an unpacked extension in a real Brave browser profile. The suite verifies:

- the popup renders at a minimum width of 420 pixels without horizontal clipping;
- settings render and local-only switches persist through extension storage;
- two saved investigations render and compare in the history screen; and
- a sanitized saved investigation, evidence, and coverage render in the report screen.

## Run on Windows

Install project dependencies once, then run:

```powershell
npm run test:e2e
```

The launcher checks these Brave locations in order:

1. `C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe`
2. `C:\Program Files (x86)\BraveSoftware\Brave-Browser\Application\brave.exe`
3. `%LOCALAPPDATA%\BraveSoftware\Brave-Browser\Application\brave.exe`

Use a different Chromium-family executable with:

```powershell
$env:PHISHLENS_BROWSER_PATH = "C:\path\to\browser.exe"
npm run test:e2e
```

For a visible browser window:

```powershell
$env:PHISHLENS_HEADED = "1"
npm run test:e2e
```

The suite uses a fresh temporary browser profile and removes it after the run. It does not touch the user's normal Brave profile or installed extensions.

## Optional active-tab scan

Browser toolbar popups are native browser UI, so Playwright cannot reliably click the PhishLens toolbar icon. A best-effort test can ask newer Brave versions to open the real action popup programmatically:

```powershell
$env:PHISHLENS_E2E_ACTION_SCAN = "1"
$env:PHISHLENS_HEADED = "1"
npm run test:e2e
```

That test serves its HTML entirely through Playwright routing; it does not contact `phishlens.test` or any other server. It skips with an explicit reason if Brave requires a human toolbar gesture or does not expose the native popup as a Playwright page target. The regular smoke tests remain deterministic and still exercise the real built extension in Brave.
