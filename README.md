# VT Hash Checker

A privacy-first Manifest V3 Chromium extension that automatically hashes downloaded files locally (SHA-256) and checks them against the [VirusTotal v3 API](https://docs.virustotal.com/reference/overview)—without uploading your files by default.

## Why?

Most VirusTotal browser extensions upload downloaded files for scanning, which risks leaking private documents, invoices, or internal builds. **VT Hash Checker** computes the SHA-256 hash locally in the browser and only sends the hash to VirusTotal. Files are never uploaded unless VirusTotal has no record of the hash (`404`) and you explicitly opt in.

## Features

- **Privacy-First Hash Lookups:** Computes SHA-256 locally and queries `/api/v3/files/{hash}`—your files never leave your machine by default.
- **Hybrid Large-File Hashing:** Uses hardware-accelerated Web Crypto (`crypto.subtle`) for files ≤ 32 MB and switches to a zero-dependency streaming SHA-256 implementation (`sha256.js`) for larger files, keeping memory usage flat even on multi-gigabyte ISOs.
- **Opt-In Upload on Unknown Files (`404`):** Prompts you with **Upload to VirusTotal** or **Ignore** when a hash isn't found. Supports standard uploads (≤ 32 MB) and VirusTotal's large-file upload endpoint (up to 650 MB), polls results automatically via `chrome.alarms`, and clearly notifies you when a file exceeds VirusTotal's 650 MB upload cap.
- **Actionable Notifications:** Surfaces both `malicious` and `suspicious` engine counts, with a **View on VirusTotal** button (and clickable body) that opens the full report directly.
- **512-Hash LRU Cache (24h TTL):** Caches scan verdicts locally in `chrome.storage.local` to avoid burning API quota on repeat downloads, while expiring entries after 24 hours so updated AV detections aren't masked.
- **Rate-Limit & Daily Quota Handling:** Serializes outbound API calls to respect VirusTotal's free-tier limit (4 requests/minute) with automatic `429` backoff, and tracks daily usage against the 500 requests/day (UTC) quota.
- **Configurable File Filtering:** Scans all downloads by default (**Enable All**), or lets you restrict scans to specific categories (Executables, Scripts, Archives, Documents) and custom extensions.
- **Dashboard & Toolbar Popup:** Opens a full Dashboard tab on first install for API key setup, filter settings, cache controls, and scan history (up to 100 entries). The toolbar popup shows recent scans, active filter mode, cache usage, and daily quota at a glance.

## Installation (Unpacked)

1. Clone or download this repository:
   ```bash
   git clone https://github.com/ItsSurajP/VirusTotalHashExtension.git
   ```
2. Open `chrome://extensions` (or `edge://extensions`, `brave://extensions`) in your Chromium browser.
3. Enable **Developer mode** in the top-right corner.
4. Click **Load unpacked** and select the project folder.
5. On first install, the **Dashboard** tab will open automatically:
   - Paste your free or premium [VirusTotal API key](https://www.virustotal.com/gui/my-apikey) and click **Save Key**.
6. Go back to `chrome://extensions`, click **Details** on **VT Hash Checker**, and toggle on **Allow access to file URLs**.
   - *This step is required so the extension can read completed downloads locally to compute their SHA-256 hash.*

## Testing

- **Known detection:** Download the standard [EICAR test file](https://www.eicar.org/download-anti-malware-testfile/) (`eicar.com.txt`). VirusTotal already indexes its hash, so you should immediately receive a malicious detection notification with a link to the report.
- **Unknown file (`404`) flow:** Download any newly created unique file (e.g., a small text file with a random string). You should receive a two-button notification offering **Upload to VirusTotal** or **Ignore**.
- **Cache hit:** Re-download the EICAR test file—the second notification should appear immediately labeled `(Cached)` without incrementing your daily API quota.

## Project Structure

```text
vt-hash-checker/
├── manifest.json     # Manifest V3 configuration and permissions
├── background.js     # Download listener, rate limiter, 512-hash cache, 404 upload & polling
├── sha256.js         # Zero-dependency streaming SHA-256 (FIPS 180-4) with BigInt bit-length
├── dashboard.html    # Full-tab settings, filtering, and scan history UI
├── dashboard.js      # Dashboard state management and live storage updates
├── popup.html        # Compact toolbar popup UI
├── popup.js          # Popup rendering and status indicators
└── icon.png          # Extension icon (128x128 PNG)
```

## Permissions Explained

| Permission | Purpose |
| :--- | :--- |
| `downloads` | Detect completed downloads and resolve their local file paths. |
| `file:///*` | Read downloaded files locally via `fetch()` to compute SHA-256 hashes (requires manual user opt-in via **Allow access to file URLs**). |
| `[https://www.virustotal.com/](https://www.virustotal.com/)*` | Query file hashes, upload opted-in unknown files, and poll analysis status via VirusTotal API v3. |
| `storage` | Store your API key, filter preferences, 512-hash LRU cache, scan history, and daily quota counter locally. |
| `notifications` | Display scan verdicts, error messages, and opt-in upload prompts. |
| `alarms` | Wake the MV3 service worker every 30 seconds to poll VirusTotal while an uploaded file is being analyzed. |

## Limitations & Notes

- **Bring Your Own API Key:** Requires your own VirusTotal API key (free Public API keys are limited to 4 requests/minute and 500 requests/day for non-commercial use).
- **Public Uploads:** If you choose to click **Upload to VirusTotal** on a `404` prompt, that file is submitted to VirusTotal and shared with the security community—avoid uploading sensitive or confidential files.
- **650 MB Upload Cap:** Files larger than 650 MB are still hashed and checked by hash, but cannot be uploaded to VirusTotal if unknown.

## License

GNU GPL 3.0 License
