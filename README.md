# VT Hash Checker

[![Available in the Chrome Web Store](https://img.shields.io/badge/Chrome%20Web%20Store-Available-4285F4?style=for-the-badge&logo=googlechrome&logoColor=white)](https://chromewebstore.google.com/detail/vt-hash-checker/afnbgadlpmpgmkmoopboldoehiogakne)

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

## Installation

### Option 1: Chrome Web Store (Recommended)

[![Install from Chrome Web Store](https://img.shields.io/badge/Chrome%20Web%20Store-Install%20Extension-4285F4?style=for-the-badge&logo=googlechrome&logoColor=white)](https://chromewebstore.google.com/detail/vt-hash-checker/afnbgadlpmpgmkmoopboldoehiogakne)

Install directly in Chrome, Brave, Edge, or any other Chromium-based browser from the [Chrome Web Store](https://chromewebstore.google.com/detail/vt-hash-checker/afnbgadlpmpgmkmoopboldoehiogakne).

### Option 2: Download the Release ZIP
1. Download `vt-hash-checker-v0.4.zip` from the [Latest Release](https://github.com/ItsSurajP/VirusTotalHashExtension/releases/latest) page.
2. Extract the ZIP archive to a permanent folder on your computer (deleting or moving the folder later will break the extension).
3. Open `chrome://extensions` (or `edge://extensions` / `brave://extensions`) and enable **Developer mode**.
4. Click **Load unpacked** and select the extracted folder (the one containing `manifest.json`).

### Option 3: Clone from Source
```bash
git clone [https://github.com/ItsSurajP/VirusTotalHashExtension.git](https://github.com/ItsSurajP/VirusTotalHashExtension.git)
```

## Post-Installation Setup

Complete these steps after installing the extension so it can hash downloads and query VirusTotal automatically.

### 1. Enable Local File Access (Required)

Chromium blocks extensions from reading local files on disk by default.

1. Open `chrome://extensions` (or `edge://extensions` / `brave://extensions`).
2. Find **VT Hash Checker** and click **Details**.
3. Toggle on **Allow access to file URLs**.

### 2. Add Your VirusTotal API Key (Required)

1. Sign in to [VirusTotal](https://www.virustotal.com/) and copy your free v3 API key from your [API Key page](https://www.virustotal.com/gui/my-apikey).
2. Click the **VT Hash Checker** icon in your toolbar → **Open Dashboard**.
3. Paste your API key and save it. Your key stays in local browser storage and is only sent directly to `https://www.virustotal.com`.

### 3. Pin the Extension Icon (Recommended)

Click the puzzle-piece **Extensions** icon in your browser toolbar and click the **pin** icon next to **VT Hash Checker** for quick access to recent verdicts, quota status, and the Dashboard.

### 4. Review Filtering & Upload Preferences (Optional)

From the **Dashboard**, you can tailor how downloads are checked:

- **File-type filtering:** Leave set to scan all downloads, or restrict checks to specific file categories and custom extensions (useful for saving daily API quota).
- **Daily quota:** Free VirusTotal API keys default to **500 requests/day** (UTC). The extension tracks usage automatically and caches hashes for 24 hours (up to 512 entries) to avoid duplicate lookups.
- **Unknown (`404`) files:** When a hash isn't on VirusTotal and the file is 650 MB or smaller, you'll get a prompt asking whether you want to upload it. Nothing is uploaded unless you explicitly click to do so.

### 5. Quick Sanity Check

Download a small harmless file (like a plain text file or PDF) to confirm the notification appears with a verdict or `404` prompt. Make sure desktop notifications are enabled for your browser in your OS settings if you don't see the popup.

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
| `https://www.virustotal.com/*` | Query file hashes, upload opted-in unknown files, and poll analysis status via VirusTotal API v3. |
| `storage` | Store your API key, filter preferences, 512-hash LRU cache, scan history, and daily quota counter locally. |
| `notifications` | Display scan verdicts, error messages, and opt-in upload prompts. |
| `alarms` | Wake the MV3 service worker every 30 seconds to poll VirusTotal while an uploaded file is being analyzed. |

## Limitations & Notes

- **Bring Your Own API Key:** Requires your own VirusTotal API key (free Public API keys are limited to 4 requests/minute and 500 requests/day for non-commercial use).
- **Public Uploads:** If you choose to click **Upload to VirusTotal** on a `404` prompt, that file is submitted to VirusTotal and shared with the security community—avoid uploading sensitive or confidential files.
- **650 MB Upload Cap:** Files larger than 650 MB are still hashed and checked by hash, but cannot be uploaded to VirusTotal if unknown.

## License

GNU GPL 3.0 License
