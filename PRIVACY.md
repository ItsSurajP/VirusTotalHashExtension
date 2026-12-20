# Privacy Policy — VT Hash Checker

**Last updated:** December 20, 2026

VT Hash Checker is an unofficial, independent, open-source browser extension that is not affiliated with, endorsed by, or sponsored by VirusTotal or Google.

Your privacy is the core purpose of this extension. It does not operate any developer-owned backend servers, collect analytics, track browsing activity, or sell or share user data with third parties.

## 1. Data Stored Locally on Your Device

All settings and extension data are stored strictly in your browser's local storage (`chrome.storage.local` and `chrome.storage.session`) and are never transmitted to the developer:

- **VirusTotal API Key:** Stored locally in `chrome.storage.local` and sent only to VirusTotal in the `x-apikey` request header when querying or uploading.
- **Filter Settings:** Your file-type filtering preferences (e.g., Enable All, selected categories, custom extensions).
- **Hash Cache:** Up to 512 SHA-256 hashes and their VirusTotal verdict summaries (expires after 24 hours).
- **Scan History:** Up to 100 recent scan entries (file name, SHA-256 hash, verdict counts, status, and timestamp).
- **Daily Quota Counter:** A local count of outbound VirusTotal API requests for the current UTC day.
- **Temporary Session Data:** Short-lived rate-limit timestamps, notification state, active upload-polling job IDs, and pending `404` upload prompts (cleared automatically when the browser session ends or notifications close).

## 2. Data Sent to VirusTotal

The extension communicates directly with the **VirusTotal v3 API** (`https://www.virustotal.com`) using your own API key:

- **Automatic Hash Lookups:** When a download completes, the extension reads the file locally to compute its **SHA-256 hash** and sends **only that hash** to `https://www.virustotal.com/api/v3/files/{hash}`. File contents and file names are not sent during a hash lookup.
- **Opt-In File Uploads (`404` Flow):** If VirusTotal has no record of a hash (`404`) and the file is 650 MB or smaller, the extension prompts you before uploading. **Files are never uploaded unless you explicitly click "Upload to VirusTotal".** If you opt in, the file and its name are sent to VirusTotal (via `/api/v3/files` or `/api/v3/files/upload_url`) and the returned analysis ID is polled until scanning finishes.
  - *Note:* Files uploaded to VirusTotal's public API may be shared with the security community under VirusTotal's own terms and privacy policy. Do not upload confidential or sensitive files.

For details on how VirusTotal processes submitted hashes and files, see the [VirusTotal Privacy Policy](https://cloud.google.com/terms/secops/privacy-notice).

## 3. Permissions Usage

- **`downloads`:** Detects completed downloads and retrieves the local file path so the file can be hashed.
- **`file:///*`:** Allows reading completed local downloads via `fetch()` strictly to compute their SHA-256 hash in-browser (requires manual activation of **Allow access to file URLs** by the user).
- **`https://www.virustotal.com/*`:** Sends hash lookups, user-approved uploads, and scan status polls directly to VirusTotal.
- **`storage`:** Saves your API key, preferences, cache, scan history, and daily quota counter locally.
- **`notifications`:** Displays scan verdicts, error messages, and opt-in upload prompts.
- **`alarms`:** Schedules periodic background checks while waiting for a user-approved upload to finish scanning.

## 4. Your Controls & Data Deletion

You have full control over all stored data at any time:

- Remove your API key, clear the hash cache, or clear scan history directly from the extension **Dashboard**.
- Restrict which file types are scanned using the **File Filtering** settings in the Dashboard.
- Uninstalling the extension immediately deletes all locally stored extension data.

## 5. Changes & Contact

If this privacy policy changes, the updated version will be published in this repository with a revised date above.

For questions or privacy-related issues, please open an issue at:
https://github.com/ItsSurajP/VirusTotalHashExtension/issues