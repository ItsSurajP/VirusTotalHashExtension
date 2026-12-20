importScripts("sha256.js");

const STREAM_HASH_THRESHOLD = 32 * 1024 * 1024;   // Use streaming hash above 32 MB
const MAX_DIRECT_UPLOAD_BYTES = 32 * 1024 * 1024; // 32 MB limit for /files
const MAX_LARGE_UPLOAD_BYTES = 650 * 1024 * 1024; // 650 MB limit for /files/upload_url
const MAX_POLL_ATTEMPTS = 10;                     // 10 * 30s = 5 minutes max polling
const MAX_CACHE_ENTRIES = 512;                    // LRU hash cache cap
const CACHE_TTL_MS = 24 * 60 * 60 * 1000;         // 24-hour cache TTL to avoid stale verdicts
const MAX_HISTORY_ENTRIES = 100;                  // Scan history cap
const VT_RATE_LIMIT_PER_MIN = 4;                  // Free tier: 4 requests/minute
const VT_DAILY_LIMIT = 500;                       // Free tier: 500 requests/day (UTC)
const VT_WINDOW_MS = 60_500;                      // 60.5s sliding window buffer

const FILTER_CATEGORIES = {
  executables: [".exe", ".msi", ".dmg", ".pkg", ".deb", ".rpm", ".appimage", ".apk", ".dll", ".com", ".scr"],
  scripts: [".js", ".mjs", ".ps1", ".sh", ".bat", ".cmd", ".vbs", ".py", ".rb", ".pl", ".jar"],
  archives: [".zip", ".rar", ".7z", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".iso", ".img"],
  documents: [".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".rtf", ".odt"]
};

const DEFAULT_FILTER_SETTINGS = {
  enableAll: true,
  categories: {
    executables: true,
    scripts: true,
    archives: true,
    documents: true
  },
  customExtensions: ""
};

// Promise queues to serialize outbound VT requests and local storage read-modify-writes
let vtRequestChain = Promise.resolve();
let storageWriteChain = Promise.resolve();

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function getTodayUtc() {
  return new Date().toISOString().slice(0, 10);
}

// Prevents simultaneous downloads from clobbering chrome.storage.local during read-modify-write
function enqueueStorageWrite(task) {
  const next = storageWriteChain.then(task, task);
  storageWriteChain = next.catch(() => {});
  return next;
}

// Opens dashboard.html in a new tab, or focuses an existing dashboard tab
async function openDashboard(onboarding = false) {
  const { dashboardTabId } = await chrome.storage.session.get("dashboardTabId");

  if (dashboardTabId) {
    try {
      const tab = await chrome.tabs.get(dashboardTabId);
      await chrome.tabs.update(tab.id, { active: true });
      await chrome.windows.update(tab.windowId, { focused: true });
      return;
    } catch {
      // Tab was closed; fall through to create a new one
    }
  }

  const url = chrome.runtime.getURL(onboarding ? "dashboard.html?onboarding=1" : "dashboard.html");
  const tab = await chrome.tabs.create({ url });
  await chrome.storage.session.set({ dashboardTabId: tab.id });
}

// First install: initialize default filter settings and open dashboard tab for API key setup
chrome.runtime.onInstalled.addListener(async (details) => {
  const { filterSettings, vtApiKey } = await chrome.storage.local.get(["filterSettings", "vtApiKey"]);
  if (!filterSettings) {
    await chrome.storage.local.set({ filterSettings: DEFAULT_FILTER_SETTINGS });
  }

  if (details.reason === "install" && !vtApiKey) {
    openDashboard(true);
  }
});

// Check whether a downloaded filename matches the user's filter settings
function shouldScanFile(filename, settings = DEFAULT_FILTER_SETTINGS) {
  if (settings.enableAll !== false) return true;

  const lower = filename.toLowerCase();
  const dotIdx = lower.lastIndexOf(".");
  const ext = dotIdx !== -1 ? lower.slice(dotIdx) : "";
  if (!ext) return false;

  const allowed = new Set();
  for (const [cat, exts] of Object.entries(FILTER_CATEGORIES)) {
    if (settings.categories?.[cat]) {
      for (const e of exts) allowed.add(e);
    }
  }

  if (settings.customExtensions) {
    const customList = settings.customExtensions
      .split(/[\s,]+/)
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean)
      .map((s) => (s.startsWith(".") ? s : `.${s}`));
    for (const e of customList) allowed.add(e);
  }

  return allowed.has(ext);
}

// --- 512-Hash LRU Cache with 24-Hour TTL (Serialized) ---
function getCachedHash(hashHex) {
  return enqueueStorageWrite(async () => {
    const { hashCache = {} } = await chrome.storage.local.get("hashCache");
    const entry = hashCache[hashHex];
    if (!entry) return null;

    const now = Date.now();
    // Expire entries older than 24 hours so updated AV detections aren't masked
    if (!entry.cachedAt || now - entry.cachedAt > CACHE_TTL_MS) {
      delete hashCache[hashHex];
      await chrome.storage.local.set({ hashCache });
      return null;
    }

    // Touch lastUsed for LRU ordering
    entry.lastUsed = now;
    await chrome.storage.local.set({ hashCache });
    return entry;
  });
}

function setCachedHash(hashHex, stats) {
  return enqueueStorageWrite(async () => {
    const { hashCache = {} } = await chrome.storage.local.get("hashCache");
    const now = Date.now();

    // Prune expired entries before enforcing the 512-hash cap
    for (const [key, val] of Object.entries(hashCache)) {
      if (!val.cachedAt || now - val.cachedAt > CACHE_TTL_MS) {
        delete hashCache[key];
      }
    }

    hashCache[hashHex] = { stats, cachedAt: now, lastUsed: now };

    // Evict least-recently-used entries if over the 512-hash cap
    const keys = Object.keys(hashCache);
    if (keys.length > MAX_CACHE_ENTRIES) {
      keys.sort((a, b) => (hashCache[a].lastUsed || 0) - (hashCache[b].lastUsed || 0));
      const excess = keys.length - MAX_CACHE_ENTRIES;
      for (let i = 0; i < excess; i++) {
        delete hashCache[keys[i]];
      }
    }

    await chrome.storage.local.set({ hashCache });
  });
}

// --- Scan History (Serialized) ---
function upsertHistoryEntry(entry) {
  return enqueueStorageWrite(async () => {
    const { scanHistory = [] } = await chrome.storage.local.get("scanHistory");
    const idx = scanHistory.findIndex((h) => h.id === entry.id);

    if (idx !== -1) {
      scanHistory[idx] = { ...scanHistory[idx], ...entry };
    } else {
      scanHistory.unshift(entry);
    }

    if (scanHistory.length > MAX_HISTORY_ENTRIES) {
      scanHistory.length = MAX_HISTORY_ENTRIES;
    }

    await chrome.storage.local.set({ scanHistory });
  });
}

// --- Daily API Quota Tracker (UTC, Serialized) ---
function incrementDailyQuota() {
  return enqueueStorageWrite(async () => {
    const today = getTodayUtc();
    const { dailyQuota } = await chrome.storage.local.get("dailyQuota");
    const count = dailyQuota?.date === today ? (dailyQuota.count || 0) + 1 : 1;
    const updated = { date: today, count };
    await chrome.storage.local.set({ dailyQuota: updated });
    return updated;
  });
}

async function getTodayQuotaCount() {
  const today = getTodayUtc();
  const { dailyQuota } = await chrome.storage.local.get("dailyQuota");
  return dailyQuota?.date === today ? (dailyQuota.count || 0) : 0;
}

function classifyStats(stats) {
  if ((stats.malicious || 0) > 0) return "malicious";
  if ((stats.suspicious || 0) > 0) return "suspicious";
  return "clean";
}

// --- Rate-Limited VirusTotal Fetch (4 req/min + 429 retry + Daily Quota Count) ---
function vtFetch(url, options = {}) {
  const run = async () => {
    for (let attempt = 0; attempt < 3; attempt++) {
      const now = Date.now();
      const { vtTimestamps = [] } = await chrome.storage.session.get("vtTimestamps");
      const recent = vtTimestamps.filter((ts) => now - ts < VT_WINDOW_MS);

      // If 4 requests already happened in the last 60s, wait for the oldest slot to expire
      if (recent.length >= VT_RATE_LIMIT_PER_MIN) {
        const waitMs = Math.max(1000, recent[0] + VT_WINDOW_MS - now);
        await sleep(waitMs);
      }

      const freshNow = Date.now();
      const updated = recent.filter((ts) => freshNow - ts < VT_WINDOW_MS);
      updated.push(freshNow);
      await chrome.storage.session.set({ vtTimestamps: updated });

      // Count every outbound request toward today's UTC quota
      await incrementDailyQuota();
      const res = await fetch(url, options);

      if (res.status === 429 && attempt < 2) {
        // Back off 16s on rate limit and retry
        await sleep(16_000);
        continue;
      }
      return res;
    }
  };

  // Chain calls so concurrent downloads wait their turn instead of bursting
  const next = vtRequestChain.then(run, run);
  vtRequestChain = next.catch(() => {});
  return next;
}

// Computes SHA-256 and exact byte size without loading large files into RAM
async function computeFileSha256(fileUrl, knownFileSize) {
  const fileRes = await fetch(fileUrl);
  if (!fileRes.ok) {
    throw new Error(`LOCAL_READ_FAILED:${fileRes.status}`);
  }

  // Fast path: hardware-accelerated Web Crypto for small files (<= 32 MB)
  if (knownFileSize >= 0 && knownFileSize <= STREAM_HASH_THRESHOLD) {
    const buffer = await fileRes.arrayBuffer();
    const hashBuffer = await crypto.subtle.digest("SHA-256", buffer);
    const hashHex = Array.from(new Uint8Array(hashBuffer))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
    return { hashHex, fileSize: buffer.byteLength };
  }

  // Streaming path: chunk-by-chunk with periodic MV3 keep-alive pings for multi-GB files
  const reader = fileRes.body.getReader();
  const hasher = new StreamingSha256();
  let totalBytes = 0;
  let lastKeepAlive = Date.now();

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    totalBytes += value.byteLength;
    hasher.update(value);

    // Prevent MV3 service worker idle termination during long multi-GB hashes
    if (Date.now() - lastKeepAlive > 15_000) {
      await chrome.runtime.getPlatformInfo();
      lastKeepAlive = Date.now();
    }
  }

  return { hashHex: hasher.digestHex(), fileSize: totalBytes };
}

// 1. Download listener: filter, hash locally, check 512-hash cache, then query VirusTotal
chrome.downloads.onChanged.addListener(async (delta) => {
  if (delta.state?.current !== "complete") return;

  const { vtApiKey, filterSettings } = await chrome.storage.local.get(["vtApiKey", "filterSettings"]);
  if (!vtApiKey) return; // Skip scanning silently until an API key is configured

  const [item] = await chrome.downloads.search({ id: delta.id });
  if (!item || !item.filename) return;

  const shortName = item.filename.split(/[\\/]/).pop();

  // Apply user-configured file filtering (Enable All is true by default)
  if (!shouldScanFile(shortName, filterSettings || DEFAULT_FILTER_SETTINGS)) {
    return;
  }

  const historyId = `scan-${delta.id}-${Date.now()}`;

  try {
    // Check file URL access upfront for a clear error instead of a cryptic fetch failure
    const hasFileAccess = await new Promise((resolve) =>
      chrome.extension.isAllowedFileSchemeAccess(resolve)
    );
    if (!hasFileAccess) {
      notify(
        "File Access Disabled",
        `Cannot scan ${shortName}. Enable "Allow access to file URLs" in extension details.`
      );
      await upsertHistoryEntry({
        id: historyId,
        fileName: shortName,
        hash: null,
        status: "error",
        message: "File URL access disabled",
        timestamp: Date.now()
      });
      return;
    }

    // Convert local OS path to a properly encoded file:/// URL
    const normalizedPath = item.filename.replace(/\\/g, "/").replace(/^\/+/, "");
    const encodedPath = normalizedPath
      .split("/")
      .map((segment, index) =>
        index === 0 && /^[a-zA-Z]:$/.test(segment) ? segment : encodeURIComponent(segment)
      )
      .join("/");
    const fileUrl = `file:///${encodedPath}`;

    // Compute SHA-256 (hybrid Web Crypto / Streaming)
    const { hashHex, fileSize } = await computeFileSha256(fileUrl, item.fileSize ?? -1);

    // Check 512-hash local cache (24h TTL) before burning a VirusTotal API request
    const cached = await getCachedHash(hashHex);
    if (cached) {
      await upsertHistoryEntry({
        id: historyId,
        fileName: shortName,
        hash: hashHex,
        status: classifyStats(cached.stats),
        stats: cached.stats,
        cached: true,
        timestamp: Date.now()
      });
      await notifyScanResult(shortName, cached.stats, hashHex, true);
      return;
    }

    // Query VirusTotal API v3 by hash (rate-limited)
    const vtRes = await vtFetch(`https://www.virustotal.com/api/v3/files/${hashHex}`, {
      headers: { "x-apikey": vtApiKey }
    });

    // 404 flow: unknown file
    if (vtRes.status === 404) {
      if (fileSize > MAX_LARGE_UPLOAD_BYTES) {
        const sizeMB = (fileSize / (1024 * 1024)).toFixed(1);
        await upsertHistoryEntry({
          id: historyId,
          fileName: shortName,
          hash: hashHex,
          status: "unknown",
          message: `Unknown (${sizeMB} MB — exceeds VT 650 MB limit)`,
          timestamp: Date.now()
        });
        notify(
          "VirusTotal: Unknown File (Too Large to Upload)",
          `No record found for ${shortName} (${sizeMB} MB). VirusTotal blocks file uploads above 650 MB.`
        );
        return;
      }

      await upsertHistoryEntry({
        id: historyId,
        fileName: shortName,
        hash: hashHex,
        status: "unknown",
        message: "Not found on VirusTotal",
        timestamp: Date.now()
      });

      const notifId = `vt-404-${delta.id}-${Date.now()}`;
      await chrome.storage.session.set({
        [notifId]: { fileUrl, shortName, fileSize, hashHex, historyId }
      });

      chrome.notifications.create(notifId, {
        type: "basic",
        iconUrl: "icons/icon.png",
        title: "VirusTotal: Unknown File",
        message: `No record found for ${shortName}. Upload it for scanning? (Publicly shared on VT)`,
        requireInteraction: true,
        buttons: [
          { title: "Upload to VirusTotal" },
          { title: "Ignore" }
        ]
      });
      return;
    }

    if (vtRes.status === 401 || vtRes.status === 403) {
      await handleScanError(historyId, shortName, hashHex, "Invalid VirusTotal API key (401/403). Update it in the Dashboard.");
      return;
    }

    if (vtRes.status === 429) {
      const todayCount = await getTodayQuotaCount();
      const quotaMsg = todayCount >= VT_DAILY_LIMIT
        ? `Daily VirusTotal quota reached (${todayCount}/${VT_DAILY_LIMIT} UTC). Resets at 00:00 UTC.`
        : "VirusTotal rate limit exceeded (429). Try again shortly.";
      await handleScanError(historyId, shortName, hashHex, quotaMsg);
      return;
    }

    if (!vtRes.ok) {
      await handleScanError(historyId, shortName, hashHex, `VirusTotal API error (HTTP ${vtRes.status}).`);
      return;
    }

    const data = await vtRes.json();
    const stats = data.data.attributes.last_analysis_stats;

    await setCachedHash(hashHex, stats);
    await upsertHistoryEntry({
      id: historyId,
      fileName: shortName,
      hash: hashHex,
      status: classifyStats(stats),
      stats,
      cached: false,
      timestamp: Date.now()
    });
    await notifyScanResult(shortName, stats, hashHex, false);
  } catch (err) {
    console.error("VT Hash Checker failed:", err);
    const msg = err.message?.startsWith("LOCAL_READ_FAILED")
      ? `Could not read ${shortName} (file moved, deleted, or blocked).`
      : `Scan failed for ${shortName}: ${err.message || "Network error"}`;
    await handleScanError(historyId, shortName, null, msg);
  }
});

async function handleScanError(historyId, shortName, hashHex, message) {
  await upsertHistoryEntry({
    id: historyId,
    fileName: shortName,
    hash: hashHex,
    status: "error",
    message,
    timestamp: Date.now()
  });
  notify("VT Hash Checker Error", message);
}

// 2. Notification button clicks: handle both "View on VirusTotal" and 404 Upload/Ignore
chrome.notifications.onButtonClicked.addListener(async (notifId, buttonIndex) => {
  if (notifId.startsWith("vt-res-")) {
    const stored = await chrome.storage.session.get(notifId);
    const meta = stored[notifId];
    chrome.notifications.clear(notifId);
    await chrome.storage.session.remove(notifId);

    if (buttonIndex === 0 && meta?.vtUrl) {
      chrome.tabs.create({ url: meta.vtUrl });
    }
    return;
  }

  if (notifId.startsWith("vt-404-")) {
    const stored = await chrome.storage.session.get(notifId);
    const pending = stored[notifId];

    chrome.notifications.clear(notifId);
    await chrome.storage.session.remove(notifId);

    if (buttonIndex !== 0 || !pending) return;

    const { vtApiKey } = await chrome.storage.local.get("vtApiKey");
    if (!vtApiKey) {
      openDashboard(true);
      return;
    }

    await uploadAndSchedulePoll(pending, vtApiKey);
  }
});

// Clicking the body of a result notification also opens the VirusTotal report
chrome.notifications.onClicked.addListener(async (notifId) => {
  if (!notifId.startsWith("vt-res-")) return;

  const stored = await chrome.storage.session.get(notifId);
  const meta = stored[notifId];
  chrome.notifications.clear(notifId);
  await chrome.storage.session.remove(notifId);

  if (meta?.vtUrl) {
    chrome.tabs.create({ url: meta.vtUrl });
  }
});

// Clean up session storage when notifications are dismissed
chrome.notifications.onClosed.addListener((notifId) => {
  if (notifId.startsWith("vt-404-") || notifId.startsWith("vt-res-")) {
    chrome.storage.session.remove(notifId);
  }
});

// Upload the local file to VirusTotal and start polling its analysis ID
async function uploadAndSchedulePoll({ fileUrl, shortName, fileSize, hashHex, historyId }, vtApiKey) {
  try {
    if (fileSize > MAX_LARGE_UPLOAD_BYTES) {
      notify(
        "Upload Blocked",
        `${shortName} cannot be uploaded—VirusTotal blocks file uploads above 650 MB.`
      );
      return;
    }

    let uploadUrl = "https://www.virustotal.com/api/v3/files";
    if (fileSize > MAX_DIRECT_UPLOAD_BYTES) {
      const urlRes = await vtFetch("https://www.virustotal.com/api/v3/files/upload_url", {
        headers: { "x-apikey": vtApiKey }
      });
      if (!urlRes.ok) throw new Error(`Failed to get upload URL (HTTP ${urlRes.status})`);
      const urlData = await urlRes.json();
      uploadUrl = urlData.data.replace(/^http:\/\//i, "https://");
    }

    const blob = await (await fetch(fileUrl)).blob();
    const formData = new FormData();
    formData.append("file", blob, shortName);

    const uploadRes = await vtFetch(uploadUrl, {
      method: "POST",
      headers: { "x-apikey": vtApiKey },
      body: formData
    });

    if (uploadRes.status === 401 || uploadRes.status === 403) {
      throw new Error("Invalid API key (401/403)");
    }
    if (uploadRes.status === 429) {
      throw new Error("Rate limit or daily quota reached (429)");
    }
    if (!uploadRes.ok) {
      throw new Error(`VT upload failed (HTTP ${uploadRes.status})`);
    }

    const uploadData = await uploadRes.json();
    const analysisId = uploadData.data.id;
    const alarmName = `vt-poll-${analysisId}`;

    await chrome.storage.session.set({
      [alarmName]: { analysisId, shortName, hashHex, historyId, attempts: 0 }
    });

    await upsertHistoryEntry({
      id: historyId,
      fileName: shortName,
      hash: hashHex,
      status: "scanning",
      message: "Uploaded — scanning on VirusTotal...",
      timestamp: Date.now()
    });

    notify("Uploaded to VirusTotal", `Scanning ${shortName}... Results will appear shortly.`);
    chrome.alarms.create(alarmName, { delayInMinutes: 0.5 });
  } catch (err) {
    console.error("VT upload error:", err);
    await handleScanError(historyId, shortName, hashHex, `Upload failed for ${shortName}: ${err.message}`);
  }
}

// 3. Alarm listener: poll VirusTotal until the uploaded file analysis finishes
chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (!alarm.name.startsWith("vt-poll-")) return;

  const stored = await chrome.storage.session.get(alarm.name);
  const job = stored[alarm.name];
  if (!job) return;

  const { vtApiKey } = await chrome.storage.local.get("vtApiKey");
  if (!vtApiKey) {
    await chrome.storage.session.remove(alarm.name);
    return;
  }

  try {
    const res = await vtFetch(`https://www.virustotal.com/api/v3/analyses/${job.analysisId}`, {
      headers: { "x-apikey": vtApiKey }
    });

    if (!res.ok) {
      throw new Error(`VT analysis poll failed (HTTP ${res.status})`);
    }

    const data = await res.json();
    const { status, stats } = data.data.attributes;

    if (status === "completed") {
      await setCachedHash(job.hashHex, stats);
      await upsertHistoryEntry({
        id: job.historyId,
        fileName: job.shortName,
        hash: job.hashHex,
        status: classifyStats(stats),
        stats,
        cached: false,
        message: null,
        timestamp: Date.now()
      });
      await notifyScanResult(job.shortName, stats, job.hashHex, false);
      await chrome.storage.session.remove(alarm.name);
      return;
    }

    if (job.attempts + 1 < MAX_POLL_ATTEMPTS) {
      await chrome.storage.session.set({
        [alarm.name]: { ...job, attempts: job.attempts + 1 }
      });
      chrome.alarms.create(alarm.name, { delayInMinutes: 0.5 });
    } else {
      await upsertHistoryEntry({
        id: job.historyId,
        fileName: job.shortName,
        hash: job.hashHex,
        status: "unknown",
        message: "Scan still pending on VirusTotal",
        timestamp: Date.now()
      });
      notify("VirusTotal Scan Pending", `${job.shortName} is still scanning. Check VT later.`);
      await chrome.storage.session.remove(alarm.name);
    }
  } catch (err) {
    console.error("VT poll error:", err);
    await handleScanError(job.historyId, job.shortName, job.hashHex, `Scan polling failed: ${err.message}`);
    await chrome.storage.session.remove(alarm.name);
  }
});

// Creates a result notification with a "View on VirusTotal" button and suspicious count
async function notifyScanResult(shortName, stats, hashHex, fromCache) {
  const malicious = stats.malicious || 0;
  const suspicious = stats.suspicious || 0;
  const total = malicious + suspicious + (stats.undetected || 0) + (stats.harmless || 0);

  let title = `VirusTotal: ${malicious}/${total} malicious`;
  if (suspicious > 0) {
    title += `, ${suspicious} suspicious`;
  }
  if (fromCache) {
    title += " (Cached)";
  }

  const notifId = `vt-res-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
  const vtUrl = `https://www.virustotal.com/gui/file/${hashHex}`;

  await chrome.storage.session.set({ [notifId]: { vtUrl } });

  chrome.notifications.create(notifId, {
    type: "basic",
    iconUrl: "icons/icon.png",
    title,
    message: `File: ${shortName}`,
    buttons: [{ title: "View on VirusTotal" }]
  });
}

function notify(title, message) {
  chrome.notifications.create({
    type: "basic",
    iconUrl: "icons/icon.png",
    title,
    message
  });
}
