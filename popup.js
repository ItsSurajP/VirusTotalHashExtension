const dashboardBtn = document.getElementById("dashboardBtn");
const filterSummary = document.getElementById("filterSummary");
const cacheSummary = document.getElementById("cacheSummary");
const quotaSummary = document.getElementById("quotaSummary");
const apiKeyWarning = document.getElementById("apiKeyWarning");
const fileAccessWarning = document.getElementById("fileAccessWarning");
const historyListEl = document.getElementById("historyList");

dashboardBtn.addEventListener("click", () => {
  chrome.tabs.create({ url: chrome.runtime.getURL("dashboard.html") });
});

chrome.extension.isAllowedFileSchemeAccess((isAllowed) => {
  if (!isAllowed) fileAccessWarning.style.display = "block";
});

function getTodayUtc() {
  return new Date().toISOString().slice(0, 10);
}

function updateQuotaDisplay(dailyQuota) {
  const count = dailyQuota?.date === getTodayUtc() ? (dailyQuota.count || 0) : 0;
  quotaSummary.textContent = `Today: ${count}/500`;
  quotaSummary.style.color = count >= 500 ? "#f87171" : "#a1a1aa";
}

function formatBadge(entry) {
  if (entry.stats) {
    const m = entry.stats.malicious || 0;
    const s = entry.stats.suspicious || 0;
    const total = m + s + (entry.stats.undetected || 0) + (entry.stats.harmless || 0);
    if (m > 0) return { text: `${m}/${total}`, cls: "badge-malicious" };
    if (s > 0) return { text: `${s} susp`, cls: "badge-suspicious" };
    return { text: `0/${total}`, cls: "badge-clean" };
  }
  const map = {
    unknown: { text: "404", cls: "badge-unknown" },
    scanning: { text: "Scanning", cls: "badge-scanning" },
    error: { text: "Error", cls: "badge-error" }
  };
  return map[entry.status] || { text: entry.status, cls: "badge-unknown" };
}

function renderHistory(history) {
  historyListEl.textContent = "";
  const recent = history.slice(0, 10);

  if (!recent.length) {
    const empty = document.createElement("div");
    empty.className = "empty";
    empty.textContent = "No recent scans yet.";
    historyListEl.appendChild(empty);
    return;
  }

  for (const entry of recent) {
    const row = document.createElement("div");
    row.className = "history-item";

    const main = document.createElement("div");
    main.className = "history-main";

    const name = document.createElement("div");
    name.className = "history-name";
    name.textContent = entry.fileName;

    const sub = document.createElement("div");
    sub.className = "history-sub";
    const timeStr = new Date(entry.timestamp).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    sub.textContent = entry.cached ? `${timeStr} • Cached` : (entry.message ? `${timeStr} • ${entry.message}` : timeStr);

    main.appendChild(name);
    main.appendChild(sub);

    const right = document.createElement("div");
    right.className = "right";

    const badgeInfo = formatBadge(entry);
    const badge = document.createElement("span");
    badge.className = `badge ${badgeInfo.cls}`;
    badge.textContent = badgeInfo.text;
    right.appendChild(badge);

    if (entry.hash && entry.status !== "error") {
      const link = document.createElement("a");
      link.className = "vt-link";
      link.href = `https://www.virustotal.com/gui/file/${entry.hash}`;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      link.textContent = "VT";
      right.appendChild(link);
    }

    row.appendChild(main);
    row.appendChild(right);
    historyListEl.appendChild(row);
  }
}

async function loadPopup() {
  const { vtApiKey, filterSettings, hashCache = {}, scanHistory = [], dailyQuota } =
    await chrome.storage.local.get(["vtApiKey", "filterSettings", "hashCache", "scanHistory", "dailyQuota"]);

  apiKeyWarning.style.display = vtApiKey ? "none" : "block";
  const allEnabled = !filterSettings || filterSettings.enableAll !== false;
  filterSummary.textContent = allEnabled ? "Filter: All" : "Filter: Custom";
  cacheSummary.textContent = `Cache: ${Object.keys(hashCache).length}/512`;
  updateQuotaDisplay(dailyQuota);

  renderHistory(scanHistory);
}

chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== "local") return;
  if (changes.scanHistory) renderHistory(changes.scanHistory.newValue || []);
  if (changes.hashCache) {
    cacheSummary.textContent = `Cache: ${Object.keys(changes.hashCache.newValue || {}).length}/512`;
  }
  if (changes.dailyQuota) {
    updateQuotaDisplay(changes.dailyQuota.newValue);
  }
});

loadPopup();