const apiKeyInput = document.getElementById("apiKey");
const saveKeyBtn = document.getElementById("saveKeyBtn");
const clearKeyBtn = document.getElementById("clearKeyBtn");
const keyStatus = document.getElementById("keyStatus");

const onboardingBanner = document.getElementById("onboardingBanner");
const fileAccessWarning = document.getElementById("fileAccessWarning");
const quotaSummary = document.getElementById("quotaSummary");
const cacheSummary = document.getElementById("cacheSummary");

const enableAllCheckbox = document.getElementById("enableAll");
const filterOptionsEl = document.getElementById("filterOptions");
const customExtensionsInput = document.getElementById("customExtensions");
const saveFiltersBtn = document.getElementById("saveFiltersBtn");
const clearCacheBtn = document.getElementById("clearCacheBtn");
const filterStatus = document.getElementById("filterStatus");

const historyListEl = document.getElementById("historyList");
const clearHistoryBtn = document.getElementById("clearHistoryBtn");

const CATEGORY_IDS = ["executables", "scripts", "archives", "documents"];

const isOnboarding = new URLSearchParams(window.location.search).get("onboarding") === "1";
if (isOnboarding) {
  onboardingBanner.style.display = "block";
}

chrome.extension.isAllowedFileSchemeAccess((isAllowed) => {
  if (!isAllowed) {
    fileAccessWarning.style.display = "block";
  }
});

function getTodayUtc() {
  return new Date().toISOString().slice(0, 10);
}

function updateQuotaDisplay(dailyQuota) {
  const count = dailyQuota?.date === getTodayUtc() ? (dailyQuota.count || 0) : 0;
  quotaSummary.textContent = `Today: ${count} / 500 (UTC)`;
  quotaSummary.style.color = count >= 500 ? "#f87171" : "#a1a1aa";
}

function updateFilterUiState() {
  filterOptionsEl.classList.toggle("disabled", enableAllCheckbox.checked);
}

enableAllCheckbox.addEventListener("change", updateFilterUiState);

async function loadState() {
  const { vtApiKey, filterSettings, hashCache = {}, scanHistory = [], dailyQuota } =
    await chrome.storage.local.get(["vtApiKey", "filterSettings", "hashCache", "scanHistory", "dailyQuota"]);

  if (vtApiKey) {
    apiKeyInput.value = vtApiKey;
  }

  const settings = filterSettings || {
    enableAll: true,
    categories: { executables: true, scripts: true, archives: true, documents: true },
    customExtensions: ""
  };

  enableAllCheckbox.checked = settings.enableAll !== false;
  for (const cat of CATEGORY_IDS) {
    document.getElementById(`cat-${cat}`).checked = settings.categories?.[cat] !== false;
  }
  customExtensionsInput.value = settings.customExtensions || "";
  updateFilterUiState();

  updateQuotaDisplay(dailyQuota);
  cacheSummary.textContent = `Cache: ${Object.keys(hashCache).length} / 512 (24h TTL)`;
  renderHistory(scanHistory);
}

saveKeyBtn.addEventListener("click", async () => {
  const key = apiKeyInput.value.trim();
  if (!key) {
    keyStatus.style.color = "#f87171";
    keyStatus.textContent = "Please enter an API key.";
    return;
  }

  if (!/^[a-fA-F0-9]{64}$/.test(key)) {
    keyStatus.style.color = "#fde047";
    keyStatus.textContent = "Saved, though VirusTotal API keys are normally 64 hex characters.";
  } else {
    keyStatus.style.color = "#4ade80";
    keyStatus.textContent = "API key saved.";
  }

  await chrome.storage.local.set({ vtApiKey: key });
  onboardingBanner.style.display = "none";
});

clearKeyBtn.addEventListener("click", async () => {
  await chrome.storage.local.remove("vtApiKey");
  apiKeyInput.value = "";
  keyStatus.style.color = "#a1a1aa";
  keyStatus.textContent = "API key cleared.";
});

saveFiltersBtn.addEventListener("click", async () => {
  const categories = {};
  for (const cat of CATEGORY_IDS) {
    categories[cat] = document.getElementById(`cat-${cat}`).checked;
  }

  await chrome.storage.local.set({
    filterSettings: {
      enableAll: enableAllCheckbox.checked,
      categories,
      customExtensions: customExtensionsInput.value.trim()
    }
  });

  filterStatus.style.color = "#4ade80";
  filterStatus.textContent = "Filter settings saved.";
});

clearCacheBtn.addEventListener("click", async () => {
  await chrome.storage.local.set({ hashCache: {} });
  cacheSummary.textContent = "Cache: 0 / 512 (24h TTL)";
  filterStatus.style.color = "#a1a1aa";
  filterStatus.textContent = "Hash cache cleared.";
});

clearHistoryBtn.addEventListener("click", async () => {
  await chrome.storage.local.set({ scanHistory: [] });
  renderHistory([]);
});

function formatBadge(entry) {
  if (entry.stats) {
    const m = entry.stats.malicious || 0;
    const s = entry.stats.suspicious || 0;
    const total = m + s + (entry.stats.undetected || 0) + (entry.stats.harmless || 0);
    if (m > 0) return { text: `${m}/${total} Malicious`, cls: "badge-malicious" };
    if (s > 0) return { text: `${s}/${total} Suspicious`, cls: "badge-suspicious" };
    return { text: `0/${total} Clean`, cls: "badge-clean" };
  }
  const map = {
    unknown: { text: "Unknown (404)", cls: "badge-unknown" },
    scanning: { text: "Scanning...", cls: "badge-scanning" },
    error: { text: "Error", cls: "badge-error" }
  };
  return map[entry.status] || { text: entry.status, cls: "badge-unknown" };
}

function renderHistory(history) {
  historyListEl.textContent = "";

  if (!history.length) {
    const empty = document.createElement("div");
    empty.className = "empty";
    empty.textContent = "No scans recorded yet.";
    historyListEl.appendChild(empty);
    return;
  }

  for (const entry of history) {
    const row = document.createElement("div");
    row.className = "history-item";

    const main = document.createElement("div");
    main.className = "history-main";

    const name = document.createElement("div");
    name.className = "history-name";
    name.textContent = entry.fileName;

    const sub = document.createElement("div");
    sub.className = "history-sub";
    const timeStr = new Date(entry.timestamp).toLocaleString();
    const parts = [timeStr];
    if (entry.cached) parts.push("Cached");
    if (entry.hash) parts.push(`SHA-256: ${entry.hash.slice(0, 16)}…`);
    if (entry.message) parts.push(entry.message);
    sub.textContent = parts.join(" • ");

    main.appendChild(name);
    main.appendChild(sub);

    const actions = document.createElement("div");
    actions.className = "history-actions";

    const badgeInfo = formatBadge(entry);
    const badge = document.createElement("span");
    badge.className = `badge ${badgeInfo.cls}`;
    badge.textContent = badgeInfo.text;
    actions.appendChild(badge);

    if (entry.hash && entry.status !== "error") {
      const link = document.createElement("a");
      link.className = "vt-link";
      link.href = `https://www.virustotal.com/gui/file/${entry.hash}`;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      link.textContent = "VT Report";
      actions.appendChild(link);
    }

    row.appendChild(main);
    row.appendChild(actions);
    historyListEl.appendChild(row);
  }
}

// Keep history, cache count, and daily quota updated live while dashboard is open
chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== "local") return;
  if (changes.scanHistory) renderHistory(changes.scanHistory.newValue || []);
  if (changes.hashCache) {
    const count = Object.keys(changes.hashCache.newValue || {}).length;
    cacheSummary.textContent = `Cache: ${count} / 512 (24h TTL)`;
  }
  if (changes.dailyQuota) {
    updateQuotaDisplay(changes.dailyQuota.newValue);
  }
});

loadState();