"""
EventLog QuickExtractor
Fast Windows log extractor for IT support and corporate digital forensics.
Generates a self-contained, searchable, paginated HTML report ready to
open in any browser.

Author: Roger Rosa
Date: 2026-07-20
"""

import os
import sys
import json
import ctypes
import threading
import webbrowser
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone

import tkinter as tk
from tkinter import ttk, messagebox

import win32evtlog
import pywintypes

# --------------------------------------------------------------------------- #
# Theme / constants
# --------------------------------------------------------------------------- #
BG_DARK = "#0f172a"
BG_PANEL = "#1e293b"
ACCENT_BLUE = "#3b82f6"
TEXT_LIGHT = "#f8fafc"
TEXT_MUTED = "#94a3b8"
BORDER_COLOR = "#334155"

EVENT_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
POWER_LOSS_EVENT_IDS = {41, 1001, 6008}  # Kernel-Power, BugCheck, unexpected shutdown
MESSAGE_MAX_LEN = 300

LEVEL_MAP = {
    0: "Information",
    1: "Critical",
    2: "Error",
    3: "Warning",
    4: "Information",
    5: "Verbose",
}

# "Audit Failure" bit in the Security log Keywords field
AUDIT_FAILURE_KEYWORD = 0x10000000000000

# Logon success / failure
LOGON_EVENT_IDS = {4624, 4625}

LOGON_TYPE_LABELS = {
    "2": "Interactive",
    "3": "Network",
    "4": "Batch",
    "5": "Service",
    "7": "Unlock",
    "8": "NetworkCleartext",
    "9": "NewCredentials",
    "10": "RemoteInteractive(RDP)",
    "11": "CachedInteractive",
}

LOGON_FAILURE_REASONS = {
    "0xC000006A": "Wrong password",
    "0xC000006D": "Bad username or authentication error",
    "0xC0000064": "User does not exist",
    "0xC000006F": "Logon outside allowed hours",
    "0xC0000070": "Workstation restriction",
    "0xC0000071": "Password expired",
    "0xC0000072": "Account disabled",
    "0xC0000193": "Account expired",
    "0xC0000234": "Account locked out",
    "0xC0000224": "Password change required",
}


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def base_dir() -> str:
    """Directory of the executable (frozen mode) or of the script (dev mode)."""
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))


def is_running_as_admin() -> bool:
    """The Security channel requires elevated rights; used to warn the
    user up front instead of silently dropping those events later."""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def list_all_channels():
    """Enumerates ALL Event Log channels registered on Windows (System,
    Application, Security, Setup, and every modern application/service
    channel), not just the two classic ones."""
    channels = []
    handle = win32evtlog.EvtOpenChannelEnum()
    while True:
        name = win32evtlog.EvtNextChannelPath(handle)
        if name is None:
            break
        channels.append(name)
    return channels


def parse_system_time(system_time: str) -> datetime:
    """Converts the event XML's SystemTime (UTC, ISO8601) to a local
    datetime, ignoring sub-second precision."""
    main_part = system_time.split(".")[0]
    dt_utc = datetime.strptime(main_part, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    return dt_utc.astimezone()


def build_logon_message(event_id: int, data: dict) -> str:
    """Builds a compact, keyword-searchable summary for logon events
    (4624 = success, 4625 = failure). 4625 raw XML has ~20 fields, mostly
    SIDs/GUIDs, so this prioritizes what actually matters (user, logon
    type, source IP, failure reason) instead of truncating blindly."""
    user = data.get("TargetUserName", "")
    domain = data.get("TargetDomainName", "")
    logon_type_code = data.get("LogonType", "")
    logon_type_label = LOGON_TYPE_LABELS.get(logon_type_code, logon_type_code)
    ip_address = data.get("IpAddress", "")
    workstation = data.get("WorkstationName", "")

    parts = []
    if user:
        full_user = f"{domain}\\{user}" if domain and domain != "-" else user
        parts.append(f"User={full_user}")
    if logon_type_code:
        parts.append(f"LogonType={logon_type_code} ({logon_type_label})")
    if ip_address and ip_address != "-":
        parts.append(f"IP={ip_address}")
    if workstation and workstation != "-":
        parts.append(f"Workstation={workstation}")

    if event_id == 4625:
        sub_status = data.get("SubStatus", "")
        status = data.get("Status", "")
        reason = LOGON_FAILURE_REASONS.get(sub_status) or LOGON_FAILURE_REASONS.get(status)
        if reason:
            parts.append(f"Reason={reason}")
        elif status:
            parts.append(f"Status={status}")

    return " | ".join(parts)[:MESSAGE_MAX_LEN]


# --------------------------------------------------------------------------- #
# Extraction
# --------------------------------------------------------------------------- #
def extract_channel(channel: str, cutoff_xpath: str):
    """Reads a channel (classic or modern) from newest to oldest. The date
    filter is applied by Windows itself via XPath, so channels with no
    events in the period return an empty list almost instantly.

    Returns (events, error_code). error_code is the Win32 error number
    if the channel could not be opened (e.g. 5 = access denied, common
    for Security without admin rights), or None on success."""
    events = []
    flags = win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryReverseDirection

    try:
        query = win32evtlog.EvtQuery(channel, flags, cutoff_xpath)
    except pywintypes.error as exc:
        # Access denied, disabled/analytic channel, etc.
        return events, exc.winerror

    while True:
        try:
            batch = win32evtlog.EvtNext(query, 50)
        except pywintypes.error:
            break
        if not batch:
            break

        for event_handle in batch:
            try:
                xml_str = win32evtlog.EvtRender(event_handle, win32evtlog.EvtRenderEventXml)
                root = ET.fromstring(xml_str)
            except Exception:
                continue

            system_el = root.find(EVENT_NS + "System")
            if system_el is None:
                continue

            time_el = system_el.find(EVENT_NS + "TimeCreated")
            system_time = time_el.get("SystemTime") if time_el is not None else None
            if not system_time:
                continue
            event_dt = parse_system_time(system_time)

            id_el = system_el.find(EVENT_NS + "EventID")
            event_id = int(id_el.text) if id_el is not None and id_el.text else 0

            level_el = system_el.find(EVENT_NS + "Level")
            level_num = int(level_el.text) if level_el is not None and level_el.text else 4
            level = LEVEL_MAP.get(level_num, "Information")

            if event_id in POWER_LOSS_EVENT_IDS:
                level = "Critical"

            # The Security log uses Level 0 for everything; failed audits are
            # flagged through the Keywords bitmask instead, so promote them to
            # "Error" to make them stand out in the report.
            if channel == "Security":
                keywords_el = system_el.find(EVENT_NS + "Keywords")
                keywords_hex = keywords_el.text if keywords_el is not None else None
                if keywords_hex:
                    try:
                        keywords_value = int(keywords_hex, 16)
                    except ValueError:
                        keywords_value = 0
                    if keywords_value & AUDIT_FAILURE_KEYWORD:
                        level = "Error"

            provider_el = system_el.find(EVENT_NS + "Provider")
            source = provider_el.get("Name", "") if provider_el is not None else ""

            data_parent = root.find(EVENT_NS + "EventData")
            if data_parent is None:
                data_parent = root.find(EVENT_NS + "UserData")
            data_dict = {}
            unnamed_parts = []
            if data_parent is not None:
                for data_el in data_parent.iter():
                    if data_el is data_parent:
                        continue
                    text = (data_el.text or "").strip()
                    if not text:
                        continue
                    name = data_el.get("Name")
                    if name:
                        data_dict[name] = text
                    else:
                        unnamed_parts.append(text)

            if channel == "Security" and event_id in LOGON_EVENT_IDS:
                message = build_logon_message(event_id, data_dict)
            else:
                labeled_parts = [f"{k}={v}" for k, v in data_dict.items()]
                message = " ".join(labeled_parts + unnamed_parts)[:MESSAGE_MAX_LEN]

            events.append(
                {
                    "t": event_dt.strftime("%Y-%m-%d %H:%M:%S"),
                    "c": channel,
                    "id": event_id,
                    "lvl": level,
                    "src": source,
                    "msg": message,
                }
            )

    return events, None


def extract_all_logs(days: int, progress_cb=None):
    cutoff_dt = datetime.now(timezone.utc) - timedelta(days=days)
    cutoff_str = cutoff_dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")
    cutoff_xpath = f"*[System[TimeCreated[@SystemTime>='{cutoff_str}']]]"

    channels = list_all_channels()
    total_channels = len(channels)
    all_events = []
    access_denied_channels = []

    for idx, channel in enumerate(channels, start=1):
        channel_events, error_code = extract_channel(channel, cutoff_xpath)
        all_events.extend(channel_events)
        if error_code == 5:  # ERROR_ACCESS_DENIED
            access_denied_channels.append(channel)
        if progress_cb:
            progress_cb(channel, idx, total_channels, len(all_events))

    all_events.sort(key=lambda e: e["t"], reverse=True)
    return all_events, access_denied_channels


# --------------------------------------------------------------------------- #
# HTML report (self-contained: data embedded as JSON, filtering done in JS)
# --------------------------------------------------------------------------- #
HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Log Report - __DAYS__ Days</title>
<script src="https://cdn.tailwindcss.com"></script>
<style>
  body { background:#0f172a; }
  ::-webkit-scrollbar { height:8px; width:8px; }
  ::-webkit-scrollbar-thumb { background:#334155; border-radius:4px; }
  .filter-btn.active { background:#3b82f6 !important; color:#f8fafc !important; }
  .stat-card { transition: border-color .15s ease; cursor: pointer; }
  .stat-card.active { border-color:#3b82f6 !important; box-shadow: 0 0 0 1px #3b82f6 inset; }
  th.sortable { cursor: pointer; user-select: none; white-space: nowrap; }
  th.sortable:hover { color:#e2e8f0; }
  .sort-arrow { display:inline-block; width:0.9em; opacity:.8; }
  tr.log-row:hover { background:#243044; cursor: pointer; }
  #detailModal { display:none; }
  #detailModal.open { display:flex; }
  select, input[type="datetime-local"] { color-scheme: dark; }
</style>
</head>
<body class="min-h-screen text-slate-100 font-sans">
  <div class="max-w-6xl mx-auto p-6">

    <header class="mb-6">
      <h1 class="text-2xl font-bold text-slate-50">EventLog QuickExtractor &mdash; Log Report</h1>
      <p class="text-slate-400 text-sm mt-1">
        Generated on __GENERATED__ &middot; Period: last __DAYS__ days &middot; Channels: All Windows channels
      </p>
      <div class="mt-4 flex flex-wrap gap-3">
        <div class="bg-slate-800 border border-slate-700 rounded-lg px-4 py-3 min-w-[100px]">
          <div class="text-xs text-slate-400">Total Events</div>
          <div id="totalCount" class="text-xl font-bold text-blue-400">0</div>
        </div>
        <div class="bg-slate-800 border border-slate-700 rounded-lg px-4 py-3 min-w-[100px]">
          <div class="text-xs text-slate-400">Filtered</div>
          <div id="filteredCount" class="text-xl font-bold text-slate-100">0</div>
        </div>
        <button type="button" data-level="Critical" class="stat-card level-stat text-left bg-slate-800 border border-slate-700 rounded-lg px-4 py-3 min-w-[100px]">
          <div class="text-xs text-red-400">Critical</div>
          <div class="stat-value text-xl font-bold text-red-300">0</div>
        </button>
        <button type="button" data-level="Error" class="stat-card level-stat text-left bg-slate-800 border border-slate-700 rounded-lg px-4 py-3 min-w-[100px]">
          <div class="text-xs text-red-500">Errors</div>
          <div class="stat-value text-xl font-bold text-red-400">0</div>
        </button>
        <button type="button" data-level="Warning" class="stat-card level-stat text-left bg-slate-800 border border-slate-700 rounded-lg px-4 py-3 min-w-[100px]">
          <div class="text-xs text-yellow-500">Warnings</div>
          <div class="stat-value text-xl font-bold text-yellow-300">0</div>
        </button>
        <button type="button" data-level="Information" class="stat-card level-stat text-left bg-slate-800 border border-slate-700 rounded-lg px-4 py-3 min-w-[100px]">
          <div class="text-xs text-slate-400">Information</div>
          <div class="stat-value text-xl font-bold text-slate-200">0</div>
        </button>
      </div>
    </header>

    <div class="bg-slate-800 border border-slate-700 rounded-lg p-4 mb-4 space-y-3">
      <input id="searchBox" type="text" placeholder="Search by ID, Channel, Source, or Message..."
        class="w-full bg-slate-900 border border-slate-700 rounded-md px-4 py-2 text-slate-100 placeholder-slate-500 focus:outline-none focus:ring-2 focus:ring-blue-500">

      <div class="flex flex-wrap gap-2">
        <button data-filter="all" class="filter-btn active px-3 py-1.5 rounded-md text-sm bg-slate-700 text-slate-200 border border-slate-600">All</button>
        <button data-filter="Critical" class="filter-btn px-3 py-1.5 rounded-md text-sm bg-slate-700 text-slate-200 border border-slate-600">Critical</button>
        <button data-filter="Error" class="filter-btn px-3 py-1.5 rounded-md text-sm bg-slate-700 text-slate-200 border border-slate-600">Errors</button>
        <button data-filter="Warning" class="filter-btn px-3 py-1.5 rounded-md text-sm bg-slate-700 text-slate-200 border border-slate-600">Warnings</button>
        <button data-filter="Information" class="filter-btn px-3 py-1.5 rounded-md text-sm bg-slate-700 text-slate-200 border border-slate-600">Information</button>
        <button data-filter="Verbose" class="filter-btn px-3 py-1.5 rounded-md text-sm bg-slate-700 text-slate-200 border border-slate-600">Verbose</button>
      </div>

      <div class="flex flex-wrap gap-3 items-end pt-3 border-t border-slate-700">
        <div class="flex flex-col gap-1">
          <label class="text-xs text-slate-400">Channel</label>
          <select id="channelFilter" class="bg-slate-900 border border-slate-700 rounded-md px-2 py-1.5 text-sm text-slate-100 min-w-[170px] max-w-[220px]">
            <option value="">All channels</option>
          </select>
        </div>
        <div class="flex flex-col gap-1">
          <label class="text-xs text-slate-400">Source</label>
          <select id="sourceFilter" class="bg-slate-900 border border-slate-700 rounded-md px-2 py-1.5 text-sm text-slate-100 min-w-[170px] max-w-[220px]">
            <option value="">All sources</option>
          </select>
        </div>
        <div class="flex flex-col gap-1">
          <label class="text-xs text-slate-400">From</label>
          <input id="dateFrom" type="datetime-local" class="bg-slate-900 border border-slate-700 rounded-md px-2 py-1.5 text-sm text-slate-100">
        </div>
        <div class="flex flex-col gap-1">
          <label class="text-xs text-slate-400">To</label>
          <input id="dateTo" type="datetime-local" class="bg-slate-900 border border-slate-700 rounded-md px-2 py-1.5 text-sm text-slate-100">
        </div>
        <button id="clearFiltersBtn" class="px-3 py-1.5 rounded-md text-sm bg-slate-700 hover:bg-slate-600 border border-slate-600 text-slate-200">Clear Filters</button>
        <button id="exportCsvBtn" class="ml-auto px-3 py-1.5 rounded-md text-sm bg-blue-600 hover:bg-blue-500 border border-blue-500 font-medium text-white">Export CSV</button>
      </div>
    </div>

    <div class="bg-slate-800 border border-slate-700 rounded-lg overflow-hidden">
      <div class="overflow-x-auto">
        <table class="w-full text-sm text-left">
          <thead class="bg-slate-900 text-slate-400 uppercase text-xs">
            <tr>
              <th data-key="t" class="sortable px-4 py-3">Date/Time <span class="sort-arrow"></span></th>
              <th data-key="c" class="sortable px-4 py-3">Channel <span class="sort-arrow"></span></th>
              <th data-key="id" class="sortable px-4 py-3">ID <span class="sort-arrow"></span></th>
              <th data-key="lvl" class="sortable px-4 py-3">Level <span class="sort-arrow"></span></th>
              <th data-key="src" class="sortable px-4 py-3">Source <span class="sort-arrow"></span></th>
              <th class="px-4 py-3">Message</th>
            </tr>
          </thead>
          <tbody id="logTableBody" class="divide-y divide-slate-700"></tbody>
        </table>
      </div>
    </div>

    <div class="flex flex-wrap items-center justify-between gap-3 mt-4">
      <div class="flex items-center gap-2">
        <button id="prevBtn" class="px-4 py-2 bg-slate-800 border border-slate-700 rounded-md text-sm hover:bg-slate-700 disabled:opacity-40">&laquo; Previous</button>
        <button id="nextBtn" class="px-4 py-2 bg-slate-800 border border-slate-700 rounded-md text-sm hover:bg-slate-700 disabled:opacity-40">Next &raquo;</button>
      </div>
      <span id="pageInfo" class="text-slate-400 text-sm">Page 1</span>
      <div class="flex items-center gap-2 text-sm text-slate-400">
        <label for="pageSizeSelect">Rows per page</label>
        <select id="pageSizeSelect" class="bg-slate-900 border border-slate-700 rounded-md px-2 py-1 text-slate-100">
          <option value="50">50</option>
          <option value="100" selected>100</option>
          <option value="250">250</option>
          <option value="500">500</option>
        </select>
      </div>
    </div>
  </div>

  <div id="detailModal" class="fixed inset-0 bg-black/60 items-center justify-center z-50 p-4">
    <div class="bg-slate-800 border border-slate-700 rounded-lg max-w-2xl w-full max-h-[80vh] overflow-y-auto p-6 relative">
      <button id="closeModalBtn" class="absolute top-3 right-4 text-slate-400 hover:text-slate-100 text-xl leading-none">&times;</button>
      <h2 class="text-lg font-bold mb-4 text-slate-50">Event Details</h2>
      <dl id="modalContent" class="text-sm"></dl>
    </div>
  </div>

<script id="log-data" type="application/json">__DATA_JSON__</script>
<script>
(function () {
  const allEvents = JSON.parse(document.getElementById('log-data').textContent);

  const state = {
    levelFilter: 'all',
    channel: '',
    source: '',
    dateFrom: '',
    dateTo: '',
    search: '',
    sortKey: 't',
    sortDir: 'desc',
    page: 1,
    pageSize: 100,
  };

  let filtered = allEvents.slice();

  const tbody = document.getElementById('logTableBody');
  const totalCountEl = document.getElementById('totalCount');
  const filteredCountEl = document.getElementById('filteredCount');
  const pageInfoEl = document.getElementById('pageInfo');
  const prevBtn = document.getElementById('prevBtn');
  const nextBtn = document.getElementById('nextBtn');
  const searchBox = document.getElementById('searchBox');
  const channelSelect = document.getElementById('channelFilter');
  const sourceSelect = document.getElementById('sourceFilter');
  const dateFromInput = document.getElementById('dateFrom');
  const dateToInput = document.getElementById('dateTo');
  const clearFiltersBtn = document.getElementById('clearFiltersBtn');
  const exportCsvBtn = document.getElementById('exportCsvBtn');
  const pageSizeSelect = document.getElementById('pageSizeSelect');
  const detailModal = document.getElementById('detailModal');
  const modalContent = document.getElementById('modalContent');
  const closeModalBtn = document.getElementById('closeModalBtn');

  totalCountEl.textContent = allEvents.length.toLocaleString('en-US');

  // ---- populate Channel / Source dropdowns ---- //
  const channels = Array.from(new Set(allEvents.map(function (e) { return e.c; }))).sort();
  const sources = Array.from(new Set(allEvents.map(function (e) { return e.src; }).filter(Boolean))).sort();
  channels.forEach(function (c) {
    const opt = document.createElement('option');
    opt.value = c;
    opt.textContent = c;
    channelSelect.appendChild(opt);
  });
  sources.forEach(function (s) {
    const opt = document.createElement('option');
    opt.value = s;
    opt.textContent = s;
    sourceSelect.appendChild(opt);
  });

  function levelBadgeClasses(lvl) {
    switch (lvl) {
      case 'Critical': return 'bg-red-900 text-red-300 border border-red-700';
      case 'Error': return 'bg-red-950 text-red-400 border border-red-800';
      case 'Warning': return 'bg-yellow-900 text-yellow-300 border border-yellow-700';
      default: return 'bg-slate-700 text-slate-300 border border-slate-600';
    }
  }

  function toComparableDate(evTime) {
    // "YYYY-MM-DD HH:MM:SS" -> "YYYY-MM-DDTHH:MM" (matches datetime-local input format)
    return evTime.replace(' ', 'T').slice(0, 16);
  }

  function setLevelFilter(lvl) {
    state.levelFilter = lvl;
    document.querySelectorAll('.filter-btn').forEach(function (b) {
      b.classList.toggle('active', b.dataset.filter === lvl);
    });
    applyFilters();
  }

  function applyFilters() {
    const term = state.search.trim().toLowerCase();
    filtered = allEvents.filter(function (ev) {
      if (state.levelFilter !== 'all' && ev.lvl !== state.levelFilter) return false;
      if (state.channel && ev.c !== state.channel) return false;
      if (state.source && ev.src !== state.source) return false;
      if (state.dateFrom && toComparableDate(ev.t) < state.dateFrom) return false;
      if (state.dateTo && toComparableDate(ev.t) > state.dateTo) return false;
      if (term) {
        const hit = String(ev.id).toLowerCase().includes(term) ||
          (ev.c || '').toLowerCase().includes(term) ||
          (ev.src || '').toLowerCase().includes(term) ||
          (ev.msg || '').toLowerCase().includes(term);
        if (!hit) return false;
      }
      return true;
    });
    sortFiltered();
    state.page = 1;
    render();
  }

  function sortFiltered() {
    const key = state.sortKey;
    const dir = state.sortDir === 'asc' ? 1 : -1;
    filtered.sort(function (a, b) {
      let av = a[key];
      let bv = b[key];
      if (key === 'id') {
        av = Number(av);
        bv = Number(bv);
      }
      if (av < bv) return -1 * dir;
      if (av > bv) return 1 * dir;
      return 0;
    });
  }

  function updateSortArrows() {
    document.querySelectorAll('th.sortable').forEach(function (th) {
      const arrow = th.querySelector('.sort-arrow');
      arrow.textContent = th.dataset.key === state.sortKey ? (state.sortDir === 'asc' ? '▲' : '▼') : '';
    });
  }

  function updateStatCards() {
    document.querySelectorAll('.level-stat').forEach(function (btn) {
      const lvl = btn.dataset.level;
      const count = allEvents.filter(function (e) { return e.lvl === lvl; }).length;
      btn.querySelector('.stat-value').textContent = count.toLocaleString('en-US');
      btn.classList.toggle('active', state.levelFilter === lvl);
    });
  }

  function render() {
    const totalPages = Math.max(1, Math.ceil(filtered.length / state.pageSize));
    if (state.page > totalPages) state.page = totalPages;

    const start = (state.page - 1) * state.pageSize;
    const pageItems = filtered.slice(start, start + state.pageSize);

    tbody.textContent = '';
    const frag = document.createDocumentFragment();

    pageItems.forEach(function (ev) {
      const tr = document.createElement('tr');
      tr.className = 'log-row';
      tr.addEventListener('click', function () { openModal(ev); });

      const cells = [
        { text: ev.t, cls: 'px-4 py-2 whitespace-nowrap text-slate-300' },
        { text: ev.c, cls: 'px-4 py-2 text-slate-400' },
        { text: String(ev.id), cls: 'px-4 py-2 text-slate-300' },
      ];
      cells.forEach(function (c) {
        const td = document.createElement('td');
        td.className = c.cls;
        td.textContent = c.text;
        tr.appendChild(td);
      });

      const tdLevel = document.createElement('td');
      tdLevel.className = 'px-4 py-2';
      const badge = document.createElement('span');
      badge.className = 'px-2 py-0.5 rounded text-xs font-medium ' + levelBadgeClasses(ev.lvl);
      badge.textContent = ev.lvl;
      tdLevel.appendChild(badge);
      tr.appendChild(tdLevel);

      const tdSrc = document.createElement('td');
      tdSrc.className = 'px-4 py-2 text-slate-300';
      tdSrc.textContent = ev.src;
      tr.appendChild(tdSrc);

      const tdMsg = document.createElement('td');
      tdMsg.className = 'px-4 py-2 text-slate-400 max-w-md truncate';
      tdMsg.title = ev.msg;
      tdMsg.textContent = ev.msg;
      tr.appendChild(tdMsg);

      frag.appendChild(tr);
    });

    tbody.appendChild(frag);

    filteredCountEl.textContent = filtered.length.toLocaleString('en-US');
    pageInfoEl.textContent = 'Page ' + state.page + ' of ' + totalPages + ' (' + filtered.length.toLocaleString('en-US') + ' results)';
    prevBtn.disabled = state.page <= 1;
    nextBtn.disabled = state.page >= totalPages;
    updateSortArrows();
    updateStatCards();
  }

  function openModal(ev) {
    modalContent.textContent = '';
    const fields = [
      ['Date/Time', ev.t],
      ['Channel', ev.c],
      ['Event ID', String(ev.id)],
      ['Level', ev.lvl],
      ['Source', ev.src],
      ['Message', ev.msg || '(no message data)'],
    ];
    fields.forEach(function (pair) {
      const dt = document.createElement('dt');
      dt.className = 'text-slate-400 text-xs uppercase mt-3 first:mt-0';
      dt.textContent = pair[0];
      const dd = document.createElement('dd');
      dd.className = 'text-slate-100 whitespace-pre-wrap break-words mt-0.5';
      dd.textContent = pair[1];
      modalContent.appendChild(dt);
      modalContent.appendChild(dd);
    });
    detailModal.classList.add('open');
  }

  function closeModal() {
    detailModal.classList.remove('open');
  }

  function csvEscape(value) {
    const str = value === undefined || value === null ? '' : String(value);
    if (/[",\\n\\r]/.test(str)) {
      return '"' + str.replace(/"/g, '""') + '"';
    }
    return str;
  }

  // ---- event wiring ---- //
  document.querySelectorAll('.filter-btn').forEach(function (btn) {
    btn.addEventListener('click', function () { setLevelFilter(btn.dataset.filter); });
  });

  document.querySelectorAll('.level-stat').forEach(function (btn) {
    btn.addEventListener('click', function () {
      const lvl = btn.dataset.level;
      setLevelFilter(state.levelFilter === lvl ? 'all' : lvl);
    });
  });

  searchBox.addEventListener('input', function (e) {
    state.search = e.target.value;
    applyFilters();
  });

  channelSelect.addEventListener('change', function (e) {
    state.channel = e.target.value;
    applyFilters();
  });

  sourceSelect.addEventListener('change', function (e) {
    state.source = e.target.value;
    applyFilters();
  });

  dateFromInput.addEventListener('change', function (e) {
    state.dateFrom = e.target.value;
    applyFilters();
  });

  dateToInput.addEventListener('change', function (e) {
    state.dateTo = e.target.value;
    applyFilters();
  });

  clearFiltersBtn.addEventListener('click', function () {
    state.channel = '';
    state.source = '';
    state.dateFrom = '';
    state.dateTo = '';
    state.search = '';
    channelSelect.value = '';
    sourceSelect.value = '';
    dateFromInput.value = '';
    dateToInput.value = '';
    searchBox.value = '';
    setLevelFilter('all');
  });

  pageSizeSelect.addEventListener('change', function (e) {
    state.pageSize = Number(e.target.value);
    state.page = 1;
    render();
  });

  prevBtn.addEventListener('click', function () { state.page--; render(); });
  nextBtn.addEventListener('click', function () { state.page++; render(); });

  document.querySelectorAll('th.sortable').forEach(function (th) {
    th.addEventListener('click', function () {
      if (state.sortKey === th.dataset.key) {
        state.sortDir = state.sortDir === 'asc' ? 'desc' : 'asc';
      } else {
        state.sortKey = th.dataset.key;
        state.sortDir = 'asc';
      }
      sortFiltered();
      render();
    });
  });

  closeModalBtn.addEventListener('click', closeModal);
  detailModal.addEventListener('click', function (e) {
    if (e.target === detailModal) closeModal();
  });
  document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape') closeModal();
  });

  exportCsvBtn.addEventListener('click', function () {
    const header = ['Date/Time', 'Channel', 'Event ID', 'Level', 'Source', 'Message'];
    const rows = [header.join(',')];
    filtered.forEach(function (ev) {
      rows.push([ev.t, ev.c, ev.id, ev.lvl, ev.src, ev.msg].map(csvEscape).join(','));
    });
    const csvContent = rows.join('\\r\\n');
    const blob = new Blob(['\\ufeff' + csvContent], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'filtered_logs.csv';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  });

  applyFilters();
})();
</script>
</body>
</html>
"""


def build_html_report(events, days: int) -> str:
    data_json = json.dumps(events, ensure_ascii=False)
    html = HTML_TEMPLATE
    html = html.replace("__DAYS__", str(days))
    html = html.replace("__GENERATED__", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    html = html.replace("__DATA_JSON__", data_json)
    return html


# --------------------------------------------------------------------------- #
# GUI
# --------------------------------------------------------------------------- #
class EventLogExtractorApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("EventLog QuickExtractor")
        self.root.geometry("520x380")
        self.root.resizable(False, False)
        self.root.configure(bg=BG_DARK)

        self._build_style()
        self._build_ui()
        self._refresh_status_idle()

    # ---- styling ---- #
    def _build_style(self):
        style = ttk.Style(self.root)
        style.theme_use("clam")

        style.configure("Panel.TFrame", background=BG_PANEL)
        style.configure("Dark.TFrame", background=BG_DARK)

        style.configure(
            "Title.TLabel",
            background=BG_DARK,
            foreground=TEXT_LIGHT,
            font=("Segoe UI", 15, "bold"),
        )
        style.configure(
            "Subtitle.TLabel",
            background=BG_DARK,
            foreground=TEXT_MUTED,
            font=("Segoe UI", 8),
        )
        style.configure(
            "Field.TLabel",
            background=BG_PANEL,
            foreground=TEXT_LIGHT,
            font=("Segoe UI", 9),
        )
        style.configure(
            "Status.TLabel",
            background=BG_PANEL,
            foreground=TEXT_MUTED,
            font=("Segoe UI", 8),
        )
        style.configure(
            "StatusValue.TLabel",
            background=BG_PANEL,
            foreground=TEXT_LIGHT,
            font=("Segoe UI", 8, "bold"),
        )

        style.configure(
            "TCombobox",
            fieldbackground=BG_DARK,
            background=BG_DARK,
            foreground=TEXT_LIGHT,
            arrowcolor=TEXT_LIGHT,
        )
        self.root.option_add("*TCombobox*Listbox.background", BG_DARK)
        self.root.option_add("*TCombobox*Listbox.foreground", TEXT_LIGHT)
        self.root.option_add("*TCombobox*Listbox.selectBackground", ACCENT_BLUE)

        style.configure(
            "Extract.TButton",
            background=ACCENT_BLUE,
            foreground=TEXT_LIGHT,
            font=("Segoe UI", 11, "bold"),
            borderwidth=0,
            padding=10,
        )
        style.map(
            "Extract.TButton",
            background=[("active", "#2563eb"), ("disabled", "#475569")],
            foreground=[("disabled", TEXT_MUTED)],
        )

        style.configure(
            "Slim.Horizontal.TProgressbar",
            troughcolor=BG_DARK,
            background=ACCENT_BLUE,
            bordercolor=BG_DARK,
            lightcolor=ACCENT_BLUE,
            darkcolor=ACCENT_BLUE,
        )

    # ---- layout ---- #
    def _build_ui(self):
        header = ttk.Frame(self.root, style="Dark.TFrame", padding=(16, 14, 16, 10))
        header.pack(side="top", fill="x")
        ttk.Label(header, text="EventLog QuickExtractor", style="Title.TLabel").pack(anchor="w")
        ttk.Label(
            header,
            text="Fast Windows Log Extractor | Support & Digital Forensics",
            style="Subtitle.TLabel",
        ).pack(anchor="w")

        # Footer is packed before the body so the button always stays visible.
        footer = ttk.Frame(self.root, style="Dark.TFrame", padding=(12, 10, 12, 14))
        footer.pack(side="bottom", fill="x")
        self.extract_btn = ttk.Button(
            footer,
            text="START - EXTRACT ALL LOGS",
            style="Extract.TButton",
            command=self.on_extract_click,
        )
        self.extract_btn.pack(fill="x", ipady=4)

        body = ttk.Frame(self.root, style="Panel.TFrame", padding=16)
        body.pack(side="top", fill="both", expand=True, padx=12, pady=(0, 6))

        period_row = ttk.Frame(body, style="Panel.TFrame")
        period_row.pack(fill="x", pady=(0, 12))
        ttk.Label(period_row, text="Search period (days):", style="Field.TLabel").pack(side="left")
        self.days_var = tk.StringVar(value="20")
        days_combo = ttk.Combobox(
            period_row,
            textvariable=self.days_var,
            values=["1", "3", "7", "15", "20", "30"],
            state="readonly",
            width=6,
            justify="center",
        )
        days_combo.pack(side="right")

        status_frame = tk.LabelFrame(
            body,
            text=" System Status ",
            bg=BG_PANEL,
            fg=TEXT_MUTED,
            font=("Segoe UI", 8, "bold"),
            bd=1,
            relief="solid",
            highlightbackground=BORDER_COLOR,
        )
        status_frame.pack(fill="x", pady=(0, 12))

        grid = ttk.Frame(status_frame, style="Panel.TFrame", padding=(10, 8))
        grid.pack(fill="x")

        ttk.Label(grid, text="Computer:", style="Status.TLabel").grid(row=0, column=0, sticky="w")
        self.lbl_computer = ttk.Label(
            grid, text=os.environ.get("COMPUTERNAME", "-"), style="StatusValue.TLabel"
        )
        self.lbl_computer.grid(row=0, column=1, sticky="w", padx=(6, 0))

        ttk.Label(grid, text="Channels:", style="Status.TLabel").grid(row=1, column=0, sticky="w", pady=(4, 0))
        ttk.Label(grid, text="All Windows channels", style="StatusValue.TLabel").grid(
            row=1, column=1, sticky="w", padx=(6, 0), pady=(4, 0)
        )

        ttk.Label(grid, text="Admin rights:", style="Status.TLabel").grid(row=2, column=0, sticky="w", pady=(4, 0))
        admin_text = (
            "Yes (Security log included)" if is_running_as_admin() else "No (Security log will be skipped)"
        )
        ttk.Label(grid, text=admin_text, style="StatusValue.TLabel").grid(
            row=2, column=1, sticky="w", padx=(6, 0), pady=(4, 0)
        )

        ttk.Label(grid, text="Status:", style="Status.TLabel").grid(row=3, column=0, sticky="w", pady=(4, 0))
        self.lbl_state = ttk.Label(grid, text="Ready", style="StatusValue.TLabel")
        self.lbl_state.grid(row=3, column=1, sticky="w", padx=(6, 0), pady=(4, 0))

        ttk.Label(grid, text="Events found:", style="Status.TLabel").grid(
            row=4, column=0, sticky="w", pady=(4, 0)
        )
        self.lbl_count = ttk.Label(grid, text="0", style="StatusValue.TLabel")
        self.lbl_count.grid(row=4, column=1, sticky="w", padx=(6, 0), pady=(4, 0))

        self.progress = ttk.Progressbar(
            body, mode="determinate", style="Slim.Horizontal.TProgressbar"
        )
        self.progress.pack(fill="x")

    # ---- thread-safe UI updates (always scheduled on the Tk main loop) ---- #
    def _refresh_status_idle(self):
        self.lbl_state.configure(text="Ready")

    def _set_state(self, text: str):
        self.root.after(0, lambda: self.lbl_state.configure(text=text))

    def _set_count(self, count: int):
        self.root.after(0, lambda: self.lbl_count.configure(text=str(count)))

    def _set_ui_running(self, running: bool):
        def apply():
            if running:
                self.extract_btn.configure(state="disabled")
                self.progress.configure(mode="determinate", value=0)
            else:
                self.progress.configure(mode="determinate", value=0)
                self.extract_btn.configure(state="normal")

        self.root.after(0, apply)

    def _set_progress(self, maximum: int, value: int):
        def apply():
            self.progress.configure(mode="determinate", maximum=max(maximum, 1), value=value)

        self.root.after(0, apply)

    # ---- actions ---- #
    def on_extract_click(self):
        days = int(self.days_var.get())
        self._set_ui_running(True)
        self._set_state("Enumerating channels...")
        self._set_count(0)

        thread = threading.Thread(target=self._run_extraction, args=(days,), daemon=True)
        thread.start()

    def _run_extraction(self, days: int):
        try:
            def progress_cb(channel, idx, total, count):
                short_name = channel if len(channel) <= 38 else channel[:35] + "..."
                self._set_state(f"[{idx}/{total}] {short_name}")
                self._set_count(count)
                self._set_progress(total, idx)

            events, access_denied_channels = extract_all_logs(days, progress_cb=progress_cb)

            self._set_state("Generating HTML report...")
            html = build_html_report(events, days)

            output_path = os.path.join(base_dir(), f"LogReport_{days}Days.html")
            with open(output_path, "w", encoding="utf-8") as f:
                f.write(html)

            self._set_state("Done")
            self._set_count(len(events))

            self.root.after(
                0, lambda: self._on_success(output_path, len(events), access_denied_channels)
            )
        except Exception as exc:
            self._set_state("Extraction error")
            self.root.after(0, lambda: messagebox.showerror("Error", f"Extraction failed:\n{exc}"))
        finally:
            self._set_ui_running(False)

    def _on_success(self, output_path: str, total: int, access_denied_channels: list):
        message = f"{total} events extracted.\n\nReport saved to:\n{output_path}\n\n"
        if access_denied_channels:
            preview = ", ".join(access_denied_channels[:5])
            if len(access_denied_channels) > 5:
                preview += f", and {len(access_denied_channels) - 5} more"
            message += (
                f"Note: {len(access_denied_channels)} channel(s) could not be read due to insufficient "
                f"permissions (e.g. {preview}). Run this program as Administrator to include the "
                "Security log and other protected channels.\n\n"
            )
        message += "Would you like to open the report now?"

        result = messagebox.askyesno("Extraction complete", message)
        if result:
            webbrowser.open(f"file:///{output_path}")


def main():
    root = tk.Tk()
    EventLogExtractorApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
