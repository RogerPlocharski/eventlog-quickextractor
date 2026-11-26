# EventLog QuickExtractor

> Fast Windows Event Log extractor for IT support and digital forensics: one click, every channel, one self-contained HTML report.

![Platform](https://img.shields.io/badge/platform-Windows-0078D6)
![Python](https://img.shields.io/badge/python-3.12-3776AB)
![License](https://img.shields.io/badge/license-MIT-green)

When a user reports "the PC crashed yesterday" or a security incident needs triage, opening Event Viewer channel by channel is slow. **EventLog QuickExtractor** reads **all** registered Windows event log channels (System, Application, Security, Setup and every modern application/service channel) for the last *N* days and produces a single, searchable HTML report you can open in any browser or attach to a ticket.

## Features

- **All channels, not just the classic ones**: enumerates every channel via the Windows Event Log API (`EvtOpenChannelEnum`).
- **Fast**: the date filter is applied by Windows itself through an XPath query, so empty channels return almost instantly (≈8,000 events from 1 day in under 5 s on a typical workstation).
- **Security-aware**:
  - Logon events **4624/4625** are summarised as user, logon type (e.g. *RemoteInteractive (RDP)*), source IP, workstation and **failure reason** (wrong password, account locked out, disabled, expired…).
  - Failed audits in the Security log are promoted to **Error** so they stand out.
  - Unexpected shutdowns / power loss (**41, 1001, 6008**) are flagged as **Critical**.
- **Self-contained HTML report** (data embedded as JSON):
  - Free-text search, level filters, channel/source dropdowns and a date/time range.
  - Sortable columns, pagination (50–500 rows), event detail modal.
  - **Export to CSV** of the filtered view.
- **Admin detection**: warns up front when not elevated (the Security log needs administrator rights) and lists the channels that could not be read.
- Simple dark-themed Tkinter GUI; the UI stays responsive while extraction runs in a background thread.

## Usage

1. Download `EventLogQuickExtractor.exe` from the [Releases](../../releases) page.
2. *(Recommended)* Right-click → **Run as administrator** to include the Security log.
3. Choose the period (1, 3, 7, 15, 20 or 30 days) and click **START - EXTRACT ALL LOGS**.
4. The report is saved next to the executable as `LogReport_<N>Days.html`; you can open it straight away.

> **Privacy note:** reports contain user names, host names and IP addresses from the machine. Handle them as sensitive data and do not publish them.

## Run from source

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\pip install -r requirements.txt
.\.venv\Scripts\python src\eventlog_quickextractor.py
```

## Build the executable

```powershell
.\.venv\Scripts\pip install pyinstaller
.\.venv\Scripts\pyinstaller --onefile --windowed --name EventLogQuickExtractor src\eventlog_quickextractor.py
```

The executable is created in `dist\`.

## How it works

| Step | Detail |
|---|---|
| Enumerate | `win32evtlog.EvtOpenChannelEnum` / `EvtNextChannelPath` list every channel |
| Query | `EvtQuery(channel, ReverseDirection, "*[System[TimeCreated[@SystemTime>='…']]]")` |
| Parse | Each event is rendered as XML (`EvtRenderEventXml`) and parsed with `ElementTree`: time (UTC → local), ID, level, provider, `EventData`/`UserData` |
| Enrich | Logon summaries, audit-failure and power-loss level promotion; messages capped at 300 chars |
| Report | Events sorted newest first and embedded in a Tailwind-styled HTML page with client-side filtering |

## Tech stack

Python 3.12 · pywin32 (Windows Event Log API) · Tkinter/ttk · HTML + Tailwind CSS + vanilla JavaScript · PyInstaller

## Author

**Roger Rosa**, Network & Cybersecurity Technician
[LinkedIn](https://www.linkedin.com/in/rogerplocharski) · [rogerrosa.pt](https://rogerrosa.pt)

## License

[MIT](LICENSE)
