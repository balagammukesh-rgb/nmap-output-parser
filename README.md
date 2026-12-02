# Nmap Analytics Studio V3.0

An upgraded Streamlit app for analyzing saved, authorized Nmap output only. It does not scan networks or perform external lookups.

## Run locally (Windows / VS Code)
1. Extract the ZIP and open the `nmap_dashboard_v2` folder (the folder containing `app.py`) in VS Code.
2. Open Terminal > New Terminal.
3. Run `python -m pip install -r requirements.txt`.
4. Run `python -m streamlit run app.py`.
5. Select Demo mode, or upload an authorized saved scan.

## Update an existing Streamlit deployment
1. Open the GitHub repository currently connected to the Streamlit app. Back up the original first (a branch or download).
2. Copy the contents of this folder to the same repo location as the existing `app.py`, replacing matching files. Keep `.streamlit/config.toml` (including the hidden folder) and both demo files. Commit the files to the deployed branch.
3. Open the existing app in Streamlit Community Cloud. Wait for the normal GitHub redeployment; if needed, use the app management menu to reboot. The original URL should remain the same if the repo, branch and app entrypoint remain unchanged.
4. Test Demo mode, charts, filtered CSV, PDF and comparison before using your own data.

## Features / limitations
- Interactive charts, host summary, search, host/state/protocol filters.
- Saved TXT, NMAP, LOG and XML file parsing; max 5 MB per report and 50,000 listed rows.
- Host-aware comparison. Absence from a report is not proof that a port closed. Summary-only output is not supported.
- Rule-based watch-list notes, not verified vulnerabilities or a security score.
- CSV, JSON and PDF exports. PDF max 2,000 rows; unusually long fields shortened in PDF only.
- Fictional demo data; no authentication or persistent database. Avoid sensitive data on public hosting. An old CLI invocation is not included in this deployment package; keep the original CLI project as a backup.

## V3.0 additions
- Premium light theme, gradient header, animated cards, hover effects, and reduced-motion support.
- Demo mode opens by default; real uploads remain optional and require permission.
- Protocol/state breakdown, host summary CSV, file fingerprint, data quality checks, and plain-text summary export.
- Existing report limits and offline-only analysis are unchanged.
