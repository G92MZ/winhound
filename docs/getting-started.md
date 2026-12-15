# Getting started

## Install

You need **Python 3.11+** with `pip`, on Windows, Linux or macOS.

```bash
git clone https://github.com/G92MZ/winhound
cd winhound
pip install -r requirements.txt
```

The EVTX parser (`evtx`) and DuckDB install as prebuilt wheels. Three packages are optional and
only switch on their own tabs:

| Package | Enables |
|---|---|
| `pysigma` | the Sigma and LOL tabs |
| `maxminddb` | country, ASN and ISP of public IPs (GeoIP) |
| `mcp` | the MCP server |

## Run

```bash
python run.py                    # http://127.0.0.1:8000 on this machine
```

On start, `run.py` prints where to open it: `http://127.0.0.1:8000` on this machine and
`http://<this-pc-ip>:8000` from another one on the network.

| Option | What it does |
|---|---|
| `--port 8001` | another port — run it next to Longanizer |
| `--host 127.0.0.1` | only reachable from this machine (the default listens on all interfaces) |
| `--db case.duckdb` | keep the case in that file (same as `DUCKDB_PATH=case.duckdb`) |
| `--no-update` | skip the update check on start |
| `--yes` | install an available update without asking |

The environment variables `HOST`, `PORT` and `DUCKDB_PATH` work too; the arguments win.

!!! warning "No login"
    The web UI has no authentication. Anyone who can reach the port can see the loaded case,
    upload files, run SQL and use the AI tab with your settings. Use `--host 127.0.0.1`, a
    firewall rule, or an SSH tunnel (`ssh -L 8000:127.0.0.1:8000 host`) outside a trusted network.

## Load EVTX

![The Load tab](assets/shots/start/load.webp){ .shot }

The **Load** tab has three ways in:

- **Upload** `.evtx` files, a whole **folder** (the entire tree) or a `.zip` / `.tar.gz` — EVTX
  files are found recursively and anything else is skipped.
- **Server path** — a folder, file or archive already on the machine running WinHound. It is
  faster (no browser upload) and shows **live progress by bytes**, so the bar moves even inside
  one large `.evtx`. Records are inserted in batches as they are read.
- **Open a saved case** — reopen a `.duckdb` from `casos/` instantly, without ingesting again.

!!! note "DocuTraceX Dynamic runs"
    The `timeline_<run>.jsonl` that DocuTraceX exports for a Dynamic run (**Download the timeline**)
    loads like an EVTX: each line becomes the Sysmon / PowerShell / Security / System event it stands for
    (`source` = its real channel, host `docutracex-sandbox`), so the Explorer, the timeline and the Sigma
    rules see it next to the case's real EVTX. Its times are **emulated**: the run's time plus the event's
    order in milliseconds — the order is right, the time of day is not. `extra` keeps `TimeIsSimulated`,
    `RunId` and `Tool` (filter with `extra->>'TimeIsSimulated'`).

EVTX timestamps are already UTC, so there is no time-zone setting. Several hundred MB of EVTX
ingest comfortably.

!!! tip "Try it with the samples"
    562 public attack EVTX ship in `samples/evtx-attack-samples.zip` — Sysmon, Security,
    System, PowerShell, RDP, BITS, Defender and more. Point **Server path** straight at the
    `.zip`, or unzip it and load the folder.

### From the command line

```bash
python -m winhound.cli ingest C:\triage\ --db case.duckdb
python -m winhound.cli stats --db case.duckdb
python run.py --db case.duckdb
```

## Cases

Each case is one **DuckDB file** under `casos/` (created on the first load, named with a
timestamp) or the one you pin with `--db`. It holds the events, the raw records and your
[marks](investigate/marks-report.md), so you can close the app and reopen the case later.
`casos/` is git-ignored.

## Update

`run.py` checks GitHub for a new version on every start and asks before installing it. To do
it on demand:

```bash
python update.py            # check and update (asks first)
python update.py --check    # only check
python update.py --yes      # update without asking
```

The updater replaces the app files and **keeps your cases and GeoIP databases** (`casos/`,
`geoip_data/`). Cloned with git? `git pull` works too.
