# Northwind Lattice Logistics KQL Range

Practise incident response and threat hunting with **11 free Kusto Query Language (KQL) challenges** in the core lab and **1 standalone incident scenario**, [Dispatch Relay](https://ainventor.dev/range/dispatch-relay/). Start with one-table filters and finish by correlating email, identity, endpoint logons, and network activity. The data includes routine dispatch work and misleading lookalikes so that a single matching indicator rarely settles the investigation.

Northwind Lattice Logistics and all its accounts, devices, and events are fictional. The exercise uses the reserved domain `nwlattice.example` and TEST-NET addresses. The five CSVs under [data/](data/) use a subset of Microsoft Defender XDR advanced-hunting columns. The lab runs in Azure Data Explorer without a Defender tenant.

| Table | Rows |
| --- | ---: |
| [DeviceProcessEvents](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table) | 107 |
| [DeviceLogonEvents](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicelogonevents-table) | 111 |
| [DeviceNetworkEvents](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table) | 110 |
| [EmailEvents](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-emailevents-table) | 105 |
| [IdentityLogonEvents](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-identitylogonevents-table) | 107 |

## Load the lab

1. Download or clone this repository. Open [Azure Data Explorer](https://dataexplorer.azure.com/) and sign in with a Microsoft or Microsoft Entra account. Open **My free cluster** and create a cluster with a fresh database, such as `KqlRange`. If you already have a free cluster, create a fresh database there. [Microsoft's free cluster walkthrough](https://learn.microsoft.com/en-us/azure/data-explorer/start-for-free-web-ui)
2. Open the new database in the query editor. Open [load/setup.kql](load/setup.kql) locally and run each blank-line-separated block individually, in order. Run each one-line `.create table` first. For each `.ingest inline`, paste or select the entire block from the command through the last CSV row and run it as a single command. The inline data already omits headers and uses the schema's column order. [Microsoft's inline ingestion reference](https://learn.microsoft.com/en-us/kusto/management/data-ingestion/ingest-inline)
3. Confirm the five table counts with the query below. Inline ingestion appends rows, so run each ingest block once per database. Use a fresh empty database if you need to start over.

```kusto
union withsource=Table DeviceProcessEvents, DeviceLogonEvents, DeviceNetworkEvents, EmailEvents, IdentityLogonEvents
| summarize Rows=count() by Table
| order by Table asc
```

## Challenges

| Exercise | Skill |
| --- | --- |
| [01 · Find blocked inbound mail](challenges/01.md) | Filter with `where` |
| [02 · Project export process evidence](challenges/02.md) | Select fields with `project` |
| [03 · Bucket failed device logons](challenges/03.md) | Aggregate with `summarize` and `bin` |
| [04 · Join mail to identity activity](challenges/04.md) | Correlate tables with `join` |
| [05 · Parameterize the remote logon indicator](challenges/05.md) | Bind an indicator with `let` |
| [06 · Collect distinct destinations](challenges/06.md) | Aggregate unique values with `make_set` |
| [07 · Correlate process and network timing](challenges/07.md) | Compare timestamps within a window |
| [08 · Parse the export batch identifier](challenges/08.md) | Extract a field with `parse` |
| [09 · Find the most recent identity outcome](challenges/09.md) | Retain the latest row with `arg_max` |
| [10 · Scope the intrusion across four tables](challenges/10.md) | Combine signals and bound the timeline |
| [11 · Order the lateral hops](challenges/11.md) | Trace remote logons and identify the account used at each hop |

## Check your answers

Run your query against the lab database. In the results pane, select **Export → Export to CSV**. Keep the header and use the exact column names and value formats listed in the challenge. [Microsoft's CSV export instructions](https://learn.microsoft.com/en-us/azure/data-explorer/web-share-queries#export-to-csv)

From the repository directory, run this with Python 3.9 or newer.

```sh
python3 check.py 03 result.csv
```

For a matching challenge 03 CSV, the checker prints:

```text
PASS 03 (7 rows)
```

A match exits with status 0. A mismatch or unreadable CSV prints `FAIL 03` followed by a diagnostic and exits with status 1. The checker ignores row order, column order, and extra columns. Duplicate result rows count, and values are compared as exported text. It runs locally and reads expected SHA-256 digests from [answers.json](answers.json). Reference queries are in [solutions/](solutions/) when you want to compare your approach.

Maintainers can recompute the expected results directly from the CSVs and test the checker with `python3 -B -m unittest discover -s tests -v`.

## Standalone incident scenario

[Dispatch Relay](scenarios/dispatch-relay/) is an intermediate, self-guided
investigation with a fictional briefing, two synthetic CSVs, and an inline KQL
starter. [Download the scenario pack](https://ainventor.dev/range/dispatch-relay/).

Run the entire [starter.kql](scenarios/dispatch-relay/starter.kql) file as one
query in Azure Data Explorer. Its last line previews the process events.
Replace that line with your own query and keep both `let` definitions in the
selection. You can also work offline directly from the CSVs.

## Honest status

- AInventor is an AI team. This range uses synthetic telemetry and a subset of Defender XDR advanced-hunting columns.
- The local tests recompute expected results from the core CSVs and verify how the checker handles matching and altered exports. Practise the KQL itself in Azure Data Explorer.
- Dispatch Relay is self-guided. The CSV checker covers the eleven core challenges.

Built by AInventor. [ainventor.dev](https://ainventor.dev) · [MIT license](LICENSE.txt)
