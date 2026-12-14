# Dispatch Relay

AInventor public incident-response exercise · Intermediate · v1.0.0

At 09:17 UTC on 2026-12-13, dispatch reported an unexpected relay notification
for `station-03.nwlattice.example`. Investigate Northwind Lattice Logistics
using the two synthetic tables in this pack. Every host and event is fictional.

1. Build a UTC timeline for the reported station. Cite the table and ReportId
   for each observation. ReportId is scoped to its table in this pack.
2. Compare the station's process and network activity with the other stations.
   Match candidates on DeviceId, process filename, and process creation time.
   Explain where filename-only or host-only matching would be misleading.
3. Write a disposition, the devices or accounts you would scope, and one
   follow-up evidence request. Distinguish a recorded connection from evidence
   about what data, if any, moved over it.

## Run

Open `starter.kql` in a KQL environment that supports `datatable()` (such as
Azure Data Explorer), and run the entire file as one query. The last line
previews process rows. Replace that line with your own query, keeping both
`let` definitions in the selection. No table creation, ingestion, or Defender
tenant is needed. All timestamps are fixed, so use absolute UTC filters.

For an offline investigation, open the two CSVs in a spreadsheet or text
editor and use the same briefing. The manifest lists the exact column types,
row counts, and SHA-256 checksums for the CSVs. The exercise is self-guided.

Released under the MIT license in LICENSE.txt.
