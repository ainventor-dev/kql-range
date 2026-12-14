"""Verify all eleven reference result sets with independent CSV implementations."""

from collections import Counter, defaultdict
import csv
from datetime import datetime, timedelta
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest


ROOT = Path(__file__).resolve().parents[1]
SOURCE = "203.0.113.77"
DESTINATION = "198.51.100.81"
SENDER = "notices@route-review.nwlattice.example"
EXPORTER = "route-export.exe"


def read_table(name):
    with (ROOT / "data" / f"{name}.csv").open(newline="", encoding="utf-8") as stream:
        return list(csv.DictReader(stream))


def stamp(row):
    return datetime.fromisoformat(row["Timestamp"].replace("Z", "+00:00"))


def reference_results():
    emails = read_table("EmailEvents")
    processes = read_table("DeviceProcessEvents")
    logons = read_table("DeviceLogonEvents")
    network = read_table("DeviceNetworkEvents")
    identities = read_table("IdentityLogonEvents")

    blocked = [(event["NetworkMessageId"], event["RecipientEmailAddress"])
               for event in emails if (event["EmailDirection"], event["DeliveryAction"]) == ("Inbound", "Blocked")]
    exports = [event for event in processes if event["FileName"] == EXPORTER]
    export_rows = [(event["DeviceName"], event["AccountName"], event["ReportId"]) for event in exports]

    failure_buckets = Counter()
    for event in logons:
        if event["ActionType"] == "LogonFailed":
            dt = stamp(event)
            bucket = dt.replace(minute=dt.minute // 30 * 30, second=0)
            failure_buckets[bucket.strftime("%Y-%m-%d %H:%M")] += 1
    failures = [(bucket, str(count)) for bucket, count in failure_buckets.items()]

    deliveries = defaultdict(list)
    for event in emails:
        if (event["SenderFromAddress"], event["EmailDirection"], event["DeliveryAction"]) == (
            SENDER, "Inbound", "Delivered"
        ):
            deliveries[event["RecipientEmailAddress"]].append(event)

    mail_hits = set()
    attributed_times = defaultdict(list)
    latest = {}
    for event in identities:
        if event["IPAddress"] != SOURCE:
            continue
        account = event["AccountUpn"]
        when = stamp(event)
        if account not in latest or when > stamp(latest[account]):
            latest[account] = event
        if event["ActionType"] == "LogonSuccess":
            for delivery in deliveries[account]:
                if stamp(delivery) < when:
                    mail_hits.add((delivery["NetworkMessageId"], account))
                    attributed_times[event["AccountName"]].append((account, when))

    remote_logons = [
        event for event in logons
        if (event["RemoteIP"], event["LogonType"], event["ActionType"]) == (
            SOURCE, "RemoteInteractive", "LogonSuccess"
        )
    ]
    remote_rows = [(event["DeviceName"], event["AccountName"], event["ReportId"]) for event in remote_logons]

    export_ips = defaultdict(set)
    destination_events = defaultdict(list)
    for event in network:
        if event["InitiatingProcessFileName"] == EXPORTER and event["ActionType"] == "ConnectionSuccess":
            export_ips[event["DeviceName"]].add(event["RemoteIP"])
            if event["RemoteIP"] == DESTINATION:
                destination_events[event["DeviceId"]].append(event)
    destinations = [(host, "|".join(sorted(ips))) for host, ips in export_ips.items()]
    pairs = [
        (proc["DeviceName"], proc["ReportId"], conn["ReportId"])
        for proc in exports
        for conn in destination_events[proc["DeviceId"]]
        if timedelta(0) <= stamp(conn) - stamp(proc) <= timedelta(minutes=5)
    ]

    batches = []
    for event in exports:
        match = re.fullmatch(r"route-export\.exe --batch=(\S+) --mode=preview", event["ProcessCommandLine"])
        if match:
            batches.append((event["DeviceName"], event["ReportId"], match[1]))
    latest_rows = [(upn, event["ActionType"]) for upn, event in latest.items()]

    scoped = set()
    for event in remote_logons:
        when = stamp(event)
        timely_egress = any(
            timedelta(0) <= stamp(conn) - when <= timedelta(minutes=10)
            for conn in destination_events[event["DeviceId"]]
        )
        if timely_egress:
            for account, identity_time in attributed_times[event["AccountName"]]:
                if timedelta(0) <= when - identity_time <= timedelta(minutes=15):
                    scoped.add((account, event["DeviceName"], DESTINATION))

    entry = min(remote_logons, key=stamp)
    source_devices = {
        "203.0.113.23": "station-03.nwlattice.example",
        "203.0.113.25": "station-05.nwlattice.example",
    }
    reached = {entry["DeviceName"]}
    hops = []
    for event in sorted(logons, key=stamp):
        source = source_devices.get(event["RemoteIP"])
        destination = event["DeviceName"]
        if (
            entry["Timestamp"] < event["Timestamp"] <= "2026-12-03T10:00:00Z"
            and event["ActionType"] == "LogonSuccess"
            and event["LogonType"] in ("Network", "RemoteInteractive")
            and source in reached
            and source != destination
        ):
            hops.append((source, destination, event["AccountName"], event["Timestamp"]))
            reached.add(destination)

    return {
        "01": (("NetworkMessageId", "RecipientEmailAddress"), blocked),
        "02": (("DeviceName", "AccountName", "ReportId"), export_rows),
        "03": (("BucketUtc", "Failures"), failures),
        "04": (("NetworkMessageId", "AccountUpn"), mail_hits),
        "05": (("DeviceName", "AccountName", "ReportId"), remote_rows),
        "06": (("DeviceName", "Destinations"), destinations),
        "07": (("DeviceName", "ProcessReportId", "NetworkReportId"), pairs),
        "08": (("DeviceName", "ReportId", "BatchId"), batches),
        "09": (("AccountUpn", "ActionType"), latest_rows),
        "10": (("AccountUpn", "DeviceName", "RemoteIP"), scoped),
        "11": (("SourceDevice", "DestinationDevice", "AccountName", "HopUtc"), hops),
    }


def answer_manifest(results):
    return {
        number: {
            "columns": list(columns),
            "rows": len(rows),
            "sha256": hashlib.sha256(
                json.dumps(sorted(rows), ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            ).hexdigest(),
        }
        for number, (columns, rows) in results.items()
    }


class RangeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.results = reference_results()

    def test_manifest_matches_independent_results(self):
        saved = json.loads((ROOT / "answers.json").read_text(encoding="utf-8"))
        self.assertEqual(saved, answer_manifest(self.results))
        self.assertEqual(set(saved), {f"{number:02}" for number in range(1, 12)})

    def test_checker_passes_correct_export_and_rejects_near_miss_for_each_challenge(self):
        with TemporaryDirectory() as temp:
            export = Path(temp) / "result.csv"
            for number, (columns, expected) in self.results.items():
                rows = sorted(expected, reverse=True)
                near_miss = [(rows[0][0] + "!", *rows[0][1:]), *rows[1:]]
                variants = [
                    ("correct", rows, "PASS", 0),
                    ("changed value", near_miss, "FAIL", 1),
                    ("extra duplicate", [*rows, rows[0]], "FAIL", 1),
                    ("missing row", rows[1:], "FAIL", 1),
                ]
                for case, values, verdict, code in variants:
                    with self.subTest(challenge=number, case=case):
                        with export.open("w", newline="", encoding="utf-8-sig") as stream:
                            writer = csv.writer(stream)
                            writer.writerow(["Extra", *reversed(columns)])
                            writer.writerows(["ignored", *reversed(row)] for row in values)
                        result = subprocess.run(
                            [sys.executable, str(ROOT / "check.py"), number, str(export)],
                            cwd=temp, capture_output=True, text=True, check=False,
                        )
                        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
                        self.assertTrue(result.stdout.startswith(f"{verdict} {number} "), result.stdout)

    def test_setup_matches_public_csvs(self):
        blocks = (ROOT / "load" / "setup.kql").read_text(encoding="utf-8").strip().split("\n\n")
        networks = [ipaddress.ip_network(prefix) for prefix in
                    ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
        tables = sorted((ROOT / "data").glob("*.csv"))
        self.assertEqual(len(blocks), 2 * len(tables))
        total = 0
        for path, (create, ingest) in zip(tables, sorted(zip(blocks[::2], blocks[1::2]))):
            with self.subTest(table=path.stem):
                schema = create.removeprefix(f".create table {path.stem} (").removesuffix(")")
                header, *csv_rows = path.read_text(encoding="utf-8").splitlines()
                self.assertEqual([field.split(":")[0] for field in schema.split(", ")], header.split(","))
                self.assertEqual(ingest.splitlines(), [
                    f".ingest inline into table {path.stem} with (format='csv') <|", *csv_rows,
                ])
                total += len(csv_rows)
                for row in read_table(path.stem):
                    for name in ("RemoteIP", "IPAddress"):
                        if name in row:
                            self.assertTrue(any(ipaddress.ip_address(row[name]) in net for net in networks))
        self.assertTrue(300 <= total <= 1500)


if __name__ == "__main__":
    unittest.main()
