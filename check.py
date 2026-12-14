"""Check an exported KQL result against the challenge's expected row digest."""

import argparse
import csv
import hashlib
import json
from pathlib import Path


ANSWERS = Path(__file__).resolve().with_name("answers.json")


def result_digest(path, columns):
    with path.open(newline="", encoding="utf-8-sig") as stream:
        reader = csv.reader(stream, strict=True)
        header = next(reader, [])
        if len(header) != len(set(header)):
            raise ValueError("CSV contains duplicate column names")
        missing = [column for column in columns if column not in header]
        if missing:
            raise ValueError(f"missing CSV columns: {', '.join(missing)}")
        indices = [header.index(column) for column in columns]
        rows = []
        for row in reader:
            if len(row) != len(header):
                raise ValueError(f"unexpected column count on CSV line {reader.line_num}")
            rows.append([row[index] for index in indices])
    payload = json.dumps(sorted(rows), separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest(), len(rows)


def main():
    answers = json.loads(ANSWERS.read_text(encoding="utf-8"))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("challenge", choices=sorted(answers))
    parser.add_argument("result", type=Path)
    args = parser.parse_args()
    expected = answers[args.challenge]
    try:
        digest, count = result_digest(args.result, expected["columns"])
    except (OSError, ValueError, csv.Error) as error:
        print(f"FAIL {args.challenge} ({error})")
        return 1
    if digest != expected["sha256"]:
        print(f"FAIL {args.challenge} ({count} rows, expected {expected['rows']}; check the key values)")
        return 1
    print(f"PASS {args.challenge} ({count} rows)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
