from pathlib import Path


def parser_zeek_log(filepath):
    filepath = Path(filepath)
    records = []
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            headers = None

            for line in f:
                if line.startswith("#fields"):
                    headers = line.strip().split()[1:]
                    continue

                if line.startswith("#") or not line.strip():
                    continue

                values = line.strip().split("\t")

                if headers:
                    record = dict(zip(headers, values))
                    records.append(record)

    except FileNotFoundError:
        print(f"{filepath} not found")

    return records
