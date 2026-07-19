import json
import sys
from pathlib import Path
from dateutil.parser import parse as parse_date

def sort_jsonl_files(input_paths: list[Path], output_path: Path):
    print(f"Reading from: {[p.name for p in input_paths]}")
    records = []
    for path in input_paths:
        with open(path, encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    try:
                        record = json.loads(line)
                        records.append(record)
                    except json.JSONDecodeError:
                        continue
    
    print(f"Loaded {len(records):,} records. Sorting by timestamp...")
    # Sort chronologically
    records.sort(key=lambda x: parse_date(x["timestamp"]))
    
    print(f"Writing sorted records to {output_path}...")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        for record in records:
            f.write(json.dumps(record) + "\n")
    print("Done!")

if __name__ == "__main__":
    inputs = [Path("output/lanl_auth_canonical.jsonl"), Path("output/lanl_proc_canonical.jsonl")]
    output = Path("output/lanl_canonical.jsonl")
    sort_jsonl_files(inputs, output)
