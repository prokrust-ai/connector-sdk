#!/usr/bin/env python3
"""Regenerate provider bindings and canonical ProtoJSON enum field metadata."""
import argparse
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def metadata():
    descriptor = json.loads(subprocess.check_output(
        ["buf", "build", "--as-file-descriptor-set", "--exclude-source-info", "-o", "-#format=json"],
        cwd=ROOT,
    ))
    messages, enums = {}, {}

    def walk(parent, message_list, enum_list):
        for enum in enum_list:
            enums[parent + "." + enum["name"]] = {v["name"]: v["number"] for v in enum["value"]}
        for message in message_list:
            name = parent + "." + message["name"]
            messages[name] = {f["jsonName"]: f["typeName"].lstrip(".")
                              for f in message.get("field", []) if f.get("typeName")}
            walk(name, message.get("nestedType", []), message.get("enumType", []))

    for file in descriptor["file"]:
        if file["package"] == "prokrust.connector.v1":
            walk(file["package"], file.get("messageType", []), file.get("enumType", []))
    if not messages or not enums:
        raise ValueError("Missing connector descriptor metadata")
    return json.dumps({"messages": messages, "enums": enums}, sort_keys=True, separators=(",", ":")) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-metadata", action="store_true",
                        help="Check enum metadata locally without running remote generators")
    path = ROOT / "src/generated/json_types.json"
    if parser.parse_args().check_metadata:
        if path.read_text() != metadata():
            raise SystemExit("Stale connector metadata. Run python3 protocol/scripts/generate.py")
        return
    subprocess.run(["buf", "generate"], cwd=ROOT, check=True)
    path.write_text(metadata())
    subprocess.run(["cargo", "fmt", "--all"], cwd=ROOT, check=True)


if __name__ == "__main__":
    main()
