#!/usr/bin/env python3
"""Check source documentation for the provider runtime API."""
import json
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SERVICES = {"prokrust.connector.v1.ConnectorService"}


def checked_comment(locations, path, name):
    value = locations.get(tuple(path), "").strip()
    if not value:
        raise ValueError(f"Missing public description: {name}")
    return value


def check_reference(descriptor, image):
    types = {}
    services = {}
    for file in descriptor["file"]:
        package = file["package"]
        if not package.startswith("prokrust."):
            continue
        if package != "prokrust.connector.v1":
            raise ValueError(f"Unexpected API package {package}")
        locations = {tuple(entry["path"]): entry.get("leadingComments", "")
                     for entry in file["sourceCodeInfo"]["location"] if "path" in entry}
        for key, number in (("messageType", 4), ("enumType", 5)):
            for i, item in enumerate(file.get(key, [])):
                types[f".{package}.{item['name']}"] = (item, locations, [number, i])
        for i, service in enumerate(file.get("service", [])):
            name = f"{package}.{service['name']}"
            if "@audience provider" not in checked_comment(locations, [6, i], name):
                raise ValueError(f"Missing provider audience for {name}")
            services[name] = (service, locations, [6, i])
    if services.keys() != SERVICES:
        raise ValueError(f"Unexpected service set: {services.keys()}")
    remaining = set()
    methods = 0
    for service_name, (service, locations, path) in services.items():
        checked_comment(locations, path, service_name)
        for i, method in enumerate(service["method"]):
            name = f"{service_name}/{method['name']}"
            comment = checked_comment(locations, path + [2, i], name)
            lines = [line.strip() for line in comment.splitlines()]
            if not any(line and not line.startswith("@") for line in lines):
                raise ValueError(f"Missing method purpose: {name}")
            for directive, field in (("@request", "inputType"), ("@response", "outputType")):
                examples = [line[len(directive) + 1:] for line in lines if line.startswith(directive + " ")]
                if len(examples) != 1 or not isinstance(json.loads(examples[0]), dict):
                    raise ValueError(f"Expected one {directive} JSON object: {name}")
                target = method[field]
                remaining.add(target)
                subprocess.run(["buf", "convert", str(image), "--type", target.lstrip("."),
                                "--from", "-#format=json", "--to", "-#format=binpb"],
                               input=examples[0].encode(), check=True, stdout=subprocess.DEVNULL)
            methods += 1
    checked = set()
    while remaining:
        name = remaining.pop()
        if not name.startswith(".prokrust.") or name in checked:
            continue
        checked.add(name)
        item, locations, path = types[name]
        checked_comment(locations, path, name)
        for i, field in enumerate(item.get("field", item.get("value", []))):
            checked_comment(locations, path + [2, i], name + "." + field["name"])
            if "typeName" in field:
                remaining.add(field["typeName"])
    print(f"Verified {methods} public method descriptions and example pairs, and {len(checked)} reachable types")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp:
        image = Path(temp) / "protocol.json"
        subprocess.run(["buf", "build", "--as-file-descriptor-set", "-o", str(image)], cwd=ROOT, check=True)
        check_reference(json.loads(image.read_bytes()), image)
