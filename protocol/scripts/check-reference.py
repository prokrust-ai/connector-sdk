#!/usr/bin/env python3
"""Check the pinned connector and profile bindings, examples and enum metadata."""
import argparse
import json
import re
from pathlib import Path
import subprocess
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[1]
SERVICES = {
    "prokrust.connector.v1.ConnectorService": "provider",
    "prokrust.profile.v1.TableProfileService": "installation",
}
PACKAGES = {name.rsplit(".", 1)[0] for name in SERVICES}


def module():
    manifest = tomllib.loads((ROOT / "Cargo.toml").read_text())
    commit = manifest["package"]["metadata"]["buf"]["commit"]
    if not re.fullmatch(r"[0-9a-f]{32}", commit):
        raise ValueError("Expected a full Buf commit ID")
    for dep, plugin in (("messages", "anthropics_buffa"), ("services", "connectrpc_rust")):
        binding = manifest["dependencies"][dep]
        if (binding["package"] != f"prokrust_connector_{plugin}"
                or binding["registry-index"] != "sparse+https://buf.build/gen/cargo/public/"
                or not re.fullmatch(r"=\d+\.\d+\.\d+-\d{14}-" + commit[:12] + r"\.\d+", binding["version"])):
            raise ValueError(f"Pin {dep} to the public SDK generated for {commit}")
    return f"buf.build/prokrust/connector:{commit}"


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
        if package not in PACKAGES:
            raise ValueError(f"Unexpected API package {package}")
        locations = {tuple(entry["path"]): entry.get("leadingComments", "")
                     for entry in file["sourceCodeInfo"]["location"] if "path" in entry}
        for key, number in (("messageType", 4), ("enumType", 5)):
            for i, item in enumerate(file.get(key, [])):
                types[f".{package}.{item['name']}"] = (item, locations, [number, i])
        for i, service in enumerate(file.get("service", [])):
            name = f"{package}.{service['name']}"
            comment = checked_comment(locations, [6, i], name)
            audiences = re.findall(r"^\s*\*\*Audience\*\* (\w+)$", comment, re.MULTILINE)
            # The pinned release predates the Markdown examples on main.
            audiences += re.findall(r"^\s*@audience (\w+)$", comment, re.MULTILINE)
            if name not in SERVICES or [a.lower() for a in audiences] != [SERVICES[name]]:
                raise ValueError(f"Unexpected service or audience for {name}")
            services[name] = (service, locations, [6, i])
    if services.keys() != SERVICES.keys():
        raise ValueError(f"Unexpected service set: {services.keys()}")
    remaining = set()
    methods = 0
    for service_name, (service, locations, path) in services.items():
        checked_comment(locations, path, service_name)
        for i, method in enumerate(service["method"]):
            name = f"{service_name}/{method['name']}"
            comment = checked_comment(locations, path + [2, i], name)
            lines = "\n".join(line.strip() for line in comment.splitlines())
            if lines.startswith(("**Request**", "**Response**", "@", "```")):
                raise ValueError(f"Missing method purpose: {name}")
            for label, field in (("Request", "inputType"), ("Response", "outputType")):
                heading = f"**{label}**"
                pattern = re.escape(heading) + r"\n\n```json\n([\s\S]*?)\n```$"
                examples = re.findall("^" + pattern, lines, re.MULTILINE)
                examples += re.findall(r"^@" + label.lower() + r" (.+)$", lines, re.MULTILINE)
                if len(examples) != 1 or not isinstance(json.loads(examples[0]), dict):
                    raise ValueError(f"Expected one {label} JSON object: {name}")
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


def metadata(descriptor):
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
        walk(file["package"], file.get("messageType", []), file.get("enumType", []))
    if not messages or not enums:
        raise ValueError("Missing connector descriptor metadata")
    return json.dumps({"messages": messages, "enums": enums}, sort_keys=True, separators=(",", ":")) + "\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--update", action="store_true", help="Write canonical ProtoJSON enum metadata")
    options = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        image = Path(temp) / "protocol.json"
        subprocess.run(["buf", "build", module(), "--as-file-descriptor-set", "-o", str(image)], check=True)
        descriptor = json.loads(image.read_bytes())
        check_reference(descriptor, image)
    path = ROOT / "src/generated/json_types.json"
    expected = metadata(descriptor)
    if options.update:
        path.write_text(expected)
    elif path.read_text() != expected:
        raise SystemExit("Stale enum metadata. Run python3 protocol/scripts/check-reference.py --update")
