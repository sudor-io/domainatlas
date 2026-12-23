#!/usr/bin/env python3
"""Prints the licence texts of all libraries in the program, for binary releases."""
import json
import pathlib
import subprocess

TARGET = "x86_64-unknown-linux-gnu"
command = ["cargo", "metadata", "--format-version", "1", "--locked", "--filter-platform", TARGET]
data = json.loads(subprocess.check_output(command))
packages = {p["id"]: p for p in data["packages"]}
nodes = {n["id"]: n for n in data["resolve"]["nodes"]}

# Follow normal dependencies only. Build and test tools are not in the program.
todo = [i for i, p in packages.items() if p["name"] == "domainatlas-cli"]
seen = set()
while todo:
    current = todo.pop()
    if current not in seen:
        seen.add(current)
        for dep in nodes[current]["deps"]:
            if any(kind["kind"] is None for kind in dep["dep_kinds"]):
                todo.append(dep["pkg"])

for package in sorted((packages[i] for i in seen), key=lambda p: (p["name"], p["version"])):
    if package["source"] is None:
        continue
    print("=" * 80)
    print(f"{package['name']} {package['version']}, {package['license']}")
    print(package["repository"] or "")
    folder = pathlib.Path(package["manifest_path"]).parent
    for file in sorted(folder.iterdir()):
        if file.is_file() and file.name.upper().startswith(("LICEN", "COPYING", "NOTICE", "UNLICENSE", "COPYRIGHT")):
            print(f"\n--- {file.name}\n")
            print(file.read_text(errors="replace").strip())
    print()
