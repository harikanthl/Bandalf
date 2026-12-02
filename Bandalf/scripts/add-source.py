#!/usr/bin/env python3
"""Register a new Swift file in the BandalfMac target.

The Xcode project lists every source file explicitly (no synchronized folders), so a file that only exists on disk
is not compiled. Usage, from anywhere:

    Bandalf/scripts/add-source.py Mac/Views/NewPage.swift [more files…]

Paths are relative to Bandalf/. The file must exist, and its folder must already hold a registered .swift file
(the new one is listed next to it). BandalfKit package files need none of this: SwiftPM finds them by folder.
"""
import os, re, secrets, sys

root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
proj = os.path.join(root, "Bandalf.xcodeproj", "project.pbxproj")
text = open(proj).read()

def new_id():
    while True:
        i = secrets.token_hex(12).upper()
        if i not in text:
            return i

for rel in sys.argv[1:]:
    path = os.path.join(root, rel)
    name = os.path.basename(rel)
    if not os.path.isfile(path):
        sys.exit(f"{rel}: no such file under Bandalf/")
    if re.search(r"/\* " + re.escape(name) + r" \*/ = \{isa = PBXFileReference", text):
        print(f"{name}: already registered")
        continue
    folder = os.path.dirname(path)
    sibling = None
    for other in sorted(os.listdir(folder)):
        if other.endswith(".swift") and other != name:
            m = re.search(r"([0-9A-F]{24}) /\* " + re.escape(other) + r" \*/ = \{isa = PBXFileReference;[^}]*path = ([^;]+);", text)
            if m:
                sibling = (other, m.group(2).strip('"'))
                break
    if not sibling:
        sys.exit(f"{rel}: no registered .swift file in {os.path.relpath(folder, root)} to sit beside; add the first file of a new folder in Xcode")
    other, other_path = sibling
    ref_path = os.path.join(os.path.dirname(other_path), name) if os.path.dirname(other_path) else name
    ref_path_q = f'"{ref_path}"' if re.search(r"[^A-Za-z0-9_./]", ref_path) else ref_path
    file_id, build_id = new_id(), new_id()
    text = text.replace("/* Begin PBXBuildFile section */\n",
        f"/* Begin PBXBuildFile section */\n\t\t{build_id} /* {name} in Sources */ = {{isa = PBXBuildFile; fileRef = {file_id} /* {name} */; }};\n", 1)
    text = text.replace("/* Begin PBXFileReference section */\n",
        f"/* Begin PBXFileReference section */\n\t\t{file_id} /* {name} */ = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = {ref_path_q}; sourceTree = \"<group>\"; }};\n", 1)
    g = re.search(r"\n(\t+)[0-9A-F]{24} /\* " + re.escape(other) + r" \*/,\n", text)
    s = re.search(r"\n(\t+)[0-9A-F]{24} /\* " + re.escape(other) + r" in Sources \*/,\n", text)
    if not g or not s:
        sys.exit(f"{other}: couldn't find its group or Sources entry")
    # Insert the later position first so the earlier offset stays valid.
    for m, line in sorted([(g, f"{g.group(1)}{file_id} /* {name} */,\n"), (s, f"{s.group(1)}{build_id} /* {name} in Sources */,\n")],
                          key=lambda x: -x[0].end()):
        text = text[:m.end()] + line + text[m.end():]
    print(f"{name}: registered beside {other}")

open(proj, "w").write(text)
