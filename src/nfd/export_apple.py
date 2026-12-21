#!/usr/bin/env python3
"""Regenerate the NFD SDK/toolchain map: python export_apple.py Formats-<commit>.zip"""
import hashlib
import json
from pathlib import Path
import re
import sys
import zipfile

PIN="1dd7191d2d982315c966bef47941a2cf9c196ea3"
SHA="3cafc135e645fbb0bcff95a1adf71ece7e8d411c2edd390777dd8e0178c5fa7c"

def rows(src,tag,size):
    body=src.split(tag+"[] = {",1)[1].split("};",1)[0]
    for match in re.finditer(r"^\s*\{([^}]+)\}",body,re.M):
        values=json.loads("["+match[1]+"]")
        if len(values)!=size or not all(isinstance(s,str) and s.isascii() for s in values):
            raise ValueError(f"Unexpected {tag} row")
        yield values

def main():
    if len(sys.argv)!=2:raise SystemExit(__doc__)
    file=Path(sys.argv[1])
    if hashlib.sha256(file.read_bytes()).hexdigest()!=SHA:raise ValueError("Unexpected Formats archive")
    with zipfile.ZipFile(file) as z:
        if z.comment!=PIN.encode():raise ValueError("Unexpected Formats commit")
        src=z.read(f"Formats-{PIN}/exec/xmach.cpp").decode("utf-8-sig")
    toolchains={}
    for version,_,_,_,clang,swift in rows(src,"_TABLE_XCODE_TOOLCHAINS_5",6):
        toolchains.setdefault(version,(clang,swift))
    index={}
    for version,_,_,mac,ios,watch,tv,_ in rows(src,"_TABLE_XCODE_VERSIONS",8):
        for name,value in zip(("MACOSSDK","IOSSDK","WATCHOSSDK","TVOSSDK"),(mac,ios,watch,tv)):
            if not value:continue
            while value.endswith(".0"):value=value[:-2]
            index.setdefault((name,value),(version,*toolchains.get(version,("",""))))
    out=["// Generated from pinned Formats/exec/xmach.cpp; see LICENSE-NFD.txt.",
         "static APPLE_SDK: &[SdkRow] = &["]
    for (name,version),tools in sorted(index.items()):
        out.append("    (("+json.dumps(name)+","+json.dumps(version)+"),"+json.dumps(tools)+"),")
    out.append("];")
    Path(__file__).with_name("apple.inc").write_text("\n".join(out)+"\n",encoding="utf-8",newline="\n")
    print(len(index),"unique platform/SDK pairs",index.get(("MACOSSDK","14")))

if __name__=="__main__":main()
