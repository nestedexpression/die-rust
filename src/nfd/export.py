#!/usr/bin/env python3
"""Regenerate the NFD data catalog from DiE 4.1.0's pinned source archives.

Usage: python export.py SpecAbstract-<sha>.zip XScanEngine-<sha>.zip
Pure data conversion; never imports or executes code from either archive.
"""
import ast
import hashlib
import json
from pathlib import Path
import re
import sys
import zipfile

PIN = {
    "SpecAbstract": ("c83572ade1b656ee6b7f22d1906028ef2f7cc303",
                     "de6e77ab8be79c5ad94eef0c48896a43282485e00a92887e15444825a2f22ca9"),
    "XScanEngine": ("3555050c8943abcea606958218b269add9042d49",
                    "959818dcdb4d2f6b6b98e6027836b4f5a7f129dabbd6222e38cee43a8b9aa580"),
}
STRING = r'"(?:\\.|[^"\\])*"'
TOKEN = re.compile(STRING+r"|//[^\n]*|/\*.*?\*/|[{}:,]|[^\s{},:\"]+", re.S)
ARRAY = re.compile(r"(?:static\s+)?NFD_Binary::(\w+_RECORD)\s+(\w+)\[\]\s*=\s*\{")

def sources(mod,path):
    sha,digest=PIN[mod]
    if hashlib.sha256(path.read_bytes()).hexdigest()!=digest:
        raise ValueError(f"{path}: not the expected pinned source archive")
    prefix=f"{mod}-{sha}/"
    with zipfile.ZipFile(path) as a:
        if a.comment!=sha.encode():
            raise ValueError("Unexpected Git commit")
        return {p[len(prefix):]: a.read(p).decode("utf-8-sig").replace("\r","")
                for p in a.namelist() if p.startswith(prefix) and not p.endswith("/")}

def array_items(src,pos):
    row=None
    for m in TOKEN.finditer(src,pos):
        x=m.group()
        if x.startswith(("//","/*")):continue
        if x=="{":
            if row is None: row=[]
            else: row.append(x)
        elif x=="}":
            if row is None:return
            if row.count("{")>row.count("}"):row.append(x)
            else:yield row;row=None
        elif row is not None:
            row.append(x)
    raise ValueError("Unterminated signature array")

def fields(parts):
    items=[]
    value=""
    for x in parts+[","]:
        if x in ("{","}"):continue
        if x==",":
            items.append(value)
            value=""
        elif x.startswith('"'):
            value+=ast.literal_eval(x)
        else:
            value+=x
    return items

def number(raw):
    x=raw.lower().removesuffix("ull").removesuffix("ul").removesuffix("u")
    if x=='(quint32)-1':return 0xffffffff
    return int(x,0)

def literal(raw):
    return "".join(ast.literal_eval(s) for s in re.findall(STRING,raw))

def catalog(spec,engine):
    e=engine["xscanengine.cpp"]
    types=dict(re.findall(r'\{XScanEngine::RECORD_TYPE_(\w+),\s+"([^"]+)"',e))
    names={ident:literal(value) for ident,value in re.findall(
        r'\{XScanEngine::RECORD_NAME_(\w+),\s*QString\((.*?)\)\s*\}',e,re.S)}
    tables={}
    for path,src in sorted(spec.items()):
        if not path.startswith("modules/") or not path.endswith(".cpp"):continue
        for match in ARRAY.finditer(src):
            typ,sym=match.groups()
            records=[]
            for row in array_items(src,match.end()):
                if not row:continue
                args=fields(row)
                variant,ft,kind,name,ver,info,*args=args
                ft=ft.removeprefix('XBinary::FT_')
                kind=kind.removeprefix("XScanEngine::RECORD_TYPE_")
                name=name.removeprefix("XScanEngine::RECORD_NAME_")
                v=number(variant)
                if kind not in types:raise ValueError((sym,kind))
                if name not in names:raise ValueError((sym,name))
                if typ in ("SIGNATURE_RECORD","STRING_RECORD"):
                    assert len(args)==1, (sym,args)
                    payload=args[0]
                elif typ in ("CONST_RECORD","MSRICH_RECORD"):
                    assert len(args)==2,(sym,args)
                    payload=[number(x) for x in args]
                elif typ=="PE_RESOURCES_RECORD":
                    assert len(args)==6,(sym,args)
                    payload=[]
                    for i in [0,3]:
                        use_name,text,num=args[i:i+3]
                        if use_name=="true":payload.append(text)
                        elif use_name=="false":payload.append({"XPE_DEF::S_RT_RCDATA":"10","XPE_DEF::S_RT_MENU":"4"}.get(num,num))
                        else:raise ValueError(args)
                else:raise ValueError(typ)
                records.append([v,ft,types[kind],name,ver,info,payload])
            if sym in tables:raise ValueError("Duplicate table")
            tables[sym]=records
    if len(tables)!=34 or sum(map(len,tables.values()))!=1730:
        raise ValueError("Unexpected NFD catalog size")
    # Auxiliary vintage DOS runtime banners and compiler-to-language map.
    dos=spec['modules/nfd_msdos.cpp']
    start=dos.index("static const VINTAGE_STRING_RECORD records[] = {")
    banners=[]
    for row in array_items(dos,dos.index("{",start)+1):
        text,key,version=fields(row)
        name=key.removeprefix('XScanEngine::RECORD_NAME_')
        if name not in names:raise ValueError(name)
        banners.append([0,"MSDOS","Compiler",name,version,"",text])
    if len(banners)!=15:raise ValueError("Unexpected DOS banner table")
    tables["vintage"]=banners
    body=spec["modules/nfd_binary.cpp"].split("switch (ssDetect.name) {",1)[1].split("default:",1)[0]
    languages={}
    for group in body.split("break;"):
        sources=re.findall(r'case XScanEngine::RECORD_NAME_(\w+):',group)
        targets=re.findall(r'ssLanguage.name = XScanEngine::RECORD_NAME_(\w+)',group)
        if targets:
            for src in sources:languages[names[src]]=names[targets[-1]]
    studio={}
    for source in ("sCompilerVersion","sCompilerBuildVersion","sLinkerMajorVersion"):
        pairs=re.findall(r'if \('+source+r' == "([^"]+)"\) ssTool.sVersion = "([^"]+)";',spec['modules/nfd_pe.cpp'])
        studio[source]=dict(pairs)
    if sum(map(len,studio.values()))!=241:raise ValueError("Unexpected Visual Studio lookup rows")
    # Each detector produces QMap<RECORD_NAME, ...>. Values are returned by
    # numeric enum id, *not* localized label, declaration here or discovery time.
    enum=engine["xscanengine.h"].split("enum RECORD_NAME {",1)[1].split("};",1)[0]
    order={}
    for i,ident in enumerate(re.findall(r"^\s*RECORD_NAME_(\w+)\b",enum,re.M)):
        if ident in names:order.setdefault(names[ident],i)
    if len(order)<820:raise ValueError("Unexpected RECORD_NAME enum")
    return {"names":names,"tables":tables,"languages":languages,"studio":studio,"order":order}

BYTE_TABLES=set(["g_binary_records","g_debugdata_records","g_archive_records","g_PE_overlay_records","g_COM_records","g_COM_Exp_records","g_ELF_entrypoint_records","g_MSDOS_linker_header_records","g_MSDOS_header_records","g_MSDOS_entrypoint_records","g_MSDOS_entrypointExp_records","g_NE_entrypoint_records","_PE_header_records","_PE_entrypoint_records","_PE_entrypointExp_records","_PE_codesection_records","_PE_entrypointsection_records","_PE_dot_codesection_records"])

def rust_string(value):
    # All strings are data, never Rust identifiers. Escape even control bytes.
    return '"'+''.join(
        {'"':'\\"','\\':'\\\\'}.get(c,c if 32<=ord(c)<127 else '\\u{'+format(ord(c),'x')+'}')
        for c in value)+'"'

def literal_prefix(value):
    value=value.lstrip()
    if value.startswith("'") and len(value)>1 and value[1]!="'":
        return value[1].encode("utf-8")[0],255
    if len(value)>=2 and re.fullmatch(r"[a-fA-F0-9.?]{2}",value[:2]):
        mask=''.join('0' if c in '.?' else 'f' for c in value[:2])
        return int(re.sub('[.?]','0',value[:2]),16),int(mask,16)
    return 0,0

def crc(value):
    state=0
    for byte in value.encode('utf-8')[:len(value.encode('utf-16le'))//2]:
        state^=byte
        for _ in range(8):
            state=(state>>1)^(0x82f63b78 if state&1 else 0)
    return state^0xffffffff

def rust_catalog(data):
    q=rust_string
    out=["// Generated by export.py from pinned NFD data; see LICENSE-NFD.txt.",
         "// Compile-time string views and lazy pattern caches. Do not edit by hand."]
    for name,pairs in [("NAMES",data["names"]),("ORDER",data["order"]),("LANGUAGES",data["languages"]),
                       ("STUDIO_COMPILER",data["studio"]["sCompilerVersion"]),
                       ("STUDIO_BUILD",data["studio"]["sCompilerBuildVersion"]),
                       ("STUDIO_LINKER",data["studio"]["sLinkerMajorVersion"])]:
        out.append("static "+name+": &[(&str,"+("u16" if name=="ORDER" else "&str")+")] = &[")
        for a,b in sorted(pairs.items()):
            out.append("    ("+q(a)+","+(str(b) if isinstance(b,int) else q(b))+"),")
        out.append("];")
    tables=[]
    for number,(name,rows) in enumerate(sorted(data["tables"].items())):
        # Each static has a stable address so OnceLock state is retained.
        symbol="RULES_"+str(number)
        tables.append('    ('+q(name)+',&'+symbol+'),')
        out.append('static '+symbol+': [Rule; '+str(len(rows))+'] = [')
        for variant,ft,kind,ident,version,info,value in rows:
            if ident not in data["names"]:raise ValueError(ident)
            if isinstance(value,str):
                if name in BYTE_TABLES:
                    c,m=literal_prefix(value)
                    expr="Pattern(LazyPattern::new("+q(value)+","+str(c)+","+str(m)+"))"
                else:
                    expr="String("+q(value)+","+str(crc(value))+")"
            elif all(isinstance(v,int) for v in value):
                expr="Constants("+",".join(map(str,value))+")"
            else:
                expr="Resource("+",".join(map(q,value))+")"
            fields="_variant:"+str(variant)+","+",".join(k+":"+q(v) for k,v in zip(
                ["target","kind","id","version","info"],[ft,kind,ident,version,info]))
            out.append("        Rule{"+fields+",check:Check::"+expr+"},")
        out.append('];')
    out.append('static TABLES: &[(&str,&[Rule])] = &[')
    out.extend(tables)
    out.append('];')
    return '\n'.join(out)+'\n'

def main():
    if len(sys.argv)!=3:raise SystemExit(__doc__)
    spec=sources("SpecAbstract",Path(sys.argv[1]))
    engine=sources("XScanEngine",Path(sys.argv[2]))
    data=catalog(spec,engine)
    destination=Path(__file__).resolve().parent
    (destination/"catalog.inc").write_text(rust_catalog(data),encoding="utf-8",newline="\n")
    (destination/"catalog.json").write_text(json.dumps(data,ensure_ascii=True,separators=(",",":"))+"\n",encoding="utf-8",newline="\n")
    (destination/"LICENSE-NFD.txt").write_text(spec["LICENSE"],encoding="utf-8",newline="\n")
    print(len(data["tables"]),"tables,",sum(map(len,data["tables"].values())),"records")

if __name__=="__main__":
    main()
