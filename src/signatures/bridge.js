// Runtime facade for the bundled, trusted DiE-JS database.
// Expensive data access, matching and hashes are native Rust operations.
var _BE=true, _LE=false, _isConsoleMode=function(){return true;};
function _isStop(){return __native("stopped");}
function _isGuiMode(){return false;}
function _isLiteMode(){return false;}
function _isLibraryMode(){return true;}
function _getEngineVersion(){return "StrataInspect/DiE-JS";}
function _getQtVersion(){return "";}
function _log(){}
function _setResult(t,n,v,o){return __native("emit",String(t||""),String(n||""),String(v||""),String(o||""));}
function _getNumberOfResults(t){return __native("count",String(t||""),"");}
function _isResultPresent(t,n){return __native("count",String(t||""),String(n||""))>0;}
function _removeResult(t,n){return __native("remove",String(t||""),String(n||""));}
function includeScript(){throw Error("only static database-local includes are supported");}
// Qt exposes the Annex B method used by the WAV and other legacy rules.
// Boa omits it when its optional Annex B feature is disabled.
if(typeof String.prototype.substr!=="function"){
  Object.defineProperty(String.prototype,"substr",{configurable:true,writable:true,value:function(start,length){
    var s=String(this),i=Math.trunc(Number(start))||0;
    i=i<0?Math.max(s.length+i,0):Math.min(i,s.length);
    return s.slice(i,length===undefined?s.length:i+Math.max(0,Math.trunc(Number(length))||0));
  }});
}
var Util={};
["div64","divu64","shl64","shr64","shlu64","shru64"].forEach(function(k){
  Util[k]=function(a,b){return __native(k,Number(a),Number(b));};
});
Util.secondsToTimeStr=function(value){
  var s=Math.max(0,Math.floor(value)),h=Math.floor(s/3600),m=Math.floor(s/60)%60;
  return (h?h+"h ":"")+(m?m+"m ":"")+(s%60)+"s";
};
var File=(function(m,call){
  var f={}, EP=m.entry, size=m.size, overlay=m.overlay, sections=m.sections;
  var zero=function(){return false;};
  var pc=function(n){return n===undefined ? 0 : Number(n);};
  var unsupported=function(api){throw Error("unsupported DiE API: "+api);};
  f.getSize=f.Sz=function(){return size;};
  f.nEP=EP;
  f.getAddressOfEntryPoint=function(){return m.entry_address;};
  f.getEntryPointOffset=function(n){return EP < 0 ? -1 : EP+pc(n);};
  f.isEntryPointCorrect=function(){return EP>=0 && EP<size;};
  f.getOverlayOffset=function(n){return overlay < 0 ? -1 : overlay+pc(n);};
  f.getOverlaySize=function(){return overlay<0 ? 0 : size-overlay;};
  f.isOverlayPresent=function(){return overlay>=0;};
  f.isFilePart=f.isResource=f.isDebugData=f.isOverlay=zero;
  f.isVerbose=function(){return m.scan.verbose;};
  f.isFirstWrapperScan=function(){return m.scan.first_wrapper;};
  f.isRecursiveScan=function(){return m.scan.recursive;};
  f.isArchivesScan=function(){return m.scan.archives;};
  f.isResourcesScan=function(){return m.scan.resources;};
  f.isOverlayScan=function(){return m.scan.overlay;};
  f.isDeepScan=function(){return m.scan.deep;};
  f.isHeuristicScan=function(){return m.scan.heuristic;};
  f.isAggressiveScan=function(){return m.scan.aggressive;};
  f.getFileName=function(){return m.name;};
  // This is a virtual directory. Scripts can only consult the pre-parsed
  // version fields supplied to this invocation, never open host paths.
  f.getFileDirectory=function(){return "";};
  f.getFileBaseName=function(){return m.name.split(".")[0];};
  f.getFileCompleteSuffix=function(){return m.name.split(".").slice(1).join(".");};
  f.getFileSuffix=function(){return m.suffix;};
  f.getFileFormatName=function(){return m.kind;};
  f.getFileFormatVersion=function(){return m.format_version;};
  f.getFileFormatOptions=function(){return m.format_options;};
  f.getOperationSystemName=function(){
    if(m.group==="PE"){
      var subsystem=f.U16(m.nt+24+68);
      return ({5:"OS/2",7:"POSIX",9:"Windows CE",10:"UEFI",11:"UEFI",12:"UEFI",13:"UEFI",14:"Xbox",16:"Xbox"})[subsystem]||"Windows";
    }
    if(m.group==="ELF")return ({1:"HP-UX",2:"NetBSD",3:"Linux",6:"Solaris",7:"AIX",8:"IRIX",9:"FreeBSD",10:"Tru64",11:"Modesto",12:"OpenBSD",13:"OpenVMS",14:"NSK",15:"AROS",16:"FenixOS",17:"OpenVOS"})[f.U8(7)]||"Unix";
    if(m.group==="MACH"&&m.os_name)return m.os_name;
    if(m.group==="MACH"||m.group==="MACHOFAT")return "macOS";
    if(m.group==="MSDOS"||m.group==="COM")return "MS-DOS";
    if(m.group==="APK"||m.group==="DEX")return "Android";
    return "";
  };
  f.getOperationSystemVersion=function(){
    if(m.group==="PE"&&f.getOperationSystemName()==="Windows"){
      var major=f.U16(m.nt+64),minor=f.U16(m.nt+66),id=major+"."+minor;
      var versions={"3.10":"NT 3.1","3.50":"NT 3.5","3.51":"NT 3.51","4.0":"95","4.1":"98","4.9":"Millenium","5.0":"2000","5.1":"XP","5.2":"Server 2003","6.0":"Vista","6.1":"7","6.2":"8","6.3":"8.1","10.0":"10"};
      if(f.is64() && (major<5 || (major===5 && minor<2)))return "Server 2003";
      return versions[id] || (f.is64()?"Server 2003":"XP");
    }
    if(m.group==="ELF")return String(f.U8(7));
    return m.os_version||"";
  };
  if(m.group==="JPEG"){
    f.isChunkPresent=function(code){return m.chunks.indexOf(code)>=0;};
    f.getExifCameraName=function(){return m.camera;};
    f.getDqtMD5=function(){return m.dqt;};
    f.getComment=function(){return m.comment;};
  }
  if(m.group==="PDF"){
    f.getHeaderCommentAsHex=function(){return m.pdf_comment;};
    f.getStringValuesByKey=function(k){return m.pdf[k]||[];};
    f.isEncrypted=function(){return !!m.encrypted;};
  }
  if(["ZIP","JAR","APK","IPA"].indexOf(m.group)>=0){
    function records(){return m.records||unsupported("ZIP central directory (missing, invalid or over budget)");}
    f.isArchiveRecordPresent=function(k){return records().indexOf(k)>=0;};
    f.isArchiveRecordPresentExp=function(k){return records().some(function(s){return !!s.match(k);});};
    f.getManifestRecord=function(k){return m.manifest_data?m.manifest_data[k]||"":unsupported("archive manifest");};
  }
  if(m.group==="DEX"){
    f.getMapItemsHash=function(){return typeof m.dex_map_hash==="number"?m.dex_map_hash:unsupported("DEX map list");};
    f.isDexStringPresent=function(s){return call("dexString",String(s),false);};
    f.isDexItemStringPresent=function(s){return call("dexString",String(s),true);};
  }
  if(m.group==="APK"){
    f.getAndroidManifest=function(){return typeof m.android_xml==="string"?m.android_xml:unsupported("Android manifest unavailable or invalid");};
    f.getAndroidManifestRecord=function(key){
      var match=new RegExp(String(key)+'="(.*?)"').exec(f.getAndroidManifest());
      return match?match[1]:"";
    };
  }
  f.getGeneralOptions=f.getFileFormatOptions;
  f.isPlainText=function(){return m.is_plain;};
  f.isUTF8Text=function(){return m.is_utf8;};
  f.isUnicodeText=function(){return m.is_unicode;};
  f.isText=function(){return m.is_text;};
  f.is32=function(){return m.bits===32;};
  f.is64=function(){return m.bits===64;};
  f.is16=function(){return m.bits===16;};
  function machArch(cpu,subtype){
    if(cpu===12)return ({6:"ARM_V6",9:"ARM_V7",11:"ARM_V7S",12:"ARM_V7K"})[subtype]||"ARM";
    return ({6:"MC680x0",7:"I386",18:"POWERPC",16777223:"X86_64",16777228:"ARM64",16777234:"POWERPC64"})[cpu]||"Unknown";
  }
  f.getArch=function(){
    if(m.group==="PE"){
      var machine=f.U16(m.nt+4);
      var labels={332:"I386",34404:"AMD64",448:"ARM",450:"THUMB",452:"ARMNT",43620:"ARM64",512:"IA64"};
      if(labels[machine])return labels[machine];
    }
    if(m.group==="ELF")return ({3:"386",8:"MIPS",20:"PPC",21:"PPC64",40:"ARM",62:"AMD64",183:"AARCH64",243:"RISCV"})[m.elf.machine]||m.arch||"Unknown";
    if(m.group==="MACHOFAT"){
      var be=f.U8(0)===202,n=f.U32(4,be),wide=f.U32(0,be)===0xcafebabf,width=wide?32:20,types=[];
      if(n>4096 || 8+n*width>size)return unsupported("invalid universal header");
      for(var i=0;i<n;++i){
        var arch=machArch(f.U32(8+i*width,be),f.U32(12+i*width,be));
        if(types.indexOf(arch)<0)types.push(arch);
      }
      return types.join(", ")||"Universal";
    }
    if(m.group==="MACH")return machArch(f.U32(4,f.U8(0)===254),f.U32(8,f.U8(0)===254));
    return m.arch||"";
  };
  f.getOperationSystemOptions=function(){
    var arch=f.getArch();
    return arch?arch+", "+(m.bits&&m.group!=="MACHOFAT"?m.bits+"-bit":"Data"):"";
  };
  f.cleanString=function(x){return String(x||"").replace(/[\x00-\x1f]+/g," ").trim();};
  [8,16,24,32,64].forEach(function(n){
    f["U"+n]=f["read_uint"+n]=function(p,b){return call("read",Number(p),n/8,!!b,0);};
    f["I"+n]=f["read_int"+n]=function(p,b){return call("read",Number(p),n/8,!!b,1);};
    if(n===16||n===32||n===64)
      f["F"+n]=f["read_float"+n]=function(p,b){return call("read",Number(p),n/8,!!b,2);};
  });
  f.readByte=f.U8; f.readWord=f.U16; f.readDword=f.U32; f.readQword=f.U64;
  f.readSByte=f.I8; f.readSWord=f.I16; f.readSDword=f.I32; f.readSQword=f.I64;
  f.read_float=f.F32; f.read_double=f.F64;
  f.scanBufferForEncryptedPe=function(p,n){
    var len=n===undefined?-1:Number(n);
    return Array.isArray(p)?call("inspect_header_list",p,len):call("inspect_header_range",Number(p),len);
  };
  f.BA=f.readBytes=function(p,n,replace){return call("bytes",Number(p),Number(n),!!replace);};
  f.SA=f.read_ansiString=f.getString=function(p,n){return call("string",Number(p),n===undefined?50:Number(n));};
  f.getHeaderString=function(){return m.header_string;};
  f.SU8=f.read_utf8String=function(p,n){return call("utf8",Number(p),n===undefined?50:Number(n));};
  f.SU16=f.read_unicodeString=function(p,n){return call("utf16",Number(p),n===undefined?50:Number(n));};
  f.UCSD=f.read_ucsdString=function(p){return f.SA(p+1,f.U8(p));};
  f.SC=f.read_codePageString=function(p,n,encoding){
    if(encoding && /^utf-?8$/i.test(encoding))return f.SU8(p,n);
    if(encoding && /^utf-?16(le)?$/i.test(encoding))return f.SU16(p,n);
    if(encoding && !/^(?:iso[-_]?8859[-_]?1|ascii|latin1|system)$/i.test(encoding))
      return unsupported("read_codePageString("+encoding+")");
    return f.SA(p,n===undefined?256:n);
  };
  f.getSignature=function(p,n){return call("hex",Number(p),Number(n));};
  f.getEntryPointSignature=function(p,n){return f.getSignature(f.getEntryPointOffset(p),n);};
  f.c=f.compare=function(expr,p){return call("test",pc(p),-1,String(expr));};
  f.compareEP=function(expr,p){return EP>=0&&f.compare(expr,EP+pc(p));};
  f.compareOverlay=function(expr,p){return overlay>=0&&f.compare(expr,overlay+pc(p));};
  f.fSig=f.findSignature=function(p,n,expr){return call("find",Number(p),Number(n),String(expr));};
  f.findSignatures=function(p,n,list){return list.map(function(expr){return f.fSig(p,n,expr);});};
  f.isSignaturePresent=function(p,n,expr){return f.fSig(p,n,expr)>=0;};
  f.fStr=f.findString=f.find_utf8String=f.find_ansiString=function(p,n,s){return call("findString",Number(p),Number(n),String(s));};
  f.find_unicodeString=function(p,n,s){return call("findWide",Number(p),Number(n),String(s));};
  f.findByte=function(p,n,v){return f.fSig(p,n,("0"+(v&255).toString(16)).slice(-2));};
  f.findDword=function(p,n,v,be){
    var s="";for(var j=0;j<4;j++){var t=("0"+((v>>>(j*8))&255).toString(16)).slice(-2);s=be?t+s:s+t;}
    return f.fSig(p,n,s);
  };
  f.isZeroFilled=function(p,n){return call("zero",pc(p),n===undefined?-1:Number(n));};
  f.calculateEntropy=function(p,n){return call("entropy",pc(p),n===undefined?-1:Number(n));};
  ["CRC32","MD5","SHA1","SHA256","Adler32"].forEach(function(k){
    f[k.toLowerCase()]=f["calculate"+k]=function(p,n){return call(k.toLowerCase(),pc(p),n===undefined?-1:Number(n));};
  });
  f.getNumberOfSections=function(){return sections.length;};
  f.getSectionNumber=function(name){return sections.findIndex(function(x){return x.name===name;});};
  f.isSectionNamePresent=function(name){return f.getSectionNumber(name)>=0;};
  f.getSectionName=function(i){return sections[i]?sections[i].name:"";};
  f.getSectionFileSize=function(i){return sections[i]?sections[i].size:0;};
  f.getSectionFileOffset=function(i){return sections[i]?sections[i].offset:-1;};
  f.getSectionVirtualSize=function(i){return m.sections_meta[i]?m.sections_meta[i].virt_size:f.getSectionFileSize(i);};
  f.getSectionVirtualAddress=function(i){return m.sections_meta[i]?m.sections_meta[i].rva:(sections[i]?sections[i].address:0);};
  f.getSectionCharacteristics=function(i){return m.sections_meta[i]?m.sections_meta[i].flags:0;};
  f.getEntryPointSection=function(){return m.ep_section;};
  f.isSignatureInSectionPresent=function(i,s){
    if (i===sections.length && overlay>=0) return f.isSignaturePresent(overlay,size-overlay,s);
    return !!sections[i]&&f.isSignaturePresent(sections[i].offset,sections[i].size,s);
  };
  f.isAnySignatureInSectionPresent=function(i,list){
    return Array.isArray(list)&&list.length>0&&list.every(function(s){return typeof s==="string"&&call("valid",0,0,s);}) &&
          list.some(function(s){return f.isSignatureInSectionPresent(i,s);});
  };
  f.VAToOffset=function(va){var r=va-m.base;return m.group==="PE"&&r>=0&&r<size&&r<m.headers?r:call("va",Number(va));};
  f.OffsetToVA=function(off){return m.group==="PE"&&off>=0&&off<size&&off<m.headers?m.base+off:call("off",Number(off));};
  f.getDisasmString=function(va){return call("instruction",Number(va),f.VAToOffset(va));};
  f.getDisasmLength=function(va){return call("instructionSize",Number(va),f.VAToOffset(va));};
  f.getDisasmNextAddress=function(va){return call("instructionNext",Number(va),f.VAToOffset(va));};
  f.getImageBase=function(){return m.base;};
  f.RVAToOffset=function(rva){return f.VAToOffset(m.base+Number(rva));};
  f.OffsetToRVA=function(off){var x=f.OffsetToVA(off);return x<0?-1:x-m.base;};
  f.getNumberOfImports=function(){return m.imports.length;};
  f.getImportLibraryName=function(i){return m.imports[i]||"";};
  f.isLibraryPresent=function(name,exact){return m.imports.some(function(x){return exact?x===name:x.toLowerCase()===String(name).toLowerCase();});};
  f.getNumberOfPrograms=function(){return m.programs.length;};
  f.getProgramFileOffset=function(i){return m.programs[i]?m.programs[i][0]:-1;};
  f.getProgramFileSize=function(i){return m.programs[i]?m.programs[i][1]:0;};
  if(m.elf)Object.keys(m.elf).forEach(function(k){f["getElfHeader_"+k]=function(){return m.elf[k];};});
  if(m.group==="ELF"){
    f.isStringInTablePresent=function(table,name){
      var s=sections[f.getSectionNumber(table)];
      return !!s && call("stringTable",s.offset,s.size,String(name));
    };
    f.getRunPath=function(){return m.runpath===undefined?unsupported("dynamic segment limit"):m.runpath;};
    f.getProgramType=function(i){return m.programs[i]?m.programs[i][3]:0;};
    f.getProgramVirtualAddress=function(i){return m.programs[i]?m.programs[i][2]:0;};
  }
  if(m.group==="MACH"){
    function loadCommands(){return m.commands||unsupported("invalid or oversized load command table");}
    f.getNumberOfCommands=function(){return loadCommands().length;};
    f.getCommandId=function(i){return loadCommands()[i]||0;};
    f.isCommandPresent=function(cmd){return loadCommands().indexOf(cmd)>=0;};
    f.getLibraryCurrentVersion=function(name){
      if(!m.dylibs)return unsupported("invalid or oversized dylib table");
      return Object.prototype.hasOwnProperty.call(m.dylibs,name)?m.dylibs[name]:0;
    };
    f.isLibraryPresent=function(name){return m.imports.indexOf(name)>=0;};
  }
  if(m.group==="PE"){
    var optional=m.nt+24;
    function dir(i){return m.directories[i]||[0,0];}
    function sectionOfDir(i){var p=f.RVAToOffset(dir(i)[0]);return sections.findIndex(function(s){return p>=s.offset && p-s.offset<s.size;});}
    f.getImportSection=function(){return sectionOfDir(1);};
    f.getExportSection=function(){return sectionOfDir(0);};
    f.getResourceSection=function(){return sectionOfDir(2);};
    f.getTLSSection=function(){return sectionOfDir(9);};
    f.getRelocsSection=function(){return sectionOfDir(5);};
    f.isHeaderCorrect=function(){
      return m.nt>=64 && m.nt+24<=size && f.U16(0)===0x5a4d && f.U32(m.nt)===0x4550 &&
        (f.U16(optional)===0x10b || f.U16(optional)===0x20b) &&
        optional+f.U16(m.nt+20)+40*f.U16(m.nt+6)<=size;
    };
    f.isFileAlignmentCorrect=function(){
      var n=f.U32(optional+36);return n>=512 && n<=65536 && (n&(n-1))===0;
    };
    f.isSectionAlignmentCorrect=function(){
      var n=f.U32(optional+32);return n>0 && n>=f.U32(optional+36) && (n&(n-1))===0;
    };
    function directoryValid(index,minSize){
      var pair=dir(index);
      if(pair[0]===0 && pair[1]===0)return true;
      var p=f.RVAToOffset(pair[0]);
      return pair[0]!==0 && p>=0 && pair[1]>=minSize && pair[1]<=size-p;
    }
    f.isResourcesTableCorrect=function(){return directoryValid(2,16)&&!!m.resources_complete;};
    f.isRelocsTableCorrect=function(){
      if(!directoryValid(5,8))return false;
      if(!dir(5)[0])return true;
      var p=f.RVAToOffset(dir(5)[0]),end=p+dir(5)[1];
      while(p<end){
        if(p+8>end)return false;
        var block=f.U32(p+4);
        if(block===0 && f.U32(p)===0)return f.isZeroFilled(p,end-p);
        if(block<8 || block>end-p || block%2)return false;
        p+=block;
      }
      return true;
    };
    f.isImportTableCorrect=function(){
      if(!directoryValid(1,20))return false;
      if(!dir(1)[0])return true;
      var p=f.RVAToOffset(dir(1)[0]),end=p+dir(1)[1];
      for(;p+20<=end;p+=20){
        if(f.isZeroFilled(p,20))return true;
        var name=f.U32(p+12),thunk=f.U32(p+16);
        if(!name||!thunk||f.RVAToOffset(name)<0||f.RVAToOffset(thunk)<0)return false;
      }
      return !!m.imports_complete;
    };
    f.isExportTableCorrect=function(){
      if(!directoryValid(0,40))return false;
      if(!dir(0)[0])return true;
      var names=f.U32(f.RVAToOffset(dir(0)[0])+28);
      return !!names && f.RVAToOffset(names)>=0;
    };
    f.isDll=function(){return !!(f.U16(m.nt+22)&8192);};
    f.isConsole=function(){return f.U16(optional+68)===3;};
    f.isDriver=function(){return f.U16(optional+68)===1;};
    f.isNet=function(){return !!dir(14)[0] && m.net_entry!==undefined;};
    f.getNetAssemblyName=function(){return f.isNet()?call("clr.assembly"):"";};
    f.getNetModuleName=function(){return f.isNet()?call("clr.module"):"";};
    f.isNetGlobalCctorPresent=function(){return f.isNet()&&call("clr.cctor");};
    f.getNumberOfNetMethods=function(){return f.isNet()?call("clr.count"):0;};
    f.getNetMethodInfo=function(rid){return f.isNet()?call("clr.info",rid):null;};
    f.getNetUserString=function(token){return f.isNet()?call("clr.user",token):null;};
    f.isNetMethodCalledBy=function(callee,caller){return f.isNet()&&call("clr.called",callee,caller);};
    f.isNetTypePresent=function(ns,name){return f.isNet()&&call("clr.type",String(ns||""),String(name||""));};
    f.isNetFieldPresent=function(ns,name,field){return f.isNet()&&call("clr.field",String(ns||""),String(name||""),String(field||""));};
    f.isNetMethodPresent=function(ns,name,method){return f.isNet()&&call("clr.method",String(ns||""),String(name||""),String(method||""));};
    f.getSectionNameCollision=function(a,b){
      var prefix="";
      for(var i=0;i<sections.length;i++){
        var n=sections[i].name;
        if(n.indexOf(a)!==-1)prefix=n.split(a)[0];
        if(prefix && n.indexOf(b)!==-1)return prefix===n.split(b)[0]?prefix:"";
      }
      return "";
    };
    function debugTable(){return dir(6)[0]?f.RVAToOffset(dir(6)[0]):-1;}
    var debugCount;
    f.getNumberOfDebugDataRecords=function(){
      if(debugCount!==undefined)return debugCount;
      var p=debugTable(),n=dir(6)[1];
      if(p<0)return 0;
      if(n>size-p || n>28*4096)return unsupported("invalid or oversized debug directory");
      // XPE::getDebugList stops at the first missing/invalid raw-data pointer.
      // In particular, a zero-size deterministic marker with no payload ends the list.
      var count=0;
      while(count*28<n && p+count*28<=size-28){
        var raw=f.U32(p+count*28+24);
        if(!raw || raw>=size)break;
        count++;
      }
      debugCount=count;
      return count;
    };
    function debugValue(i,off){
      if(i<0||i>=f.getNumberOfDebugDataRecords())return 0;
      return f.U32(debugTable()+28*i+off);
    }
    var debugTypes=["UNKNOWN","COFF","CODEVIEW","FPO","MISC","EXCEPTION","FIXUP","OMAP_TO_SRC","OMAP_FROM_SRC","BORLAND","RESERVED10","CLSID","VC_FEATURE","POGO","ILTCG","MPX","REPRO"];
    debugTypes[20]="EX_DLLCHARACTERISTICS";
    f.getDebugDataType=function(i){return i>=0&&i<f.getNumberOfDebugDataRecords()?debugTypes[debugValue(i,12)]||"":"";};
    f.getDebugDataOffset=function(i){return i>=0&&i<f.getNumberOfDebugDataRecords()?debugValue(i,24):-1;};
    f.getDebugDataSize=function(i){return i>=0&&i<f.getNumberOfDebugDataRecords()?debugValue(i,16):-1;};
    f.isTLSPresent=function(){return !!dir(9)[0];};
    f.isSigned=f.isSignedFile=function(){return dir(4)[0]>0 && dir(4)[1]>=8 && dir(4)[0]+dir(4)[1]<=size;};
    f.isResourcesPresent=function(){return !!dir(2)[0];};
    f.isImportPresent=function(){return m.imports.length>0;};
    f.getMajorLinkerVersion=function(){return f.U8(optional+2);};
    f.getMinorLinkerVersion=function(){return f.U8(optional+3);};
    f.getCompilerVersion=function(){return f.getMajorLinkerVersion()+"."+f.getMinorLinkerVersion();};
    f.getAddressOfEntryPoint=function(){return m.base+f.U32(optional+16);};
    f.getSizeOfCode=function(){return f.U32(optional+4);};
    f.getSizeOfUninitializedData=function(){return f.U32(optional+12);};
    f.getDosStubOffset=function(){return f.U16(8)*16;};
    f.getDosStubSize=function(){return Math.max(0,m.nt-f.getDosStubOffset());};
    f.isDosStubPresent=function(){return f.getDosStubSize()>0;};
    f.isRichSignaturePresent=function(){return m.rich.length>0;};
    f.getNumberOfRichIDs=function(){return m.rich.length;};
    f.getRichID=function(i){return m.rich[i]?m.rich[i][0]:0;};
    f.getRichVersion=function(i){return m.rich[i]?m.rich[i][1]:0;};
    f.getRichCount=function(i){return m.rich[i]?m.rich[i][2]:0;};
    f.getImageFileHeader=function(k){
      var a={Machine:[4,2],NumberOfSections:[6,2],TimeDateStamp:[8,4],PointerToSymbolTable:[12,4],
        NumberOfSymbols:[16,4],SizeOfOptionalHeader:[20,2],Characteristics:[22,2]}[k];
      return a?call("read",m.nt+a[0],a[1],false,0):unsupported(k);
    };
    f.getImageOptionalHeader=function(k){
      var a={Magic:[0,2],MajorLinkerVersion:[2,1],MinorLinkerVersion:[3,1],SizeOfCode:[4,4],
        SizeOfInitializedData:[8,4],SizeOfUninitializedData:[12,4],AddressOfEntryPoint:[16,4],BaseOfCode:[20,4],
        BaseOfData:[24,4],ImageBase:f.is64()?[24,8]:[28,4],SectionAlignment:[32,4],FileAlignment:[36,4],
        MajorOperatingSystemVersion:[40,2],MinorOperatingSystemVersion:[42,2],
        MajorImageVersion:[44,2],MinorImageVersion:[46,2],MajorSubsystemVersion:[48,2],MinorSubsystemVersion:[50,2],
        Win32VersionValue:[52,4],SizeOfImage:[56,4],SizeOfHeaders:[60,4],CheckSum:[64,4],
        Subsystem:[68,2],DllCharacteristics:[70,2],NumberOfRvaAndSizes:[f.is64()?108:92,4]}[k];
      if(k==="BaseOfData"&&f.is64())return 0;
      return a?call("read",optional+a[0],a[1],false,0):unsupported(k);
    };
    f.getNumberOfExports=function(){return m.exports.length;};
    f.getImportHash32=function(){return m.hash32===undefined?unsupported("PE import hash"):m.hash32;};
    f.getImportHash64=function(){return m.hash64===undefined?unsupported("PE import hash"):m.hash64;};
    f.isImportPositionHashPresent=function(i,h){
      return i===-1?m.position_hashes.indexOf(h)!==-1:m.position_hashes[i]===h;
    };
    f.isFunctionPresent=function(s){return m.functions.some(function(a){return a.indexOf(s)!==-1;});};
    f.isLibraryFunctionPresent=function(l,s){return m.imports.some(function(x,i){return x.toLowerCase()===l.toLowerCase() && m.functions[i].indexOf(s)!==-1;});};
    f.getVersionStringInfo=function(k){return Object.prototype.hasOwnProperty.call(m.version,k)?m.version[k]:"";};
    f.getFileVersion=function(){return f.getVersionStringInfo("FileVersion")||f.getFixedVersionInfo().FileVersion;};
    f.getPEFileVersion=function(path){
      var leaf=String(path||"").replace(/^\//,"").toLowerCase();
      if(!leaf || leaf===m.name.toLowerCase())return f.getFileVersion();
      return m.library_versions && Object.prototype.hasOwnProperty.call(m.library_versions,leaf)?m.library_versions[leaf]:"";
    };
    f.getManifest=function(){return m.manifest;};
    f.isResourceGroupIdPresent=function(v){return m.resources.some(function(r){return r.group_id===v;});};
    f.isResourceGroupNamePresent=function(v){return m.resources.some(function(r){return r.group_name===v;});};
    f.getResourceNameOffset=function(v){var r=m.resources.find(function(r){return r.name===v;});return r?r.offset:-1;};
    f.getNETVersion=function(){return m.net_version||"";};
    f.isNetObjectPresent=f.isNETStringPresent=function(s){return f.isNet()&&call("clr.name",String(s));};
    f.isNetUStringPresent=f.isNETUnicodeStringPresent=function(s){return f.isNet()&&call("clr.string",String(s));};
    f.findSignatureInBlob_NET=function(s){var z=m.streams["#Blob"];return z?f.findSignature(z[0],z[1],s):-1;};
    f.isSignatureInBlobPresent_NET=function(s){return f.findSignatureInBlob_NET(s)>=0;};
    f.compareEP_NET=function(s,offset){
      if(!f.isNet()||m.net_entry===undefined)return false;
      var p=f.RVAToOffset(m.net_entry+pc(offset));
      return p>=0&&f.compare(s,p);
    };
    f.getNumberOfExportFunctions=function(){if(!m.exports_complete) return unsupported("export directory");return m.exports.length;};
    f.getExportFunctionName=function(i){return m.exports[i]||"";};
    f.getNumberOfResources=function(){if(!m.resources_complete) return unsupported("resource directory");return m.resources.length;};
    f.getResourceIdByNumber=function(i){return m.resources[i]?m.resources[i].id:0;};
    f.getResourceNameByNumber=function(i){return m.resources[i]?m.resources[i].name:"";};
    f.getResourceTypeByNumber=function(i){return m.resources[i]?m.resources[i].kind:"";};
    f.getResourceOffsetByNumber=function(i){return m.resources[i]?m.resources[i].offset:-1;};
    f.getResourceSizeByNumber=function(i){return m.resources[i]?m.resources[i].size:0;};
    f.isResourceNamePresent=function(s){return m.resources.some(function(r){return r.name===s;});};
    f.getNumberOfImportThunks=function(i){if(!m.imports_complete) return unsupported("import thunks");return (m.functions[i]||[]).length;};
    f.getImportFunctionName=function(i,j){if(!m.imports_complete)return unsupported("import thunks");return (m.functions[i]||[])[j]||"";};
  }
  return f;
})(__image,__native);
var X=File, Binary=File;
globalThis[__image.group==="JPEG"?"Jpeg":__image.group]=File;
