// SPDX-License-Identifier: MIT
// Original, format-only examples. These detect recognizable headers, not
// intent or trustworthiness. A match does not validate the rest of the file.

rule Format_PE : executable {
    strings:
        $signature = { 50 45 00 00 }
    condition:
        filesize >= 88 and uint16(0) == 0x5a4d and
        uint32(60) >= 64 and uint32(60) <= filesize - 24 and
        $signature at uint32(60)
}

rule Format_ELF : executable {
    strings:
        $ident = { 7F 45 4C 46 ( 01 | 02 ) ( 01 | 02 ) 01 }
    condition:
        filesize >= 52 and $ident at 0
}

rule Format_Dex : bytecode {
    strings:
        $header = { 64 65 78 0A 30 3? 3? 00 }
    condition:
        filesize >= 112 and $header at 0 and
        uint8(5) <= 57 and uint8(6) <= 57
}

rule Format_WebAssembly : bytecode {
    strings:
        $header = { 00 61 73 6D 01 00 00 00 }
    condition:
        $header at 0
}

rule Format_ZIP : archive {
    strings:
        $record = { 50 4B ( 03 04 | 05 06 | 07 08 ) }
    condition:
        filesize >= 22 and $record at 0
}

rule Format_Gzip : archive {
    strings:
        $header = { 1F 8B 08 }
    condition:
        filesize >= 18 and $header at 0 and (uint8(3) & 0xe0) == 0
}

rule Format_XZ : archive {
    strings:
        $magic = { FD 37 7A 58 5A 00 }
    condition:
        filesize >= 24 and $magic at 0
}

rule Format_Bzip2 : archive {
    strings:
        $marker = { 42 5A 68 3? }
    condition:
        $marker at 0 and uint8(3) >= 49 and uint8(3) <= 57
}

rule Format_7z : archive {
    strings:
        $magic = { 37 7A BC AF 27 1C }
    condition:
        filesize >= 32 and $magic at 0
}

rule Format_Tar : archive {
    strings:
        $ustar = { 75 73 74 61 72 ( 00 | 20 ) }
    condition:
        filesize >= 512 and $ustar at 257
}

rule Format_SQLite3 : database {
    strings:
        $magic = { 53 51 4C 69 74 65 20 66 6F 72 6D 61 74 20 33 00 }
    condition:
        filesize >= 100 and $magic at 0
}

rule Format_PDF : document {
    strings:
        $header = { 25 50 44 46 2D ( 31 | 32 ) 2E 3? }
    condition:
        $header at 0 and uint8(7) <= 57
}

rule Format_PNG : image {
    strings:
        $header = { 89 50 4E 47 0D 0A 1A 0A 00 00 00 0D 49 48 44 52 }
    condition:
        filesize >= 33 and $header at 0
}

rule Format_GIF : image {
    strings:
        $header = { 47 49 46 38 ( 37 | 39 ) 61 }
    condition:
        filesize >= 13 and $header at 0
}

rule Format_JPEG : image {
    strings:
        $header = { FF D8 FF }
    condition:
        filesize >= 4 and $header at 0 and uint8(3) != 0
}

rule Format_RIFF : media {
    strings:
        $riff = "RIFF"
        $kind = { ( 57 41 56 45 | 41 56 49 20 | 57 45 42 50 ) }
    condition:
        $riff at 0 and $kind at 8 and uint32(4) >= 4
}
