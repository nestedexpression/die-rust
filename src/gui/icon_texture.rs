//! Stock nominal 16 px artwork, byte-for-byte from pinned MIT-licensed DIE-engine.
use super::*;

pub(super) fn asset(name: &str) -> Option<(&'static str, &'static [u8])> {
    Some(match name {
        "Action" => ("Action", include_bytes!("icons/Action.16.16.png")),
        "Add" => ("Add", include_bytes!("icons/Add.16.16.png")),
        "Address" => ("Address", include_bytes!("icons/Address.16.16.png")),
        "All" => ("All", include_bytes!("icons/All.16.16.png")),
        "Backward" => ("Backward", include_bytes!("icons/Backward.16.16.png")),
        "Backwards" => ("Backwards", include_bytes!("icons/Backwards.16.16.png")),
        "Binary" => ("Binary", include_bytes!("icons/Binary.16.16.png")),
        "Bookmark" => ("Bookmark", include_bytes!("icons/Bookmark.16.16.png")),
        "BreakpointDisabled" => (
            "BreakpointDisabled",
            include_bytes!("icons/BreakpointDisabled.16.16.png"),
        ),
        "BreakpointEnabled" => (
            "BreakpointEnabled",
            include_bytes!("icons/BreakpointEnabled.16.16.png"),
        ),
        "Certificate" => ("Certificate", include_bytes!("icons/Certificate.16.16.png")),
        "Code" => ("Code", include_bytes!("icons/Code.16.16.png")),
        "Convertor" => ("Convertor", include_bytes!("icons/Convertor.16.16.png")),
        "Copy" => ("Copy", include_bytes!("icons/Copy.16.16.png")),
        "DIE" => ("DIE", include_bytes!("icons/DIE.16.16.png")),
        "Data" => ("Data", include_bytes!("icons/Data.16.16.png")),
        "Debug" => ("Debug", include_bytes!("icons/Debug.16.16.png")),
        "Demangle" => ("Demangle", include_bytes!("icons/Demangle.16.16.png")),
        "Disasm" => ("Disasm", include_bytes!("icons/Disasm.16.16.png")),
        "DisassemblyWindow" => (
            "DisassemblyWindow",
            include_bytes!("icons/DisassemblyWindow.16.16.png"),
        ),
        "DotNet" => ("DotNet", include_bytes!("icons/DotNet.16.16.png")),
        "Download" => ("Download", include_bytes!("icons/Download.16.16.png")),
        "Edit" => ("Edit", include_bytes!("icons/Edit.16.16.png")),
        "Entropy" => ("Entropy", include_bytes!("icons/Entropy.16.16.png")),
        "Entry" => ("Entry", include_bytes!("icons/Entry.16.16.png")),
        "Exception" => ("Exception", include_bytes!("icons/Exception.16.16.png")),
        "Exit" => ("Exit", include_bytes!("icons/Exit.16.16.png")),
        "Export" => ("Export", include_bytes!("icons/Export.16.16.png")),
        "Extract" => ("Extract", include_bytes!("icons/Extract.16.16.png")),
        "File" => ("File", include_bytes!("icons/File.16.16.png")),
        "Follow" => ("Follow", include_bytes!("icons/Follow.16.16.png")),
        "Forward" => ("Forward", include_bytes!("icons/Forward.16.16.png")),
        "Forwards" => ("Forwards", include_bytes!("icons/Forwards.16.16.png")),
        "Function" => ("Function", include_bytes!("icons/Function.16.16.png")),
        "Goto" => ("Goto", include_bytes!("icons/Goto.16.16.png")),
        "Hash" => ("Hash", include_bytes!("icons/Hash.16.16.png")),
        "Header" => ("Header", include_bytes!("icons/Header.16.16.png")),
        "Image" => ("Image", include_bytes!("icons/Image.16.16.png")),
        "Import" => ("Import", include_bytes!("icons/Import.16.16.png")),
        "Info" => ("Info", include_bytes!("icons/Info.16.16.png")),
        "Inspector" => ("Inspector", include_bytes!("icons/Inspector.16.16.png")),
        "Library" => ("Library", include_bytes!("icons/Library.16.16.png")),
        "List" => ("List", include_bytes!("icons/List.16.16.png")),
        "Manifest" => ("Manifest", include_bytes!("icons/Manifest.16.16.png")),
        "MemoryMap" => ("MemoryMap", include_bytes!("icons/MemoryMap.16.16.png")),
        "Metadata" => ("Metadata", include_bytes!("icons/Metadata.16.16.png")),
        "Mime" => ("Mime", include_bytes!("icons/Mime.16.16.png")),
        "NFD" => ("NFD", include_bytes!("icons/NFD.16.16.png")),
        "Next" => ("Next", include_bytes!("icons/Next.16.16.png")),
        "Note" => ("Note", include_bytes!("icons/Note.16.16.png")),
        "Offset" => ("Offset", include_bytes!("icons/Offset.16.16.png")),
        "Open" => ("Open", include_bytes!("icons/Open.16.16.png")),
        "Openfile" => ("Openfile", include_bytes!("icons/Openfile.16.16.png")),
        "Option" => ("Option", include_bytes!("icons/Option.16.16.png")),
        "Options" => ("Options", include_bytes!("icons/Options.16.16.png")),
        "Overlay" => ("Overlay", include_bytes!("icons/Overlay.16.16.png")),
        "Patch" => ("Patch", include_bytes!("icons/Patch.16.16.png")),
        "Path" => ("Path", include_bytes!("icons/Path.16.16.png")),
        "Reference" => ("Reference", include_bytes!("icons/Reference.16.16.png")),
        "Refresh" => ("Refresh", include_bytes!("icons/Refresh.16.16.png")),
        "Reloc" => ("Reloc", include_bytes!("icons/Reloc.16.16.png")),
        "Remove" => ("Remove", include_bytes!("icons/Remove.16.16.png")),
        "Resize" => ("Resize", include_bytes!("icons/Resize.16.16.png")),
        "Resource" => ("Resource", include_bytes!("icons/Resource.16.16.png")),
        "Save" => ("Save", include_bytes!("icons/Save.16.16.png")),
        "Script" => ("Script", include_bytes!("icons/Script.16.16.png")),
        "Search" => ("Search", include_bytes!("icons/Search.16.16.png")),
        "Section" => ("Section", include_bytes!("icons/Section.16.16.png")),
        "Segment" => ("Segment", include_bytes!("icons/Segment.16.16.png")),
        "Select" => ("Select", include_bytes!("icons/Select.16.16.png")),
        "Shortcut" => ("Shortcut", include_bytes!("icons/Shortcut.16.16.png")),
        "Signature" => ("Signature", include_bytes!("icons/Signature.16.16.png")),
        "Size" => ("Size", include_bytes!("icons/Size.16.16.png")),
        "String" => ("String", include_bytes!("icons/String.16.16.png")),
        "Structs" => ("Structs", include_bytes!("icons/Structs.16.16.png")),
        "Symbol" => ("Symbol", include_bytes!("icons/Symbol.16.16.png")),
        "TLS" => ("TLS", include_bytes!("icons/TLS.16.16.png")),
        "Table" => ("Table", include_bytes!("icons/Table.16.16.png")),
        "Tool" => ("Tool", include_bytes!("icons/Tool.16.16.png")),
        "Value" => ("Value", include_bytes!("icons/Value.16.16.png")),
        "Version" => ("Version", include_bytes!("icons/Version.16.16.png")),
        "Virustotal" => ("Virustotal", include_bytes!("icons/Virustotal.16.16.png")),
        "Yara" => ("Yara", include_bytes!("icons/Yara.16.16.png")),
        _ => return None,
    })
}

pub(super) fn texture(ui: &Ui, name: &str, enabled: bool) -> Option<egui::TextureHandle> {
    let (name, data) = asset(name)?;
    let id = egui::Id::new(("strata-tool-icon", name, enabled));
    let ctx = ui.ctx();
    if let Some(texture) = ctx.data(|d| d.get_temp::<egui::TextureHandle>(id)) {
        return Some(texture);
    }
    let mut rgba = eframe::icon_data::from_png_bytes(data).ok()?;
    if !enabled {
        for p in rgba.rgba.chunks_exact_mut(4) {
            let gray = (u16::from(p[0]) * 54 + u16::from(p[1]) * 183 + u16::from(p[2]) * 19) / 256;
            let c = 112 + (gray * 2 / 5) as u8;
            p[..3].fill(c);
            p[3] = (u16::from(p[3]) * 3 / 5) as u8;
        }
    }
    let image = egui::ColorImage::from_rgba_unmultiplied(
        [rgba.width as usize, rgba.height as usize],
        &rgba.rgba,
    );
    let tex = ctx.load_texture(
        format!("{name}-icon-{enabled}"),
        image,
        egui::TextureOptions::LINEAR,
    );
    ctx.data_mut(|d| d.insert_temp(id, tex.clone()));
    Some(tex)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn embedded_asset_catalog_has_native_size_and_rejects_unknown_names() {
        for name in [
            "Action",
            "Add",
            "Address",
            "All",
            "Backward",
            "Backwards",
            "Binary",
            "Bookmark",
            "BreakpointDisabled",
            "BreakpointEnabled",
            "Certificate",
            "Code",
            "Convertor",
            "Copy",
            "DIE",
            "Data",
            "Debug",
            "Demangle",
            "Disasm",
            "DisassemblyWindow",
            "DotNet",
            "Download",
            "Edit",
            "Entropy",
            "Entry",
            "Exception",
            "Exit",
            "Export",
            "Extract",
            "File",
            "Follow",
            "Forward",
            "Forwards",
            "Function",
            "Goto",
            "Hash",
            "Header",
            "Image",
            "Import",
            "Info",
            "Inspector",
            "Library",
            "List",
            "Manifest",
            "MemoryMap",
            "Metadata",
            "Mime",
            "NFD",
            "Next",
            "Note",
            "Offset",
            "Open",
            "Openfile",
            "Option",
            "Options",
            "Overlay",
            "Patch",
            "Path",
            "Reference",
            "Refresh",
            "Reloc",
            "Remove",
            "Resize",
            "Resource",
            "Save",
            "Script",
            "Search",
            "Section",
            "Segment",
            "Select",
            "Shortcut",
            "Signature",
            "Size",
            "String",
            "Structs",
            "Symbol",
            "TLS",
            "Table",
            "Tool",
            "Value",
            "Version",
            "Virustotal",
            "Yara",
        ] {
            let (key, png) = asset(name).unwrap();
            assert_eq!(key, name);
            let image = eframe::icon_data::from_png_bytes(png).unwrap();
            let size = match name {
                "Open" => (24, 24),
                "Virustotal" => (16, 15),
                _ => (16, 16),
            };
            assert_eq!((image.width, image.height), size);
            assert!(image.rgba.chunks_exact(4).any(|p| p[3] != 0), "{key}");
        }
        assert!(asset("").is_none());
        assert!(asset("../outside").is_none());
    }
}
