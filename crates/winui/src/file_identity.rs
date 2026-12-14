//! Windows file handles for the Collection dialog. Never re-open a path to
//! remove it: the caller checks the identity and contents on the same handle.
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_ATTRIBUTE_ENCRYPTED, FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_READONLY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_SYSTEM, FILE_DISPOSITION_INFO,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_STREAM_INFO, FileDispositionInfo,
    FileStreamInfo, GetDriveTypeW, GetFileInformationByHandleEx, SetFileInformationByHandle,
};

/// Exclude remote shares, mapped network drives, devices, and unknown roots.
pub fn is_local_drive(letter: u8) -> bool {
    if !letter.is_ascii_alphabetic() {
        return false;
    }
    let root = [u16::from(letter), 58, 92, 0];
    // SAFETY: root is a NUL-terminated, stack-owned drive root of the form X:\.
    matches!(unsafe { GetDriveTypeW(root.as_ptr()) }, 2 | 3 | 6)
}

/// Open an exclusive file handle; this operation itself never removes anything.
pub fn open_for_verified_removal(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .access_mode(FILE_GENERIC_READ | DELETE)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

#[repr(C)]
struct Stream {
    next: u32,
    name_bytes: u32,
    size: i64,
    allocation: i64,
    name: [u16; 128],
}
const _: () = assert!(
    std::mem::offset_of!(Stream, name) == std::mem::offset_of!(FILE_STREAM_INFO, StreamName)
);

/// Commit removal on the exact exclusive handle already compared to all copies.
/// Refuse system, reparse, encrypted and offline files, and preserve originals
/// with named streams: copying only the default byte stream would lose data.
pub fn remove_verified(file: File) -> io::Result<()> {
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.file_attributes()
            & (FILE_ATTRIBUTE_READONLY
                | FILE_ATTRIBUTE_REPARSE_POINT
                | FILE_ATTRIBUTE_ENCRYPTED
                | FILE_ATTRIBUTE_SYSTEM
                | FILE_ATTRIBUTE_OFFLINE)
            != 0
    {
        return Err(io::Error::other("not an ordinary writable source file"));
    }
    let mut stream = Stream {
        next: 0,
        name_bytes: 0,
        size: 0,
        allocation: 0,
        name: [0; 128],
    };
    // SAFETY: Stream has the prefix and alignment of FILE_STREAM_INFO and a
    // longer inline name buffer. The API receives the exact writable byte count.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileStreamInfo,
            std::ptr::from_mut(&mut stream).cast(),
            std::mem::size_of::<Stream>() as u32,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    if stream.next != 0
        || stream.name_bytes != 14
        || stream.size as u64 != metadata.len()
        || !stream.name[..7]
            .iter()
            .copied()
            .eq("::$DATA".encode_utf16())
    {
        return Err(io::Error::other(
            "additional or unverified file streams; original kept",
        ));
    }
    let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: The owned handle remains live and the payload has the exact
    // layout and byte size specified by FileDispositionInfo. No path is used.
    let ok = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfo,
            std::ptr::from_ref(&disposition).cast(),
            std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    drop(file);
    Ok(())
}
