//! ntdll's own way to ask about files and folders, which programs made with libuv (Node, CMake, Julia) and some older ones use beside kernel32's.
//! What each answer looks like is on Microsoft's pages about file systems (ntifs.h).

use std::{fs, os::unix::fs::MetadataExt, path::PathBuf, sync::Mutex};

use crate::{com::{long, set_word}, file::{self, attributes, times}, win::*};

const BAD_HANDLE: i32 = 0xc000_0008u32 as i32; const NOT_KNOWN: i32 = 0xc000_0003u32 as i32; const SHORT: i32 = 0xc000_0004u32 as i32; const MORE: i32 = 0x8000_0005u32 as i32; const NO_MORE: i32 = 0x8000_0006u32 as i32; const NONE: i32 = 0xc000_000fu32 as i32;

/// What Windows' other functions said, as ntdll says it.
fn status() -> i32 { match last_error() { 0 => 0, 2 => 0xc000_0034u32 as i32, 3 => 0xc000_003au32 as i32, 5 => 0xc000_0022u32 as i32, 6 => BAD_HANDLE, 24 => SHORT, 32 => 0xc000_0043u32 as i32, 80 | 183 => 0xc000_0035u32 as i32, 145 => 0xc000_0101u32 as i32, 87 => 0xc000_000du32 as i32, _ => 0xc000_0001u32 as i32 } }
/// Writes how it went, and how much there was to say.
unsafe fn done(io: usize, r: i32, n: usize) -> i32 { if io != 0 { *(io as *mut i32) = r; set_word(io + long(), n); } r }
unsafe fn give(io: usize, b: &[u8], to: usize, room: u32) -> i32 { if b.len() > room as usize { return done(io, SHORT, 0) } std::ptr::copy_nonoverlapping(b.as_ptr(), to as *mut u8, b.len()); done(io, 0, b.len()) }
unsafe fn about(h: Handle, k: u32, n: usize) -> Option<Vec<u8>> { let mut b = vec![0u8; n]; (file::GetFileInformationByHandleEx(h, k, b.as_mut_ptr(), n as u32) != 0).then_some(b) }
unsafe fn place(h: Handle) -> i64 { let mut p = 0i64; file::SetFilePointerEx(h, 0, &mut p, 1); p }

/// A folder that's being read: whose handle, which folder, what's in it and how far it is.
struct Reading { h: Handle, path: PathBuf, all: Vec<(String, PathBuf)>, at: usize }
static READS: Mutex<Vec<Reading>> = Mutex::new(Vec::new());

/// One thing in a folder, as `kind` of list has it. None: a kind that isn't here.
fn entry(kind: u32, name: &str, p: &PathBuf) -> Option<Vec<u8>> {
    let m = fs::symlink_metadata(p).ok()?;
    let n: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut b = vec![0u8; 8];
    if kind == 12 { b.extend((n.len() as u32).to_le_bytes()); b.extend(n); return Some(b) }
    let [c, r, w] = times(&m);
    for t in [c, r, w, w] { b.extend(t.to_le_bytes()); }
    b.extend((if m.is_dir() { 0 } else { m.len() }).to_le_bytes());
    b.extend((m.blocks() * 512).to_le_bytes());
    let a = attributes(p, &m);
    b.extend(a.to_le_bytes());
    b.extend((n.len() as u32).to_le_bytes());
    // (where links go to is said in the place for extended attributes)
    let ea = if a & 0x400 != 0 { 0xa000_000cu32 } else { 0 }.to_le_bytes();
    match kind {
        1 => {}
        2 => b.extend(ea),
        3 => { b.extend(ea); b.extend([0; 26]); }
        37 => { b.extend(ea); b.extend([0; 28]); b.extend(m.ino().to_le_bytes()); }
        38 => { b.extend(ea); b.extend([0; 4]); b.extend(m.ino().to_le_bytes()); }
        _ => return None,
    }
    b.extend(n);
    Some(b)
}

/// Opens by ntdll's kind of name: a whole one (\\??\\C:\\...), or one inside a folder that's open. `what`: OBJECT_ATTRIBUTES.
pub unsafe fn opened(to: *mut Handle, access: u32, what: usize, io: usize, attrs: u32, how: u32, options: u32) -> i32 {
    let (root, name) = (crate::com::word(what + long()), crate::com::word(what + 2 * long()));
    let n = if name == 0 { String::new() } else { String::from_utf16_lossy(std::slice::from_raw_parts(crate::com::word(name + long()) as *const u16, *(name as *const u16) as usize / 2)) };
    let n = if root == 0 { match n.strip_prefix("\\??\\").or_else(|| n.strip_prefix("\\DosDevices\\")) { Some(r) => if let Some(r) = r.strip_prefix("UNC\\") { format!("\\\\{r}") } else { r.to_string() }, None => return done(io, 0xc000_003bu32 as i32, 0) } }
        else { let Some(p) = file::with(root, None, |f| Some(f.path.clone())) else { return done(io, BAD_HANDLE, 0) }; if n.is_empty() { crate::path::show(&p) } else { format!("{}\\{n}", crate::path::show(&p).trim_end_matches('\\')) } };
    let p = crate::path::real(&n);
    let was = p.symlink_metadata().is_ok();
    // (1: a folder is wanted, 0x40: anything but one; 0x200000: a link itself, 0x1000: gone when it's closed)
    let link = options & 0x20_0000 != 0 && p.symlink_metadata().is_ok_and(|m| m.is_symlink());
    if was && !link { if options & 1 != 0 && !p.is_dir() { return done(io, 0xc000_0103u32 as i32, 0) } if options & 0x40 != 0 && p.is_dir() { return done(io, 0xc000_00bau32 as i32, 0) } }
    let how = match how { 0 | 5 => 2, 1 => 3, 2 => 1, 3 => 4, 4 => 5, _ => return done(io, 0xc000_000du32 as i32, 0) };
    set_error(0);
    let mut way = how;
    if options & 1 != 0 && how != 3 { if was { if how == 1 { return done(io, 0xc000_0035u32 as i32, 0) } } else if file::done(&p, fs::create_dir(&p)) == 0 { return done(io, status(), 0) } way = 3; }
    let h = file::open(&n, access, way, attrs & 0xffff | 0x0200_0000 | options & 0x20_0000 | if options & 0x1000 != 0 { 0x0400_0000 } else { 0 } | if options & 0x30 == 0 { 0x4000_0000 } else { 0 });
    if h == BAD { return done(io, match status() { 0 => 0xc000_0001u32 as i32, s => s }, 0) }
    *to = h;
    done(io, 0, if was { 1 } else { 2 })
}

win! {
    fn NtOpenFile(to: *mut Handle, access: u32, what: usize, io: usize, share: u32, options: u32) -> i32 { opened(to, access, what, io, 0, 1, options) }
    fn NtQueryInformationFile(h: Handle, io: usize, to: usize, n: u32, what: u32) -> i32 {
        let Some(basic) = about(h, 0, 40) else { return done(io, BAD_HANDLE, 0) };
        let standard = about(h, 1, 24).unwrap_or_default();
        let (path, ino) = file::with(h, (PathBuf::new(), 0), |f| (f.path.clone(), f.file.metadata().map_or(0, |m| m.ino())));
        let name: Vec<u8> = crate::path::show(&path).get(2..).unwrap_or("").encode_utf16().flat_map(u16::to_le_bytes).collect();
        match what {
            4 => give(io, &basic, to, n),
            5 => give(io, &standard, to, n),
            6 => give(io, &ino.to_le_bytes(), to, n),
            14 => give(io, &place(h).to_le_bytes(), to, n),
            16 => give(io, &0x20u32.to_le_bytes(), to, n),
            35 => give(io, &about(h, 9, 8).unwrap_or_default(), to, n),
            9 | 18 => {
                let mut b = Vec::new();
                if what == 18 { b.extend(basic); b.extend(standard); b.extend(ino.to_le_bytes()); b.extend([0; 4]); b.extend(0x1f_01ffu32.to_le_bytes()); b.extend(place(h).to_le_bytes()); b.extend(0x20u32.to_le_bytes()); b.extend([0; 4]); }
                b.extend((name.len() as u32).to_le_bytes());
                let least = b.len();
                b.extend(name);
                if (n as usize) < least { return done(io, SHORT, 0) }
                let k = b.len().min(n as usize);
                std::ptr::copy_nonoverlapping(b.as_ptr(), to as *mut u8, k);
                done(io, if k < b.len() { MORE } else { 0 }, k)
            }
            _ => done(io, NOT_KNOWN, 0),
        }
    }
    fn NtSetInformationFile(h: Handle, io: usize, from: usize, n: u32, what: u32) -> i32 {
        set_error(0);
        let kind = match what { 4 => 0, 10 => 3, 13 => 4, 20 => 6, 64 => 21, 65 => 22, 14 => { let to = (from as *const i64).read_unaligned(); return done(io, if file::SetFilePointerEx(h, to, std::ptr::null_mut(), 0) != 0 { 0 } else { status() }, 0) } 19 | 23 | 41 => return done(io, 0, 0), _ => return done(io, NOT_KNOWN, 0) };
        done(io, if file::SetFileInformationByHandle(h, kind, from as *const u8, n) != 0 { 0 } else { status() }, 0)
    }
    fn NtQueryVolumeInformationFile(h: Handle, io: usize, to: usize, n: u32, what: u32) -> i32 {
        match what {
            1 => {
                let Some(dev) = file::with(h, None, |f| f.file.metadata().ok().map(|m| m.dev())) else { return done(io, BAD_HANDLE, 0) };
                let mut b = vec![0u8; 8]; b.extend((dev as u32).to_le_bytes()); b.extend([0; 12]);
                give(io, &b, to, n)
            }
            3 | 7 => { let mut b = Vec::new(); let Some(s) = file::with(h, None, |f| { let mut s: libc::statvfs = std::mem::zeroed(); let p = std::ffi::CString::new(f.path.as_os_str().as_encoded_bytes()).ok()?; (libc::statvfs(p.as_ptr(), &mut s) == 0).then_some(s) }) else { return done(io, BAD_HANDLE, 0) }; b.extend(s.f_blocks.to_le_bytes()); b.extend(s.f_bavail.to_le_bytes()); if what == 7 { b.extend(s.f_bfree.to_le_bytes()); } b.extend((s.f_frsize as u32 / 512).to_le_bytes()); b.extend(512u32.to_le_bytes()); give(io, &b, to, n) }
            // (a disk, something that's written to letter by letter, a pipe)
            4 => { let k: u32 = match file::GetFileType(h) { 1 => 7, 2 => 0x50, 3 => 0x11, _ => return done(io, BAD_HANDLE, 0) }; give(io, &[k.to_le_bytes(), 0x20u32.to_le_bytes()].concat(), to, n) }
            _ => done(io, NOT_KNOWN, 0),
        }
    }
    fn NtQueryDirectoryFile(h: Handle, event: Handle, f: Back, with: usize, io: usize, to: usize, n: u32, kind: u32, one: u8, pattern: usize, again: u8) -> i32 {
        let Some(path) = file::with(h, None, |f| f.path.is_dir().then(|| f.path.clone())) else { return done(io, 0xc000_000du32 as i32, 0) };
        let mut all = READS.lock().unwrap();
        if again != 0 { all.retain(|r| r.h != h); }
        all.retain(|r| r.h != h || r.path == path);
        let first = !all.iter().any(|r| r.h == h);
        if first {
            let want = if pattern == 0 { "*".into() } else { let k = *(pattern as *const u16) as usize / 2; String::from_utf16_lossy(std::slice::from_raw_parts(crate::com::word(pattern + long()) as *const u16, k)) };
            let mut v = vec![(".".to_string(), path.clone()), ("..".to_string(), path.parent().unwrap_or(&path).to_path_buf())];
            let mut rest: Vec<(String, PathBuf)> = fs::read_dir(&path).into_iter().flatten().flatten().map(|e| (e.file_name().to_string_lossy().into_owned(), e.path())).collect();
            rest.sort();
            v.extend(rest);
            v.retain(|e| want == "*" || want.is_empty() || file::fits(&e.0, &want));
            all.push(Reading { h, path, all: v, at: 0 });
        }
        let i = all.iter().position(|r| r.h == h).unwrap_or(0);
        let r = &mut all[i];
        let (mut used, mut last) = (0usize, None::<usize>);
        while let Some((name, p)) = r.all.get(r.at) {
            // (one that has gone meanwhile)
            let Some(b) = entry(kind, name, p) else { if !matches!(kind, 1 | 2 | 3 | 12 | 37 | 38) { return done(io, NOT_KNOWN, 0) } r.at += 1; continue };
            let at = used.next_multiple_of(8);
            if at + b.len() > n as usize { if last.is_none() { return done(io, MORE, 0) } break }
            std::ptr::copy_nonoverlapping(b.as_ptr(), (to + at) as *mut u8, b.len());
            if let Some(l) = last { *((to + l) as *mut u32) = (at - l) as u32; }
            (last, used) = (Some(at), at + b.len());
            r.at += 1;
            if one != 0 { break }
        }
        if last.is_none() { all.remove(i); return done(io, if first { NONE } else { NO_MORE }, 0) }
        drop(all);
        let r = done(io, 0, used);
        if event != 0 { crate::sync::set(event); }
        r
    }
}
