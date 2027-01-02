//! What ordinary programs with windows ask for besides: small functions of many .dlls, each a few lines, found by looking at which ones editors, viewers and
//! painting programs still missed. Where Windows would do something that isn't here, the answer is the one a PC without it gives.

use std::{collections::HashMap, path::PathBuf, sync::{atomic::{AtomicUsize, Ordering::SeqCst}, Mutex}};

use crate::{com::{bad, long, set_word, word, Guid, Hr, OK}, facts, gdi::region::Rect, k32, links, path, registry, user::{self, input, look}, win::*};

// ---- hashes (the old CryptoAPI, and bcrypt's)
fn md5(b: &[u8]) -> [u8; 16] {
    // (RFC 1321: each step's amount is the sine of its number)
    let (mut s, mut v) = ([0x6745_2301u32, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476], b.to_vec());
    v.push(0x80);
    while v.len() % 64 != 56 { v.push(0); }
    v.extend((b.len() as u64 * 8).to_le_bytes());
    let turns = [[7, 12, 17, 22], [5, 9, 14, 20], [4, 11, 16, 23], [6, 10, 15, 21]];
    for p in v.chunks_exact(64) {
        let m = |i: usize| u32::from_le_bytes(p[i * 4..i * 4 + 4].try_into().unwrap_or_default());
        let [mut a, mut b, mut c, mut d] = s;
        for i in 0..64 {
            let (f, k) = match i / 16 { 0 => (b & c | !b & d, i), 1 => (d & b | !d & c, (5 * i + 1) % 16), 2 => (b ^ c ^ d, (3 * i + 5) % 16), _ => (c ^ (b | !d), 7 * i % 16) };
            let t = (((i + 1) as f64).sin().abs() * 4294967296.0) as u32;
            let x = a.wrapping_add(f).wrapping_add(t).wrapping_add(m(k)).rotate_left(turns[i / 16][i % 4]).wrapping_add(b);
            (a, d, c, b) = (d, c, b, x);
        }
        for (x, y) in s.iter_mut().zip([a, b, c, d]) { *x = x.wrapping_add(y); }
    }
    let mut o = [0; 16];
    for (i, x) in s.iter().enumerate() { o[i * 4..i * 4 + 4].copy_from_slice(&x.to_le_bytes()); }
    o
}
fn hashed(kind: u32, b: &[u8]) -> Option<Vec<u8>> { if kind == facts::CALG_MD5 { Some(md5(b).to_vec()) } else { crate::secure::certs::hash(kind, b) } }
/// What was given to each so far; how it comes out, once somebody asked.
struct Hashing { kind: u32, all: Vec<u8>, out: Option<Vec<u8>> }
static HASHES: Mutex<Option<HashMap<usize, Hashing>>> = Mutex::new(None);
fn hashes<T>(f: impl FnOnce(&mut HashMap<usize, Hashing>) -> T) -> T { f(HASHES.lock().unwrap().get_or_insert_with(HashMap::new)) }
static NEXT: AtomicUsize = AtomicUsize::new(0x0510_0000);
fn new_hash(kind: u32) -> Option<usize> { hashed(kind, b"")?; let h = NEXT.fetch_add(4, SeqCst); hashes(|a| a.insert(h, Hashing { kind, all: Vec::new(), out: None })); Some(h) }
fn finished(h: usize) -> Option<Vec<u8>> { hashes(|a| { let x = a.get_mut(&h)?; if x.out.is_none() { x.out = hashed(x.kind, &std::mem::take(&mut x.all)); } x.out.clone() }) }
fn named_hash(n: &str) -> Option<u32> { Some(match n { "MD5" => facts::CALG_MD5, "SHA1" => facts::CALG_SHA1, "SHA256" => facts::CALG_SHA_256, "SHA384" => facts::CALG_SHA_384, "SHA512" => facts::CALG_SHA_512, _ => return None }) }
unsafe fn more_of(h: usize, p: *const u8, n: u32) -> bool { let b = std::slice::from_raw_parts(if p.is_null() { b"".as_ptr() } else { p }, if p.is_null() { 0 } else { n as usize }); hashes(|a| match a.get_mut(&h) { Some(x) if x.out.is_none() => { x.all.extend(b); true } _ => false }) }
const WRONG: i32 = 0xc000_000du32 as i32; const NO_SUCH: i32 = 0xc000_0225u32 as i32; const SMALL: i32 = 0xc000_0023u32 as i32;

// ---- what's in memory, and the threads there are
static AT: Mutex<Option<HashMap<Handle, usize>>> = Mutex::new(None);
fn turn(h: Handle, begin: bool) -> usize { let mut a = AT.lock().unwrap(); let n = a.get_or_insert_with(HashMap::new).entry(h).or_insert(0); if begin { *n = 0; } *n += 1; *n - 1 }
unsafe fn thread(h: Handle, to: *mut u32, begin: bool) -> i32 {
    let i = turn(h, begin);
    let mut all: Vec<u32> = std::fs::read_dir("/proc/self/task").into_iter().flatten().flatten().filter_map(|t| t.file_name().to_string_lossy().parse().ok()).collect();
    all.sort();
    let Some(t) = all.get(i) else { set_error(err::NO_MORE); return 0 };
    for (k, v) in [(1, 0), (2, *t), (3, std::process::id()), (4, 8), (5, 0), (6, 0)] { *to.add(k) = v; }
    1
}

unsafe fn id_text(g: *const Guid) -> String { (if g.is_null() { Guid::default() } else { *g }).to_string().trim_matches(['{', '}']).to_lowercase() }

/// Whether bytes look like wide letters. What was looked for and found: 8 they begin the way such a file does, 2 and 1 most of them are plain ones.
unsafe fn wide_ones(p: *const u8, n: i32, want: *mut u32) -> bool {
    let b = std::slice::from_raw_parts(p, n.max(0) as usize);
    let asked = if want.is_null() { u32::MAX } else { *want };
    let mut r = 0;
    if b.starts_with(&[0xff, 0xfe]) { r |= 8; }
    if b.starts_with(&[0xfe, 0xff]) { r |= 0x80; }
    let pairs: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    let plain = pairs.iter().filter(|c| matches!(**c, 9 | 10 | 13 | 32..=0xff)).count();
    if b.len() % 2 == 0 && !pairs.is_empty() { if plain == pairs.len() { r |= 1; } if plain * 2 > pairs.len() { r |= 2; } } else if b.len() % 2 == 1 { r |= 0x200; }
    if pairs.contains(&0) { r |= 0x1000; }
    r &= asked;
    if !want.is_null() { *want = r; }
    r & 0x8b != 0 && r & 0x200 == 0
}

/// A folder of the desktop's Files, with something in it picked.
fn show_in_files(all: &[PathBuf], folder: &std::path::Path) -> bool {
    let asked = || -> zbus::Result<()> {
        let c = zbus::blocking::Connection::session()?;
        let list: Vec<String> = String::from_utf8_lossy(&user::clip::list(&all.iter().map(|p| path::show(p)).collect::<Vec<_>>())).lines().map(String::from).collect();
        zbus::blocking::Proxy::new(&c, "org.freedesktop.FileManager1", "/org/freedesktop/FileManager1", "org.freedesktop.FileManager1")?.call_method("ShowItems", &(list, ""))?;
        Ok(())
    };
    asked().is_ok() || unsafe { crate::shell::open(&path::show(folder), "", "", None) > 32 }
}
/// A name for a new shortcut that nobody has there: "Shortcut to x.lnk", "Shortcut to x (2).lnk".
fn free_link(to: &str, folder: &str) -> String {
    let stem = to.trim_end_matches('\\').rsplit('\\').next().unwrap_or("").rsplit_once('.').map_or_else(|| to.rsplit('\\').next().unwrap_or("").to_string(), |x| x.0.to_string());
    (1..).map(|n| format!("{}\\{stem}{}.lnk", folder.trim_end_matches('\\'), if n == 1 { String::new() } else { format!(" ({n})") })).find(|t| !path::real(t).exists()).unwrap_or_default()
}
unsafe fn narrow_of(f: u32, p: *const u8, n: i32, to: *mut u8, room: i32) -> i32 {
    let t = crate::gdi::letters(p, n);
    let t = if n < 0 { [t, vec![0]].concat() } else { t };
    let mut v = vec![0u16; k32::LCMapStringW(0, f, t.as_ptr(), t.len() as i32, std::ptr::null_mut(), 0) as usize];
    k32::LCMapStringW(0, f, t.as_ptr(), t.len() as i32, v.as_mut_ptr(), v.len() as i32);
    let v = k32::to_bytes(65001, &v);
    if room == 0 { return v.len() as i32 }
    if v.len() > room as usize { set_error(err::ROOM); return 0 }
    std::ptr::copy_nonoverlapping(v.as_ptr(), to, v.len());
    v.len() as i32
}

win! {
    // ---- kernel32
    fn GetStringTypeExW(l: u32, k: u32, a: *const u16, n: i32, to: *mut u16) -> i32 { k32::GetStringTypeW(k, a, n, to) }
    fn GetStringTypeExA(l: u32, k: u32, a: *const u8, n: i32, to: *mut u16) -> i32 { for (i, c) in crate::gdi::slice(a, if n < 0 { libc::strlen(a as _) as i32 + 1 } else { n }).iter().enumerate() { let c = if *c < 128 { *c as u16 } else { 0xfffd }; k32::GetStringTypeW(k, &c, 1, to.add(i)); } 1 }
    fn LCMapStringA(l: u32, f: u32, a: *const u8, n: i32, to: *mut u8, room: i32) -> i32 { narrow_of(f, a, n, to, room) }
    fn SetThreadLocale(l: u32) -> i32 { 1 }
    fn SetThreadUILanguage(l: u16) -> u16 { if l == 0 { 0x409 } else { l } }
    fn GetSystemDefaultUILanguage() -> u16 { 0x409 }
    fn SetSearchPathMode(f: u32) -> i32 { 1 }
    fn GetSystemTimeAdjustment(by: *mut u32, each: *mut u32, off: *mut i32) -> i32 { *by = 156250; *each = 156250; *off = 1; 1 }
    fn QueueUserWorkItem(f: Back, with: usize, how: u32) -> i32 { let h = k32::CreateThread(0, 0, f, with, 0, std::ptr::null_mut()); if h == 0 { return 0 } k32::CloseHandle(h); 1 }
    fn FreeEnvironmentStringsA(p: usize) -> i32 { 1 }
    // (to be started again after a crash is the desktop's to offer, and it doesn't)
    fn RegisterApplicationRestart(line: *const u16, f: u32) -> Hr { OK }
    fn UnregisterApplicationRestart() -> Hr { OK }
    fn GetApplicationRestartSettings(h: usize, line: *mut u16, n: *mut u32, f: *mut u32) -> Hr { bad(0x8007_0490) }
    fn RegisterApplicationRecoveryCallback(f: Back, with: usize, ms: u32, how: u32) -> Hr { OK }
    fn UnregisterApplicationRecoveryCallback() -> Hr { OK }
    fn Thread32First(h: Handle, to: *mut u32) -> i32 { thread(h, to, true) }
    fn Thread32Next(h: Handle, to: *mut u32) -> i32 { thread(h, to, false) }
    // Which version of a .dll a program wants (activation contexts): here it always gets the newest, so there's one for everything.
    fn CreateActCtxW(p: usize) -> usize { 0x1_0011 }
    fn CreateActCtxA(p: usize) -> usize { 0x1_0011 }
    fn ActivateActCtx(h: usize, out: *mut usize) -> i32 { *out = 1; 1 }
    fn DeactivateActCtx(f: u32, n: usize) -> i32 { 1 }
    fn ReleaseActCtx(h: usize) {}
    fn AddRefActCtx(h: usize) {}
    fn GetCurrentActCtx(out: *mut usize) -> i32 { *out = 0; 1 }
    fn ZombifyActCtx(h: usize) -> i32 { 1 }
    fn FindActCtxSectionStringW(f: u32, g: usize, k: u32, n: *const u16, to: usize) -> i32 { set_error(14007); 0 }
    fn QueryActCtxW(f: u32, h: usize, part: usize, k: u32, to: usize, n: usize, need: *mut usize) -> i32 { let z = 2 * long(); if !need.is_null() { *need = z; } if k != 1 || to == 0 || n < z { set_error(if k != 1 { err::PARAMETER } else { err::ROOM }); return 0 } set_word(to, 0); set_word(to + long(), 0); 1 }

    // ---- advapi32, bcrypt
    fn BCryptOpenAlgorithmProvider(out: *mut usize, n: *const u16, who: *const u16, f: u32) -> i32 { *out = 0; match if wide(n) == "RNG" { Some(1) } else { named_hash(&wide(n)) } { Some(k) if f & 8 == 0 => { *out = k as usize; 0 } _ => NO_SUCH } }
    fn BCryptCloseAlgorithmProvider(h: usize, f: u32) -> i32 { 0 }
    fn BCryptGetProperty(h: usize, n: *const u16, to: *mut u32, room: u32, need: *mut u32, f: u32) -> i32 {
        let kind = hashes(|a| a.get(&h).map(|x| x.kind)).unwrap_or(h as u32);
        let Some(len) = hashed(kind, b"").map(|v| v.len() as u32) else { return WRONG };
        let v = match wide(n).as_str() { "HashDigestLength" => len, "HashBlockLength" => if len > 32 { 128 } else { 64 }, "ObjectLength" => 256, _ => return NO_SUCH };
        *need = 4;
        if to.is_null() { return 0 }
        if room < 4 { return SMALL }
        *to = v;
        0
    }
    fn BCryptCreateHash(a: usize, out: *mut usize, room: usize, n: u32, key: usize, kn: u32, f: u32) -> i32 { *out = 0; if kn != 0 { return NO_SUCH } match new_hash(a as u32) { Some(h) => { *out = h; 0 } None => WRONG } }
    fn BCryptHashData(h: usize, p: *const u8, n: u32, f: u32) -> i32 { if more_of(h, p, n) { 0 } else { WRONG } }
    fn BCryptFinishHash(h: usize, to: *mut u8, n: u32, f: u32) -> i32 { let Some(v) = finished(h) else { return WRONG }; if v.len() != n as usize { return WRONG } std::ptr::copy_nonoverlapping(v.as_ptr(), to, v.len()); 0 }
    fn BCryptDestroyHash(h: usize) -> i32 { if hashes(|a| a.remove(&h)).is_some() { 0 } else { WRONG } }
    fn IsTextUnicode(p: *const u8, n: i32, want: *mut u32) -> i32 { wide_ones(p, n, want) as i32 }
    // (who may do what with a key isn't kept: it's the person's own registry)
    fn RegSetKeySecurity(k: usize, what: u32, sd: usize) -> u32 { 0 }
    fn RegQueryValueW(k: usize, sub: *const u16, to: *mut u16, n: *mut i32) -> u32 { let mut room = if n.is_null() { 0 } else { (*n).max(0) as u32 }; let r = registry::RegGetValueW(k, sub, std::ptr::null(), 2, std::ptr::null_mut(), to as _, &mut room); if !n.is_null() { *n = room as i32; } r }
    fn RegSetValueW(k: usize, sub: *const u16, kind: u32, t: *const u16, n: u32) -> u32 { let mut h = 0; let r = registry::RegCreateKeyExW(k, sub, 0, 0, 0, 0x2001f, 0, &mut h, std::ptr::null_mut()); if r != 0 { return r } let v = user::convert::w0(&wide(t)); let r = registry::RegSetValueExW(h, std::ptr::null(), 0, 1, v.as_ptr() as _, v.len() as u32 * 2); registry::RegCloseKey(h); r }

    // ---- rpcrt4: ids as texts (without the brackets others put around them)
    fn UuidToStringW(g: *const Guid, out: *mut usize) -> u32 { let t = w(&id_text(g)); *out = crate::com::CoTaskMemAlloc(t.len() * 2 + 2); if *out == 0 { return 14 } put(&t, *out as *mut u16, t.len() + 1); 0 }
    fn UuidToStringA(g: *const Guid, out: *mut usize) -> u32 { let t = id_text(g); *out = crate::com::CoTaskMemAlloc(t.len() + 1); if *out == 0 { return 14 } put(t.as_bytes(), *out as *mut u8, t.len() + 1); 0 }
    fn RpcStringFreeW(p: *mut usize) -> u32 { crate::com::CoTaskMemFree(*p); *p = 0; 0 }
    fn RpcStringFreeA(p: *mut usize) -> u32 { crate::com::CoTaskMemFree(*p); *p = 0; 0 }
    fn UuidFromStringW(t: *const u16, g: *mut Guid) -> u32 { *g = Guid::default(); if t.is_null() { return 0 } match crate::com::parsed(&format!("{{{}}}", wide(t))) { Some(v) => { *g = v; 0 } None => 1705 } }
    fn UuidFromStringA(t: *const u8, g: *mut Guid) -> u32 { *g = Guid::default(); if t.is_null() { return 0 } match crate::com::parsed(&format!("{{{}}}", narrow(t))) { Some(v) => { *g = v; 0 } None => 1705 } }
    fn UuidCompare(a: *const Guid, b: *const Guid, s: *mut u32) -> i32 { *s = 0; let k = |g: *const Guid| if g.is_null() { Guid::default() } else { *g }; let (a, b) = (k(a), k(b)); (a.0, a.1, a.2, a.3).cmp(&(b.0, b.1, b.2, b.3)) as i32 }
    fn UuidEqual(a: *const Guid, b: *const Guid, s: *mut u32) -> i32 { (UuidCompare(a, b, s) == 0) as i32 }
    fn UuidIsNil(g: *const Guid, s: *mut u32) -> i32 { *s = 0; (g.is_null() || *g == Guid::default()) as i32 }
    fn UuidCreateNil(g: *mut Guid) -> u32 { *g = Guid::default(); 0 }

    fn ProcessIdToSessionId(pid: u32, out: *mut u32) -> i32 { *out = 1; 1 }
    fn SetLocalTime(t: usize) -> i32 { set_error(err::DENIED); 0 }
    fn GetVolumeInformationByHandleW(h: Handle, name: *mut u16, room: u32, no: *mut u32, longest: *mut u32, flags: *mut u32, kind: *mut u16, room2: u32) -> i32 { let Some(p) = crate::file::with(h, None, |f| Some(f.path.clone())) else { return 0 }; let p = if p.is_dir() { p } else { p.parent().map(PathBuf::from).unwrap_or(p) }; let mut t = w(&path::show(&p)); t.push(0); crate::system::GetVolumeInformationW(t.as_ptr(), name, room, no, longest, flags, kind, room2) }
    // (one group of processors, one bank of memory: as on nearly every PC)
    fn GetProcessGroupAffinity(h: Handle, n: *mut u16, to: *mut u16) -> i32 { let had = std::mem::replace(&mut *n, 1); if had < 1 || to.is_null() { set_error(err::ROOM); return 0 } *to = 0; 1 }
    fn GetActiveProcessorGroupCount() -> u16 { 1 }
    fn GetMaximumProcessorGroupCount() -> u16 { 1 }
    fn GetMaximumProcessorCount(g: u16) -> u32 { k32::GetActiveProcessorCount(g) }
    fn GetNumaProcessorNodeEx(p: usize, n: *mut u16) -> i32 { *n = 0; 1 }
    fn GetThreadIdealProcessorEx(h: Handle, p: *mut u32) -> i32 { *p = 0; 1 }
    fn SetThreadIdealProcessorEx(h: Handle, p: *const u32, was: *mut u32) -> i32 { if !was.is_null() { *was = 0; } 1 }
    fn VirtualAllocExNuma(h: Handle, at: usize, size: usize, how: u32, p: u32, n: u32) -> usize { crate::devices::VirtualAllocEx(h, at, size, how, p) }
    fn VirtualLock(p: usize, n: usize) -> i32 { (libc::mlock(p as _, n) == 0) as i32 }
    fn VirtualUnlock(p: usize, n: usize) -> i32 { (libc::munlock(p as _, n) == 0) as i32 }
    fn GetProcessHeaps(n: u32, to: *mut usize) -> u32 { if n > 0 { *to = k32::HEAP; } 1 }
    fn GetEnabledXStateFeatures() -> u64 { 3 }
    fn QueryUnbiasedInterruptTime(t: *mut u64) -> i32 { let mut s: libc::timespec = std::mem::zeroed(); libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut s); *t = s.tv_sec as u64 * 10_000_000 + s.tv_nsec as u64 / 100; 1 }
    fn CoGetContextToken(out: *mut usize) -> Hr { *out = 1; OK }
    fn CoRegisterInitializeSpy(p: usize, c: *mut u64) -> Hr { *c = 1; OK }
    fn CoRevokeInitializeSpy(c: u64) -> Hr { OK }
    fn WerGetFlags(p: Handle, f: *mut u32) -> Hr { *f = 0; OK }
    fn WerSetFlags(f: u32) -> Hr { OK }
    fn CopyFile2(a: *const u16, b: *const u16, p: *const u32) -> Hr { if crate::filing::CopyFileExW(a, b, 0, 0, 0, if p.is_null() { 0 } else { *p.add(1) & 1 }) != 0 { OK } else { bad(0x8007_0000 | last_error() & 0xffff) } }
    fn NeedCurrentDirectoryForExePathW(n: *const u16) -> i32 { (wide(n).contains('\\') || std::env::var_os("NoDefaultCurrentDirectoryInExePath").is_none()) as i32 }
    fn PssCaptureSnapshot(p: Handle, f: u32, c: u32, out: *mut usize) -> u32 { *out = 0; 50 }
    fn PssQuerySnapshot(s: usize, k: i32, to: usize, n: u32) -> u32 { 50 }
    fn PssFreeSnapshot(p: Handle, s: usize) -> u32 { err::HANDLE }
    fn RegConnectRegistryW(pc: *const u16, h: usize, out: *mut usize) -> u32 { if !pc.is_null() && *pc != 0 { *out = 0; return 53 } registry::RegOpenKeyExW(h, std::ptr::null(), 0, 0xf003f, out) }
    // (whole keys out of files and into them: an administrator's with a right that even they have to ask for, and here nobody has it)
    fn RegLoadKeyW(k: usize, n: *const u16, f: *const u16) -> u32 { 1314 }
    fn RegSaveKeyW(k: usize, f: *const u16, s: usize) -> u32 { 1314 }
    fn ProgIDFromCLSID(c: *const Guid, out: *mut usize) -> Hr { *out = 0; bad(0x8004_0154) }
    // (who may do what is Linux's to keep: an empty one, whole and in one piece)
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(t: *const u16, v: u32, out: *mut usize, n: *mut u32) -> i32 { let p = k32::LocalAlloc(0x40, 20); if p == 0 { return 0 } *(p as *mut u32) = 0x8000_0001; *out = p; if !n.is_null() { *n = 20; } 1 }
    fn SHDeleteKeyW(k: usize, n: *const u16) -> u32 { registry::RegDeleteTreeW(k, n) }
    fn SHDeleteKeyA(k: usize, n: *const u8) -> u32 { registry::RegDeleteTreeA(k, n) }
    // (QITAB: for each face its id and how far into the object it is, until one without)
    fn QISearch(p: usize, t: usize, iid: *const Guid, out: *mut usize) -> Hr {
        *out = 0;
        let (mut at, step, unknown) = (t, if long() == 8 { 16 } else { 8 }, Guid(0, 0, 0, [0xc0, 0, 0, 0, 0, 0, 0, 0x46]));
        while word(at) != 0 {
            let id = *(word(at) as *const Guid);
            if id == *iid || *iid == unknown { let o = p + *((at + long()) as *const u32) as usize; let add: extern "win64" fn(usize) -> u32 = std::mem::transmute(crate::old::back(word(word(o) + long()))); add(o); *out = o; return OK }
            at += step;
        }
        bad(0x8000_4002)
    }

    // ---- user32
    fn GetUserObjectInformationA(h: usize, k: i32, p: *mut u8, n: u32, need: *mut u32) -> i32 {
        if k != 2 && k != 3 { return user::misc::GetUserObjectInformationW(h, k, p, n, need) }
        let (mut b, mut k2) = ([0u16; 64], 0);
        if user::misc::GetUserObjectInformationW(h, k, b.as_mut_ptr() as _, 128, &mut k2) == 0 { return 0 }
        let t: Vec<u8> = b.iter().take_while(|c| **c != 0).map(|c| *c as u8).chain([0]).collect();
        if !need.is_null() { *need = t.len() as u32; }
        if n < t.len() as u32 { set_error(err::ROOM); return 0 }
        std::ptr::copy_nonoverlapping(t.as_ptr(), p, t.len());
        1
    }
    fn _TrackMouseEvent(p: *const u32) -> i32 { input::TrackMouseEvent(p) }
    // (nobody reads windows aloud through this yet: whoever tells it loses nothing)
    fn NotifyWinEvent(what: u32, h: usize, part: i32, of: i32) {}
    fn DrawAnimatedRects(h: usize, k: i32, a: *const Rect, b: *const Rect) -> i32 { 1 }
    fn RealChildWindowFromPoint(h: usize, p: u64) -> usize { user::drop::ChildWindowFromPointEx(h, p, 5) }
    fn GetMenuBarInfo(h: usize, what: i32, item: i32, to: usize) -> i32 {
        if what != -3 { set_error(err::PARAMETER); return 0 }
        let Some((r, m, hot)) = user::menu::bar_info(h, item) else { set_error(1400); return 0 };
        *((to + 4) as *mut Rect) = r;
        let at = to + if long() == 8 { 24 } else { 20 };
        set_word(at, m);
        set_word(at + long(), 0);
        *((at + 2 * long()) as *mut u32) = hot as u32 * 3;
        1
    }
    fn WinHelpW(h: usize, n: *const u16, how: u32, with: usize) -> i32 { 0 }
    fn WinHelpA(h: usize, n: *const u8, how: u32, with: usize) -> i32 { 0 }
    fn SetSysColors(n: i32, k: *const i32, c: *const u32) -> i32 { set_error(err::DENIED); 0 }

    // ---- talking to other programs the old way (DDE): nobody here does, and a program is told that it can't begin
    fn DdeInitializeW(id: *mut u32, f: Back, how: u32, zero: u32) -> u32 { 0x400f }
    fn DdeInitializeA(id: *mut u32, f: Back, how: u32, zero: u32) -> u32 { 0x400f }
    fn DdeUninitialize(id: u32) -> i32 { 0 }
    fn DdeCreateStringHandleW(id: u32, t: *const u16, page: i32) -> usize { 0 }
    fn DdeFreeStringHandle(id: u32, t: usize) -> i32 { 0 }
    fn DdeConnect(id: u32, who: usize, what: usize, with: usize) -> usize { 0 }
    fn DdeDisconnect(h: usize) -> i32 { 0 }
    fn DdeFreeDataHandle(h: usize) -> i32 { 0 }
    fn DdeClientTransaction(p: usize, n: u32, h: usize, item: usize, k: u32, how: u32, ms: u32, r: *mut u32) -> usize { 0 }

    // ---- ole32: what belongs to putting one program's document into another's. There's nothing of that here, and these say so.
    fn OleCreateMenuDescriptor(m: usize, all: usize) -> usize { 0 }
    fn OleDestroyMenuDescriptor(m: usize) -> Hr { OK }
    fn OleTranslateAccelerator(p: usize, i: usize, m: usize) -> Hr { 1 }
    fn IsAccelerator(t: usize, n: i32, m: usize, to: *mut u16) -> i32 { 0 }
    fn OleRun(p: usize) -> Hr { OK }
    fn CoLockObjectExternal(p: usize, on: i32, last: i32) -> Hr { OK }
    fn CoRegisterMessageFilter(p: usize, was: *mut usize) -> Hr { if !was.is_null() { *was = 0; } OK }
    fn CoGetObject(n: *const u16, with: usize, iid: usize, out: *mut usize) -> Hr { *out = 0; bad(0x8004_01e4) }

    // ---- shell32
    // (what was opened lately is the desktop's to keep: it sees what it opens)
    fn SHAddToRecentDocs(k: u32, p: usize) {}
    fn GetCurrentProcessExplicitAppUserModelID(out: *mut usize) -> Hr { *out = 0; crate::com::FAIL }
    fn ILCreateFromPathW(t: *const u16) -> usize { let t = path::whole(&wide(t)); if path::real(&t).exists() { links::ids(&t) } else { 0 } }
    fn ILCreateFromPathA(t: *const u8) -> usize { let t = path::whole(&narrow(t)); if path::real(&t).exists() { links::ids(&t) } else { 0 } }
    fn ILClone(p: usize) -> usize { links::path_of(p).map_or(0, |t| links::ids(&t)) }
    fn ILIsEqual(a: usize, b: usize) -> i32 { (links::path_of(a) == links::path_of(b)) as i32 }
    fn SHCreateDirectory(h: usize, n: *const u16) -> i32 { crate::filing::SHCreateDirectoryExW(h, n, 0) }
    fn SHOpenFolderAndSelectItems(p: usize, n: u32, all: *const usize, f: u32) -> Hr {
        let Some(t) = links::path_of(p) else { return crate::com::ARGUMENT };
        let f = path::real(&t);
        // (without any, it's the thing itself that's picked, in its folder)
        let (what, folder) = if n == 0 { (vec![f.clone()], f.parent().map(PathBuf::from).unwrap_or(f.clone())) } else { ((0..n as usize).filter_map(|i| links::path_of(word(all as usize + i * long()))).map(|t| path::real(&t)).collect(), f) };
        if show_in_files(&what, &folder) { OK } else { crate::com::FAIL }
    }
    fn SHGetNewLinkInfoW(to: *const u16, folder: *const u16, name: *mut u16, taken: *mut i32, f: u32) -> i32 { *taken = 0; put(&w(&free_link(&wide(to), &wide(folder))), name, 260); 1 }
    // APPBARDATA: whose 8, which edge 20, where 24
    fn SHAppBarMessage(what: u32, p: usize) -> usize {
        if what != 5 { return 0 }
        let (s, at) = (look::screen(), if long() == 8 { 20 } else { 12 });
        *((p + at) as *mut u32) = 3;
        *((p + at + 4) as *mut Rect) = Rect::new(0, s.1 - look::bar(), s.0, s.1);
        1
    }

    // ---- whether the PC is on a network
    fn IsNetworkAlive(f: *mut u32) -> i32 { let on = std::fs::read_to_string("/proc/net/route").is_ok_and(|t| t.lines().skip(1).any(|l| l.split('\t').nth(1) == Some("00000000"))); *f = on as u32; on as i32 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_are_right() {
        let hex = |v: &[u8]| v.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!([hex(&md5(b"")), hex(&md5(b"abc")), hex(&md5(&[b'a'; 200]))], ["d41d8cd98f00b204e9800998ecf8427e", "900150983cd24fb0d6963f7d28e17f72", "887f30b43b2867f4a9accceee7d16e6c"]);
        unsafe {
            let (mut h, mut b) = (0, [0u8; 32]);
            assert_eq!((BCryptCreateHash(facts::CALG_SHA_256 as usize, &mut h, 0, 0, 0, 0, 0), BCryptHashData(h, b"ab".as_ptr(), 2, 0), BCryptHashData(h, b"c".as_ptr(), 1, 0), BCryptFinishHash(h, b.as_mut_ptr(), 32, 0)), (0, 0, 0, 0));
            assert_eq!(&hex(&b)[..16], "ba7816bf8f01cfea");
            assert_eq!((BCryptDestroyHash(h), BCryptDestroyHash(h)), (0, WRONG));
        }
    }

    #[test]
    fn wide_letters_are_told_from_bytes() {
        let t = |b: &[u8]| unsafe { wide_ones(b.as_ptr(), b.len() as i32, std::ptr::null_mut()) };
        assert!(t(b"\xff\xfeh\0i\0") && t(b"h\0e\0l\0l\0o\0") && !t(b"hello, this is text") && !t(b"hello there, you") && !t(b"abc"));
    }
}
