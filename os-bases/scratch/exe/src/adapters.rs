//! The PC's network cards as Windows lists them (GetAdaptersAddresses and what's asked beside it, iphlpapi.dll): which there are, their addresses, name servers and
//! the way out. Where each part of its structs is comes from Microsoft's own metadata (facts.rs).

use std::{ffi::CStr, net::{IpAddr, Ipv4Addr}};

use crate::{com::{long, place, set_word}, facts, system::give_away, win::*};

const TOO_SMALL: u32 = 111; const NO_DATA: u32 = 232; const NOT_HERE: u32 = 50;

#[derive(Default, Debug)]
struct Card { name: String, index: u32, up: bool, several: bool, hard: Vec<u8>, kind: u32, mtu: u32, speed: u64, at: Vec<(IpAddr, u32, u32)>, out: Vec<IpAddr>, servers: Vec<IpAddr> }

fn bits(m: Option<IpAddr>) -> u32 { match m { Some(IpAddr::V4(a)) => u32::from(a).count_ones(), Some(IpAddr::V6(a)) => u128::from(a).count_ones(), None => 0 } }
unsafe fn address(a: *const libc::sockaddr) -> Option<(IpAddr, u32)> {
    if a.is_null() { return None }
    match (*a).sa_family as i32 {
        libc::AF_INET => Some((Ipv4Addr::from(u32::from_be((*(a as *const libc::sockaddr_in)).sin_addr.s_addr)).into(), 0)),
        libc::AF_INET6 => { let a = a as *const libc::sockaddr_in6; Some((IpAddr::V6((*a).sin6_addr.s6_addr.into()), (*a).sin6_scope_id)) }
        _ => None,
    }
}
/// The lines of /proc/net/route that lead out: by which card, and through whom.
fn ways_out() -> Vec<(String, Ipv4Addr)> {
    std::fs::read_to_string("/proc/net/route").unwrap_or_default().lines().skip(1).filter_map(|l| { let p: Vec<&str> = l.split_whitespace().collect(); if p.get(1) != Some(&"00000000") { return None } Some((p[0].to_string(), Ipv4Addr::from(u32::from_str_radix(p.get(2)?, 16).ok()?.swap_bytes()))) }).collect()
}
fn servers() -> Vec<IpAddr> { std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default().lines().filter_map(|l| l.strip_prefix("nameserver")?.trim().split('%').next()?.parse().ok()).collect() }
fn cards() -> Vec<Card> {
    let (mut v, outs) = (Vec::<Card>::new(), ways_out());
    unsafe {
        let mut all = std::ptr::null_mut();
        if libc::getifaddrs(&mut all) != 0 { return v }
        let mut p = all;
        while !p.is_null() {
            let (i, name) = (&*p, CStr::from_ptr((*p).ifa_name).to_string_lossy().into_owned());
            p = i.ifa_next;
            let at = v.iter().position(|c| c.name == name).unwrap_or_else(|| {
                let sys = |f: &str| std::fs::read_to_string(format!("/sys/class/net/{name}/{f}")).unwrap_or_default().trim().to_string();
                let loops = i.ifa_flags & libc::IFF_LOOPBACK as u32 != 0;
                let wireless = std::path::Path::new(&format!("/sys/class/net/{name}/wireless")).exists();
                let kind = if loops { 24 } else if wireless { 71 } else if sys("type") == "1" { 6 } else { 131 };
                let hard = if loops { Vec::new() } else { sys("address").split(':').filter_map(|b| u8::from_str_radix(b, 16).ok()).take(8).collect() };
                v.push(Card { index: libc::if_nametoindex((*i).ifa_name), up: i.ifa_flags & libc::IFF_UP as u32 != 0 && (loops || i.ifa_flags & libc::IFF_RUNNING as u32 != 0), several: i.ifa_flags & libc::IFF_MULTICAST as u32 != 0, hard, kind, mtu: sys("mtu").parse().unwrap_or(1500),
                    speed: sys("speed").parse::<u64>().ok().filter(|s| *s > 0).unwrap_or(1000) * 1_000_000, at: Vec::new(), out: outs.iter().filter(|o| o.0 == name).map(|o| o.1.into()).collect(), servers: Vec::new(), name: name.clone() });
                v.len() - 1
            });
            if let Some((a, scope)) = address(i.ifa_addr) { v[at].at.push((a, bits(address(i.ifa_netmask).map(|m| m.0)), scope)); }
        }
        libc::freeifaddrs(all);
    }
    // (the one that leads out first, the PC's own last)
    v.sort_by_key(|c| (c.kind == 24, c.out.is_empty(), !c.up, c.index));
    if let Some(c) = v.iter_mut().find(|c| c.kind != 24) { c.servers = servers(); }
    v
}
fn shown(c: &Card) -> (&'static str, &'static str) { match c.kind { 24 => ("Loopback Pseudo-Interface 1", "Software Loopback Interface 1"), 71 => ("Wi-Fi", "Wireless network card"), 6 => ("Ethernet", "Network card"), _ => ("Tunnel", "Network tunnel") } }

/// Writes into the program's room, or only counts how much it takes.
struct Pen { at: usize, end: usize }
impl Pen {
    fn room(&mut self, n: usize) -> usize { let a = self.at.next_multiple_of(8); self.at = a + n; a }
    fn fits(&self) -> bool { self.at <= self.end }
    unsafe fn bytes(&mut self, b: &[u8]) -> usize { let a = self.room(b.len()); if self.fits() { std::ptr::copy_nonoverlapping(b.as_ptr(), a as *mut u8, b.len()); } a }
    unsafe fn text(&mut self, t: &str) -> usize { let b: Vec<u8> = t.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect(); self.bytes(&b) }
    unsafe fn zeros(&mut self, n: usize) -> usize { let b = vec![0u8; n]; self.bytes(&b) }
    unsafe fn num(&self, at: usize, v: u32) { if self.fits() { *(at as *mut u32) = v; } }
    unsafe fn word(&self, at: usize, v: usize) { if self.fits() { set_word(at, v); } }
    /// One of the lists of addresses. Gives the first's place.
    unsafe fn list(&mut self, of: &str, all: &[(IpAddr, u32, u32)]) -> usize {
        let size = facts::STRUCTS.iter().find(|s| s.0 == of).map_or(64, |s| s.1.max(s.2));
        let (mut first, mut link) = (0, 0);
        for (a, n, scope) in all {
            let e = self.zeros(size);
            let b = match a {
                IpAddr::V4(a) => [&[2u8, 0, 0, 0][..], &a.octets(), &[0; 8]].concat(),
                IpAddr::V6(a) => [&[23u8, 0, 0, 0, 0, 0, 0, 0][..], &a.octets(), &scope.to_le_bytes()].concat(),
            };
            let s = self.bytes(&b);
            self.num(e, size_here(of));
            self.word(e + place(of, "Address"), s);
            self.num(e + place(of, "Address") + long(), b.len() as u32);
            if of == "IP_ADAPTER_UNICAST_ADDRESS_LH" {
                // (from where: 3 by DHCP; 4 it may be used; for as long as one likes)
                for (k, v) in [("PrefixOrigin", 3), ("SuffixOrigin", 3), ("DadState", 4), ("ValidLifetime", u32::MAX), ("PreferredLifetime", u32::MAX), ("LeaseLifetime", u32::MAX)] { self.num(e + place(of, k), v); }
                if self.fits() { *((e + place(of, "OnLinkPrefixLength")) as *mut u8) = *n as u8; }
            }
            if link == 0 { first = e; } else { self.word(link, e); }
            link = e + place(of, "Next");
        }
        first
    }
}
fn size_here(of: &str) -> u32 { facts::STRUCTS.iter().find(|s| s.0 == of).map_or(0, |s| if crate::old::on() { s.2 } else { s.1 }) as u32 }

const CARD: &str = "IP_ADAPTER_ADDRESSES_LH";
unsafe fn lay_out(pen: &mut Pen, all: &[Card], family: u32, how: u32) {
    let mut link = 0;
    let wanted = |a: &IpAddr| family == 0 || (family == 2) == a.is_ipv4();
    let plain = |v: &[IpAddr]| v.iter().filter(|a| wanted(a)).map(|a| (*a, 0, 0)).collect::<Vec<_>>();
    for c in all {
        let at = pen.zeros(facts::STRUCTS.iter().find(|s| s.0 == CARD).map_or(448, |s| s.1.max(s.2)));
        let (title, what) = shown(c);
        let id = c.name.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ b as u64).wrapping_mul(0x100_0000_01b3));
        let id = format!("{{{:08X}-{:04X}-4{:03X}-8{:03X}-{:012X}}}\0", id >> 32, id >> 16 & 0xffff, id & 0xfff, id >> 12 & 0xfff, id & 0xffff_ffff_ffff);
        let p = |n: &str| at + place(CARD, n);
        pen.num(at, size_here(CARD));
        pen.num(at + 4, c.index);
        let t = pen.bytes(id.as_bytes());
        pen.word(p("AdapterName"), t);
        for (n, t) in [("DnsSuffix", ""), ("Description", what), ("FriendlyName", if how & 0x20 != 0 { "" } else { title })] { let t = pen.text(t); pen.word(p(n), t); }
        if how & 1 == 0 { let l = pen.list("IP_ADAPTER_UNICAST_ADDRESS_LH", &c.at.iter().filter(|a| wanted(&a.0)).copied().collect::<Vec<_>>()); pen.word(p("FirstUnicastAddress"), l); }
        if how & 8 == 0 { let l = pen.list("IP_ADAPTER_DNS_SERVER_ADDRESS_XP", &plain(&c.servers)); pen.word(p("FirstDnsServerAddress"), l); }
        if how & 0x80 != 0 { let l = pen.list("IP_ADAPTER_GATEWAY_ADDRESS_LH", &plain(&c.out)); pen.word(p("FirstGatewayAddress"), l); }
        if pen.fits() { std::ptr::copy_nonoverlapping(c.hard.as_ptr(), p("PhysicalAddress") as *mut u8, c.hard.len()); }
        let is = |four: bool| c.at.iter().any(|a| a.0.is_ipv4() == four) as u32;
        let flags = is(true) << 7 | is(false) << 8 | (!c.several as u32) << 4 | ((c.kind != 24) as u32) << 2;
        for (n, v) in [("PhysicalAddressLength", c.hard.len() as u32), ("Anonymous2", flags), ("Mtu", c.mtu), ("IfType", c.kind), ("OperStatus", if c.up { 1 } else { 2 }), ("Ipv6IfIndex", c.index), ("Ipv4Metric", 25), ("Ipv6Metric", 25), ("ConnectionType", 1)] { pen.num(p(n), v); }
        for n in ["TransmitLinkSpeed", "ReceiveLinkSpeed"] { pen.num(p(n), c.speed as u32); pen.num(p(n) + 4, (c.speed >> 32) as u32); }
        // (NET_LUID: its number from bit 24, its kind from bit 48)
        pen.num(p("Luid"), c.index << 24);
        pen.num(p("Luid") + 4, c.index >> 8 & 0xffff | c.kind << 16);
        if link != 0 { pen.word(link, at); }
        link = p("Next");
    }
}
/// Calls the program once with how it is now, when it wants that (3: it's the first time). Nothing changes after that that we'd tell.
unsafe fn first_word(f: Back, with: usize, now: u8, out: *mut usize) -> u32 {
    if !out.is_null() { *out = 0x0540_0000; }
    if now != 0 && f != 0 { give_away(Box::new(move || { let f: extern "win64" fn(usize, usize, u32) = std::mem::transmute(f); f(with, 0, 3) })); }
    0
}

win! {
    fn GetAdaptersAddresses(family: u32, how: u32, r: usize, to: usize, size: *mut u32) -> u32 {
        if size.is_null() || !matches!(family, 0 | 2 | 23) { return err::PARAMETER }
        let all: Vec<Card> = cards().into_iter().filter(|c| family == 0 || how & 0x100 != 0 || c.at.iter().any(|a| (family == 2) == a.0.is_ipv4())).collect();
        if all.is_empty() { return NO_DATA }
        let mut count = Pen { at: 0, end: 0 };
        lay_out(&mut Pen { at: 0, end: 0 }, &[], family, how);
        lay_out(&mut count, &all, family, how);
        // (its room may begin anywhere, and ours begins at a whole 8)
        let need = count.at as u32 + 8;
        let had = std::mem::replace(&mut *size, need);
        if to == 0 || had < need { return TOO_SMALL }
        if to % 8 != 0 { return err::PARAMETER }
        lay_out(&mut Pen { at: to, end: to + had as usize }, &all, family, how);
        0
    }
    fn GetBestInterfaceEx(to: usize, out: *mut u32) -> u32 { GetBestInterface(0, out) }
    fn GetBestInterface(to: u32, out: *mut u32) -> u32 { match cards().iter().find(|c| !c.out.is_empty()) { Some(c) => { *out = c.index; 0 } None => 1231 } }
    fn if_nametoindex(n: *const u8) -> u32 { libc::if_nametoindex(n as _) }
    fn if_indextoname(i: u32, to: *mut u8) -> usize { libc::if_indextoname(i, to as _) as usize }
    fn NotifyIpInterfaceChange(family: u16, f: Back, with: usize, now: u8, out: *mut usize) -> u32 { first_word(f, with, now, out) }
    fn NotifyUnicastIpAddressChange(family: u16, f: Back, with: usize, now: u8, out: *mut usize) -> u32 { first_word(f, with, now, out) }
    fn NotifyRouteChange2(family: u16, f: Back, with: usize, now: u8, out: *mut usize) -> u32 { first_word(f, with, now, out) }
    fn CancelMibChangeNotify2(h: usize) -> u32 { 0 }
    fn NotifyAddrChange(h: *mut usize, o: usize) -> u32 { if !h.is_null() { *h = 0x0540_0000; } 997 }
    fn CancelIPChangeNotify(o: usize) -> i32 { 1 }
    // (the long table of everything a card counts isn't here, and echo and who-has are an administrator's on Linux: the answer is that it can't be had)
    fn GetIfTable2(out: *mut usize) -> u32 { *out = 0; NOT_HERE }
    fn GetIfEntry2(row: usize) -> u32 { NOT_HERE }
    fn FreeMibTable(p: usize) {}
    fn IcmpCreateFile() -> Handle { set_error(err::DENIED); BAD }
    fn Icmp6CreateFile() -> Handle { set_error(err::DENIED); BAD }
    fn IcmpCloseHandle(h: Handle) -> i32 { 1 }
    fn SendARP(to: u32, from: u32, out: usize, n: *mut u32) -> u32 { NOT_HERE }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cards_are_listed_whole_or_not_at_all() {
        unsafe {
            let mut n = 0;
            assert_eq!(GetAdaptersAddresses(0, 0x80, 0, 0, &mut n), TOO_SMALL);
            let mut b = vec![0u64; n as usize / 8 + 1];
            let (mut less, at) = (n - 100, b.as_mut_ptr() as usize);
            assert_eq!(GetAdaptersAddresses(0, 0x80, 0, at, &mut less), TOO_SMALL);
            assert_eq!(GetAdaptersAddresses(0, 0x80, 0, at, &mut n), 0);
            let (mut p, mut own) = (at, false);
            while p != 0 {
                assert_eq!(*(p as *const u32), 448);
                let first = crate::com::word(p + 24);
                if *((p + 100) as *const u32) == 24 { let s = crate::com::word(first + 16); own = *((s + 4) as *const [u8; 4]) == [127, 0, 0, 1]; assert_eq!(*((first + 56) as *const u8), 8); }
                p = crate::com::word(p + 8);
            }
            assert!(own);
        }
    }
}
