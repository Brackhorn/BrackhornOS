//! Being told later: when something waited for is there (RegisterWaitForSingleObject), at a time and again (timer queues), and when a registry key changes.
//! Each has a thread of ours that waits; the program's function is called on one of the threads for work that's given away (system.rs).

use std::{collections::HashMap, sync::{atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst}, Arc, Condvar, Mutex}, time::{Duration, Instant}};

use crate::{halt, registry, sync, system::give_away, win::*};

/// One that's waited for. `queue`: whose it is, for a timer. `next`: when, and how often after that; none for what isn't a timer, or once it's done.
struct Turn { f: usize, with: usize, queue: usize, off: AtomicBool, going: Mutex<usize>, bell: Condvar, next: Mutex<Option<(Instant, u32)>> }
type Told = extern "win64" fn(usize, u8);
static ALL: Mutex<Option<HashMap<usize, Arc<Turn>>>> = Mutex::new(None);
static NEXT: AtomicUsize = AtomicUsize::new(0x0520_0000);
fn all<T>(f: impl FnOnce(&mut HashMap<usize, Arc<Turn>>) -> T) -> T { f(ALL.lock().unwrap().get_or_insert_with(HashMap::new)) }
fn kept(t: Turn) -> (usize, Arc<Turn>) { let (h, t) = (NEXT.fetch_add(4, SeqCst), Arc::new(t)); all(|a| a.insert(h, t.clone())); (h, t) }

const ONCE: u32 = 8; const RIGHT_HERE: u32 = 0x24; const PENDING: u32 = 997;

impl Turn {
    /// Calls the program's function; `here`: on this thread.
    fn tell(self: &Arc<Self>, timed: bool, here: bool) {
        *self.going.lock().unwrap() += 1;
        let me = self.clone();
        let call = move || {
            if !me.off.load(SeqCst) { let f: Told = unsafe { std::mem::transmute(me.f) }; f(me.with, timed as u8); }
            *me.going.lock().unwrap() -= 1;
            me.bell.notify_all();
        };
        if here { call() } else { give_away(Box::new(call)) }
    }
    /// It isn't wanted any more. `how`: 0 goes on at once, all ones waits until the last call is done, else an event that's set then.
    fn end(self: Arc<Self>, how: Handle) -> bool {
        self.off.store(true, SeqCst);
        sync::ring();
        self.bell.notify_all();
        let busy = *self.going.lock().unwrap() > 0;
        let rest = move || { let mut g = self.going.lock().unwrap(); while *g > 0 { g = halt::rests(|| self.bell.wait(g).unwrap()); } };
        if how == BAD { rest(); return true }
        if how != 0 { if busy { std::thread::spawn(move || { rest(); sync::set(how); }); } else { sync::set(how); } }
        !busy
    }
}
fn done(free: bool) -> i32 { if free { 1 } else { set_error(PENDING); 0 } }
fn end(h: usize, how: Handle) -> i32 { match all(|a| a.remove(&h)) { Some(t) => done(t.end(how)), None => { set_error(err::HANDLE); 0 } } }

/// The thread of a timer.
fn ticks(t: Arc<Turn>, here: bool) {
    let mut g = t.next.lock().unwrap();
    loop {
        if t.off.load(SeqCst) { return }
        let Some((at, every)) = *g else { g = t.bell.wait_timeout(g, Duration::from_secs(1)).unwrap().0; continue };
        let now = Instant::now();
        if now < at { g = t.bell.wait_timeout(g, (at - now).min(Duration::from_secs(1))).unwrap().0; continue }
        // (one that's late doesn't ring for each time it missed)
        *g = (every != 0).then(|| ((at + Duration::from_millis(every as u64)).max(now), every));
        drop(g);
        t.tell(true, here);
        g = t.next.lock().unwrap();
    }
}

/// Registry keys somebody wants to hear of: how each was, and the event.
struct Watched { key: String, was: Option<String>, event: Handle }
static KEYS: Mutex<Vec<Watched>> = Mutex::new(Vec::new());
fn watch_keys() {
    let mut seen = registry::when();
    loop {
        std::thread::sleep(Duration::from_millis(100));
        let now = registry::when();
        let mut k = KEYS.lock().unwrap();
        if k.is_empty() { return }
        if now == seen { continue }
        seen = now;
        k.retain(|w| { let same = registry::written(&w.key) == w.was; if !same { sync::set(w.event); } same });
    }
}

win! {
    fn RegisterWaitForSingleObject(out: *mut usize, h: Handle, f: Back, with: usize, ms: u32, how: u32) -> i32 {
        *out = 0;
        if h == 0 || f == 0 { set_error(err::HANDLE); return 0 }
        let (n, t) = kept(Turn { f, with, queue: 0, off: AtomicBool::new(false), going: Mutex::new(0), bell: Condvar::new(), next: Mutex::new(None) });
        *out = n;
        give_away(Box::new(move || loop {
            let r = halt::rests(|| sync::wait_or(&[h], false, ms, &|| t.off.load(SeqCst)));
            if t.off.load(SeqCst) || r == u32::MAX { return }
            t.tell(r != 0, how & RIGHT_HERE != 0);
            if how & ONCE != 0 { return }
            if ms == 0 { std::thread::sleep(Duration::from_millis(1)); }
        }));
        1
    }
    fn RegisterWaitForSingleObjectEx(h: Handle, f: Back, with: usize, ms: u32, how: u32) -> usize { let mut n = 0; RegisterWaitForSingleObject(&mut n, h, f, with, ms, how); n }
    fn UnregisterWait(h: usize) -> i32 { end(h, 0) }
    fn UnregisterWaitEx(h: usize, how: Handle) -> i32 { end(h, how) }

    fn CreateTimerQueue() -> usize { NEXT.fetch_add(4, SeqCst) }
    fn CreateTimerQueueTimer(out: *mut usize, queue: usize, f: Back, with: usize, first: u32, every: u32, how: u32) -> i32 {
        let at = Instant::now() + Duration::from_millis(first as u64);
        let (n, t) = kept(Turn { f, with, queue, off: AtomicBool::new(false), going: Mutex::new(0), bell: Condvar::new(), next: Mutex::new(Some((at, if how & ONCE != 0 { 0 } else { every }))) });
        *out = n;
        // (with a thread of the program's kind only where its function is called right on it)
        if how & RIGHT_HERE != 0 { give_away(Box::new(move || ticks(t, true))); } else { std::thread::spawn(move || ticks(t, false)); }
        1
    }
    fn ChangeTimerQueueTimer(queue: usize, h: usize, first: u32, every: u32) -> i32 {
        let Some(t) = all(|a| a.get(&h).cloned()) else { set_error(err::HANDLE); return 0 };
        let mut n = t.next.lock().unwrap();
        // (one that was for once and has been isn't wound up again, as on Windows)
        if n.is_some() { *n = Some((Instant::now() + Duration::from_millis(first as u64), every)); }
        drop(n);
        t.bell.notify_all();
        1
    }
    fn DeleteTimerQueueTimer(queue: usize, h: usize, how: Handle) -> i32 { end(h, how) }
    fn DeleteTimerQueueEx(queue: usize, how: Handle) -> i32 {
        let mine: Vec<Arc<Turn>> = all(|a| { let n: Vec<usize> = a.iter().filter(|t| t.1.queue == queue).map(|t| *t.0).collect(); n.iter().filter_map(|n| a.remove(n)).collect() });
        let one = if how == BAD { BAD } else { 0 };
        let free = mine.iter().map(|t| t.clone().end(one)).fold(true, |a, b| a && b);
        if how != 0 && how != BAD { if free { sync::set(how); } else { std::thread::spawn(move || { for t in mine { t.end(BAD); } sync::set(how); }); } }
        done(free)
    }
    fn DeleteTimerQueue(queue: usize) -> i32 { DeleteTimerQueueEx(queue, 0) }

    fn RegNotifyChangeKeyValue(h: usize, below: i32, what: u32, event: Handle, later: i32) -> u32 {
        let Some(key) = registry::name_of(h) else { return err::HANDLE };
        let was = registry::written(&key);
        if later == 0 { loop { halt::rests(|| std::thread::sleep(Duration::from_millis(100))); if registry::written(&key) != was { return 0 } } }
        if event == 0 { return err::PARAMETER }
        let mut k = KEYS.lock().unwrap();
        k.push(Watched { key, was, event });
        if k.len() == 1 { std::thread::spawn(watch_keys); }
        0
    }
}
