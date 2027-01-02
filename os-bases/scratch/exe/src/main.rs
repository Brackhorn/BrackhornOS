//! Runs a Windows program: see README.md.
#[macro_use]
mod win;
#[macro_use]
mod com;
mod console;
mod access;
mod adapters;
mod cmd;
mod cpp;
mod crt;
mod crt_more;
mod d3d10;
mod devices;
mod facts;
mod fds;
#[cfg(test)]
mod laid_out;
mod last;
mod later;
mod links;
mod lwapi;
mod file;
mod filing;
mod fmt;
mod games;
mod gdi;
mod halt;
mod k32;
mod modern;
mod more;
mod msi;
mod net;
mod nt_files;
mod old;
mod ole;
mod opengl;
mod pad;
mod path;
mod pe;
mod pick;
mod registry;
mod run;
mod said;
mod screens;
mod secure;
mod shared;
mod shell;
mod sound;
mod stream;
mod sync;
mod system;
mod trace;
mod turns;
mod unwind;
mod user;
mod vulkan;
mod wanted;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (can, rest) = match args.first().map(String::as_str) {
        Some("--can") => (true, &args[1..]),
        Some(a) if !a.starts_with("--") => (false, &args[..]),
        _ => { eprintln!("brackhorn-exe [--can] PROGRAM.exe [ARGS…]"); std::process::exit(2) }
    };
    let Some(program) = rest.first() else { eprintln!("Which program?"); std::process::exit(2) };
    let file = match std::fs::canonicalize(program) { Ok(f) => f, Err(e) => { eprintln!("{program}: {e}"); std::process::exit(127) } };
    if can {
        match if msi::is_package(&file) { msi::missing(&file) } else { pe::missing(&file) } {
            Ok(m) if m.is_empty() => println!("everything it asks for is here"),
            Ok(m) => { for (dll, name) in m { println!("{dll} {name}"); } std::process::exit(3) }
            Err(e) => { eprintln!("{program}: {e}"); std::process::exit(126) }
        }
        return;
    }
    if msi::own::asked() { msi::own::start(&file) }
    if cmd::is_ours(&file) { cmd::start(&file, rest) }
    run::start(&file, rest);
}
