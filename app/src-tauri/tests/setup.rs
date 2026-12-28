//! Installs the real engine code in a temporary folder, from a server on this computer.

use autorecon_desktop::engine::{hex, Engine, State};
use autorecon_desktop::setup::{Download, Event, Setup, Sources};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

const REPO: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");

/// The engine as in a release, with other packages.
fn archive(requirements: &[u8]) -> Vec<u8> {
    let gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    let mut archive = tar::Builder::new(gzip);
    let core = Path::new(REPO).join("core");
    for file in std::fs::read_dir(&core).unwrap().map(|entry| entry.unwrap().path()).filter(|path| path.is_file()) {
        archive.append_path_with_name(&file, Path::new("core").join(file.file_name().unwrap())).unwrap();
    }
    let mut header = tar::Header::new_gnu();
    header.set_size(requirements.len() as u64);
    header.set_mode(0o644);
    archive.append_data(&mut header, "requirements.txt", requirements).unwrap();
    archive.into_inner().unwrap().finish().unwrap()
}

/// Serve data to every request. With stall, stop halfway and keep the connection open.
fn serve(data: Vec<u8>, stall: bool) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/engine.tar.gz", listener.local_addr().unwrap());
    thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let _ = stream.read(&mut [0; 4096]);
            let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", data.len());
            let _ = stream.write_all(&data[..if stall { data.len() / 2 } else { data.len() }]);
            if stall {
                thread::sleep(Duration::from_secs(60));
            }
        }
    });
    url
}

fn sources(url: String, sha256: String) -> Sources {
    std::env::remove_var("AUTORECON_PYTHON"); // set for the other tests, it would hide the environment
    Sources { engine: Some(Download { url, sha256 }), ..Sources::of_this_build() }
}

fn steps(events: &Mutex<Vec<Event>>) -> Vec<String> {
    let events = events.lock().unwrap();
    events.iter().filter_map(|event| if let Event::Step { name } = event { Some(name.clone()) } else { None }).collect()
}

#[test]
fn installs_then_repairs_the_engine() {
    let data = archive(b"# nothing\n");
    let sources = sources(serve(data.clone(), false), hex(&Sha256::digest(&data)));
    let folder = tempfile::tempdir().unwrap();
    let engine = Engine { root: folder.path().join("AutoRecon") };
    let (setup, events) = (Setup::default(), Mutex::new(vec![]));
    let run = || setup.run(&engine, &sources, &|event| events.lock().unwrap().push(event)).unwrap();

    assert_eq!(engine.status().state, State::Missing);
    assert!(run());
    assert_eq!(engine.status().state, State::Current);
    assert_eq!(steps(&events), ["engine", "python", "packages", "files"]);
    assert!(events.lock().unwrap().contains(&Event::Progress { percent: 100 }));
    assert_eq!(std::fs::read_to_string(engine.root.join("engine.json")).unwrap().trim(), r#"{"programs": ["app"]}"#);
    assert!(!engine.root.join(".download").exists() && !setup.is_running());

    std::fs::remove_file(engine.env_python()).unwrap();
    assert_eq!(engine.status().state, State::Incomplete);
    events.lock().unwrap().clear();
    assert!(run());
    assert_eq!(engine.status().state, State::Current);
    assert_eq!(steps(&events), ["python", "packages"], "the code is not downloaded again");
}

#[test]
fn an_unexpected_download_installs_nothing() {
    let sources = sources(serve(archive(b""), false), "0".repeat(64));
    let folder = tempfile::tempdir().unwrap();
    let engine = Engine { root: folder.path().join("AutoRecon") };
    let failure = Setup::default().run(&engine, &sources, &|_| {}).unwrap_err();
    assert!(failure.message.contains("not the expected one"), "{}", failure.message);
    assert_eq!(std::fs::read_dir(&engine.root).unwrap().count(), 0);
}

#[test]
fn a_silent_server_does_not_block_the_stop_button() {
    let sources = sources(serve(vec![0; 1 << 20], true), "0".repeat(64));
    let folder = tempfile::tempdir().unwrap();
    let engine = Engine { root: folder.path().join("AutoRecon") };
    let setup = Setup::default();
    let start = Instant::now();
    let stop = |event| {
        if matches!(event, Event::Progress { percent } if percent > 30) {
            setup.stop();
        }
    };
    assert!(!setup.run(&engine, &sources, &stop).unwrap());
    assert!(start.elapsed() < Duration::from_secs(10));
}

/// Downloads Python and every package: cargo test --test setup -- --ignored
#[test]
#[ignore]
fn installs_everything_on_an_empty_computer() {
    let data = archive(&std::fs::read(Path::new(REPO).join("requirements.txt")).unwrap());
    let sources = sources(serve(data.clone(), false), hex(&Sha256::digest(&data)));
    std::env::set_var("PATH", ""); // hides the Python of this computer
    let folder = tempfile::tempdir().unwrap();
    let engine = Engine { root: folder.path().join("AutoRecon") };
    let show = |event| println!("{event:?}");
    assert!(Setup::default().run(&engine, &sources, &show).unwrap());
    assert!(engine.root.join("python").is_dir());
    let answer = autorecon_desktop::query::ask(
        &mut engine.api(),
        &serde_json::json!({ "action": "settings" }),
        Duration::from_secs(60),
    );
    assert!(answer.unwrap()["nmapMode"].is_string());
}
