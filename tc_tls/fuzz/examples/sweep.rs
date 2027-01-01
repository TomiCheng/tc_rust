//! 在每份真實握手的每個位置放進極端值，逐一重播。隨機的變異很難剛好湊出某個編號的最大值，這裡補上。
//! 有問題就 panic；最後印出最久的幾次。

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use tc_tls_fuzz::{
    CASES, Case, DTLS_CASES, accept, connect, connect_tls, record_datagrams, record_streams,
    serve_tls, verify,
};

const EXTREMES: [&[u8]; 6] = [
    &[0],
    &[0xFF],
    &[0, 0],
    &[0x7F, 0xFF],
    &[0xFF; 2],
    &[0xFF; 3],
];

struct Replay {
    name: String,
    case: fn() -> Case,
    run: fn(&Case, &[u8]) -> bool,
    input: Vec<u8>,
}

fn replays() -> Vec<Replay> {
    let mut replays = Vec::new();
    let mut add = |name: String, case, run, input| {
        replays.push(Replay {
            name,
            case,
            run,
            input,
        })
    };
    for (index, case) in CASES.into_iter().enumerate() {
        let (sent, received) = record_streams(&case());
        add(format!("tls_server {index}"), case, serve_tls, sent);
        add(format!("tls_client {index}"), case, connect_tls, received);
    }
    for (index, case) in DTLS_CASES.into_iter().enumerate() {
        let (server, client) = record_datagrams(index, false);
        add(format!("accept {index}"), case, accept, server);
        add(format!("connect {index}"), case, connect, client);
        let (server, _) = record_datagrams(index, true);
        add(format!("verify {index}"), case, verify, server);
    }
    replays
}

fn main() {
    let replays = replays();
    let next = AtomicUsize::new(0);
    let slowest = Mutex::new(Vec::<(Duration, String)>::new());
    let failures = AtomicUsize::new(0);
    let count = AtomicUsize::new(0);
    let work = || {
        while let Some(replay) = replays.get(next.fetch_add(1, Ordering::Relaxed)) {
            let mut longest = (Duration::ZERO, String::new());
            for position in 0..replay.input.len() {
                for extreme in EXTREMES {
                    let mut input = replay.input.clone();
                    let Some(place) = input.get_mut(position..position + extreme.len()) else {
                        continue;
                    };
                    place.copy_from_slice(extreme);
                    let case = (replay.case)();
                    let start = Instant::now();
                    let result = catch_unwind(AssertUnwindSafe(|| (replay.run)(&case, &input)));
                    let name = || format!("{} at {position} with {extreme:02X?}", replay.name);
                    if result.is_err() {
                        failures.fetch_add(1, Ordering::Relaxed);
                        eprintln!("failed: {}", name());
                    }
                    if start.elapsed() > longest.0 {
                        longest = (start.elapsed(), name());
                    }
                    count.fetch_add(1, Ordering::Relaxed);
                }
            }
            slowest.lock().unwrap().push(longest);
        }
    };
    let threads = thread::available_parallelism().map_or(1, |threads| threads.get());
    thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(work);
        }
    });
    let mut slowest = slowest.into_inner().unwrap();
    slowest.sort_by(|a, b| b.cmp(a));
    for (elapsed, name) in slowest.iter().take(5) {
        println!("{elapsed:?} {name}");
    }
    println!("{} inputs", count.into_inner());
    assert_eq!(failures.into_inner(), 0, "failures");
}
