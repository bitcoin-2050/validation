// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The time of operations that need something made ready before each run: a run measures itself, and
//! only its own work. The operations of a line take turns, so that what else the machine does slows
//! them all.

use std::fmt::Write;
use std::time::{Duration, Instant};

/// How long the measured work of one pass lasts, at least.
const PASS_DURATION: Duration = Duration::from_secs(1);
/// Passes of each operation.
const PASS_COUNT: usize = 3;

/// An operation: each call runs it once and gives the time its own work took.
pub(crate) type MeasuredRun<'run> = &'run mut dyn FnMut() -> Duration;

/// The time `work` takes, and what it returns, to be freed once the time is taken.
pub(crate) fn time_of<Output>(work: impl FnOnce() -> Output) -> (Duration, Output) {
    let started = Instant::now();
    let output = work();
    (started.elapsed(), output)
}

/// Prints a line of a Markdown table: `name`, then the median of the passes of each operation; an
/// empty cell where there is none.
pub(crate) fn print_line(name: &str, mut operations: Vec<Option<MeasuredRun<'_>>>) {
    let mut passes = vec![Vec::with_capacity(PASS_COUNT); operations.len()];
    for _ in 0..PASS_COUNT {
        for (operation, times) in operations.iter_mut().zip(&mut passes) {
            if let Some(run) = operation {
                times.push(mean_time_of_a_pass(run));
            }
        }
    }
    let mut line = format!("| {name} |");
    for times in &mut passes {
        times.sort_unstable();
        let cell = times.get(PASS_COUNT / 2).copied().map(readable);
        write!(line, " {} |", cell.unwrap_or_default()).unwrap();
    }
    println!("{line}");
}

fn mean_time_of_a_pass(run: MeasuredRun<'_>) -> Duration {
    let mut elapsed = Duration::ZERO;
    let mut run_count = 0;
    while elapsed < PASS_DURATION {
        elapsed += run();
        run_count += 1;
    }
    elapsed / run_count
}

fn readable(time: Duration) -> String {
    let seconds = time.as_secs_f64();
    if seconds < 1e-3 {
        format!("{:.1} µs", seconds * 1e6)
    } else if seconds < 1.0 {
        format!("{:.1} ms", seconds * 1e3)
    } else {
        format!("{seconds:.2} s")
    }
}
