// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A folder of its own for each test, gone when the test ends, well or not. The tests of one day left tens of thousands of
//! folders behind them, and gigabytes: each cleaned its own when it thought of it, and none when it failed.
//!
//! A test runs on a thread of its own: the folder belongs to the thread, and goes with it.

use std::io::ErrorKind;
use std::path::PathBuf;
use std::{env, fs, process, thread};

/// Set, it keeps the folders of the tests, for whoever looks for what went wrong.
const KEEP_VARIABLE: &str = "KEEP_TEST_FOLDERS";

/// The folder of one thread, taken away with it.
struct OwnFolder {
    path: PathBuf,
}

impl OwnFolder {
    fn make() -> OwnFolder {
        let thread_name = format!("{:?}", thread::current().id());
        let thread_number: String = thread_name.chars().filter(char::is_ascii_digit).collect();
        // Short: the path of a socket has room for a hundred characters.
        let first_name = format!("b2050-{}-{thread_number}", process::id());
        let mut path = env::temp_dir().join(&first_name);
        let mut tries: u32 = 1;
        // Another may be there: a killed program of the same number left it, or a second copy of this file has it.
        while let Err(error) = fs::create_dir(&path) {
            if error.kind() != ErrorKind::AlreadyExists {
                eprintln!("no folder for this test: {}: {error}", path.display());
                break;
            }
            path = env::temp_dir().join(format!("{first_name}-{tries}"));
            tries += 1;
        }
        OwnFolder { path }
    }
}

impl Drop for OwnFolder {
    fn drop(&mut self) {
        let path = self.path.display();
        if env::var_os(KEEP_VARIABLE).is_some() {
            eprintln!("the folder of a test is kept: {path}");
            return;
        }
        match fs::remove_dir_all(&self.path) {
            Err(error) if error.kind() != ErrorKind::NotFound => {
                eprintln!("the folder of a test stays: {path}: {error}");
            }
            Ok(()) | Err(_) => {}
        }
    }
}

thread_local! {
    static OWN_FOLDER: OwnFolder = OwnFolder::make();
}

/// The folder of the test that runs on this thread, the same at each call. What is made in it needs no cleaning. A thread that the test
/// starts has another, which goes when that thread ends.
pub(crate) fn own_folder() -> PathBuf {
    OWN_FOLDER.with(|own| own.path.clone())
}
