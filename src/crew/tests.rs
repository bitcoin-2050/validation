// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::sync::mpsc::channel;
use std::sync::{Arc, Barrier};
use std::thread::{self, ThreadId};
use std::time::Duration;

use super::{Crew, SharedTask};
use crate::job_queue::JobQueue;
use crate::pipeline::Job;

const HELPERS: usize = 3;
const TASKS: usize = 40;
/// Long enough never to pass on a loaded machine, and short enough to end a wrong test.
const PATIENCE: Duration = Duration::from_secs(20);

/// Runs `with_crew` with a crew whose helpers take their jobs from a queue, as the workers do.
fn with_helpers<Output>(with_crew: impl FnOnce(&Crew<'_>) -> Output) -> Output {
    let queue: JobQueue<Job> = JobQueue::new();
    thread::scope(|scope| {
        for _ in 0..HELPERS {
            scope.spawn(|| {
                while let Some(job) = queue.pop_blocking() {
                    if let Job::Help(work) = job {
                        work.help();
                    }
                }
            });
        }
        let output = catch_unwind(AssertUnwindSafe(|| {
            with_crew(&Crew::with_workers(&queue, HELPERS))
        }));
        queue.close();
        output.unwrap_or_else(|panic_payload| resume_unwind(panic_payload))
    })
}

fn squares() -> Vec<SharedTask<usize>> {
    let mut tasks: Vec<SharedTask<usize>> = Vec::new();
    for number in 0..TASKS {
        tasks.push(Box::new(move || number * number));
    }
    tasks
}

#[test]
fn passing_the_results_come_in_the_order_of_the_tasks() {
    let expected: Vec<usize> = (0..TASKS).map(|number| number * number).collect();

    assert_eq!(with_helpers(|crew| crew.share(squares())), expected);
    assert_eq!(Crew::alone().share(squares()), expected);
}

/// Two tasks that each wait for the other end only on two threads.
#[test]
fn passing_two_tasks_run_at_the_same_time_on_two_threads() {
    let (to_second, from_first) = channel();
    let (to_first, from_second) = channel();
    let tasks: Vec<SharedTask<ThreadId>> = vec![
        Box::new(move || {
            to_second.send(()).unwrap();
            from_second.recv_timeout(PATIENCE).unwrap();
            thread::current().id()
        }),
        Box::new(move || {
            to_first.send(()).unwrap();
            from_first.recv_timeout(PATIENCE).unwrap();
            thread::current().id()
        }),
    ];

    let threads = with_helpers(|crew| crew.share(tasks));

    assert_ne!(threads[0], threads[1]);
}

/// The first task ends after all the others: its result is still the first, and nobody leaves without
/// it.
#[test]
fn passing_the_result_of_the_slowest_task_is_waited_for_and_in_its_place() {
    let (ended, others_ended) = channel();
    let mut tasks: Vec<SharedTask<usize>> = vec![Box::new(move || {
        for _ in 1..TASKS {
            others_ended.recv_timeout(PATIENCE).unwrap();
        }
        0
    })];
    for number in 1..TASKS {
        let ended = ended.clone();
        tasks.push(Box::new(move || {
            ended.send(()).unwrap();
            number
        }));
    }

    let results = with_helpers(|crew| crew.share(tasks));

    assert_eq!(results, (0..TASKS).collect::<Vec<_>>());
}

/// The panic of a task that another thread does ends neither that thread nor the wait: it reaches the
/// thread that shared the work.
#[test]
fn breaking_a_panic_on_another_thread_reaches_the_thread_that_shared_the_work() {
    let (told, outcome) = channel();
    thread::spawn(move || {
        let sharing = thread::current().id();
        let meeting = Arc::new(Barrier::new(2));
        let mut tasks: Vec<SharedTask<()>> = Vec::new();
        for _ in 0..2 {
            let meeting = Arc::clone(&meeting);
            tasks.push(Box::new(move || {
                meeting.wait();
                if thread::current().id() != sharing {
                    std::panic::panic_any("a fault elsewhere");
                }
            }));
        }
        let shared = catch_unwind(AssertUnwindSafe(|| with_helpers(|crew| crew.share(tasks))));
        let payload = shared.unwrap_err();
        let text = payload
            .downcast_ref::<&str>()
            .map(|text| (*text).to_owned());
        told.send(text).unwrap();
    });

    let panic_told = outcome.recv_timeout(PATIENCE);

    assert_eq!(panic_told, Ok(Some("a fault elsewhere".to_owned())));
}

/// The panic of a task is that of the thread that shared the work, whoever did it, and only once the
/// others are done: nothing of the work still runs then.
#[test]
fn breaking_a_panic_of_one_task_reaches_the_thread_that_shared_it() {
    let (done, others_done) = channel();
    let mut tasks: Vec<SharedTask<()>> = vec![Box::new(|| {
        std::panic::panic_any("a fault of the task");
    })];
    for _ in 1..TASKS {
        let done = done.clone();
        tasks.push(Box::new(move || done.send(()).unwrap()));
    }
    drop(done);

    let shared = catch_unwind(AssertUnwindSafe(|| with_helpers(|crew| crew.share(tasks))));

    let payload = shared.unwrap_err();
    assert_eq!(payload.downcast_ref::<&str>(), Some(&"a fault of the task"));
    assert_eq!(others_done.try_iter().count(), TASKS - 1);
}

/// With every helper busy elsewhere, the calling thread does all the tasks: it waits for nobody.
#[test]
fn neutral_helpers_that_never_come_are_not_waited_for() {
    let queue: JobQueue<Job> = JobQueue::new();
    let crew = Crew::with_workers(&queue, HELPERS);
    let mut tasks: Vec<SharedTask<ThreadId>> = Vec::new();
    for _ in 0..TASKS {
        tasks.push(Box::new(|| thread::current().id()));
    }

    let threads = crew.share(tasks);

    assert_eq!(threads, vec![thread::current().id(); TASKS]);
}

/// A helper that comes once the work is over finds nothing to do.
#[test]
fn inverse_a_helper_that_comes_late_does_nothing() {
    let queue: JobQueue<Job> = JobQueue::new();
    let results = Crew::with_workers(&queue, HELPERS).share(squares());

    let mut late_helps = 0;
    while let Some(Job::Help(work)) = queue.try_pop() {
        work.help();
        late_helps += 1;
    }

    assert_eq!(late_helps, HELPERS);
    assert_eq!(results.len(), TASKS);
}

/// A crew asked for fewer threads wakes no more; one thread is the calling one.
#[test]
fn derived_a_smaller_crew_calls_no_more_helpers_than_it_has() {
    let queue: JobQueue<Job> = JobQueue::new();
    let crew = Crew::with_workers(&queue, HELPERS);

    for (most, threads) in [(0, 1), (1, 1), (2, 2), (4, 4), (100, 4)] {
        let smaller = crew.at_most(most);
        assert_eq!(smaller.thread_count(), threads, "{most} at most");
        assert_eq!(smaller.share(squares()).len(), TASKS);
        let called = std::iter::from_fn(|| queue.try_pop()).count();
        assert_eq!(called, threads - 1, "{most} at most");
    }
    assert_eq!(format!("{crew:?}"), "Crew { thread_count: 4 }");
}
