//! Private bounded journal of intentional events, not user data.
use micro_rpc::guest_logs::{EventKind, LogEvent, LogPage, RETAINED_EVENTS};
use std::{collections::VecDeque, sync::Mutex, time::Instant};

#[derive(Debug)]
#[allow(clippy::redundant_pub_crate)]
pub(super) struct AgentLogs {
    started: Instant,
    ring: Mutex<VecDeque<LogEvent>>,
}

impl AgentLogs {
    pub(super) fn new() -> Self {
        let this = Self {
            started: Instant::now(),
            ring: Mutex::new(VecDeque::with_capacity(RETAINED_EVENTS)),
        };
        this.record(EventKind::Initialized);
        this
    }
    pub(super) fn record(&self, kind: EventKind) {
        let Ok(mut ring) = self.ring.lock() else {
            return;
        };
        let sequence = match ring.back() {
            None => 0,
            Some(last) => {
                let Some(next) = last.sequence.checked_add(1) else {
                    return;
                };
                if next == u64::MAX {
                    return;
                }
                next
            }
        };
        if ring.len() == RETAINED_EVENTS {
            ring.pop_front();
        }
        ring.push_back(LogEvent {
            sequence,
            millis: u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX),
            kind,
        });
    }
    pub(super) fn page(&self, cursor: u64) -> Option<LogPage> {
        let ring = self.ring.lock().ok()?;
        let oldest = ring.front()?.sequence;
        let next = ring.back()?.sequence.checked_add(1)?;
        if cursor > next {
            return None;
        }
        Some(LogPage {
            oldest,
            next,
            events: ring
                .iter()
                .copied()
                .filter(|event| event.sequence >= cursor)
                .collect(),
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ring_has_hard_bound_monotonic_cursor_and_gap() {
        let journal = AgentLogs::new();
        for _ in 0..200 {
            journal.record(EventKind::ExecReplied);
        }
        let Some(page) = journal.page(0) else {
            unreachable!()
        };
        assert_eq!(page.events.len(), RETAINED_EVENTS);
        assert_eq!(page.oldest, 73);
        assert_eq!(page.next, 201);
        assert!(page.valid(0));
        assert!(journal.page(202).is_none());
        assert_eq!(journal.page(201).map(|page| page.events.len()), Some(0));
    }
}
