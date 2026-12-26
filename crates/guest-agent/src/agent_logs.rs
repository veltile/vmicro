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
    pub(super) fn record_operation(&self, opcode: u8, replied: bool) {
        use micro_rpc::framing::{OP_COPY_IN, OP_EXEC, OP_EXEC2, OP_EXPORT_DIFF};
        let event = match (opcode, replied) {
            (OP_EXEC | OP_EXEC2, true) => EventKind::ExecReplied,
            (OP_EXEC | OP_EXEC2, false) => EventKind::ExecRefused,
            (OP_COPY_IN, true) => EventKind::CopyCompleted,
            (OP_COPY_IN, false) => EventKind::CopyRefused,
            (OP_EXPORT_DIFF, true) => EventKind::ExportCompleted,
            (OP_EXPORT_DIFF, false) => EventKind::ExportRefused,
            _ => return,
        };
        self.record(event);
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

    #[test]
    fn actual_exec_events_share_ring_without_workload_bytes_or_generic_log_route()
    -> std::io::Result<()> {
        use crate::Agent;
        use micro_rpc::{
            framing::{OP_EXEC, build_exec_request},
            guest_logs::{CAPABILITY, LogPage, OP_LOGS},
        };
        let agent = Agent::new("/workspace");
        let clone = agent.clone();
        let private = "private-workload-value";
        let argv = [
            std::ffi::OsString::from("/bin/echo"),
            std::ffi::OsString::from(private),
        ];
        let request =
            build_exec_request(&argv, b"private-stdin-value").map_err(std::io::Error::other)?;
        assert!(agent.handle(&request).is_ok());
        assert!(agent.handle(&[OP_EXEC]).is_err());
        let page = clone
            .log_page(0)
            .ok_or_else(|| std::io::Error::other("missing ring"))?;
        assert_eq!(
            page.events
                .iter()
                .map(|event| event.kind)
                .collect::<Vec<_>>(),
            [
                EventKind::Initialized,
                EventKind::ExecReplied,
                EventKind::ExecRefused
            ]
        );
        let bytes = page
            .encode(0)
            .ok_or_else(|| std::io::Error::other("invalid ring"))?;
        assert_eq!(LogPage::decode(0, &bytes), Some(page));
        for secret in [private.as_bytes(), b"private-stdin-value"] {
            assert!(!bytes.windows(secret.len()).any(|window| window == secret));
        }
        assert!(agent.handle(&CAPABILITY).is_err());
        let log_request = [OP_LOGS.as_slice(), &0u64.to_be_bytes()].concat();
        assert!(agent.handle(&log_request).is_err());
        let mut raw_console =
            std::io::Cursor::new([crate::frame(&CAPABILITY), crate::frame(&log_request)].concat());
        let mut output = Vec::new();
        assert_ne!(
            crate::serve_stream(&agent, &mut raw_console, &mut output),
            0
        );
        assert_eq!(output.get(4), Some(&micro_rpc::framing::OP_ERROR));
        assert!(!output.windows(bytes.len()).any(|window| window == bytes));
        Ok(())
    }
}
