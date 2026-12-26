//! Bounded CLI representation of one authenticated guest-agent journal page.

use clap::Args;

/// Limit the retained snapshot without splitting any journal event.
#[derive(Args, Clone, Copy, Debug)]
#[allow(
    clippy::redundant_pub_crate,
    reason = "Binary-only journal interface shared by platform modules; public visibility violates unreachable_pub"
)]
pub(super) struct Query {
    /// Start at this exclusive cursor from the preceding page; zero starts at the oldest retained event.
    #[arg(long, default_value_t = 0)]
    pub(super) cursor: u64,
    /// Maximum number of complete events in one response.
    #[arg(long, default_value_t = 128, value_parser = clap::value_parser!(u16).range(1..=128))]
    limit: u16,
    /// Maximum encoded JSON response bytes, including the trailing newline.
    #[arg(long, default_value_t = 16_384, value_parser = clap::value_parser!(u32).range(1..=16_384))]
    max_bytes: u32,
}

#[cfg(all(target_os = "linux", test))]
impl Query {
    /// Exact default CLI snapshot used by the retained Linux refusal fixture.
    pub(super) const fn fixture_default() -> Self {
        Self {
            cursor: 0,
            limit: 128,
            max_bytes: 16_384,
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
use micro_rpc::guest_logs::{LogError, LogPage, RETAINED_EVENTS};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use serde_json::{Value, json};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::io::Write as _;

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[derive(Clone, Copy)]
#[allow(
    clippy::redundant_pub_crate,
    reason = "Binary-only journal interface shared by platform modules; public visibility violates unreachable_pub"
)]
pub(super) struct Target<'a> {
    pub(super) name: &'a str,
    pub(super) owner: &'a str,
    pub(super) generation: &'a str,
    pub(super) attempt: &'a str,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn encoded(target: Target<'_>, page: &LogPage, events: &[Value], next: u64) -> Vec<u8> {
    let mut bytes = json!({"schema_version":1,"name":target.name,"owner_run_id":target.owner,
        "generation":target.generation,"attempt_id":target.attempt,"source":"live_agent",
        "oldest":page.oldest,"next":next,"events":events})
    .to_string()
    .into_bytes();
    bytes.push(b'\n');
    bytes
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn render(target: Target<'_>, page: &LogPage, query: Query) -> Result<Vec<u8>, LogError> {
    if !page.valid(query.cursor)
        || !(1..=RETAINED_EVENTS).contains(&usize::from(query.limit))
        || !(1..=16_384).contains(&query.max_bytes)
    {
        return Err(LogError::Malformed);
    }
    let events: Vec<_> = page.events.iter().take(usize::from(query.limit)).map(|event| {
        json!({"sequence":event.sequence,"millis":event.millis,"kind":event.kind.label()})
    }).collect();
    let first = query.cursor.max(page.oldest);
    let bound = usize::try_from(query.max_bytes).map_err(|_| LogError::Malformed)?;
    // Bounded binary search of at most 128 complete events. No synthetic
    // gap or partial event can be returned.
    let mut low = 0;
    let mut high = events.len();
    while low < high {
        let middle = low + (high - low).div_ceil(2);
        let next = first
            .checked_add(u64::try_from(middle).map_err(|_| LogError::Malformed)?)
            .ok_or(LogError::Malformed)?;
        if encoded(target, page, &events[..middle], next).len() <= bound {
            low = middle;
        } else {
            high = middle - 1;
        }
    }
    if low == 0 && !page.events.is_empty() {
        return Err(LogError::Malformed);
    }
    let next = first
        .checked_add(u64::try_from(low).map_err(|_| LogError::Malformed)?)
        .ok_or(LogError::Malformed)?;
    let bytes = encoded(target, page, &events[..low], next);
    if bytes.len() > bound {
        return Err(LogError::Malformed);
    }
    Ok(bytes)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[allow(
    clippy::redundant_pub_crate,
    reason = "Binary-only journal interface shared by platform modules; public visibility violates unreachable_pub"
)]
pub(super) fn report(target: Target<'_>, page: Result<LogPage, LogError>, query: Query) -> u8 {
    match page.and_then(|page| render(target, &page, query)) {
        Ok(bytes) => {
            if std::io::stdout().write_all(&bytes).is_ok() {
                0
            } else {
                2
            }
        }
        Err(LogError::Unsupported) => 131,
        Err(_) => {
            let _ = std::io::stderr().write_all(b"bound guest logs unavailable or unconfirmed\n");
            2
        }
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    use super::*;
    use micro_rpc::guest_logs::{EventKind, LogEvent};

    const fn target() -> Target<'static> {
        Target {
            name: "builder",
            owner: "owner",
            generation: "generation",
            attempt: "attempt",
        }
    }
    fn page() -> LogPage {
        LogPage {
            oldest: 4,
            next: 7,
            events: (4..7)
                .map(|sequence| LogEvent {
                    sequence,
                    millis: sequence,
                    kind: EventKind::ExecReplied,
                })
                .collect(),
        }
    }
    const fn query(cursor: u64, limit: u16, max_bytes: u32) -> Query {
        Query {
            cursor,
            limit,
            max_bytes,
        }
    }
    fn json_page(bytes: &[u8]) -> serde_json::Result<Value> {
        serde_json::from_slice(bytes)
    }
    #[test]
    fn cli_guest_journal_default_exact_shape_and_retained_gap() {
        let bytes = render(target(), &page(), query(0, 128, 16_384)).unwrap();
        let value = json_page(&bytes).unwrap();
        assert_eq!(value["oldest"], 4);
        assert_eq!(value["next"], 7);
        assert_eq!(value["events"].as_array().unwrap().len(), 3);
        assert_eq!(value["events"][0]["kind"], "exec_replied");
        assert_eq!(value["source"], "live_agent");
        assert!(bytes.ends_with(b"\n"));
    }
    #[test]
    fn cli_guest_journal_limits_complete_events_and_uses_exact_next_cursor() {
        let one = render(target(), &page(), query(0, 1, 16_384)).unwrap();
        let bytes = render(
            target(),
            &page(),
            query(0, 128, u32::try_from(one.len()).unwrap()),
        )
        .unwrap();
        assert_eq!(bytes, one);
        let value = json_page(&bytes).unwrap();
        assert_eq!(value["next"], 5);
        assert_eq!(value["events"].as_array().unwrap().len(), 1);
        assert!(
            render(
                target(),
                &page(),
                query(0, 128, u32::try_from(one.len() - 1).unwrap())
            )
            .is_err()
        );
    }
    #[test]
    fn cli_guest_journal_exact_cursor_end_and_malformed_response() {
        let mut ended = page();
        ended.events.clear();
        let value = json_page(&render(target(), &ended, query(7, 128, 16_384)).unwrap()).unwrap();
        assert_eq!(value["next"], 7);
        assert_eq!(
            value["events"].as_array().unwrap().as_slice(),
            [] as [Value; 0]
        );
        assert!(render(target(), &ended, query(8, 128, 16_384)).is_err());
        assert!(render(target(), &page(), query(0, 0, 16_384)).is_err());
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
#[test]
fn cli_guest_journal_bounds_are_parsed_before_state_resolution() {
    use clap::Parser as _;
    let args = [
        "vmicro",
        "guest-logs",
        "--name",
        "builder",
        "--owner",
        "owner",
        "--generation",
        "a",
        "--attempt",
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    ];
    let cli = crate::Cli::try_parse_from(args.into_iter().chain([
        "--cursor",
        "42",
        "--limit",
        "6",
        "--max-bytes",
        "512",
    ]))
    .unwrap();
    assert!(matches!(
        cli.command,
        crate::Command::GuestLogs {
            query: Query {
                cursor: 42,
                limit: 6,
                max_bytes: 512
            },
            ..
        }
    ));
    for flags in [
        ["--limit", "129"],
        ["--max-bytes", "16385"],
        ["--limit", "0"],
        ["--cursor", "-1"],
    ] {
        assert!(crate::Cli::try_parse_from(args.into_iter().chain(flags)).is_err());
    }
}
