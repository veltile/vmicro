#[cfg(target_os = "linux")]
use micro_rpc::stats::GuestStats;
#[cfg(target_os = "linux")]
use std::io::Read;

#[cfg(target_os = "linux")]
fn source(path: &str) -> Option<String> {
    // Cap allocation even if guest procfs is unavailable or replaced.
    let mut value = String::new();
    std::fs::File::open(path)
        .ok()?
        .take(16_385)
        .read_to_string(&mut value)
        .ok()?;
    (value.len() <= 16_384).then_some(value)
}

fn cpu(line: &str) -> Option<(u64, u64)> {
    let mut items = line.split_whitespace();
    if items.next()? != "cpu" {
        return None;
    }
    let values: Vec<u64> = items
        .take(8)
        .map(str::parse)
        .collect::<Result<_, _>>()
        .ok()?;
    let idle = values
        .get(3)?
        .checked_add(values.get(4).copied().unwrap_or_default())?;
    let total = values.into_iter().try_fold(0_u64, u64::checked_add)?;
    Some((total, total.checked_sub(idle)?))
}

fn uptime(value: &str) -> Option<u64> {
    let (whole, frac) = value.split_whitespace().next()?.split_once('.')?;
    if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let fractional = frac
        .bytes()
        .take(3)
        .zip([100_u64, 10, 1])
        .map(|(b, factor)| u64::from(b - b'0') * factor)
        .sum::<u64>();
    whole
        .parse::<u64>()
        .ok()?
        .checked_mul(1000)?
        .checked_add(fractional)
}

fn memory(contents: &str, name: &str) -> Option<u64> {
    let mut fields = contents
        .lines()
        .find_map(|line| line.strip_prefix(name))?
        .split_whitespace();
    let kib = fields.next()?.parse::<u64>().ok()?;
    (fields.next()? == "kB" && fields.next().is_none()).then_some(())?;
    kib.checked_mul(1024)
}

// The only caller is lib.rs, the parent module of this private one.
// `redundant_pub_crate` suggests a plain `pub`, which rustc's
// `unreachable_pub` rejects instead — the restricted visibility is
// deliberate, so the nursery lint is allowed here.
#[allow(clippy::redundant_pub_crate)]
#[cfg(target_os = "linux")]
pub(crate) fn collect() -> GuestStats {
    // Read only the aggregate CPU line; a large CPU count must not exhaust the budget.
    let stat = std::fs::File::open("/proc/stat").ok().and_then(|f| {
        use std::io::BufRead;
        let mut line = String::new();
        std::io::BufReader::new(f.take(1024))
            .read_line(&mut line)
            .ok()?;
        line.ends_with('\n').then_some(line)
    });
    let mem = source("/proc/meminfo");
    GuestStats {
        cpu_ticks: stat.as_deref().and_then(cpu),
        uptime_ms: source("/proc/uptime").as_deref().and_then(uptime),
        mem_total_bytes: mem.as_deref().and_then(|s| memory(s, "MemTotal:")),
        mem_available_bytes: mem.as_deref().and_then(|s| memory(s, "MemAvailable:")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_linux_units_and_does_not_double_count_guest_ticks() {
        assert_eq!(cpu("cpu  4 2 3 50 10 2 3 6 900 900"), Some((80, 20)));
        assert_eq!(uptime("12.3456 20.50"), Some(12_345));
        assert_eq!(uptime("10.bad 20.50"), None);
        assert_eq!(memory("MemTotal: 16 kB\n", "MemTotal:"), Some(16_384));
        assert_eq!(memory("MemTotal: 16 kB\n", "MemAvailable:"), None);
    }
}
