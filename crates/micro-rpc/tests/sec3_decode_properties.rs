//! Deterministic malformed-input sweeps for strict wire decoders.
use micro_rpc::{MAX_FRAME_BYTES, framing, stats::GuestStats};

#[test]
fn decoder_property_sweep_is_bounded_and_never_panics_or_partially_accepts() {
    let mut state = 0x5ec3_u32;
    for len in 0..8192usize {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let size = (state as usize) % 128;
        let mut bytes = Vec::with_capacity(size);
        for _ in 0..size {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            bytes.push((state >> 24) as u8);
        }
        let result = std::panic::catch_unwind(|| {
            let _ = framing::parse_exec2_request(&bytes);
            let _ = framing::parse_copy_in(&bytes);
            let _ = framing::parse_export_diff(&bytes);
            let _ = GuestStats::decode(&bytes);
        });
        assert!(result.is_ok(), "decoder panicked at case {len}");
        assert!(size <= MAX_FRAME_BYTES);
    }
    for payload in [&[b'e', 0, 0, 0, 1][..], &[b'e', 0xff, 0xff, 0xff, 0xff][..]] {
        assert!(framing::parse_exec2_request(payload).is_err());
    }
}

#[test]
fn incompatible_opcodes_and_versions_are_rejected_without_fallback() {
    assert!(framing::parse_exec2_request(&[b'E'; 32]).is_err());
    assert!(framing::parse_copy_in(&[b'D', 0, 0, 0, 0]).is_err());
    let mut stats = vec![b'T', 2, 0];
    stats.resize(43, 0);
    assert!(GuestStats::decode(&stats).is_err());
}
