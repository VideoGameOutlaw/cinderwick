//! The example programs shipped in `examples/`, embedded for tests, the
//! benchmark and the browser page.

pub const EXAMPLES: [(&str, &str); 5] = [
    ("packet_parser", include_str!("../../../examples/packet_parser.s")),
    ("map_counter", include_str!("../../../examples/map_counter.s")),
    ("loop_sum", include_str!("../../../examples/loop_sum.s")),
    ("prune_heavy", include_str!("../../../examples/prune_heavy.s")),
    ("call_and_trace", include_str!("../../../examples/call_and_trace.s")),
];

pub fn example(name: &str) -> Option<&'static str> {
    EXAMPLES.iter().find(|e| e.0 == name).map(|e| e.1)
}

/// A UDP/IPv4/Ethernet frame to destination port 53, for demos.
pub fn sample_packet() -> Vec<u8> {
    let mut p = vec![0u8; 42];
    p[0..6].copy_from_slice(&[0xff; 6]);
    p[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 1]);
    p[12..14].copy_from_slice(&[0x08, 0x00]);
    p[14] = 0x45;
    p[16..18].copy_from_slice(&28u16.to_be_bytes());
    p[22] = 64;
    p[23] = 17;
    p[26..30].copy_from_slice(&[10, 0, 0, 1]);
    p[30..34].copy_from_slice(&[10, 0, 0, 2]);
    p[34..36].copy_from_slice(&5353u16.to_be_bytes());
    p[36..38].copy_from_slice(&53u16.to_be_bytes());
    p[38..40].copy_from_slice(&8u16.to_be_bytes());
    p
}
