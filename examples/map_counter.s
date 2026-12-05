; Per-interface packet counter in a hash map, inserting on first sight.
.map counts hash key=4 value=8 entries=64
    r6 = r1
    r1 = *(u32 *)(r6 + 16)       ; ingress_ifindex
    *(u32 *)(r10 - 4) = r1
    r2 = r10
    r2 += -4
    r1 = map[counts] ll
    call bpf_map_lookup_elem
    if r0 != 0 goto bump
    *(u64 *)(r10 - 16) = 1
    r2 = r10
    r2 += -4
    r3 = r10
    r3 += -16
    r1 = map[counts] ll
    r4 = 0
    call bpf_map_update_elem
    r0 = 2
    exit
bump:
    r1 = *(u64 *)(r0 + 0)
    r1 += 1
    *(u64 *)(r0 + 0) = r1
    r0 = 2
    exit
