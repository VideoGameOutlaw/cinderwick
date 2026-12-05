; Ethernet / IPv4 / UDP parser: counts UDP packets to port 53 and others.
.map counters array key=4 value=8 entries=4
    r6 = r1
    r2 = *(u64 *)(r6 + 0)        ; data
    r3 = *(u64 *)(r6 + 8)        ; data_end
    r4 = r2
    r4 += 14
    if r4 > r3 goto pass         ; Ethernet header in bounds
    r5 = *(u16 *)(r2 + 12)
    if r5 != 0x0008 goto pass    ; EtherType IPv4 (network byte order)
    r4 = r2
    r4 += 34
    if r4 > r3 goto pass         ; minimum IPv4 header in bounds
    r5 = *(u8 *)(r2 + 14)
    r5 &= 0x0f                   ; IHL in 32-bit words
    if r5 < 5 goto pass
    r5 <<= 2                     ; header length 20..60
    r7 = *(u8 *)(r2 + 23)        ; protocol
    if r7 != 17 goto pass
    r4 = r2
    r4 += 14
    r4 += r5                     ; UDP header, variable offset
    r8 = r4
    r8 += 8
    if r8 > r3 goto pass         ; UDP header in bounds
    r5 = *(u16 *)(r4 + 2)        ; destination port
    r5 = be16 r5
    *(u32 *)(r10 - 4) = 0
    if r5 != 53 goto count
    *(u32 *)(r10 - 4) = 1
count:
    r2 = r10
    r2 += -4
    r1 = map[counters] ll
    call bpf_map_lookup_elem
    if r0 == 0 goto pass
    r1 = 1
    lock *(u64 *)(r0 + 0) += r1
    r0 = 1
    exit
pass:
    r0 = 2
    exit
