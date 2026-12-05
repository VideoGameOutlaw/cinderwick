; BPF-to-BPF call that writes through a pointer to the caller's stack,
; then a trace print of the value: "filled=42".
    *(u64 *)(r10 - 8) = 0
    r1 = r10
    r1 += -8
    call fill
    r6 = *(u64 *)(r10 - 8)
    r1 = 0x253d64656c6c6966 ll
    *(u64 *)(r10 - 24) = r1
    *(u16 *)(r10 - 16) = 0x64    ; "d" then NUL
    r1 = r10
    r1 += -24
    r2 = 10
    r3 = r6
    r4 = 0
    r5 = 0
    call bpf_trace_printk
    r0 = r6
    exit
fill:
    r2 = 42
    *(u64 *)(r1 + 0) = r2
    r0 = 0
    exit
