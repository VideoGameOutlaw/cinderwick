; Bounded loop: sums the 16 u32 entries of a map value.
.map table array key=4 value=64 entries=1
    *(u32 *)(r10 - 4) = 0
    r2 = r10
    r2 += -4
    r1 = map[table] ll
    call bpf_map_lookup_elem
    if r0 == 0 goto out
    r6 = 0                       ; i
    r7 = 0                       ; sum
loop:
    if r6 >= 16 goto done
    r1 = r6
    r1 <<= 2
    r2 = r0
    r2 += r1
    r3 = *(u32 *)(r2 + 0)
    r7 += r3
    r6 += 1
    goto loop
done:
    r0 = r7
    exit
out:
    r0 = 0
    exit
