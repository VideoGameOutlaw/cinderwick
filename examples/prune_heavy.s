; 24 independent byte checks. Each one forks the path, so there are 2^24
; paths in total; pruning merges them at every join because the flag and
; the byte register are dead there. Without pruning this hits the 1M limit.
    r2 = *(u64 *)(r1 + 0)
    r3 = *(u64 *)(r1 + 8)
    r4 = r2
    r4 += 32
    if r4 > r3 goto out
    r6 = 0
    r5 = *(u8 *)(r2 + 0)
    if r5 > 100 goto +1
    r4 = r5
    r5 = *(u8 *)(r2 + 1)
    if r5 > 100 goto +1
    r4 = r5
    r5 = *(u8 *)(r2 + 2)
    if r5 > 100 goto +1
    r4 = r5
    r5 = *(u8 *)(r2 + 3)
    if r5 > 100 goto +1
    r4 = r5
    r5 = *(u8 *)(r2 + 4)
    if r5 > 100 goto +1
    r4 = r5
    r5 = *(u8 *)(r2 + 5)
    if r5 > 100 goto +1
    r4 = r5
    r5 = *(u8 *)(r2 + 6)
    if r5 > 100 goto +1
    r4 = r5
    r5 = *(u8 *)(r2 + 7)
    if r5 > 100 goto +1
    r4 = r5
    r5 = *(u8 *)(r2 + 8)
    if r5 > 100 goto +1
    r4 = r5
    r5 = *(u8 *)(r2 + 9)
    if r5 > 100 goto +1
    r4 = r5
    r5 = *(u8 *)(r2 + 10)
    if r5 > 100 goto +1
    r4 = r5
    r5 = *(u8 *)(r2 + 11)
    if r5 > 100 goto +1
    r4 = r5
    r5 = *(u8 *)(r2 + 12)
    if r5 > 100 goto +1
    r4 = r5
    r5 = *(u8 *)(r2 + 13)
    if r5 > 100 goto +1
    r4 = r5
    r5 = *(u8 *)(r2 + 14)
    if r5 > 100 goto +1
    r4 = r5
    r5 = *(u8 *)(r2 + 15)
    if r5 > 100 goto +1
    r4 = r5
    r5 = *(u8 *)(r2 + 16)
    if r5 > 100 goto +1
    r4 = r5
    r5 = *(u8 *)(r2 + 17)
    if r5 > 100 goto +1
    r4 = r5
    r5 = *(u8 *)(r2 + 18)
    if r5 > 100 goto +1
    r4 = r5
    r5 = *(u8 *)(r2 + 19)
    if r5 > 100 goto +1
    r4 = r5
    r5 = *(u8 *)(r2 + 20)
    if r5 > 100 goto +1
    r4 = r5
    r5 = *(u8 *)(r2 + 21)
    if r5 > 100 goto +1
    r4 = r5
    r5 = *(u8 *)(r2 + 22)
    if r5 > 100 goto +1
    r4 = r5
    r5 = *(u8 *)(r2 + 23)
    if r5 > 100 goto +1
    r4 = r5
    r6 += 1
    r0 = r6
    exit
out:
    r0 = 0
    exit
