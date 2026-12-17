# a2s.py ADDR...: symbolize addresses of a Darwin process on darwinator from the dyld cache symbol database (dyld_shared_cache_x86_64h.a2s, ipsw format: header "A2S\2", u32 count, u64 string-table size; 12-byte entries: u64 address, u32 end offset of the name in the string table at the end of the file).
# The addresses come from `dtrace -x ustackframes=14 -n "fbt::darwin_mach_msg2:entry /execname == \"NAME\"/ { ustack(14); }"` on the pearOS VM (no compiler or python on the ISO); SLIDE is the cache slide of the process (procstat -v: start of the first dyld_shared_cache mapping minus 0x7ff800000000).
# Names are the nearest preceding symbol: the cache holds only exported and some local symbols, so treat them as hints.
import struct, sys, mmap
f = open('/home/alxb421/.pear/dsc/dyld_shared_cache_x86_64h.a2s', 'rb'); m = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
cnt = struct.unpack_from('<I', m, 4)[0]; ssz = struct.unpack_from('<Q', m, 8)[0]
SB = len(m) - ssz
def ad(i): return struct.unpack_from('<Q', m, 0x18 + 12 * i)[0]
def eo(i): return struct.unpack_from('<I', m, 0x20 + 12 * i)[0]
def look(a):
    lo, hi = 0, cnt - 1
    while lo < hi:
        mid = (lo + hi) // 2
        if ad(mid) <= a: lo = mid + 1
        else: hi = mid
    i = lo - 1
    s = eo(i - 1) if i else 0
    return m[SB + s:SB + eo(i)].decode('latin1'), a - ad(i)
SLIDE = 0x1940c000
if __name__ == '__main__':
    for x in sys.argv[1:]:
        print(x, *look(int(x, 16) - SLIDE))
