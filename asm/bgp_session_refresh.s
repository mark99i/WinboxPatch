# bgp_session_refresh.s - v12: BGP -> Sessions auto-refresh (cave @0x65D000)
#
# WHY: a jg 'map' container only polls when its descriptor carries
#   autorefresh:<ms> (e.g. Interfaces: path:[20,0],autorefresh:1000).
#   Everything else relies on router-side notifications. RouterOS 7's
#   BGP Session map ({name:'BGP Session',title:'Sessions',type:'map',
#   path:[44,33],ro:1,...}) has no autorefresh and the router does not
#   notify on session state/counter changes -> the tab only updates on
#   F5 or a tab switch.
#
# WHERE: CMap::createContainer (0x484F08), after building the object map:
#     0x485051: mov edx,[rbx+0x154]    ; map autorefresh (ms), 0 = none
#     0x485057: mov r8d,[rbx+0x158]    ; refreshfilter
#     0x48505E: test edx,edx / je ...  ; else objmap->vt[0x170](ms, filter)
#   The 6B load at 0x485051 becomes `call bgp_refresh; nop`. vt[0x170]
#   (0x40FC82) stores the interval; the poll timer arms when the table
#   window attaches and is removed when it detaches - the same path the
#   Interfaces list uses.
#
# CONTRACT: rbx = CMap*; [rbx+0x80] = path (u32[], 0xFFFFFFFF-terminated,
#   built by 0x47C5DA). Returns edx = interval. Clobbers rax (dead at the
#   hook: every following path reloads it) and flags (re-set by the
#   test edx,edx right after). No calls, no stack use.
.intel_syntax noprefix
.code64

.globl bgp_refresh
bgp_refresh:
    mov  edx, [rbx+0x154]          # the displaced instruction
    test edx, edx
    jnz  1f                        # jg already asked for an interval - keep it
    mov  rax, [rbx+0x80]           # map path
    test rax, rax
    jz   1f
    cmp  dword ptr [rax], 44       # path == [44,33] (/routing/bgp/session)
    jne  1f
    cmp  dword ptr [rax+4], 33
    jne  1f
    cmp  dword ptr [rax+8], -1
    jne  1f
    mov  edx, 1000                 # poll every 1000 ms, like Interfaces
1:  ret
