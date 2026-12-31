/* Copyright (C) 2025 EchoStretch

This program is free software; you can redistribute it and/or modify it
under the terms of the GNU General Public License as published by the
Free Software Foundation; either version 3, or (at your option) any
later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program; see the file COPYING. If not, see
<http://www.gnu.org/licenses/>.  */

#ifndef GPUDEC_H
#define GPUDEC_H

#include <stddef.h>
#include <stdint.h>

/* Decryption for 14.xx, where the CPU may not read a game's code. A program of
   its own (tools/selfprobe/gpuall.c, embedded here) is handed to elfldr: it
   loads the executables while the game is open and has the GPU copy them out
   once the game is closed. It leaves them in GPUDEC_WORK, from where they are
   moved into the dump. What could not be moved stays there. */
#ifndef GPUDEC_WORK
#define GPUDEC_WORK "/data/ps5-app-dumper-work"
#endif

/* what the helper has to do, one "<mount>/<path>" a line; without it, everything */
#define GPUDEC_ONLY GPUDEC_WORK "/only"

/* The method was proven on 14.00 and 14.10. The others are open for testing: they are
   those selfpager.c has a pager table address for. A newer one needs that first,
   as writing through a wrong table takes the console down. The GPU's records
   (GPU_RECORDS in gpuself.c) are only read, and checked before the GPU is used. */
static inline int gpudec_proven(unsigned fw) { return fw == 0x1400 || fw == 0x1410; }
static inline int gpudec_firmware(unsigned fw)
{
    /* 14.42 NPTXO history (scene bisect — EchoStretch/ps5-app-dumper PR #46):
       14.42 enforces hardware NPTXO (No Pager Table eXecute Only) on PS5 app
       eboot.bin (ELF ptype=0x4) seg 0 (flags=1, --X). A single 16 KB mmap_self
       + mlock at off=0 of seg 0 panics instantly with 8 GB flex free. PRX
       files (ptype=0x5) have XO=no (bit 58 clear) in PTE and are not affected.
       DBMshark (PS5 Pro retail 14.42) + nullpager (PS5 standard retail disc
       14.42) both reproduced the panic on isolated single-file runs.

       Original E4-safe-nptxo (2026-12-28, 30251e6) removed 0x1442 from this
       whitelist entirely, forcing FLAT copy only on 14.42.

       Upgrade on 2026-12-31 (v2.10.6): scene added gpudec_leave_out() below,
       a finer-grained skip that only bars PS5 app eboot.bin (non-0x45 program
       id) while PRX modules (0x45...) still decrypt. nullpager and lautiab
       vetted this in PR #6/#11. Keep 0x1442 in the whitelist so PRX benefits
       from pager decrypt; gpudec_leave_out() carries E4-safe-nptxo's intent
       for the one file type that actually panics. Never override
       gpudec_leave_out() on 14.42.

       CRITICAL: nullpager reports two back-to-back hard panics on this path
       corrupted internal storage into Safe Mode Option 8 (reinstall). Our
       own E1 (12-27) and E3 (12-28) attempts on PS5 titles both panicked —
       we are at 2 panics. Do not retry PS5 app eboot.bin decrypt on 14.42
       until scene publishes an NPTXO workaround; FLAT copy path is untouched. */
    return gpudec_proven(fw) || fw == 0x1420 || fw == 0x1422 || fw == 0x1423 || fw == 0x1440 || fw == 0x1442;
}

/* Paging in the code of a PS5 game's eboot.bin takes 14.42 down; its modules, program id 45..., are fine. */
static inline int gpudec_leaves_out(unsigned fw) { return fw == 0x1442; }
static inline int gpudec_leave_out(unsigned fw, int ps5_self, uint64_t program)
{
    return gpudec_leaves_out(fw) && ps5_self && program >> 56 != 0x45;
}

/* 1 on a firmware the method may be used on */
int gpudec_available(void);

/* 1 on a firmware where some executables have to stay encrypted */
int gpudec_partial(void);

/* 1 when the console has to be restarted before it can be used again */
int gpudec_used(void);

typedef struct {
    int files;      /* encrypted executables the game has      */
    int good;       /* placed, SHA-256 matches the SELF's own  */
    int uncheckable; /* placed, but the SELF lacks a part the SHA-256 covers */
    int unverified; /* placed, SHA-256 differs for no known reason */
    int misplaced;  /* wrong when read back from the dump      */
    int encrypted;  /* SELFs left anywhere in the dump         */
    int left_out;   /* of files: not tried, see gpudec_leave_out() */
    int out_of_reach; /* of encrypted: those that were left out */
} gpudec_result_t;

static inline int gpudec_placed(const gpudec_result_t *r) { return r->good + r->uncheckable + r->unverified; }

/* 1 when another run could not add anything to the dump */
static inline int gpudec_all_it_can(const gpudec_result_t *r)
{
    return r->encrypted && r->encrypted == r->out_of_reach && !r->misplaced;
}

/* An original with debug data has its section table behind that, and the SELF
   leaves both out: the header names a table that lies past the last stored
   segment. The SHA-256 is that of the original, so it cannot match then, and
   says nothing about what was decrypted. The console needs neither. */
static inline int gpudec_cut_off(uint64_t shoff, uint16_t shnum, uint16_t shentsize, uint64_t size)
{
    return shnum && (shoff >= size || size - shoff < (uint64_t)shnum * shentsize);
}

/* Told what is going on, "Close the game now" included, and how far it is in
   files; total 0 where that cannot be said. */
typedef void (*gpudec_step_t)(const char *what, int done, int total);

/* Has elfldr run a program; what it prints arrives on the socket this returns.
   -1 and why when it could not be started. */
int elfldr_start(const unsigned char *elf, size_t len, char *err, size_t err_size);

/* For a dump that was copied whole but not decrypted whole, and for a new one of
   a game with files that are not on the console. Finds what is
   encrypted still or does not match the SHA-256 in the game's own file (or, where
   that cannot match, has other headers than it), and has
   the next gpudec_run() do only that. Returns how many files that are, 0 when
   the dump is fine, -1 with the reason in err when it cannot be continued. */
int gpudec_resume(const char *app_dir, const char *dump, const char *patch_dir, const char *patch_dump,
                  gpudec_step_t step, char *err, size_t err_size);

/* Decrypts the running game app_dir (PPSA12345-app0, CUSA12345-app0) into its
   finished dump, and a PS4 game's update patch_dir into patch_dump. Either
   dump may be empty: that half was not asked for. Both may be one folder.
   Returns 0 when the helper finished, else -1 with the reason in err; what was placed
   until then is in res either way. */
int gpudec_run(const char *app_dir, const char *dump, const char *patch_dir, const char *patch_dump, int fself,
               gpudec_step_t step, gpudec_result_t *res, char *err, size_t err_size);

#endif /* GPUDEC_H */
