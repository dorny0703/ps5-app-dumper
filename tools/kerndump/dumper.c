/* 14.42 kernel region dumper — writes a 48 MB snapshot (24 MB text + 24 MB data)
 * to /mnt/usb0/kernel_<fw>.bin so the host can REA/Ghidra diff 14.40 vs 14.42
 * self_pager_ops and mmap_self handlers.
 *
 * Launched via elfldr (port 9021). No kernel writes. Unmapped pages become
 * zeros in the file; byte offset = virtual offset so Ghidra can load it with
 * the base address in the header.
 */
#include <errno.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <ps5/kernel.h>
#include <ps5/klog.h>

#define CHUNK       0x4000ul         /* 16 KB per copyout            */
#define TEXT_SPAN   (24ul << 20)     /* 24 MB kernel .text           */
#define DATA_SPAN   (24ul << 20)     /* 24 MB kernel .data           */

#define KDMP_MAGIC  0x504D444Bu      /* "KDMP"                        */

struct kdmp_header {
    uint32_t magic;
    uint32_t fw;                     /* kernel_get_fw_version() full */
    uint64_t text_base;
    uint64_t text_span;
    uint64_t data_base;
    uint64_t data_span;
    uint64_t reserved[4];
};

static void log_line(const char *fmt, ...) {
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    size_t n = strlen(buf);
    while (n && buf[n - 1] == '\n') buf[--n] = '\0';
    printf("KDUMP %s\n", buf);
    fflush(stdout);
    klog_printf("KDUMP %s\n", buf);
    usleep(50000);
}

static int dump_region(const char *tag, intptr_t base, uint64_t span, FILE *out,
                       uint64_t *ok, uint64_t *fail)
{
    uint8_t buf[CHUNK];
    *ok = *fail = 0;
    for (uint64_t off = 0; off < span; off += CHUNK) {
        uint64_t n = (span - off) < CHUNK ? (span - off) : CHUNK;
        if (kernel_copyout(base + off, buf, n) == 0) {
            fwrite(buf, 1, n, out);
            *ok += n;
        } else {
            memset(buf, 0, n);
            fwrite(buf, 1, n, out);
            *fail += n;
        }
        if ((off & ((2ul << 20) - 1)) == 0 && off) {
            log_line("%s @+%luMB (ok=%luMB fail=%luMB)", tag,
                     (unsigned long)(off >> 20),
                     (unsigned long)(*ok >> 20),
                     (unsigned long)(*fail >> 20));
        }
    }
    return 0;
}

int main(int argc, char *argv[]) {
    (void)argc; (void)argv;

    uint32_t  fw        = kernel_get_fw_version();
    intptr_t  text_base = KERNEL_ADDRESS_TEXT_BASE;
    intptr_t  data_base = KERNEL_ADDRESS_DATA_BASE;

    log_line("START fw=%08x text=%p data=%p", fw, (void *)text_base, (void *)data_base);

    char path[128];
    snprintf(path, sizeof(path), "/mnt/usb0/kernel_%04x.bin", fw >> 16);
    FILE *out = fopen(path, "wb");
    if (!out) {
        log_line("STOP cannot open %s errno=%d", path, errno);
        return 1;
    }

    struct kdmp_header hdr = {
        .magic     = KDMP_MAGIC,
        .fw        = fw,
        .text_base = (uint64_t)text_base,
        .text_span = TEXT_SPAN,
        .data_base = (uint64_t)data_base,
        .data_span = DATA_SPAN,
    };
    fwrite(&hdr, sizeof(hdr), 1, out);

    uint64_t t_ok = 0, t_fail = 0, d_ok = 0, d_fail = 0;
    dump_region("text", text_base, TEXT_SPAN, out, &t_ok, &t_fail);
    dump_region("data", data_base, DATA_SPAN, out, &d_ok, &d_fail);

    fflush(out);
    fclose(out);

    log_line("DONE text ok=%luMB fail=%luMB data ok=%luMB fail=%luMB -> %s",
             (unsigned long)(t_ok   >> 20), (unsigned long)(t_fail >> 20),
             (unsigned long)(d_ok   >> 20), (unsigned long)(d_fail >> 20),
             path);
    return 0;
}
