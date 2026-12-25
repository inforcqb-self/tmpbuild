/*
 * seckey_grab — collect vivo SecKey-related ELF libraries and their runtime
 * mappings from an Android target.
 *
 * Output:
 *   <out>/manifest.txt                    human-readable manifest
 *   <out>/files/<absolute source path>    byte copies of candidate ELF files
 *   <out>/mem/<pid>_<name>_<start>-<end>.bin   optional in-memory segments
 *   <out>.zip (or a sibling seckey_grab_out.zip)   store-only zip of <out>
 *
 * This tool is read-only with respect to the target: it reads files, /proc maps,
 * and (only with --mem) /proc/<pid>/mem.  It never dlopen()s target libraries
 * and never calls vendor code.  Analysis of the collected bytes is meant to be
 * done offline.
 *
 * Default mode (no arguments):
 *   If euid == 0, memory dumps are enabled automatically.  The tool writes to
 *   /sdcard/Download/seckey_grab_<timestamp> (falling back to other storage
 *   locations), then creates /sdcard/Download/seckey_grab_out.zip.  Send that
 *   single zip file back for analysis.
 *
 * Options:
 *   --out DIR          output directory
 *   --dir DIR          additional directory to scan for candidate libraries
 *   --name SUBSTR      additional case-insensitive filename substring to match
 *   --no-files         do not copy files from disk
 *   --mem              also dump readable mappings of matched loaded libraries
 *                      (typically requires root / ptrace permission)
 *   --no-mem           disable automatic memory dumping under root
 *   --no-zip           do not create the result zip
 *   --pid PID[,PID..]  restrict --mem (and map listing) to these PIDs
 *   --max-mem-mb N     total memory-dump cap in MiB (default 128)
 *   --grep-symbol      also search non-matching *.so files in scanned dirs for
 *                      the literal "seckey_aes_decrypt_by_fixed"
 *   --help
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <inttypes.h>
#include <string.h>
#include <strings.h>
#include <stdarg.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <dirent.h>
#include <ctype.h>
#include <time.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <elf.h>

#ifdef __ANDROID__
#include <sys/system_properties.h>
#define HAVE_ANDROID_PROPS 1
#else
#define HAVE_ANDROID_PROPS 0
#endif

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#define PROG "seckey_grab"
#define TARGET_SYMBOL "seckey_aes_decrypt_by_fixed"
#define TARGET_INIT_OFFSET 0x3235cULL
#define MAX_EXTRA 64
#define MAX_PIDS 256
#define SYM_PRINT_LIMIT 200

static FILE *g_log;
static const char *g_out;
static int g_no_files;
static int g_do_mem;
static int g_no_mem;
static int g_zip = 1;
static int g_grep_symbol;
static unsigned long long g_mem_limit = 128ULL * 1024 * 1024;
static unsigned long long g_mem_total;
static int g_pids[MAX_PIDS];
static size_t g_npids;
static char *g_patterns[MAX_EXTRA];
static size_t g_npatterns;
static char *g_extra_dirs[MAX_EXTRA];
static size_t g_ndirs;
static unsigned long long g_copied_files;
static unsigned long long g_mem_dumps;
static unsigned long long g_pid_denied;
static unsigned long long g_pid_seen;

typedef struct {
    char **v;
    size_t n, cap;
} StrVec;

typedef struct {
    unsigned char *buf;
    size_t size;
    Elf64_Ehdr *eh;
    Elf64_Phdr *ph;
    size_t phnum;
} Elf;

/* ------------------------------------------------------------------ */

static void logmsg(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void errmsg(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

static void logmsg(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stdout, fmt, ap);
    va_end(ap);
    fflush(stdout);
    if (g_log) {
        va_start(ap, fmt);
        vfprintf(g_log, fmt, ap);
        va_end(ap);
        fflush(g_log);
    }
}

static void errmsg(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fflush(stderr);
    if (g_log) {
        va_start(ap, fmt);
        vfprintf(g_log, fmt, ap);
        va_end(ap);
        fflush(g_log);
    }
}

static int contains_ci(const char *hay, const char *needle)
{
    size_t n;
    if (!hay || !needle || !*needle)
        return 0;
    n = strlen(needle);
    for (const char *p = hay; *p; p++) {
        size_t i = 0;
        while (i < n && p[i] &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i]))
            i++;
        if (i == n)
            return 1;
    }
    return 0;
}

static const char *base_name(const char *p)
{
    const char *s = strrchr(p, '/');
    return s ? s + 1 : p;
}

static void clean_mapped_path(const char *in, char *out, size_t outsz)
{
    size_t n;
    snprintf(out, outsz, "%s", in);
    /* /proc/<pid>/maps can append " (deleted)" to unlinked files. */
    char *p = strstr(out, " (deleted)");
    if (p)
        *p = '\0';
    n = strlen(out);
    while (n && (out[n - 1] == '\n' || out[n - 1] == '\r' || out[n - 1] == ' '))
        out[--n] = '\0';
}

static int strvec_contains(const StrVec *v, const char *s)
{
    for (size_t i = 0; i < v->n; i++)
        if (strcmp(v->v[i], s) == 0)
            return 1;
    return 0;
}

static void strvec_push(StrVec *v, const char *s)
{
    if (v->n == v->cap) {
        size_t nc = v->cap ? v->cap * 2 : 16;
        char **nv = (char **)realloc(v->v, nc * sizeof(char *));
        if (!nv) {
            errmsg("ENOMEM\n");
            exit(1);
        }
        v->v = nv;
        v->cap = nc;
    }
    v->v[v->n] = strdup(s);
    if (!v->v[v->n]) {
        errmsg("ENOMEM\n");
        exit(1);
    }
    v->n++;
}

static void strvec_add_unique(StrVec *v, const char *s)
{
    if (!strvec_contains(v, s))
        strvec_push(v, s);
}

static int mkdir_p(const char *path, mode_t mode)
{
    char tmp[PATH_MAX];
    size_t len;
    int n;

    n = snprintf(tmp, sizeof(tmp), "%s", path);
    if (n < 0 || (size_t)n >= sizeof(tmp)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    len = strlen(tmp);
    while (len > 1 && tmp[len - 1] == '/')
        tmp[--len] = '\0';
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, mode) != 0 && errno != EEXIST)
                return -1;
            *p = '/';
        }
    }
    if (mkdir(tmp, mode) != 0 && errno != EEXIST)
        return -1;
    return 0;
}

static int is_candidate_name(const char *name)
{
    static const char *const defaults[] = {
        "cp_log", "seckey", "vcipher", "iqoosecure", "seckeysdk",
        "sdkcipher", NULL
    };

    if (!strstr(name, ".so"))
        return 0;
    for (size_t i = 0; defaults[i]; i++)
        if (contains_ci(name, defaults[i]))
            return 1;
    for (size_t i = 0; i < g_npatterns; i++)
        if (contains_ci(name, g_patterns[i]))
            return 1;
    return 0;
}

static int have_cp_log_candidate(const StrVec *v)
{
    for (size_t i = 0; i < v->n; i++)
        if (contains_ci(base_name(v->v[i]), "cp_log"))
            return 1;
    return 0;
}

/* ------------------------------------------------------------------ */

static void write_all_checked(int fd, const void *buf, size_t len, const char *what)
{
    const unsigned char *p = (const unsigned char *)buf;
    size_t done = 0;
    while (done < len) {
        ssize_t w = write(fd, p + done, len - done);
        if (w <= 0) {
            if (w < 0 && errno == EINTR)
                continue;
            errmsg("write error (%s): %s\n", what, strerror(errno));
            return;
        }
        done += (size_t)w;
    }
}

static int copy_file_to(const char *src, const char *out_dir, int *size_out)
{
    char dst[PATH_MAX], parent[PATH_MAX], buf[1 << 20];
    int in = -1, out = -1;
    int rc = -1;
    off_t total = 0;

    if (snprintf(dst, sizeof(dst), "%s/files%s", out_dir, src) >= (int)sizeof(dst)) {
        errmsg("path too long to copy: %s\n", src);
        return -1;
    }
    snprintf(parent, sizeof(parent), "%s", dst);
    char *slash = strrchr(parent, '/');
    if (slash)
        *slash = '\0';
    if (mkdir_p(parent, 0755) != 0) {
        errmsg("mkdir_p %s: %s\n", parent, strerror(errno));
        return -1;
    }
    in = open(src, O_RDONLY);
    if (in < 0) {
        errmsg("open %s: %s\n", src, strerror(errno));
        return -1;
    }
    out = open(dst, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (out < 0) {
        errmsg("open %s: %s\n", dst, strerror(errno));
        close(in);
        return -1;
    }
    for (;;) {
        ssize_t r = read(in, buf, sizeof(buf));
        if (r < 0) {
            if (errno == EINTR)
                continue;
            errmsg("read %s: %s\n", src, strerror(errno));
            goto done;
        }
        if (r == 0)
            break;
        write_all_checked(out, buf, (size_t)r, dst);
        total += r;
    }
    rc = 0;
    if (size_out)
        *size_out = (int)total;
    logmsg("COPIED %s -> %s (%lld bytes)\n", src, dst, (long long)total);
done:
    close(in);
    close(out);
    return rc;
}

static void discover_path(const char *path, StrVec *cands, StrVec *tried, int force)
{
    char clean[PATH_MAX];
    clean_mapped_path(path, clean, sizeof(clean));
    if (!force && !is_candidate_name(base_name(clean)))
        return;
    strvec_add_unique(cands, clean);
    if (g_no_files)
        return;
    if (strvec_contains(tried, clean))
        return;
    strvec_push(tried, clean);
    if (copy_file_to(clean, g_out, NULL) == 0)
        g_copied_files++;
}

static int file_contains(const char *path, const char *needle)
{
    int fd;
    size_t nlen, carry = 0;
    unsigned char *buf;
    int found = 0;

    nlen = strlen(needle);
    if (nlen == 0 || nlen > 4096)
        return 0;
    fd = open(path, O_RDONLY);
    if (fd < 0)
        return 0;
    buf = (unsigned char *)malloc((1 << 20) + nlen);
    if (!buf) {
        close(fd);
        return 0;
    }
    for (;;) {
        ssize_t r = read(fd, buf + carry, (1 << 20));
        size_t have;
        if (r < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (r == 0)
            break;
        have = carry + (size_t)r;
        for (size_t i = 0; i + nlen <= have; i++) {
            if (buf[i] == (unsigned char)needle[0] &&
                memcmp(buf + i, needle, nlen) == 0) {
                found = 1;
                break;
            }
        }
        if (found)
            break;
        if (have >= nlen - 1) {
            memmove(buf, buf + have - (nlen - 1), nlen - 1);
            carry = nlen - 1;
        } else {
            carry = have;
        }
    }
    free(buf);
    close(fd);
    return found;
}

static void scan_dir(const char *dir, StrVec *cands, StrVec *tried)
{
    DIR *d = opendir(dir);
    if (!d)
        return;
    for (;;) {
        struct dirent *de = readdir(d);
        if (!de)
            break;
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        char path[PATH_MAX];
        if (snprintf(path, sizeof(path), "%s/%s", dir, de->d_name) >= (int)sizeof(path))
            continue;
        struct stat st;
        if (stat(path, &st) != 0 || !S_ISREG(st.st_mode))
            continue;
        if (!strstr(de->d_name, ".so"))
            continue;
        if (is_candidate_name(de->d_name)) {
            discover_path(path, cands, tried, 0);
            continue;
        }
        if (g_grep_symbol && file_contains(path, TARGET_SYMBOL)) {
            logmsg("FOUND-BY-SYMBOL %s\n", path);
            discover_path(path, cands, tried, 1);
        }
    }
    closedir(d);
}

/* ------------------------------------------------------------------ */
/* Minimal ELF64 parser: enough for build-id, NEEDED, and dynsym lookup. */

static int elf_open(const char *path, Elf *e)
{
    int fd;
    struct stat st;
    memset(e, 0, sizeof(*e));
    fd = open(path, O_RDONLY);
    if (fd < 0)
        return -1;
    if (fstat(fd, &st) != 0 || st.st_size <= 0 || st.st_size > (off_t)(512ULL << 20)) {
        close(fd);
        return -1;
    }
    e->size = (size_t)st.st_size;
    e->buf = (unsigned char *)malloc(e->size);
    if (!e->buf) {
        close(fd);
        return -1;
    }
    size_t got = 0;
    while (got < e->size) {
        ssize_t r = read(fd, e->buf + got, e->size - got);
        if (r <= 0) {
            if (r < 0 && errno == EINTR)
                continue;
            break;
        }
        got += (size_t)r;
    }
    close(fd);
    if (got != e->size) {
        free(e->buf);
        memset(e, 0, sizeof(*e));
        return -1;
    }
    if (e->size < sizeof(Elf64_Ehdr))
        return -1;
    e->eh = (Elf64_Ehdr *)e->buf;
    if (memcmp(e->eh->e_ident, ELFMAG, SELFMAG) != 0 ||
        e->eh->e_ident[EI_CLASS] != ELFCLASS64 ||
        e->eh->e_ident[EI_DATA] != ELFDATA2LSB ||
        e->eh->e_machine != EM_AARCH64) {
        return 1; /* readable but not an AArch64 ELF64 */
    }
    if (e->eh->e_phentsize != sizeof(Elf64_Phdr) ||
        e->eh->e_phoff > e->size ||
        (uint64_t)e->eh->e_phnum * sizeof(Elf64_Phdr) > e->size - e->eh->e_phoff)
        return 1;
    e->phnum = e->eh->e_phnum;
    e->ph = (Elf64_Phdr *)(e->buf + e->eh->e_phoff);
    return 0;
}

static void elf_close(Elf *e)
{
    free(e->buf);
    memset(e, 0, sizeof(*e));
}

static int elf_va_to_off(const Elf *e, uint64_t va, size_t need, size_t *off)
{
    for (size_t i = 0; i < e->phnum; i++) {
        const Elf64_Phdr *p = &e->ph[i];
        if (p->p_type != PT_LOAD)
            continue;
        if (va < p->p_vaddr)
            continue;
        if (va - p->p_vaddr > p->p_filesz)
            continue;
        uint64_t delta = va - p->p_vaddr;
        if (need > p->p_filesz - delta)
            continue;
        uint64_t fo = p->p_offset + delta;
        if (fo > e->size || need > e->size - fo)
            continue;
        *off = (size_t)fo;
        return 0;
    }
    return -1;
}

static const unsigned char *elf_ptr(const Elf *e, uint64_t va, size_t need)
{
    size_t off;
    if (elf_va_to_off(e, va, need, &off) != 0)
        return NULL;
    return e->buf + off;
}

static int elf_u32(const Elf *e, uint64_t va, uint32_t *v)
{
    const unsigned char *p = elf_ptr(e, va, 4);
    if (!p)
        return -1;
    memcpy(v, p, 4);
    return 0;
}

static int elf_cstr(const Elf *e, uint64_t va, char *out, size_t outsz)
{
    size_t off;
    if (outsz == 0)
        return -1;
    if (elf_va_to_off(e, va, 1, &off) != 0)
        return -1;
    size_t max = 1;
    for (size_t i = 0; i < e->phnum; i++) {
        const Elf64_Phdr *p = &e->ph[i];
        if (p->p_type != PT_LOAD || va < p->p_vaddr || va - p->p_vaddr > p->p_filesz)
            continue;
        uint64_t avail = p->p_filesz - (va - p->p_vaddr);
        if (avail > e->size - off)
            avail = e->size - off;
        if (avail > max)
            max = (size_t)avail;
    }
    size_t n = max < outsz - 1 ? max : outsz - 1;
    for (size_t i = 0; i < n; i++) {
        char c = (char)e->buf[off + i];
        out[i] = c;
        if (c == '\0')
            return 0;
    }
    out[n] = '\0';
    return -1;
}

static void print_build_id(const Elf *e)
{
    int found = 0;
    for (size_t i = 0; i < e->phnum; i++) {
        const Elf64_Phdr *p = &e->ph[i];
        if (p->p_type != PT_NOTE)
            continue;
        if (p->p_offset > e->size || p->p_filesz > e->size - p->p_offset)
            continue;
        const unsigned char *base = e->buf + p->p_offset;
        size_t off = 0, len = (size_t)p->p_filesz;
        while (off + sizeof(Elf64_Nhdr) <= len) {
            Elf64_Nhdr nh;
            memcpy(&nh, base + off, sizeof(nh));
            size_t namesz = nh.n_namesz, descsz = nh.n_descsz;
            size_t name_off = off + sizeof(nh);
            size_t desc_off = name_off + ((namesz + 3) & ~(size_t)3);
            if (name_off + namesz > len || desc_off + descsz > len ||
                desc_off < name_off)
                break;
            if (nh.n_type == NT_GNU_BUILD_ID && namesz >= 4 &&
                memcmp(base + name_off, "GNU", 4) == 0) {
                logmsg("  build_id=");
                for (size_t j = 0; j < descsz; j++)
                    logmsg("%02x", base[desc_off + j]);
                logmsg("\n");
                found = 1;
            }
            size_t next = desc_off + ((descsz + 3) & ~(size_t)3);
            if (next <= off)
                break;
            off = next;
        }
    }
    if (!found)
        logmsg("  build_id=<none>\n");
}

static size_t elf_gnu_hash_count(const Elf *e, uint64_t hv)
{
    uint32_t hdr[4];
    const unsigned char *p = elf_ptr(e, hv, sizeof(hdr));
    if (!p)
        return 0;
    memcpy(hdr, p, sizeof(hdr));
    uint32_t nbuckets = hdr[0], symoffset = hdr[1], bloom_size = hdr[2];
    if (nbuckets > 10000000u || bloom_size > 10000000u)
        return 0;
    uint64_t bloom_va = hv + 16;
    uint64_t buckets_va = bloom_va + (uint64_t)bloom_size * 8;
    uint64_t chains_va = buckets_va + (uint64_t)nbuckets * 4;
    uint32_t max_bucket = 0;
    for (uint32_t i = 0; i < nbuckets; i++) {
        uint32_t b;
        if (elf_u32(e, buckets_va + (uint64_t)i * 4, &b) != 0)
            return 0;
        if (b > max_bucket)
            max_bucket = b;
    }
    if (max_bucket == 0)
        return symoffset;
    if (max_bucket < symoffset)
        return 0;
    uint32_t idx = max_bucket;
    uint64_t chain_va = chains_va + (uint64_t)(idx - symoffset) * 4;
    for (uint32_t k = 0; k < 2000000; k++) {
        uint32_t c;
        if (elf_u32(e, chain_va, &c) != 0)
            return 0;
        idx++;
        if (c & 1)
            return (size_t)idx;
        chain_va += 4;
    }
    return 0;
}

static const char *sym_type_name(unsigned char st_info)
{
    switch (ELF64_ST_TYPE(st_info)) {
    case STT_NOTYPE: return "NOTYPE";
    case STT_OBJECT: return "OBJECT";
    case STT_FUNC: return "FUNC";
    case STT_SECTION: return "SECTION";
    case STT_FILE: return "FILE";
    case STT_COMMON: return "COMMON";
    case STT_TLS: return "TLS";
    default: return "?";
    }
}

static const char *sym_bind_name(unsigned char st_info)
{
    switch (ELF64_ST_BIND(st_info)) {
    case STB_LOCAL: return "LOCAL";
    case STB_GLOBAL: return "GLOBAL";
    case STB_WEAK: return "WEAK";
    default: return "?";
    }
}

static void elf_report_dyn(Elf *e)
{
    const Elf64_Phdr *pd = NULL;
    for (size_t i = 0; i < e->phnum; i++)
        if (e->ph[i].p_type == PT_DYNAMIC) {
            pd = &e->ph[i];
            break;
        }
    if (!pd) {
        logmsg("  dynamic=<none>\n");
        return;
    }
    if (pd->p_offset > e->size || pd->p_filesz > e->size - pd->p_offset) {
        logmsg("  dynamic=<outside file>\n");
        return;
    }
    const Elf64_Dyn *dyn = (const Elf64_Dyn *)(e->buf + pd->p_offset);
    size_t ndyn = (size_t)(pd->p_filesz / sizeof(Elf64_Dyn));
    uint64_t strtab = 0, symtab = 0, hash = 0, gnu_hash = 0;
    uint64_t strsz = 0, syment = 0, soname_off = 0;
    int have_soname = 0;

    for (size_t i = 0; i < ndyn; i++) {
        if (dyn[i].d_tag == DT_NULL)
            break;
        switch (dyn[i].d_tag) {
        case DT_STRTAB: strtab = dyn[i].d_un.d_ptr; break;
        case DT_SYMTAB: symtab = dyn[i].d_un.d_ptr; break;
        case DT_HASH: hash = dyn[i].d_un.d_ptr; break;
        case DT_GNU_HASH: gnu_hash = dyn[i].d_un.d_ptr; break;
        case DT_STRSZ: strsz = dyn[i].d_un.d_val; break;
        case DT_SYMENT: syment = dyn[i].d_un.d_val; break;
        case DT_SONAME: soname_off = dyn[i].d_un.d_val; have_soname = 1; break;
        default: break;
        }
    }
    if (have_soname && strtab) {
        char soname[512];
        if (elf_cstr(e, strtab + soname_off, soname, sizeof(soname)) == 0)
            logmsg("  soname=%s\n", soname);
        else
            logmsg("  soname=<unreadable>\n");
    } else {
        logmsg("  soname=<none>\n");
    }
    if (strtab) {
        int j = 0;
        for (size_t i = 0; i < ndyn; i++) {
            if (dyn[i].d_tag == DT_NULL)
                break;
            if (dyn[i].d_tag != DT_NEEDED)
                continue;
            char need[512];
            if (elf_cstr(e, strtab + dyn[i].d_un.d_val, need, sizeof(need)) == 0)
                logmsg("  needed[%d]=%s\n", j, need);
            else
                logmsg("  needed[%d]=<unreadable>\n", j);
            j++;
        }
        if (j == 0)
            logmsg("  needed=<none>\n");
    } else {
        logmsg("  strtab=<none>\n");
    }
    if (!symtab || !strtab) {
        logmsg("  dynsym=<none>\n");
        return;
    }
    if (syment == 0)
        syment = sizeof(Elf64_Sym);
    size_t nsyms = 0;
    if (hash) {
        uint32_t h[2];
        const unsigned char *p = elf_ptr(e, hash, sizeof(h));
        if (p) {
            memcpy(h, p, sizeof(h));
            nsyms = h[1];
        }
    } else if (gnu_hash) {
        nsyms = elf_gnu_hash_count(e, gnu_hash);
    }
    if (nsyms == 0) {
        logmsg("  dynsym_count=<unknown (no DT_HASH/DT_GNU_HASH)>\n");
        return;
    }
    if (nsyms > 4000000)
        nsyms = 4000000;
    logmsg("  dynsym_count=%zu\n", nsyms);
    if (strsz == 0)
        strsz = (uint64_t)-1;
    int printed = 0;
    int target_found = 0;
    for (size_t i = 0; i < nsyms; i++) {
        uint64_t sva = symtab + (uint64_t)i * syment;
        const unsigned char *sp = elf_ptr(e, sva, sizeof(Elf64_Sym));
        if (!sp)
            break;
        Elf64_Sym sym;
        memcpy(&sym, sp, sizeof(sym));
        if (sym.st_name >= strsz)
            continue;
        char name[512];
        if (elf_cstr(e, strtab + sym.st_name, name, sizeof(name)) != 0 || !name[0])
            continue;
        int is_target = strcmp(name, TARGET_SYMBOL) == 0;
        int is_interesting = is_target || contains_ci(name, "seckey") ||
                             contains_ci(name, "decrypt_by_fixed");
        if (!is_interesting)
            continue;
        if (printed >= SYM_PRINT_LIMIT)
            continue;
        printed++;
        if (is_target)
            target_found = 1;
        logmsg("  %s name=%s value=0x%" PRIx64 " size=0x%" PRIx64
               " bind=%s type=%s shndx=%u\n",
               is_target ? "TARGET_SYMBOL" : "symbol", name,
               (uint64_t)sym.st_value, (uint64_t)sym.st_size,
               sym_bind_name(sym.st_info), sym_type_name(sym.st_info),
               (unsigned)sym.st_shndx);
    }
    if (!target_found)
        logmsg("  TARGET_SYMBOL %s not found in dynsym\n", TARGET_SYMBOL);
}

static void elf_report_file(const char *path)
{
    Elf e;
    int r = elf_open(path, &e);
    logmsg("[ELF] %s\n", path);
    if (r != 0) {
        logmsg("  not a readable AArch64 ELF64 (or unreadable)\n");
        if (e.buf)
            elf_close(&e);
        return;
    }
    logmsg("  size=%zu type=%u machine=%u\n", e.size,
           (unsigned)e.eh->e_type, (unsigned)e.eh->e_machine);
    print_build_id(&e);
    elf_report_dyn(&e);
    if (contains_ci(base_name(path), "cp_log")) {
        const unsigned char *p = elf_ptr(&e, TARGET_INIT_OFFSET, 64);
        if (p) {
            logmsg("  bytes@0x%" PRIx64 "=", (uint64_t)TARGET_INIT_OFFSET);
            for (int i = 0; i < 64; i++)
                logmsg("%02x", p[i]);
            logmsg("\n");
        } else {
            logmsg("  bytes@0x%" PRIx64 "=<not in PT_LOAD>\n",
                   (uint64_t)TARGET_INIT_OFFSET);
        }
    }
    elf_close(&e);
}

/* ------------------------------------------------------------------ */
/* Process scan                                                       */

static void dump_mem_segment(int pid, int memfd, uint64_t start, uint64_t end,
                             const char *libpath)
{
    if (!g_do_mem || memfd < 0)
        return;
    if (end <= start)
        return;
    uint64_t seg = end - start;
    if (g_mem_total + seg > g_mem_limit) {
        logmsg("MEMSKIP pid=%d %s 0x%" PRIx64 "-0x%" PRIx64 " (cap reached)\n",
               pid, libpath, start, end);
        return;
    }
    char base[256];
    const char *bn = base_name(libpath);
    size_t bi = 0;
    for (; bn[bi] && bi + 1 < sizeof(base); bi++) {
        unsigned char c = (unsigned char)bn[bi];
        base[bi] = (isalnum(c) || c == '.' || c == '_' || c == '-') ? (char)c : '_';
    }
    base[bi] = '\0';
    if (!base[0])
        snprintf(base, sizeof(base), "anon");
    char outpath[PATH_MAX], memdir[PATH_MAX];
    snprintf(memdir, sizeof(memdir), "%s/mem", g_out);
    mkdir_p(memdir, 0755);
    snprintf(outpath, sizeof(outpath), "%s/mem/%d_%s_%llx-%llx.bin",
             g_out, pid, base, (unsigned long long)start, (unsigned long long)end);
    int fd = open(outpath, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        errmsg("open %s: %s\n", outpath, strerror(errno));
        return;
    }
    unsigned char *buf = (unsigned char *)malloc(1 << 20);
    if (!buf) {
        close(fd);
        return;
    }
    uint64_t got = 0;
    while (got < seg) {
        size_t want = (size_t)((seg - got) > (1 << 20) ? (1 << 20) : (seg - got));
        ssize_t r = pread(memfd, buf, want, (off_t)(start + got));
        if (r <= 0) {
            if (r < 0 && errno == EINTR)
                continue;
            errmsg("pread pid=%d at 0x%llx: %s\n", pid,
                   (unsigned long long)(start + got), strerror(errno));
            break;
        }
        write_all_checked(fd, buf, (size_t)r, outpath);
        got += (uint64_t)r;
    }
    free(buf);
    close(fd);
    g_mem_total += got;
    if (got > 0) {
        g_mem_dumps++;
        logmsg("MEMDUMP pid=%d map=0x%" PRIx64 "-0x%" PRIx64 " bytes=%" PRIu64
               " file=%s lib=%s\n", pid, start, end, got, outpath, libpath);
    }
}

static void scan_pid(int pid, StrVec *cands, StrVec *tried)
{
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/maps", pid);
    FILE *fp = fopen(path, "r");
    if (!fp) {
        if (g_npids)
            errmsg("cannot read %s: %s\n", path, strerror(errno));
        else
            g_pid_denied++;
        return;
    }
    char comm[256] = "?";
    char commpath[64];
    snprintf(commpath, sizeof(commpath), "/proc/%d/comm", pid);
    int cf = open(commpath, O_RDONLY);
    if (cf >= 0) {
        ssize_t r = read(cf, comm, sizeof(comm) - 1);
        close(cf);
        if (r > 0) {
            comm[r] = '\0';
            char *nl = strchr(comm, '\n');
            if (nl)
                *nl = '\0';
        }
    }
    g_pid_seen++;
    int memfd = -1;
    int memtried = 0;
    char line[4096 + 256];
    while (fgets(line, sizeof(line), fp)) {
        unsigned long start = 0, end = 0, offset = 0, inode = 0;
        char perms[16] = "", dev[32] = "";
        int consumed = 0;
        int n = sscanf(line, "%lx-%lx %15s %lx %31s %lu %n",
                       &start, &end, perms, &offset, dev, &inode, &consumed);
        if (n < 6)
            continue;
        char *p = line + consumed;
        while (*p == ' ' || *p == '\t')
            p++;
        size_t pl = strlen(p);
        while (pl && (p[pl - 1] == '\n' || p[pl - 1] == '\r'))
            p[--pl] = '\0';
        if (!*p)
            continue;
        if (*p != '/')
            continue;
        char clean[PATH_MAX];
        clean_mapped_path(p, clean, sizeof(clean));
        if (!is_candidate_name(base_name(clean)))
            continue;
        discover_path(clean, cands, tried, 0);
        logmsg("MAP pid=%d comm=%s lib=%s range=0x%lx-0x%lx perms=%s off=0x%lx",
               pid, comm, clean, start, end, perms, offset);
        if (offset == 0)
            logmsg(" base=0x%lx", start);
        if (contains_ci(base_name(clean), "cp_log") && offset == 0)
            logmsg(" init3235c=0x%llx", (unsigned long long)start + TARGET_INIT_OFFSET);
        logmsg("\n");
        if (g_do_mem && perms[0] == 'r') {
            if (!memtried) {
                char mpath[64];
                memtried = 1;
                snprintf(mpath, sizeof(mpath), "/proc/%d/mem", pid);
                memfd = open(mpath, O_RDONLY);
                if (memfd < 0)
                    errmsg("open %s: %s\n", mpath, strerror(errno));
            }
            if (memfd >= 0)
                dump_mem_segment(pid, memfd, (uint64_t)start, (uint64_t)end, clean);
        }
    }
    fclose(fp);
    if (memfd >= 0)
        close(memfd);
}

static void scan_processes(StrVec *cands, StrVec *tried)
{
    if (g_npids) {
        for (size_t i = 0; i < g_npids; i++)
            scan_pid(g_pids[i], cands, tried);
        return;
    }
    DIR *d = opendir("/proc");
    if (!d) {
        errmsg("opendir /proc: %s\n", strerror(errno));
        return;
    }
    for (;;) {
        struct dirent *de = readdir(d);
        if (!de)
            break;
        const char *s = de->d_name;
        if (!*s)
            continue;
        int ok = 1;
        for (const char *q = s; *q; q++)
            if (!isdigit((unsigned char)*q)) {
                ok = 0;
                break;
            }
        if (!ok)
            continue;
        long v = strtol(s, NULL, 10);
        if (v <= 0 || v > 1000000000)
            continue;
        scan_pid((int)v, cands, tried);
    }
    closedir(d);
}

/* ------------------------------------------------------------------ */
/* Minimal store-only ZIP writer                                      */

typedef struct {
    char *name;
    uint32_t crc;
    uint32_t size;
    uint32_t offset;
    uint16_t time;
    uint16_t date;
} ZipEnt;

typedef struct {
    FILE *fp;
    ZipEnt *ents;
    size_t n, cap;
    int err;
    uint16_t time, date;
} Zip;

static uint32_t g_crc_table[256];
static int g_crc_ready;

static void crc32_init(void)
{
    for (uint32_t n = 0; n < 256; n++) {
        uint32_t c = n;
        for (int k = 0; k < 8; k++)
            c = (c & 1) ? (0xedb88320u ^ (c >> 1)) : (c >> 1);
        g_crc_table[n] = c;
    }
    g_crc_ready = 1;
}

static uint32_t crc32_update(uint32_t crc, const void *data, size_t len)
{
    const unsigned char *p = (const unsigned char *)data;
    for (size_t i = 0; i < len; i++)
        crc = g_crc_table[(crc ^ p[i]) & 0xff] ^ (crc >> 8);
    return crc;
}

static void dos_datetime(uint16_t *date, uint16_t *time_out)
{
    time_t now = time(NULL);
    struct tm t;
    localtime_r(&now, &t);
    int year = t.tm_year + 1900;
    if (year < 1980)
        year = 1980;
    if (year > 2107)
        year = 2107;
    *date = (uint16_t)(((year - 1980) << 9) | ((t.tm_mon + 1) << 5) | t.tm_mday);
    *time_out = (uint16_t)((t.tm_hour << 11) | (t.tm_min << 5) | (t.tm_sec >> 1));
}

static void zput16(Zip *z, uint16_t v)
{
    unsigned char b[2] = { (unsigned char)(v & 0xff),
                           (unsigned char)((v >> 8) & 0xff) };
    if (fwrite(b, 1, sizeof(b), z->fp) != sizeof(b))
        z->err = 1;
}

static void zput32(Zip *z, uint32_t v)
{
    unsigned char b[4] = { (unsigned char)(v & 0xff),
                           (unsigned char)((v >> 8) & 0xff),
                           (unsigned char)((v >> 16) & 0xff),
                           (unsigned char)((v >> 24) & 0xff) };
    if (fwrite(b, 1, sizeof(b), z->fp) != sizeof(b))
        z->err = 1;
}

static void zput_data(Zip *z, const void *p, size_t n)
{
    if (n && fwrite(p, 1, n, z->fp) != n)
        z->err = 1;
}

static int zip_file_crc(const char *path, uint32_t *crc_out, uint32_t *size_out)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return -1;
    unsigned char *buf = (unsigned char *)malloc(1 << 20);
    if (!buf) {
        close(fd);
        return -1;
    }
    uint32_t crc = 0xffffffffu;
    uint64_t total = 0;
    for (;;) {
        ssize_t r = read(fd, buf, 1 << 20);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            free(buf);
            close(fd);
            return -1;
        }
        if (r == 0)
            break;
        crc = crc32_update(crc, buf, (size_t)r);
        total += (uint64_t)r;
        if (total > 0xffffffffULL) {
            free(buf);
            close(fd);
            return -1;
        }
    }
    free(buf);
    close(fd);
    *crc_out = crc ^ 0xffffffffu;
    *size_out = (uint32_t)total;
    return 0;
}

static int zip_copy_data(Zip *z, const char *path, uint32_t expected_size)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return -1;
    unsigned char *buf = (unsigned char *)malloc(1 << 20);
    if (!buf) {
        close(fd);
        return -1;
    }
    uint64_t total = 0;
    for (;;) {
        ssize_t r = read(fd, buf, 1 << 20);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            free(buf);
            close(fd);
            return -1;
        }
        if (r == 0)
            break;
        zput_data(z, buf, (size_t)r);
        total += (uint64_t)r;
        if (z->err)
            break;
    }
    free(buf);
    close(fd);
    return (z->err || total != expected_size) ? -1 : 0;
}

static void zip_entry_push(Zip *z, const char *name, uint32_t crc,
                           uint32_t size, uint32_t offset)
{
    if (z->n == z->cap) {
        size_t nc = z->cap ? z->cap * 2 : 64;
        ZipEnt *nv = (ZipEnt *)realloc(z->ents, nc * sizeof(ZipEnt));
        if (!nv) {
            z->err = 1;
            return;
        }
        z->ents = nv;
        z->cap = nc;
    }
    char *copy = strdup(name);
    if (!copy) {
        z->err = 1;
        return;
    }
    z->ents[z->n].name = copy;
    z->ents[z->n].crc = crc;
    z->ents[z->n].size = size;
    z->ents[z->n].offset = offset;
    z->ents[z->n].time = z->time;
    z->ents[z->n].date = z->date;
    z->n++;
}

static void zip_add_file(Zip *z, const char *diskpath, const char *arcname)
{
    if (z->err)
        return;
    size_t nl = strlen(arcname);
    if (nl == 0 || nl > 0xffff) {
        z->err = 1;
        return;
    }
    uint32_t crc = 0, size = 0;
    if (zip_file_crc(diskpath, &crc, &size) != 0) {
        errmsg("zip: cannot read %s\n", diskpath);
        z->err = 1;
        return;
    }
    off_t off = ftello(z->fp);
    if (off < 0 || (uint64_t)off > 0xffffffffULL) {
        z->err = 1;
        return;
    }
    zput32(z, 0x04034b50);
    zput16(z, 20);          /* version needed */
    zput16(z, 0x0800);      /* UTF-8 names */
    zput16(z, 0);           /* store */
    zput16(z, z->time);
    zput16(z, z->date);
    zput32(z, crc);
    zput32(z, size);
    zput32(z, size);
    zput16(z, (uint16_t)nl);
    zput16(z, 0);
    zput_data(z, arcname, nl);
    if (!z->err && zip_copy_data(z, diskpath, size) != 0)
        z->err = 1;
    if (!z->err)
        zip_entry_push(z, arcname, crc, size, (uint32_t)off);
}

static void zip_walk(Zip *z, const char *dirpath, const char *rel)
{
    if (z->err)
        return;
    DIR *d = opendir(dirpath);
    if (!d) {
        z->err = 1;
        return;
    }
    for (;;) {
        struct dirent *de = readdir(d);
        if (!de)
            break;
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        char childpath[PATH_MAX], childrel[PATH_MAX];
        int n1 = snprintf(childpath, sizeof(childpath), "%s/%s", dirpath, de->d_name);
        int n2;
        if (rel[0])
            n2 = snprintf(childrel, sizeof(childrel), "%s/%s", rel, de->d_name);
        else
            n2 = snprintf(childrel, sizeof(childrel), "%s", de->d_name);
        if (n1 < 0 || (size_t)n1 >= sizeof(childpath) ||
            n2 < 0 || (size_t)n2 >= sizeof(childrel)) {
            z->err = 1;
            break;
        }
        struct stat st;
        if (lstat(childpath, &st) != 0)
            continue;
        if (S_ISDIR(st.st_mode))
            zip_walk(z, childpath, childrel);
        else if (S_ISREG(st.st_mode))
            zip_add_file(z, childpath, childrel);
        if (z->err)
            break;
    }
    closedir(d);
}

static int zip_finish(Zip *z)
{
    off_t cd_off = ftello(z->fp);
    if (cd_off < 0 || (uint64_t)cd_off > 0xffffffffULL || z->n > 0xffff) {
        z->err = 1;
        return -1;
    }
    for (size_t i = 0; i < z->n; i++) {
        ZipEnt *e = &z->ents[i];
        size_t nl = strlen(e->name);
        zput32(z, 0x02014b50);
        zput16(z, 0x031e);   /* made by Unix, zip 3.0 */
        zput16(z, 20);       /* version needed */
        zput16(z, 0x0800);   /* UTF-8 names */
        zput16(z, 0);        /* store */
        zput16(z, e->time);
        zput16(z, e->date);
        zput32(z, e->crc);
        zput32(z, e->size);
        zput32(z, e->size);
        zput16(z, (uint16_t)nl);
        zput16(z, 0);        /* extra */
        zput16(z, 0);        /* comment */
        zput16(z, 0);        /* disk start */
        zput16(z, 0);        /* internal attrs */
        zput32(z, 0x81a40000u); /* 0100644 << 16 */
        zput32(z, e->offset);
        zput_data(z, e->name, nl);
        if (z->err)
            return -1;
    }
    off_t cd_end = ftello(z->fp);
    if (cd_end < 0 || (uint64_t)(cd_end - cd_off) > 0xffffffffULL) {
        z->err = 1;
        return -1;
    }
    uint32_t cd_size = (uint32_t)(cd_end - cd_off);
    zput32(z, 0x06054b50);
    zput16(z, 0);        /* this disk */
    zput16(z, 0);        /* cd start disk */
    zput16(z, (uint16_t)z->n);
    zput16(z, (uint16_t)z->n);
    zput32(z, cd_size);
    zput32(z, (uint32_t)cd_off);
    zput16(z, 0);        /* comment length */
    return z->err ? -1 : 0;
}

static int create_zip(const char *root, const char *zip_path, uint64_t *zip_size)
{
    Zip z;
    memset(&z, 0, sizeof(z));
    if (!g_crc_ready)
        crc32_init();
    z.fp = fopen(zip_path, "wb");
    if (!z.fp) {
        errmsg("zip: cannot open %s: %s\n", zip_path, strerror(errno));
        return -1;
    }
    dos_datetime(&z.date, &z.time);
    zip_walk(&z, root, "");
    if (!z.err)
        zip_finish(&z);
    if (fclose(z.fp) != 0)
        z.err = 1;
    if (z.err) {
        errmsg("zip: creation failed; removing %s\n", zip_path);
        unlink(zip_path);
    } else {
        chmod(zip_path, 0644);
        if (zip_size) {
            struct stat st;
            if (stat(zip_path, &st) == 0)
                *zip_size = (uint64_t)st.st_size;
            else
                *zip_size = 0;
        }
    }
    for (size_t i = 0; i < z.n; i++)
        free(z.ents[i].name);
    free(z.ents);
    return z.err ? -1 : 0;
}

/* ------------------------------------------------------------------ */

static void print_device_info(void)
{
    char buf[512];
    struct utsname u;
    time_t now = time(NULL);
    struct tm tmv;
    char ts[64] = "";

    localtime_r(&now, &tmv);
    strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S %z", &tmv);
    logmsg("time=%s pid=%d uid=%d euid=%d\n", ts, (int)getpid(),
           (int)getuid(), (int)geteuid());
    if (uname(&u) == 0)
        logmsg("uname=%s %s %s %s\n", u.sysname, u.release, u.version, u.machine);
    ssize_t n = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (n > 0) {
        buf[n] = '\0';
        logmsg("exe=%s\n", buf);
    }
    int fd = open("/proc/self/attr/current", O_RDONLY);
    if (fd >= 0) {
        n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n > 0) {
            buf[n] = '\0';
            char *nl = strchr(buf, '\n');
            if (nl)
                *nl = '\0';
            logmsg("selinux=%s\n", buf);
        }
    }
    FILE *sf = fopen("/proc/self/status", "r");
    if (sf) {
        char line[512];
        while (fgets(line, sizeof(line), sf)) {
            if (strncmp(line, "CapEff:", 7) == 0 ||
                strncmp(line, "CapBnd:", 7) == 0 ||
                strncmp(line, "Seccomp:", 8) == 0 ||
                strncmp(line, "NoNewPrivs:", 11) == 0) {
                char *nl = strchr(line, '\n');
                if (nl)
                    *nl = '\0';
                logmsg("%s\n", line);
            }
        }
        fclose(sf);
    }
#if HAVE_ANDROID_PROPS
    static const char *const props[] = {
        "ro.build.fingerprint", "ro.build.version.incremental",
        "ro.build.display.id", "ro.product.model", "ro.product.device",
        "ro.product.name", "ro.build.version.release", "ro.build.version.sdk",
        "ro.product.cpu.abi", "ro.product.cpu.abilist",
        "ro.boot.verifiedbootstate", "ro.boot.vbmeta.device_state",
        "ro.debuggable", "ro.secure", "ro.vendor.build.fingerprint", NULL
    };
    for (size_t i = 0; props[i]; i++) {
        char val[256] = "";
        if (__system_property_get(props[i], val) > 0)
            logmsg("prop.%s=%s\n", props[i], val);
    }
#endif
}

static void usage(FILE *out)
{
    fprintf(out,
        "Usage: " PROG " [options]\n"
        "\n"
        "Default (no options):\n"
        "  Run as root and send back /sdcard/Download/seckey_grab_out.zip.\n"
        "  The tool writes /sdcard/Download/seckey_grab_<time>/ and packs it.\n"
        "  Under root it also dumps readable loaded memory mappings.\n"
        "\n"
        "Options:\n"
        "  --out DIR          output directory\n"
        "  --dir DIR          extra directory to scan (repeatable)\n"
        "  --name SUBSTR      extra filename substring to match (repeatable)\n"
        "  --no-files         do not copy files from disk\n"
        "  --mem / --no-mem   enable/disable memory dumps (root: on by default)\n"
        "  --no-zip           do not create the result zip\n"
        "  --pid PID[,PID..]  restrict map scan/memory dump to these PIDs\n"
        "  --max-mem-mb N     total memory-dump cap in MiB (default 128)\n"
        "  --grep-symbol      scan all *.so files for the target symbol\n"
        "  --help\n");
}

static int parse_pids(const char *arg)
{
    const char *p = arg;
    while (*p) {
        char *end = NULL;
        long v = strtol(p, &end, 10);
        if (end == p || v <= 0 || v > 1000000000) {
            errmsg("bad --pid value: %s\n", arg);
            return -1;
        }
        if (g_npids >= MAX_PIDS) {
            errmsg("too many pids\n");
            return -1;
        }
        g_pids[g_npids++] = (int)v;
        p = end;
        while (*p == ',' || *p == ' ' || *p == '\t')
            p++;
        if (*p && *p != '-' && !isdigit((unsigned char)*p)) {
            errmsg("bad --pid value: %s\n", arg);
            return -1;
        }
    }
    return 0;
}

int main(int argc, char **argv)
{
    StrVec cands = {0}, tried = {0};
    char out_choice[PATH_MAX] = "";
    char zip_choice[PATH_MAX] = "";
    const char *out_arg = NULL;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "--help") == 0 || strcmp(a, "-h") == 0) {
            usage(stdout);
            return 0;
        } else if (strcmp(a, "--out") == 0 && i + 1 < argc) {
            out_arg = argv[++i];
        } else if (strcmp(a, "--dir") == 0 && i + 1 < argc) {
            if (g_ndirs >= MAX_EXTRA) {
                errmsg("too many --dir\n");
                return 2;
            }
            g_extra_dirs[g_ndirs++] = argv[++i];
        } else if (strcmp(a, "--name") == 0 && i + 1 < argc) {
            if (g_npatterns >= MAX_EXTRA) {
                errmsg("too many --name\n");
                return 2;
            }
            g_patterns[g_npatterns++] = argv[++i];
        } else if (strcmp(a, "--no-files") == 0) {
            g_no_files = 1;
        } else if (strcmp(a, "--mem") == 0) {
            g_do_mem = 1;
        } else if (strcmp(a, "--no-mem") == 0) {
            g_do_mem = 0;
            g_no_mem = 1;
        } else if (strcmp(a, "--no-zip") == 0) {
            g_zip = 0;
        } else if (strcmp(a, "--pid") == 0 && i + 1 < argc) {
            if (parse_pids(argv[++i]) != 0)
                return 2;
        } else if (strcmp(a, "--max-mem-mb") == 0 && i + 1 < argc) {
            unsigned long long mb = strtoull(argv[++i], NULL, 10);
            if (mb == 0 || mb > 4096) {
                errmsg("bad --max-mem-mb\n");
                return 2;
            }
            g_mem_limit = mb * 1024ULL * 1024ULL;
        } else if (strcmp(a, "--grep-symbol") == 0) {
            g_grep_symbol = 1;
        } else {
            errmsg("unknown or incomplete option: %s\n", a);
            usage(stderr);
            return 2;
        }
    }

    if (geteuid() == 0 && !g_no_mem)
        g_do_mem = 1;

    int opened = 0;
    time_t now = time(NULL);
    struct tm tmv;
    char stamp[32] = "";
    localtime_r(&now, &tmv);
    strftime(stamp, sizeof(stamp), "%Y%m%d-%H%M%S", &tmv);

    if (out_arg) {
        snprintf(out_choice, sizeof(out_choice), "%s", out_arg);
        size_t l = strlen(out_choice);
        while (l > 1 && out_choice[l - 1] == '/')
            out_choice[--l] = '\0';
        if (mkdir_p(out_choice, 0755) != 0) {
            errmsg("cannot create %s: %s\n", out_choice, strerror(errno));
            return 1;
        }
        char mp[PATH_MAX + 16];
        snprintf(mp, sizeof(mp), "%s/manifest.txt", out_choice);
        g_log = fopen(mp, "w");
        if (g_log) {
            opened = 1;
            if (g_zip)
                snprintf(zip_choice, sizeof(zip_choice), "%s.zip", out_choice);
        } else {
            errmsg("cannot write %s: %s\n", mp, strerror(errno));
        }
    } else {
        static const char *const bases[] = {
            "/sdcard/Download",
            "/storage/emulated/0/Download",
            "/sdcard",
            "/storage/emulated/0",
            "/data/media/0/Download",
            "/data/local/tmp",
            "/tmp",
            ".",
            NULL
        };
        for (size_t i = 0; bases[i]; i++) {
            char cand[PATH_MAX];
            if (snprintf(cand, sizeof(cand), "%s/seckey_grab_%s", bases[i], stamp) >=
                (int)sizeof(cand))
                continue;
            if (mkdir_p(cand, 0755) != 0)
                continue;
            char mp[PATH_MAX + 16];
            snprintf(mp, sizeof(mp), "%s/manifest.txt", cand);
            FILE *f = fopen(mp, "w");
            if (f) {
                g_log = f;
                snprintf(out_choice, sizeof(out_choice), "%s", cand);
                if (g_zip)
                    snprintf(zip_choice, sizeof(zip_choice),
                             "%s/seckey_grab_out.zip", bases[i]);
                opened = 1;
                break;
            }
        }
    }
    if (!opened) {
        errmsg(PROG ": cannot create any output directory\n");
        return 1;
    }
    g_out = out_choice;

    logmsg("# " PROG " manifest v1\n");
    logmsg("out=%s\n", g_out);
    logmsg("euid=%d root=%d mem_enabled=%d zip_enabled=%d\n",
           (int)geteuid(), (int)(geteuid() == 0), g_do_mem, g_zip);
    if (g_zip)
        logmsg("zip_target=%s\n", zip_choice);
    logmsg("args:");
    for (int i = 1; i < argc; i++)
        logmsg(" %s", argv[i]);
    logmsg("\n");
    logmsg("target_symbol=%s init_offset=0x%llx\n", TARGET_SYMBOL,
           (unsigned long long)TARGET_INIT_OFFSET);
    print_device_info();

    logmsg("\n=== scan filesystem ===\n");
    static const char *const libdirs[] = {
        "/system/lib64", "/system/lib",
        "/system_ext/lib64", "/system_ext/lib",
        "/vendor/lib64", "/vendor/lib",
        "/product/lib64", "/product/lib",
        "/odm/lib64", "/odm/lib",
        "/apex/com.android.runtime/lib64", NULL
    };
    for (size_t i = 0; libdirs[i]; i++)
        scan_dir(libdirs[i], &cands, &tried);
    for (size_t i = 0; i < g_ndirs; i++)
        scan_dir(g_extra_dirs[i], &cands, &tried);

    logmsg("\n=== scan processes ===\n");
    scan_processes(&cands, &tried);

    if (!g_grep_symbol && !have_cp_log_candidate(&cands)) {
        logmsg("\nNo *cp_log* candidate found; scanning all .so files for %s\n",
               TARGET_SYMBOL);
        g_grep_symbol = 1;
        for (size_t i = 0; libdirs[i]; i++)
            scan_dir(libdirs[i], &cands, &tried);
        for (size_t i = 0; i < g_ndirs; i++)
            scan_dir(g_extra_dirs[i], &cands, &tried);
    }

    logmsg("\n=== elf reports ===\n");
    for (size_t i = 0; i < cands.n; i++)
        elf_report_file(cands.v[i]);

    logmsg("\n=== summary ===\n");
    logmsg("candidates=%zu files_copied=%llu mem_dumps=%llu mem_bytes=%llu\n",
           cands.n, g_copied_files, g_mem_dumps, g_mem_total);
    logmsg("processes_scanned=%llu processes_maps_denied=%llu\n",
           g_pid_seen, g_pid_denied);
    if (!g_do_mem)
        logmsg("NOTE=%s\n", geteuid() != 0 ? "not_root_memory_disabled"
                                            : "memory_disabled_by_--no-mem");
    logmsg("DONE\n");

    fflush(g_log);
    if (g_log)
        fclose(g_log);
    g_log = NULL;

    int zrc = 0;
    uint64_t zsize = 0;
    if (g_zip) {
        if (!zip_choice[0]) {
            errmsg("zip: no target path\n");
            zrc = -1;
        } else {
            logmsg("creating %s ...\n", zip_choice);
            zrc = create_zip(g_out, zip_choice, &zsize);
            if (zrc == 0)
                logmsg("ZIP_OK %s bytes=%llu\n", zip_choice,
                       (unsigned long long)zsize);
            else
                errmsg("ZIP_FAILED %s\n", zip_choice);
        }
    }

    printf("\n===== RESULT =====\n");
    printf("RESULT_DIR=%s\n", g_out);
    if (g_zip && zrc == 0) {
        printf("RESULT_ZIP=%s\nSEND_THIS=%s\n", zip_choice, zip_choice);
        printf("请发送上面这个文件 / Send the zip file above.\n");
    } else if (g_zip)
        printf("RESULT_ZIP_FAILED (send the whole RESULT_DIR instead)\n");
    else
        printf("RESULT_ZIP=(disabled)\n");
    if (!g_do_mem) {
        if (geteuid() != 0)
            printf("NOTE=memory capture skipped (not root)\n");
        else
            printf("NOTE=memory capture disabled by --no-mem\n");
    }
    printf("==================\n");

    fflush(stdout);
    for (size_t i = 0; i < cands.n; i++)
        free(cands.v[i]);
    free(cands.v);
    for (size_t i = 0; i < tried.n; i++)
        free(tried.v[i]);
    free(tried.v);
    return (g_zip && zrc != 0) ? 1 : 0;
}
