/*
 * bouncer-badge: the tmux status badges without starting Python.
 *
 *   bouncer-badge profile  <cwd>
 *   bouncer-badge activity <cwd> [width]
 *
 * print what `bouncer profile --cwd <cwd> --as tmux` and `bouncer activity
 * --cwd <cwd> --project --as tmux [--width N]` print, byte for byte. Each
 * of those writes a cache (bouncer/badge.py): its output and the stat of
 * every file it looked at. While every such file is unchanged, this prints
 * from the cache; the activity strip is drawn here from the log's tail,
 * with the cached colours. Anything else (no cache, a file changed, a log
 * line this reader is not sure it reads as Python would) runs the Python
 * command instead, which writes a fresh cache.
 *
 * Build: cc -O2 -o bin/bouncer-badge badge/bouncer-badge.c
 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define VERSION "BBADGE1"

#ifdef __APPLE__
#define MTIME(st) ((st).st_mtimespec)
#define CTIME(st) ((st).st_ctimespec)
#else
#define MTIME(st) ((st).st_mtim)
#define CTIME(st) ((st).st_ctim)
#endif
#define MAXCOLORS 64

static const char *kind, *cwd, *width_arg;

/* ---- fallback: the Python command ------------------------------------ */

static void python(void) {
    fflush(stdout);
    if (strcmp(kind, "profile") == 0) {
        execlp("bouncer", "bouncer", "profile", "--cwd", cwd, "--as", "tmux",
               (char *)NULL);
    } else if (width_arg) {
        execlp("bouncer", "bouncer", "activity", "--cwd", cwd, "--project",
               "--as", "tmux", "--width", width_arg, (char *)NULL);
    } else {
        execlp("bouncer", "bouncer", "activity", "--cwd", cwd, "--project",
               "--as", "tmux", (char *)NULL);
    }
    _exit(127);
}

/* ---- the cache file -------------------------------------------------- */

typedef struct { const char *p; size_t n; } str;

static char *buf;
static size_t len, pos;

static int word(const char *w) {
    size_t n = strlen(w);
    if (pos + n + 1 > len || memcmp(buf + pos, w, n) != 0) return 0;
    if (buf[pos + n] != ' ' && buf[pos + n] != '\n') return 0;
    pos += n + 1;
    return 1;
}

static int num(long long *v) {
    char *end;
    if (pos >= len) return 0;
    errno = 0;
    *v = strtoll(buf + pos, &end, 10);
    if (errno || end == buf + pos || end >= buf + len) return 0;
    pos = (size_t)(end - buf);
    if (buf[pos] != ' ' && buf[pos] != '\n') return 0;
    pos++;
    return 1;
}

/* `<name> <len> <bytes>\n` */
static int field(const char *name, str *out) {
    long long n;
    if (!word(name) || !num(&n) || n < 0 || pos + (size_t)n + 1 > len)
        return 0;
    out->p = buf + pos;
    out->n = (size_t)n;
    pos += (size_t)n;
    if (buf[pos] != '\n') return 0;
    pos++;
    return 1;
}

static int line(const char *exact) {
    size_t n = strlen(exact);
    if (pos + n + 1 > len || memcmp(buf + pos, exact, n) != 0 ||
        buf[pos + n] != '\n') return 0;
    pos += n + 1;
    return 1;
}

static char *cpath(void) {
    const char *home = getenv("HOME");
    uint64_t h = 0xcbf29ce484222325ULL;
    const char *parts[3] = {kind, cwd, width_arg};
    int n = width_arg ? 3 : 2;
    for (int i = 0; i < n; i++) {
        if (i) { h ^= 0; h *= 0x100000001b3ULL; }
        for (const unsigned char *s = (const unsigned char *)parts[i]; *s; s++) {
            h ^= *s;
            h *= 0x100000001b3ULL;
        }
    }
    if (!home) return NULL;
    char *p = malloc(strlen(home) + 64);
    if (p) sprintf(p, "%s/.cache/bouncer/badge/%016llx", home,
                   (unsigned long long)h);
    return p;
}

static int slurp(const char *path, char **out, size_t *n) {
    int fd = open(path, O_RDONLY);
    struct stat st;
    if (fd < 0) return 0;
    if (fstat(fd, &st) != 0 || st.st_size > (1 << 22)) { close(fd); return 0; }
    *out = malloc((size_t)st.st_size + 1);
    ssize_t got = *out ? read(fd, *out, (size_t)st.st_size) : -1;
    close(fd);
    if (got != st.st_size) return 0;
    *n = (size_t)got;
    (*out)[*n] = 0;
    return 1;
}

/* Is every recorded file as it was? `S` stat and `L` lstat: a folder by
 * type and inode (what is in it did not matter), anything else by type,
 * mtime, size, inode and ctime. `D` a listed folder: all of those. */
static int deps_ok(void) {
    while (word("dep")) {
        char how = buf[pos];
        long long present, mode, mt, size, ino, ct;
        str p;
        if ((how != 'S' && how != 'L' && how != 'D') || pos + 2 > len)
            return 0;
        pos += 2;
        if (!num(&present) || !num(&mode) || !num(&mt) || !num(&size) ||
            !num(&ino) || !num(&ct) || !field("p", &p))
            return 0;
        char path[4096];
        if (p.n >= sizeof path || memchr(p.p, 0, p.n)) return 0;
        memcpy(path, p.p, p.n);
        path[p.n] = 0;
        struct stat st;
        int r = how == 'L' ? lstat(path, &st) : stat(path, &st);
        if (r != 0) {
            if (present) return 0;
            continue;
        }
        if (!present) return 0;
        if ((long long)(st.st_mode & S_IFMT) != mode ||
            (long long)st.st_ino != ino)
            return 0;
        if (how != 'D' && S_ISDIR(st.st_mode)) continue;
        long long smt = (long long)MTIME(st).tv_sec * 1000000000LL +
                        MTIME(st).tv_nsec;
        long long sct = (long long)CTIME(st).tv_sec * 1000000000LL +
                        CTIME(st).tv_nsec;
        if (smt != mt || st.st_size != size || sct != ct) return 0;
    }
    return 1;
}

/* ---- one log line, read as Python's json.loads + row.get would ------- */

typedef struct {
    const char *s, *e;   /* the line */
    int bad;             /* anything this reader is not sure of */
} js;

static void ws(js *j) {
    while (j->s < j->e && (*j->s == ' ' || *j->s == '\t' || *j->s == '\n' ||
                           *j->s == '\r'))
        j->s++;
}

static int lit(js *j, const char *w) {
    size_t n = strlen(w);
    if ((size_t)(j->e - j->s) < n || memcmp(j->s, w, n) != 0) return 0;
    j->s += n;
    return 1;
}

/* A string. With out non-NULL, its value decoded into out (ASCII only;
 * anything else marks the line `bad`). */
static int jstr(js *j, char *out, size_t cap, size_t *outn) {
    size_t n = 0;
    if (j->s >= j->e || *j->s != '"') return 0;
    j->s++;
    while (j->s < j->e) {
        unsigned char c = (unsigned char)*j->s++;
        unsigned cp;
        if (c == '"') { if (outn) *outn = n; return 1; }
        if (c < 0x20) return 0;               /* strict json: invalid */
        if (c == '\\') {
            if (j->s >= j->e) return 0;
            c = (unsigned char)*j->s++;
            switch (c) {
            case '"': case '\\': case '/': cp = c; break;
            case 'b': cp = '\b'; break;
            case 'f': cp = '\f'; break;
            case 'n': cp = '\n'; break;
            case 'r': cp = '\r'; break;
            case 't': cp = '\t'; break;
            case 'u':
                if (j->e - j->s < 4) return 0;
                cp = 0;
                for (int i = 0; i < 4; i++) {
                    char h = *j->s++;
                    cp <<= 4;
                    if (h >= '0' && h <= '9') cp |= (unsigned)(h - '0');
                    else if (h >= 'a' && h <= 'f') cp |= (unsigned)(h - 'a' + 10);
                    else if (h >= 'A' && h <= 'F') cp |= (unsigned)(h - 'A' + 10);
                    else return 0;
                }
                break;
            default: return 0;
            }
        } else {
            cp = c;
        }
        if (out) {
            if (cp == 0 || cp >= 0x80 || n + 1 >= cap) {
                j->bad = 1;
                out = NULL;
            }
            else out[n++] = (char)cp;
        }
    }
    return 0;
}

static int jvalue(js *j, int depth);

static int jnum(js *j) {
    const char *s = j->s;
    if (lit(j, "NaN") || lit(j, "Infinity") || lit(j, "-Infinity")) return 1;
    if (j->s < j->e && *j->s == '-') j->s++;
    if (j->s >= j->e) return 0;
    if (*j->s == '0') j->s++;
    else if (*j->s >= '1' && *j->s <= '9')
        while (j->s < j->e && *j->s >= '0' && *j->s <= '9') j->s++;
    else return 0;
    if (j->s < j->e && *j->s == '.') {
        j->s++;
        if (j->s >= j->e || *j->s < '0' || *j->s > '9') return 0;
        while (j->s < j->e && *j->s >= '0' && *j->s <= '9') j->s++;
    }
    if (j->s < j->e && (*j->s == 'e' || *j->s == 'E')) {
        j->s++;
        if (j->s < j->e && (*j->s == '+' || *j->s == '-')) j->s++;
        if (j->s >= j->e || *j->s < '0' || *j->s > '9') return 0;
        while (j->s < j->e && *j->s >= '0' && *j->s <= '9') j->s++;
    }
    return j->s > s;
}

static int jvalue(js *j, int depth) {
    if (depth > 200) { j->bad = 1; return 0; }
    ws(j);
    if (j->s >= j->e) return 0;
    char c = *j->s;
    if (c == '"') return jstr(j, NULL, 0, NULL);
    if (c == '{' || c == '[') {
        char close = c == '{' ? '}' : ']';
        j->s++;
        ws(j);
        if (j->s < j->e && *j->s == close) { j->s++; return 1; }
        for (;;) {
            if (c == '{') {
                ws(j);
                if (!jstr(j, NULL, 0, NULL)) return 0;
                ws(j);
                if (j->s >= j->e || *j->s != ':') return 0;
                j->s++;
            }
            if (!jvalue(j, depth + 1)) return 0;
            ws(j);
            if (j->s >= j->e) return 0;
            if (*j->s == ',') { j->s++; continue; }
            if (*j->s == close) { j->s++; return 1; }
            return 0;
        }
    }
    if (lit(j, "true") || lit(j, "false") || lit(j, "null")) return 1;
    return jnum(j);
}

enum { ABSENT, STRING, OTHER };

/* Parse one line. Returns 0 if Python would skip it (not JSON), 1 if it
 * is a row; sets *bad when this reader cannot be sure. */
static int row(const char *s, const char *e, char *dec, int *dk,
               char *tool, int *tk, int *bad) {
    js j = {s, e, 0};
    *dk = *tk = ABSENT;
    ws(&j);
    if (j.s >= j.e) return 0;
    if (*j.s != '{') {
        /* JSON but not an object: row.get() would raise. */
        js k = j;
        if (jvalue(&k, 0)) { ws(&k); if (k.s == k.e) { *bad = 1; return 1; } }
        return 0;
    }
    j.s++;
    ws(&j);
    if (j.s < j.e && *j.s == '}') { j.s++; goto done; }
    for (;;) {
        char key[32];
        size_t kn;
        ws(&j);
        int was_bad = j.bad;
        if (!jstr(&j, key, sizeof key, &kn)) return 0;
        int long_key = j.bad && !was_bad;
        j.bad = was_bad;
        ws(&j);
        if (j.s >= j.e || *j.s != ':') return 0;
        j.s++;
        ws(&j);
        int which = 0;
        if (!long_key && kn == 8 && memcmp(key, "decision", 8) == 0) which = 1;
        if (!long_key && kn == 4 && memcmp(key, "tool", 4) == 0) which = 2;
        if (which && j.s < j.e && *j.s == '"') {   /* last one wins */
            size_t n;
            char *dst = which == 1 ? dec : tool;
            int before = j.bad;
            if (!jstr(&j, dst, 64, &n)) return 0;
            if (j.bad && !before) { *bad = 1; j.bad = before; }
            dst[n] = 0;
            *(which == 1 ? dk : tk) = STRING;
        } else {
            if (!jvalue(&j, 0)) return 0;
            if (which) *(which == 1 ? dk : tk) = OTHER;
        }
        ws(&j);
        if (j.s >= j.e) return 0;
        if (*j.s == ',') { j.s++; continue; }
        if (*j.s == '}') { j.s++; break; }
        return 0;
    }
done:
    ws(&j);
    if (j.s != j.e) return 0;
    if (j.bad) *bad = 1;
    return 1;
}

static const char *tool_char(const char *t) {
    static const char *names[] = {"Bash", "Write", "Edit", "Read", "Glob",
        "Grep", "Task", "WebFetch", "WebSearch"};
    static const char *chars[] = {"B", "W", "E", "R", "G", "G", "T", "F",
                                  "S"};
    char cap[64];
    size_t n = strlen(t);
    for (size_t i = 0; i < n; i++) {
        char c = t[i];
        if (i == 0) cap[i] = (c >= 'a' && c <= 'z') ? (char)(c - 32) : c;
        else cap[i] = (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
    }
    cap[n] = 0;
    for (int i = 0; i < 9; i++) if (strcmp(cap, names[i]) == 0) return chars[i];
    for (int i = 0; i < 9; i++) if (strcmp(t, names[i]) == 0) return chars[i];
    return "?";
}

/* Python's str.splitlines() also breaks on these (\r \v \f \x1c-\x1e,
 * U+0085, U+2028, U+2029). Any of them here means: let Python read it. */
static int odd_bytes(const char *s, const char *e) {
    const unsigned char *p = (const unsigned char *)s,
                        *q = (const unsigned char *)e;
    for (; p < q; p++) {
        if (*p == '\r' || *p == 0x0b || *p == 0x0c ||
            (*p >= 0x1c && *p <= 0x1e))
            return 1;
        if (*p == 0xc2 && p + 1 < q && p[1] == 0x85) return 1;
        if (*p == 0xe2 && p + 2 < q && p[1] == 0x80 &&
            (p[2] == 0xa8 || p[2] == 0xa9))
            return 1;
    }
    return 0;
}

/* ---- main ------------------------------------------------------------ */

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: bouncer-badge profile <cwd> | "
                        "activity <cwd> [width]\n");
        return 2;
    }
    kind = argv[1];
    cwd = argv[2];
    width_arg = argc > 3 ? argv[3] : NULL;
    if (strcmp(kind, "profile") != 0 && strcmp(kind, "activity") != 0)
        return 2;
    int is_act = kind[0] == 'a';
    if (!is_act && width_arg) return 2;
    if (width_arg) {
        char *end;
        long w = strtol(width_arg, &end, 10);
        if (*end || end == width_arg || w < -1000 || w > 1000) python();
    }

    char *path = cpath();
    if (!path || !slurp(path, &buf, &len)) python();
    pos = 0;
    str c, out;
    if (!line(VERSION) || !field("cwd", &c) || c.n != strlen(cwd) ||
        memcmp(c.p, cwd, c.n) != 0)
        python();
    if (!line(is_act ? "kind activity" : "kind profile")) python();
    long long width = 0;                /* as Python will use it */
    if (is_act && (!word("width") || !num(&width))) python();
    if (!deps_ok() || !field("out", &out)) python();

    if (line("mode fixed")) {
        if (!line("end")) python();
        fwrite(out.p, 1, out.n, stdout);
        return 0;
    }
    str logp, reset, brk;
    str cd[MAXCOLORS], cs[MAXCOLORS];
    int nc = 0;
    if (!line("mode strip") || !field("log", &logp) ||
        !field("reset", &reset) || !field("brk", &brk))
        python();
    while (nc < MAXCOLORS && field("color", &cd[nc])) {
        if (!field("style", &cs[nc])) python();
        nc++;
    }
    if (!line("end")) python();
    /* Python adds a row, then stops at `width`: never fewer than one. */
    long long want = width < 1 ? 1 : width;

    char lpath[4096];
    if (logp.n >= sizeof lpath) python();
    memcpy(lpath, logp.p, logp.n);
    lpath[logp.n] = 0;

    /* The tail of the log, enough for `width` rows. */
    int fd = open(lpath, O_RDONLY);
    if (fd < 0) {
        if (errno == ENOENT) { fwrite(out.p, 1, out.n, stdout); return 0; }
        python();
    }
    struct stat st;
    if (fstat(fd, &st) != 0) python();
    off_t size = st.st_size, chunk = 65536;
    char *data = NULL;
    size_t dn = 0;
    static char decs[1024][64], tools[1024][64];
    int found = 0;
    for (;;) {
        off_t start = size > chunk ? size - chunk : 0;
        free(data);
        dn = (size_t)(size - start);
        data = malloc(dn + 1);
        if (!data || pread(fd, data, dn, start) != (ssize_t)dn) python();
        const char *s = data, *e = data + dn;
        if (start > 0) {                    /* first line may be partial */
            const char *nl = memchr(s, '\n', dn);
            if (!nl) { if (chunk >= size) python(); chunk *= 4; continue; }
            s = nl + 1;
        }
        if (odd_bytes(s, e)) python();
        found = 0;
        const char *end = e;
        while (end > s && found < want) {
            const char *b = end;
            while (b > s && b[-1] != '\n') b--;
            const char *le = end;
            /* skip whitespace-only lines */
            const char *q = b;
            while (q < le && (*q == ' ' || *q == '\t' || *q == '\n')) q++;
            if (q < le) {
                char dec[64] = "", tool[64] = "";
                int dk, tk, bad = 0;
                if (row(b, le, dec, &dk, tool, &tk, &bad)) {
                    if (bad || dk == OTHER) python();
                    for (char *p = dec; *p; p++)
                        if (*p >= 'a' && *p <= 'z') *p = (char)(*p - 32);
                    if (dk == STRING && dec[0] && strcmp(dec, "PENDING") &&
                        strcmp(dec, "SKIP")) {
                        if (tk == OTHER && strcmp(dec, "BREAK") != 0)
                            python();              /* Python would crash */
                        if (found >= 1024) python();
                        strcpy(decs[found], dec);
                        strcpy(tools[found], tk == STRING ? tool : "?");
                        found++;
                    }
                }
            }
            end = b > s ? b - 1 : s;
        }
        if (found >= want || start == 0) break;
        if (chunk >= size) break;
        chunk *= 4;
    }
    close(fd);
    if (found == 0) { fwrite(out.p, 1, out.n, stdout); return 0; }
    for (int i = 0; i < found; i++) {
        if (strcmp(decs[i], "BREAK") == 0) {
            fwrite(brk.p, 1, brk.n, stdout);
            continue;
        }
        const char *ch = tool_char(tools[i]);
        str style = {"", 0};
        for (int k = 0; k < nc; k++)
            if (cd[k].n == strlen(decs[i]) &&
                memcmp(cd[k].p, decs[i], cd[k].n) == 0)
                style = cs[k];
        fwrite(style.p, 1, style.n, stdout);
        fputs(ch, stdout);
        if (style.n) fwrite(reset.p, 1, reset.n, stdout);
    }
    return 0;
}
