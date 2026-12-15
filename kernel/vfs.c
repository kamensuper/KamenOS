/* KamenOS - virtual filesystem: path normalisation and mount routing on top of FalsFS */
#include "desk.h"

mount_t mounts[4]; int nmounts;

void vfs_mount(const char *prefix, ffs_t *fs) {
    for (int i = 0; i < nmounts; i++) if (!strcmp(mounts[i].prefix, prefix)) { mounts[i].fs = fs; return; }
    if (nmounts == ARRAY_LEN(mounts)) return;
    if (strcmp(prefix, "/")) vfs_mkdir(prefix);              /* the mount point is a real folder on the parent volume */
    strlcpy(mounts[nmounts].prefix, prefix, sizeof mounts[0].prefix); mounts[nmounts++].fs = fs;
}
void vfs_norm(char *out, size_t cap, const char *cwd, const char *path) {
    if (!cap) return;
    /* Resolve into scratch space: out may be cwd, and a final .. may shorten a long path. */
    char tmp[512]; size_t n = 0;
    const char *parts[] = { path[0] != '/' && cwd ? cwd : "", path };
    for (int i = 0; i < 2; i++) {
        const char *p = parts[i];
        while (*p) {
            while (*p == '/') p++;
            const char *start = p; while (*p && *p != '/') p++;
            size_t len = (size_t)(p - start);
            if (!len || (len == 1 && *start == '.')) continue;
            if (len == 2 && start[0] == '.' && start[1] == '.') {
                while (n && tmp[--n] != '/') {}
                continue;
            }
            if (n + len + 2 > sizeof tmp) { out[0] = 0; return; }
            tmp[n++] = '/'; memcpy(tmp + n, start, len); n += len;
        }
    }
    if (!n) tmp[n++] = '/';
    if (n >= cap) { out[0] = 0; return; }
    memcpy(out, tmp, n); out[n] = 0;
}
static bool contains_path(const char *dir, const char *p) {
    size_t l = strlen(dir);
    while (l > 1 && dir[l - 1] == '/') l--;
    return !strncmp(dir, p, l) && (l == 1 || !p[l] || p[l] == '/');
}
bool vfs_holds_mount(const char *p) {
    for (int i = 0; i < nmounts; i++) if (contains_path(p, mounts[i].prefix)) return true;
    return false;
}
static ffs_t *route(const char *p, const char **sub) {
    if (*p != '/' || strstr(p, "//")) return NULL;
    ffs_t *best = NULL; size_t bl = 0; *sub = p;
    for (int i = 0; i < nmounts; i++) {
        size_t l = strlen(mounts[i].prefix);
        if (l == 1) { if (!best) { best = mounts[i].fs; *sub = p; } continue; }
        if (!strncmp(p, mounts[i].prefix, l) && (p[l] == '/' || !p[l]) && l > bl) { best = mounts[i].fs; bl = l; *sub = p[l] ? p + l : "/"; }
    }
    return best && best->dev->failed ? NULL : best;
}
bool name_ok(const char *s) { return *s && !strchr(s, '/') && strlen(s) <= FFS_NAME_MAX && strcmp(s, ".") && strcmp(s, ".."); }      /* usable as the name of a new file or folder */
const char *path_base(const char *p) { const char *s = strrchr(p, '/'); return s ? s + 1 : p; }
const char *path_ext(const char *p) { const char *b = path_base(p), *d = strrchr(b, '.'); return d && d != b ? d + 1 : ""; }

int vfs_stat(const char *p, ffs_stat_t *st) { const char *s; ffs_t *f = route(p, &s); return f ? ffs_stat(f, s, st) : FFS_ENOENT; }
int vfs_mkdir(const char *p) { const char *s; ffs_t *f = route(p, &s); return f ? ffs_create(f, s, FFS_T_DIR) : FFS_ENOENT; }
int vfs_readdir(const char *p, u32 *cur, struct ffs_dirent *de) { const char *s; ffs_t *f = route(p, &s); return f ? ffs_readdir(f, s, cur, de) : FFS_ENOENT; }
int vfs_unlink(const char *p) {
    const char *s; ffs_t *f = route(p, &s);
    for (int i = 0; i < nmounts; i++) if (!strcmp(mounts[i].prefix, p)) return FFS_EINVAL;       /* mount points stay */
    return f ? ffs_unlink(f, s) : FFS_ENOENT;
}
int vfs_rename(const char *a, const char *b) {
    if (vfs_holds_mount(a)) return FFS_EINVAL;
    const char *sa, *sb; ffs_t *fa = route(a, &sa), *fb = route(b, &sb);
    if (!fa || !fb) return FFS_ENOENT;
    if (fa == fb) return ffs_rename(fa, sa, sb);
    int r = vfs_copy(a, b);                                   /* across volumes: copy, then remove the source */
    return r ? r : vfs_rm_r(a);
}
void *vfs_read_all(const char *p, u32 *len) {
    const char *s; ffs_t *f = route(p, &s); ffs_stat_t st;
    if (!f || ffs_stat(f, s, &st) || st.type != FFS_T_FILE || st.size > (64u << 20)) return NULL;
    u8 *buf = kmalloc_try(st.size + 1);
    if (!buf) return NULL;
    i64 n = ffs_read(f, s, 0, buf, st.size);
    if (n != (i64)st.size) { kfree(buf); return NULL; }
    buf[n] = 0;
    if (len) *len = (u32)n;
    return buf;
}
/* All or nothing: when this fails, a file that existed still holds what it held before, and a file that did not exist is not left behind. */
int vfs_write_all(const char *p, const void *d, u32 len) {
    const char *s; ffs_t *f = route(p, &s); ffs_stat_t st;
    if (!f) return FFS_ENOENT;
    int r = ffs_stat(f, s, &st);
    if (!r) return st.type == FFS_T_FILE ? ffs_replace(f, s, d, len) : FFS_EISDIR;
    if (r != FFS_ENOENT) return r;
    if ((r = ffs_create(f, s, FFS_T_FILE))) return r;
    i64 w = len ? ffs_write(f, s, 0, d, len) : 0;
    r = w == (i64)len ? 0 : w < 0 ? (int)w : FFS_ENOSPC;
    if (r) ffs_unlink(f, s);
    return r;
}
int vfs_append(const char *p, const void *d, u32 len) {
    const char *s; ffs_t *f = route(p, &s); ffs_stat_t st;
    if (!f) return FFS_ENOENT;
    int r = ffs_stat(f, s, &st);
    if (r == FFS_ENOENT) { r = ffs_create(f, s, FFS_T_FILE); st.size = 0; st.type = FFS_T_FILE; }
    if (r) return r;
    if (st.type != FFS_T_FILE) return FFS_EISDIR;
    i64 w = ffs_write(f, s, st.size, d, len);
    return w == (i64)len ? 0 : w < 0 ? (int)w : FFS_ENOSPC;
}
static int walk(const char *a, const char *b, int depth) {      /* b == NULL: remove a; otherwise copy a to b */
    ffs_stat_t st; int r = vfs_stat(a, &st);
    if (r) return r;
    if (depth > 24) return FFS_EINVAL;
    if (st.type != FFS_T_DIR) {
        if (!b) return vfs_unlink(a);
        u32 len; void *d = vfs_read_all(a, &len);
        if (!d) return FFS_EIO;
        r = vfs_write_all(b, d, len);
        kfree(d);
        return r;
    }
    if (b) {
        r = vfs_mkdir(b);
        if (r == FFS_EEXIST) {
            if ((r = vfs_stat(b, &st))) return r;
            if (st.type != FFS_T_DIR) return FFS_ENOTDIR;
        } else if (r) return r;
    }
    char *pa = kmalloc(1024), *pb = pa + 512; u32 cur = 0; struct ffs_dirent de;
    for (r = 0; !r;) {
        if (!b) cur = 0;                                         /* removal empties the slot just visited, so restart */
        int found = vfs_readdir(a, &cur, &de);
        if (found != 1) { r = found; break; }
        if (ksnprintf(pa, 512, "%s/%s", strcmp(a, "/") ? a : "", de.name) >= 512 ||
            (b && ksnprintf(pb, 512, "%s/%s", strcmp(b, "/") ? b : "", de.name) >= 512)) { r = FFS_EINVAL; break; }
        r = walk(pa, b ? pb : NULL, depth + 1);
    }
    kfree(pa);
    if (r) return r;
    return b ? 0 : vfs_unlink(a);
}
int vfs_copy(const char *a, const char *b) {
    if (contains_path(a, b)) return FFS_EINVAL;      /* never copy a folder into itself */
    return walk(a, b, 0);
}
int vfs_rm_r(const char *p) { return vfs_holds_mount(p) ? FFS_EINVAL : walk(p, NULL, 0); }
int vfs_statfs(const char *p, u64 *total, u64 *avail) {
    const char *s; ffs_t *f = route(p, &s);
    if (!f) return FFS_ENOENT;
    *total = f->sb.total_blocks * FFS_BS; *avail = f->sb.free_blocks * FFS_BS;
    return 0;
}
int vfs_sync(void) {
    int err = 0;
    for (int i = 0; i < nmounts; i++) if (mounts[i].fs && ffs_sync(mounts[i].fs)) err = FFS_EIO;
    return err;
}
