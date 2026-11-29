/*
 * SignDrop Guard decision logic. See decision.h for the rules.
 * No library calls: this file is compiled into a kernel driver as well.
 */
#include "decision.h"

/* ASCII-only case folding. Every folder compared against is ASCII, and the
 * driver compares normalized names (each existing folder as it's stored on
 * disk), so a look-alike non-ASCII name is a different folder. */
static sd_wchar fold(sd_wchar c)
{
    return (c >= 'A' && c <= 'Z') ? (sd_wchar)(c + ('a' - 'A')) : c;
}

static sd_u32 ascii_len(const char *s)
{
    sd_u32 n = 0;
    while (s[n] != '\0') {
        n++;
    }
    return n;
}

/* Does `s` start with the ASCII `prefix`, ignoring case? */
static int starts_with(sd_str s, const char *prefix)
{
    sd_u32 n = ascii_len(prefix);
    sd_u32 i;
    if (s.buf == 0 || s.len < n) {
        return 0;
    }
    for (i = 0; i < n; i++) {
        if (fold(s.buf[i]) != fold((sd_wchar)(unsigned char)prefix[i])) {
            return 0;
        }
    }
    return 1;
}

static int starts_with_any(sd_str s, const char *const *prefixes, sd_u32 count)
{
    sd_u32 i;
    for (i = 0; i < count; i++) {
        if (starts_with(s, prefixes[i])) {
            return 1;
        }
    }
    return 0;
}

int sd_disposition_writes(sd_u32 disposition)
{
    /* Everything except a plain open can create or replace a file. */
    return disposition <= SD_FILE_OVERWRITE_IF && disposition != SD_FILE_OPEN;
}

int sd_disposition_may_create(sd_u32 disposition)
{
    /* FILE_OVERWRITE only ever replaces an existing file, whose security
     * descriptor it keeps. */
    return disposition == SD_FILE_SUPERSEDE || disposition == SD_FILE_CREATE ||
           disposition == SD_FILE_OPEN_IF || disposition == SD_FILE_OVERWRITE_IF;
}

int sd_name_is_dll(sd_str final_component)
{
    /* "hid.dll", "hid.dll::$DATA" and "hid.dll:x" all write hid.dll's data
     * (or a stream of it): judge the part before the first ':'. */
    sd_u32 end = 0;
    sd_str tail;
    if (final_component.buf == 0) {
        return 0;
    }
    while (end < final_component.len && final_component.buf[end] != ':') {
        end++;
    }
    if (end < 4) {
        return 0;
    }
    tail.buf = final_component.buf + (end - 4);
    tail.len = 4;
    return starts_with(tail, ".dll");
}

static const char *const INK_DIRS[] = {
    "\\Program Files\\Common Files\\microsoft shared\\ink\\",
    "\\Program Files (x86)\\Common Files\\microsoft shared\\ink\\",
};

int sd_is_ink_dir(sd_str parent_dir)
{
    /* The folder itself and anything under it. */
    return starts_with_any(parent_dir, INK_DIRS, (sd_u32)(sizeof(INK_DIRS) / sizeof(INK_DIRS[0])));
}

/* Folders only administrators, SYSTEM and TrustedInstaller may add to. */
static const char *const PROTECTED[] = {
    "\\Windows\\System32\\",
    "\\Windows\\SysWOW64\\",
    "\\Windows\\WinSxS\\",
    "\\Program Files\\",
    "\\Program Files (x86)\\",
    "\\ProgramData\\Microsoft\\Windows Defender\\",
};

int sd_in_protected_root(sd_str parent_dir)
{
    return starts_with_any(parent_dir, PROTECTED, (sd_u32)(sizeof(PROTECTED) / sizeof(PROTECTED[0])));
}

/* Folders inside those that every user may already write to (the
 * well-known list from AppLocker research). A user-owned file there gains
 * nobody anything. */
static const char *const USER_WRITABLE[] = {
    "\\Windows\\System32\\Microsoft\\Crypto\\RSA\\MachineKeys\\",
    "\\Windows\\System32\\spool\\drivers\\color\\",
    "\\Windows\\System32\\spool\\PRINTERS\\",
    "\\Windows\\System32\\spool\\SERVERS\\",
    "\\Windows\\System32\\Tasks\\",
    "\\Windows\\System32\\Tasks_Migrated\\",
    "\\Windows\\System32\\com\\dmp\\",
    "\\Windows\\System32\\FxsTmp\\",
    "\\Windows\\SysWOW64\\Tasks\\",
    "\\Windows\\SysWOW64\\com\\dmp\\",
    "\\Windows\\SysWOW64\\FxsTmp\\",
};

int sd_in_user_writable(sd_str parent_dir)
{
    return starts_with_any(parent_dir, USER_WRITABLE, (sd_u32)(sizeof(USER_WRITABLE) / sizeof(USER_WRITABLE[0])));
}

#define NT_AUTHORITY 5u
#define CREATOR_AUTHORITY 3u

int sd_sid_trusted(const sd_sid *sid)
{
    if (sid == 0 || sid->authority != NT_AUTHORITY || sid->count == 0) {
        return 0;
    }
    /* SYSTEM, LOCAL SERVICE, NETWORK SERVICE. */
    if (sid->count == 1 && (sid->sub[0] == 18 || sid->sub[0] == 19 || sid->sub[0] == 20)) {
        return 1;
    }
    /* BUILTIN\Administrators. */
    if (sid->count == 2 && sid->sub[0] == 32 && sid->sub[1] == 544) {
        return 1;
    }
    /* NT SERVICE\*, TrustedInstaller among them: set up by administrators. */
    if (sid->sub[0] == 80) {
        return 1;
    }
    return 0;
}

int sd_sid_placeholder(const sd_sid *sid)
{
    /* CREATOR OWNER and CREATOR GROUP only describe what children inherit. */
    return sid != 0 && sid->authority == CREATOR_AUTHORITY && sid->count == 1 &&
           (sid->sub[0] == 0 || sid->sub[0] == 1);
}

int sd_sid_is_trusted_installer(const sd_sid *sid)
{
    static const sd_u32 TI[6] = {80u, 956008885u, 3418522649u, 1831038044u, 1853292631u, 2271478464u};
    sd_u32 i;
    if (sid == 0 || sid->authority != NT_AUTHORITY || sid->count != 6) {
        return 0;
    }
    for (i = 0; i < 6; i++) {
        if (sid->sub[i] != TI[i]) {
            return 0;
        }
    }
    return 1;
}

int sd_ace_grants_untrusted_write(unsigned char ace_type, unsigned char ace_flags, sd_u32 mask,
                                  const sd_sid *sid)
{
    if (ace_type != SD_ACCESS_ALLOWED_ACE_TYPE && ace_type != SD_ACCESS_ALLOWED_CALLBACK_ACE_TYPE) {
        return 0; /* deny entries only take rights away */
    }
    if (ace_flags & SD_INHERIT_ONLY_ACE) {
        return 0; /* applies to children, not to this object */
    }
    if ((mask & SD_WRITE_RIGHTS) == 0) {
        return 0;
    }
    if (sd_sid_placeholder(sid)) {
        return 0;
    }
    return !sd_sid_trusted(sid);
}

sd_u32 sd_effective_mode(sd_u32 configured)
{
    return configured <= SD_MODE_ENFORCE_ALL ? configured : SD_MODE_AUDIT;
}

static sd_action act(sd_rule rule, int enforced)
{
    sd_action a;
    a.rule = rule;
    a.verdict = enforced ? SD_BLOCK : SD_AUDIT;
    return a;
}

static const sd_action ALLOW = {SD_ALLOW, SD_RULE_NONE};

static int protected_target(sd_str parent_dir)
{
    return sd_in_protected_root(parent_dir) && !sd_in_user_writable(parent_dir);
}

sd_action sd_decide_create(const sd_create *c, sd_u32 mode)
{
    mode = sd_effective_mode(mode);
    if (c == 0) {
        return ALLOW;
    }
    /* Rule A: any caller but Windows servicing. */
    if (!c->servicing && !c->is_directory && sd_disposition_writes(c->disposition) &&
        sd_is_ink_dir(c->parent_dir) && sd_name_is_dll(c->final_component)) {
        return act(SD_RULE_INK_DLL, mode >= SD_MODE_ENFORCE_INK);
    }
    /* Rule B: kernel-mode creates only. An administrator's installer granting
     * Users write to its own folder is a user-mode create, and theirs to make. */
    if (c->kernel_mode && sd_disposition_may_create(c->disposition) && protected_target(c->parent_dir) &&
        (c->owner_untrusted || c->dacl_untrusted_write)) {
        return act(SD_RULE_UNTRUSTED_SD, mode >= SD_MODE_ENFORCE_ALL);
    }
    return ALLOW;
}

sd_action sd_decide_set_security(const sd_set_security *s, sd_u32 mode)
{
    mode = sd_effective_mode(mode);
    if (s == 0) {
        return ALLOW;
    }
    if (s->kernel_mode && s->sets_owner_or_dacl && protected_target(s->parent_dir) &&
        (s->owner_untrusted || s->dacl_untrusted_write)) {
        return act(SD_RULE_UNTRUSTED_SD, mode >= SD_MODE_ENFORCE_ALL);
    }
    return ALLOW;
}

const char *sd_rule_tag(sd_rule rule)
{
    if (rule == SD_RULE_INK_DLL) {
        return "ink-dll";
    }
    if (rule == SD_RULE_UNTRUSTED_SD) {
        return "untrusted-sd";
    }
    return "none";
}
