/*
 * SignDrop Guard: what to do about one file operation.
 *
 * Pure logic with no kernel headers, so the same file builds into the
 * driver and into a user-mode test program on any OS. The driver unpacks
 * what it sees (names, SIDs, the security descriptor) into these types and
 * acts on the verdict; everything that decides lives here.
 *
 * Two rules:
 *
 *   A. Ink-folder DLL. Nothing but Windows servicing writes DLLs into
 *      Common Files\microsoft shared\ink. SignDrop's public code redirects
 *      the CLFS authentication file there as hid.dll, which consent.exe then
 *      loads as SYSTEM. Any create that would write a DLL under that folder,
 *      by any caller except NT SERVICE\TrustedInstaller, matches.
 *
 *   B. Untrusted security descriptor in a protected folder. SignDrop's
 *      primitive is a privileged file creation, at a path the attacker picks,
 *      carrying the attacker's own security descriptor (CLFS gives the
 *      authentication file the log's security attributes). So: a kernel-mode
 *      create, or a kernel-mode change of security, that would leave a file
 *      in System32, Program Files and the like owned by, or writable by, an
 *      account that isn't an administrator, matches. This is the rule meant
 *      to catch variants that redirect somewhere other than the ink folder.
 *
 * Modes (HKLM\SYSTEM\CurrentControlSet\Services\sdguard\Parameters\Mode):
 *   0  audit: log what would be blocked, block nothing (the default)
 *   1  enforce rule A, audit rule B
 *   2  enforce both
 * Any other value is treated as audit, so a typo can't start blocking.
 */
#ifndef SDGUARD_DECISION_H
#define SDGUARD_DECISION_H

typedef unsigned short sd_wchar; /* UTF-16 code unit (WCHAR) */
typedef unsigned int sd_u32;
typedef unsigned long long sd_u64;

/* A counted UTF-16 string; `len` is in characters, not bytes. */
typedef struct sd_str {
    const sd_wchar *buf;
    sd_u32 len;
} sd_str;

#define SD_MAX_SUBAUTHORITIES 15

/* A SID, unpacked: S-1-<authority>-<sub[0]>-...-<sub[count-1]>. */
typedef struct sd_sid {
    sd_u64 authority;
    sd_u32 count;
    sd_u32 sub[SD_MAX_SUBAUTHORITIES];
} sd_sid;

enum {
    SD_MODE_AUDIT = 0,
    SD_MODE_ENFORCE_INK = 1,
    SD_MODE_ENFORCE_ALL = 2
};

/* NtCreateFile dispositions (the high byte of Create.Options). */
enum {
    SD_FILE_SUPERSEDE = 0,
    SD_FILE_OPEN = 1,
    SD_FILE_CREATE = 2,
    SD_FILE_OPEN_IF = 3,
    SD_FILE_OVERWRITE = 4,
    SD_FILE_OVERWRITE_IF = 5
};

/* ACE types and flags that matter here. */
#define SD_ACCESS_ALLOWED_ACE_TYPE 0x00
#define SD_ACCESS_ALLOWED_CALLBACK_ACE_TYPE 0x09
#define SD_INHERIT_ONLY_ACE 0x08

/* Rights that let someone change a file or what's in a folder. */
#define SD_WRITE_RIGHTS                                                            \
    (0x00000002u /* FILE_WRITE_DATA / FILE_ADD_FILE */ |                           \
     0x00000004u /* FILE_APPEND_DATA / FILE_ADD_SUBDIRECTORY */ |                  \
     0x00000040u /* FILE_DELETE_CHILD */ | 0x00010000u /* DELETE */ |              \
     0x00040000u /* WRITE_DAC */ | 0x00080000u /* WRITE_OWNER */ |                 \
     0x10000000u /* GENERIC_ALL */ | 0x40000000u /* GENERIC_WRITE */)

typedef enum sd_rule {
    SD_RULE_NONE = 0,
    SD_RULE_INK_DLL = 1,
    SD_RULE_UNTRUSTED_SD = 2
} sd_rule;

typedef enum sd_verdict {
    SD_ALLOW = 0,
    SD_AUDIT = 1,
    SD_BLOCK = 2
} sd_verdict;

typedef struct sd_action {
    sd_verdict verdict;
    sd_rule rule;
} sd_action;

/* One IRP_MJ_CREATE, as the driver saw it in pre-create. */
typedef struct sd_create {
    int kernel_mode;          /* RequestorMode == KernelMode */
    int servicing;            /* the caller's token has NT SERVICE\TrustedInstaller */
    int is_directory;         /* FILE_DIRECTORY_FILE */
    sd_u32 disposition;       /* SD_FILE_* */
    int owner_untrusted;      /* the caller's security descriptor names a non-admin owner */
    int dacl_untrusted_write; /* ...or its DACL lets a non-admin account write */
    sd_str parent_dir;        /* normalized, from the volume root: "\Program Files\...\" */
    sd_str final_component;   /* "hid.dll", possibly with ":stream" */
} sd_create;

/* One IRP_MJ_SET_SECURITY. */
typedef struct sd_set_security {
    int kernel_mode;
    int sets_owner_or_dacl;
    int owner_untrusted;
    int dacl_untrusted_write;
    sd_str parent_dir;
} sd_set_security;

/* Helpers, exported for the driver and the tests. */
int sd_disposition_writes(sd_u32 disposition);
int sd_disposition_may_create(sd_u32 disposition);
int sd_name_is_dll(sd_str final_component);
int sd_is_ink_dir(sd_str parent_dir);
int sd_in_protected_root(sd_str parent_dir);
int sd_in_user_writable(sd_str parent_dir);
int sd_sid_trusted(const sd_sid *sid);
int sd_sid_placeholder(const sd_sid *sid);
int sd_sid_is_trusted_installer(const sd_sid *sid);
int sd_ace_grants_untrusted_write(unsigned char ace_type, unsigned char ace_flags, sd_u32 mask,
                                  const sd_sid *sid);
sd_u32 sd_effective_mode(sd_u32 configured);

/* The verdicts. */
sd_action sd_decide_create(const sd_create *c, sd_u32 mode);
sd_action sd_decide_set_security(const sd_set_security *s, sd_u32 mode);

/* Short tag for logs: "ink-dll", "untrusted-sd". */
const char *sd_rule_tag(sd_rule rule);

#endif /* SDGUARD_DECISION_H */
