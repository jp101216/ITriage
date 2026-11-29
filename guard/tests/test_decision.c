/*
 * Unit tests for SignDrop Guard's decision logic, in user mode on any OS:
 *   cc -std=c11 -Wall -Wextra -Werror -I guard/src guard/src/decision.c guard/tests/test_decision.c -o test_decision && ./test_decision
 */
#include <stdio.h>
#include <string.h>
#include <uchar.h>

#include "decision.h"

static int failures = 0;
static int checks = 0;

#define CHECK(cond)                                                                    \
    do {                                                                               \
        checks++;                                                                      \
        if (!(cond)) {                                                                 \
            failures++;                                                                \
            fprintf(stderr, "%s:%d: FAILED: %s\n", __FILE__, __LINE__, #cond);         \
        }                                                                              \
    } while (0)

/* A counted string from a u"" literal. */
#define S(lit) ((sd_str){(const sd_wchar *)(lit), (sd_u32)(sizeof(lit) / sizeof(char16_t) - 1)})

static sd_sid sid(sd_u64 authority, sd_u32 count, const sd_u32 *sub)
{
    sd_sid s;
    memset(&s, 0, sizeof s);
    s.authority = authority;
    s.count = count;
    memcpy(s.sub, sub, count * sizeof(sd_u32));
    return s;
}

static const sd_u32 SYSTEM[] = {18};
static const sd_u32 ADMINS[] = {32, 544};
static const sd_u32 USERS[] = {32, 545};
static const sd_u32 TI[] = {80, 956008885u, 3418522649u, 1831038044u, 1853292631u, 2271478464u};
static const sd_u32 WINDEFEND[] = {80, 1913148863u, 3492339771u, 4165456960u, 2979953798u, 3487153223u};
static const sd_u32 DOMAIN_USER[] = {21, 1004336348u, 1177238915u, 682003330u, 1001};
static const sd_u32 EVERYONE[] = {0};
static const sd_u32 CREATOR_OWNER[] = {0};

static sd_create ink_create(sd_u32 disposition)
{
    sd_create c;
    memset(&c, 0, sizeof c);
    c.kernel_mode = 1;
    c.disposition = disposition;
    c.parent_dir = S(u"\\Program Files\\Common Files\\microsoft shared\\ink\\");
    c.final_component = S(u"hid.dll");
    return c;
}

static void test_names(void)
{
    CHECK(sd_name_is_dll(S(u"hid.dll")));
    CHECK(sd_name_is_dll(S(u"HID.DLL")));
    CHECK(sd_name_is_dll(S(u"hid.dll::$DATA")));
    CHECK(sd_name_is_dll(S(u"hid.dll:payload")));
    CHECK(!sd_name_is_dll(S(u"hid.dll.bak")));
    CHECK(!sd_name_is_dll(S(u"log.blf.cnpf")));
    CHECK(!sd_name_is_dll(S(u"dll")));
    CHECK(!sd_name_is_dll(S(u"")));

    CHECK(sd_is_ink_dir(S(u"\\Program Files\\Common Files\\microsoft shared\\ink\\")));
    CHECK(sd_is_ink_dir(S(u"\\PROGRAM FILES\\COMMON FILES\\MICROSOFT SHARED\\INK\\")));
    CHECK(sd_is_ink_dir(S(u"\\Program Files (x86)\\Common Files\\microsoft shared\\ink\\en-US\\")));
    CHECK(!sd_is_ink_dir(S(u"\\Program Files\\Common Files\\microsoft shared\\inkwell\\")));
    CHECK(!sd_is_ink_dir(S(u"\\Users\\pat\\ink\\")));

    CHECK(sd_in_protected_root(S(u"\\Windows\\System32\\")));
    CHECK(sd_in_protected_root(S(u"\\windows\\system32\\drivers\\")));
    CHECK(sd_in_protected_root(S(u"\\Program Files\\Vendor\\")));
    CHECK(sd_in_protected_root(S(u"\\ProgramData\\Microsoft\\Windows Defender\\Platform\\")));
    CHECK(!sd_in_protected_root(S(u"\\Users\\pat\\AppData\\Local\\Temp\\")));
    CHECK(!sd_in_protected_root(S(u"\\Windows\\Temp\\")));
    CHECK(!sd_in_protected_root(S(u"\\ProgramData\\Vendor\\")));
    CHECK(!sd_in_protected_root(S(u"\\Windows\\System32")) /* the folder's own entry has no trailing \ */);

    CHECK(sd_in_user_writable(S(u"\\Windows\\System32\\spool\\drivers\\color\\")));
    CHECK(sd_in_user_writable(S(u"\\Windows\\System32\\Tasks\\Microsoft\\")));
    CHECK(!sd_in_user_writable(S(u"\\Windows\\System32\\drivers\\")));
}

static void test_dispositions(void)
{
    CHECK(!sd_disposition_writes(SD_FILE_OPEN));
    CHECK(sd_disposition_writes(SD_FILE_CREATE) && sd_disposition_writes(SD_FILE_OPEN_IF) &&
          sd_disposition_writes(SD_FILE_SUPERSEDE) && sd_disposition_writes(SD_FILE_OVERWRITE) &&
          sd_disposition_writes(SD_FILE_OVERWRITE_IF));
    CHECK(!sd_disposition_writes(6) && !sd_disposition_writes(0xFF));
    CHECK(!sd_disposition_may_create(SD_FILE_OVERWRITE) && !sd_disposition_may_create(SD_FILE_OPEN));
    CHECK(sd_disposition_may_create(SD_FILE_OPEN_IF));
}

static void test_sids(void)
{
    sd_sid system = sid(5, 1, SYSTEM), admins = sid(5, 2, ADMINS), users = sid(5, 2, USERS);
    sd_sid ti = sid(5, 6, TI), defend = sid(5, 6, WINDEFEND), user = sid(5, 5, DOMAIN_USER);
    sd_sid everyone = sid(1, 1, EVERYONE), creator = sid(3, 1, CREATOR_OWNER);

    CHECK(sd_sid_trusted(&system) && sd_sid_trusted(&admins) && sd_sid_trusted(&ti) && sd_sid_trusted(&defend));
    CHECK(!sd_sid_trusted(&users) && !sd_sid_trusted(&user) && !sd_sid_trusted(&everyone));
    CHECK(sd_sid_placeholder(&creator) && !sd_sid_placeholder(&everyone));
    CHECK(sd_sid_is_trusted_installer(&ti) && !sd_sid_is_trusted_installer(&defend) &&
          !sd_sid_is_trusted_installer(&system));

    /* Allow-write to a user: yes. Read-only, deny, inherit-only, placeholders, admins: no. */
    CHECK(sd_ace_grants_untrusted_write(SD_ACCESS_ALLOWED_ACE_TYPE, 0, 0x001F01FF, &user));
    CHECK(sd_ace_grants_untrusted_write(SD_ACCESS_ALLOWED_ACE_TYPE, 0, 0x00000002, &users));
    CHECK(!sd_ace_grants_untrusted_write(SD_ACCESS_ALLOWED_ACE_TYPE, 0, 0x001200A9 /* read & execute */, &users));
    CHECK(!sd_ace_grants_untrusted_write(0x01 /* deny */, 0, 0x001F01FF, &user));
    CHECK(!sd_ace_grants_untrusted_write(SD_ACCESS_ALLOWED_ACE_TYPE, SD_INHERIT_ONLY_ACE, 0x001F01FF, &user));
    CHECK(!sd_ace_grants_untrusted_write(SD_ACCESS_ALLOWED_ACE_TYPE, 0, 0x10000000, &creator));
    CHECK(!sd_ace_grants_untrusted_write(SD_ACCESS_ALLOWED_ACE_TYPE, 0, 0x001F01FF, &admins));
}

static void test_rule_a(void)
{
    sd_create c = ink_create(SD_FILE_CREATE);
    sd_action a;

    /* The public chain's write: audit by default, blocked from mode 1. */
    a = sd_decide_create(&c, SD_MODE_AUDIT);
    CHECK(a.verdict == SD_AUDIT && a.rule == SD_RULE_INK_DLL);
    a = sd_decide_create(&c, SD_MODE_ENFORCE_INK);
    CHECK(a.verdict == SD_BLOCK && a.rule == SD_RULE_INK_DLL);
    CHECK(sd_decide_create(&c, SD_MODE_ENFORCE_ALL).verdict == SD_BLOCK);

    /* It doesn't depend on how CLFS issues the create. */
    c.kernel_mode = 0;
    CHECK(sd_decide_create(&c, SD_MODE_ENFORCE_INK).verdict == SD_BLOCK);

    /* Every disposition that writes; never a plain open (the loader's). */
    c = ink_create(SD_FILE_OPEN_IF);
    CHECK(sd_decide_create(&c, SD_MODE_ENFORCE_INK).verdict == SD_BLOCK);
    c = ink_create(SD_FILE_OVERWRITE);
    CHECK(sd_decide_create(&c, SD_MODE_ENFORCE_INK).verdict == SD_BLOCK);
    c = ink_create(SD_FILE_OPEN);
    CHECK(sd_decide_create(&c, SD_MODE_ENFORCE_ALL).verdict == SD_ALLOW);

    /* A renamed payload and a stream name are still DLLs in the ink folder. */
    c = ink_create(SD_FILE_CREATE);
    c.final_component = S(u"tipskins.dll");
    CHECK(sd_decide_create(&c, SD_MODE_ENFORCE_INK).verdict == SD_BLOCK);
    c.final_component = S(u"hid.dll::$DATA");
    CHECK(sd_decide_create(&c, SD_MODE_ENFORCE_INK).verdict == SD_BLOCK);

    /* Windows servicing updates these files. */
    c = ink_create(SD_FILE_SUPERSEDE);
    c.kernel_mode = 0;
    c.servicing = 1;
    CHECK(sd_decide_create(&c, SD_MODE_ENFORCE_ALL).verdict == SD_ALLOW);

    /* Non-DLLs and folders in ink aren't rule A. */
    c = ink_create(SD_FILE_CREATE);
    c.final_component = S(u"tipres.dll.mui.tmp");
    CHECK(sd_decide_create(&c, SD_MODE_ENFORCE_ALL).verdict == SD_ALLOW);
    c = ink_create(SD_FILE_CREATE);
    c.is_directory = 1;
    c.final_component = S(u"new.dll");
    CHECK(sd_decide_create(&c, SD_MODE_ENFORCE_INK).verdict == SD_ALLOW);
}

static void test_rule_b(void)
{
    sd_create c;
    sd_set_security s;
    memset(&c, 0, sizeof c);
    c.kernel_mode = 1;
    c.disposition = SD_FILE_CREATE;
    c.parent_dir = S(u"\\Windows\\System32\\");
    c.final_component = S(u"wbemcomn.dll");
    c.owner_untrusted = 1;

    /* A variant redirecting the write into System32 with the user's descriptor. */
    CHECK(sd_decide_create(&c, SD_MODE_AUDIT).verdict == SD_AUDIT);
    CHECK(sd_decide_create(&c, SD_MODE_ENFORCE_INK).verdict == SD_AUDIT); /* rule B waits for mode 2 */
    CHECK(sd_decide_create(&c, SD_MODE_ENFORCE_ALL).verdict == SD_BLOCK);
    CHECK(sd_decide_create(&c, SD_MODE_ENFORCE_ALL).rule == SD_RULE_UNTRUSTED_SD);

    c.owner_untrusted = 0;
    c.dacl_untrusted_write = 1;
    CHECK(sd_decide_create(&c, SD_MODE_ENFORCE_ALL).verdict == SD_BLOCK);

    /* Not: an administrator's installer (user mode), an admin-only descriptor,
     * a folder users can already write to, outside the protected folders, or
     * an overwrite that keeps the existing descriptor. */
    c.kernel_mode = 0;
    CHECK(sd_decide_create(&c, SD_MODE_ENFORCE_ALL).verdict == SD_ALLOW);
    c.kernel_mode = 1;
    c.dacl_untrusted_write = 0;
    CHECK(sd_decide_create(&c, SD_MODE_ENFORCE_ALL).verdict == SD_ALLOW);
    c.dacl_untrusted_write = 1;
    c.parent_dir = S(u"\\Windows\\System32\\spool\\drivers\\color\\");
    CHECK(sd_decide_create(&c, SD_MODE_ENFORCE_ALL).verdict == SD_ALLOW);
    c.parent_dir = S(u"\\Users\\pat\\AppData\\Local\\Temp\\SigDrop_1\\");
    CHECK(sd_decide_create(&c, SD_MODE_ENFORCE_ALL).verdict == SD_ALLOW);
    c.parent_dir = S(u"\\Program Files\\Vendor\\");
    c.disposition = SD_FILE_OVERWRITE;
    CHECK(sd_decide_create(&c, SD_MODE_ENFORCE_ALL).verdict == SD_ALLOW);

    /* The same check when the descriptor is set after the create. */
    memset(&s, 0, sizeof s);
    s.kernel_mode = 1;
    s.sets_owner_or_dacl = 1;
    s.owner_untrusted = 1;
    s.parent_dir = S(u"\\Program Files\\Common Files\\");
    CHECK(sd_decide_set_security(&s, SD_MODE_ENFORCE_ALL).verdict == SD_BLOCK);
    CHECK(sd_decide_set_security(&s, SD_MODE_AUDIT).verdict == SD_AUDIT);
    s.kernel_mode = 0; /* icacls run by an administrator */
    CHECK(sd_decide_set_security(&s, SD_MODE_ENFORCE_ALL).verdict == SD_ALLOW);
    s.kernel_mode = 1;
    s.sets_owner_or_dacl = 0; /* only the SACL or a label */
    CHECK(sd_decide_set_security(&s, SD_MODE_ENFORCE_ALL).verdict == SD_ALLOW);
}

static void test_modes(void)
{
    sd_create c = ink_create(SD_FILE_CREATE);
    CHECK(sd_effective_mode(0) == 0 && sd_effective_mode(1) == 1 && sd_effective_mode(2) == 2);
    CHECK(sd_effective_mode(3) == SD_MODE_AUDIT && sd_effective_mode(0xFFFFFFFFu) == SD_MODE_AUDIT);
    CHECK(sd_decide_create(&c, 7).verdict == SD_AUDIT); /* a typo never starts blocking */
    CHECK(sd_decide_create(0, 2).verdict == SD_ALLOW);
    CHECK(strcmp(sd_rule_tag(SD_RULE_INK_DLL), "ink-dll") == 0 && strcmp(sd_rule_tag(SD_RULE_UNTRUSTED_SD), "untrusted-sd") == 0);
}

int main(void)
{
    test_names();
    test_dispositions();
    test_sids();
    test_rule_a();
    test_rule_b();
    test_modes();
    if (failures != 0) {
        fprintf(stderr, "%d of %d checks failed\n", failures, checks);
        return 1;
    }
    printf("decision tests: %d checks passed\n", checks);
    return 0;
}
