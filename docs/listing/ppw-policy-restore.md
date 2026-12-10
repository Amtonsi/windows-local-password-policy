# `ppw_policy_restore.c`

[К оглавлению листинга](../listing.md) · [К инструкции](../../README.md)

```c
/*
 * Специализированный модуль восстановления точных интервалов для Windows XP x86 и более поздних версий.
 * Отдельный исполняемый файл; модуль чтения политики не содержит функций изменения и не запрашивает права записи.
 * Точка входа ppw_restore_entry. Зависимость от CRT, запись в реестр, операции с учётными записями и паролями,
 * удалённые обращения, работа со службами и изменение ACL отсутствуют.
 *
 * Синтаксис (обязательны все семь аргументов):
 * --check-restore|--restore-intervals mask max16hex min16hex duration16hex reset16hex threshold
 * mask 1 восстанавливает пару сроков пароля; 2 — три параметра блокировки; 3 — обе группы.
 * Режим проверки запрашивает те же права доступа и выполняет чтение, не вызывая функций изменения политики.
 * Все входные данные проверяются до открытия дескрипторов или выполнения операций с политикой.
 * Каждая выбранная группа записывается одним вызовом SamSetInformationDomain и повторно
 * считывается для проверки всех полей. При ошибке следующей группы предыдущая группа может
 * остаться восстановленной; код завершения 1 не подтверждает восстановление всех групп.
 *
 * Описание ABI: https://github.com/winsiderss/phnt/blob/master/ntsam.h
 * https://learn.microsoft.com/openspecs/windows_protocols/ms-samr/9b7ae0b0-bd11-4133-9c62-fba7095aee12
 */
#define PPW_ERROR_PREFIX "PPW_RESTORE_ERROR"
#include "ppw_policy_native_common.h"

extern const PPW_WCHAR *PPW_CALL GetCommandLineW(void);
typedef PPW_I32 (PPW_CALL *PPW_SAM_SET)(PPW_HANDLE, PPW_I32, void *);

typedef struct {
    const PPW_WCHAR *Text;
    PPW_U32 Length;
} PPW_ARGUMENT;

typedef struct {
    PPW_I32 CheckOnly;
    PPW_U32 Mask;
    PPW_LARGE_PARTS MaximumPasswordAge;
    PPW_LARGE_PARTS MinimumPasswordAge;
    PPW_LARGE_PARTS LockoutDuration;
    PPW_LARGE_PARTS ResetLockoutCount;
    PPW_U16 LockoutThreshold;
} PPW_RESTORE_PLAN;

typedef struct {
    PPW_LSA_OPEN LsaOpen;
    PPW_LSA_QUERY LsaQuery;
    PPW_LSA_FREE LsaFree;
    PPW_LSA_CLOSE LsaClose;
    PPW_SAM_CONNECT SamConnect;
    PPW_SAM_OPEN SamOpen;
    PPW_SAM_QUERY SamQuery;
    PPW_SAM_SET SamSet;
    PPW_SAM_FREE SamFree;
    PPW_SAM_CLOSE SamClose;
} PPW_RESTORE_API;

static PPW_I32 ppw_space(PPW_WCHAR c)
{
    return c == (PPW_WCHAR)' ' || c == (PPW_WCHAR)'\t';
}

/* Путь к программе может содержать символы Unicode и заключаться в кавычки. Аргументы политики — фиксированные токены ASCII,
 * которые также допускают внешние кавычки; встроенные и экранированные кавычки в данных токенов недопустимы. */
static PPW_I32 ppw_arguments(const PPW_WCHAR *command, PPW_ARGUMENT *args)
{
    PPW_U32 length = 0, at = 0, start, count;
    PPW_I32 quoted;
    if (command == PPW_NULL) return 0;
    while (length < 32768u && command[length] != 0) ++length;
    if (length == 0 || length == 32768u) return 0;
    while (at < length && ppw_space(command[at])) ++at;
    quoted = at < length && command[at] == (PPW_WCHAR)'"';
    if (quoted) ++at;
    start = at;
    while (at < length && (quoted ? command[at] != (PPW_WCHAR)'"' : !ppw_space(command[at]))) {
        if (!quoted && command[at] == (PPW_WCHAR)'"') return 0;
        ++at;
    }
    if (at == start) return 0;
    if (quoted) {
        if (at == length) return 0;
        ++at;
        if (at < length && !ppw_space(command[at])) return 0;
    }
    for (count = 0; count < 7u; ++count) {
        while (at < length && ppw_space(command[at])) ++at;
        if (at == length) return 0;
        quoted = command[at] == (PPW_WCHAR)'"';
        if (quoted) ++at;
        start = at;
        while (at < length && (quoted ? command[at] != (PPW_WCHAR)'"' : !ppw_space(command[at]))) {
            if (!quoted && command[at] == (PPW_WCHAR)'"') return 0;
            ++at;
            if (at - start > 32u) return 0;
        }
        if (at == start) return 0;
        args[count].Text = command + start;
        args[count].Length = at - start;
        if (quoted) {
            if (at == length) return 0;
            ++at;
            if (at < length && !ppw_space(command[at])) return 0;
        }
    }
    while (at < length && ppw_space(command[at])) ++at;
    return at == length;
}

static PPW_I32 ppw_argument_equal(const PPW_ARGUMENT *arg, const char *ascii)
{
    PPW_U32 i;
    for (i = 0; i < arg->Length; ++i) {
        if (ascii[i] == 0 || arg->Text[i] != (PPW_U8)ascii[i]) return 0;
    }
    return ascii[arg->Length] == 0;
}

static PPW_I32 ppw_argument_interval(const PPW_ARGUMENT *arg, PPW_LARGE_PARTS *value)
{
    PPW_U32 i, high = 0, low = 0, digit;
    PPW_WCHAR c;
    if (arg->Length != 16u) return 0;
    for (i = 0; i < 16u; ++i) {
        c = arg->Text[i];
        if (c >= (PPW_WCHAR)'0' && c <= (PPW_WCHAR)'9') digit = c - (PPW_WCHAR)'0';
        else if (c >= (PPW_WCHAR)'A' && c <= (PPW_WCHAR)'F') digit = c - (PPW_WCHAR)'A' + 10u;
        else return 0;
        if (i < 8u) high = (high << 4) | digit;
        else low = (low << 4) | digit;
    }
    value->HighPart = (PPW_I32)high;
    value->LowPart = low;
    return 1;
}

static PPW_I32 ppw_argument_threshold(const PPW_ARGUMENT *arg, PPW_U16 *value)
{
    PPW_U32 i, number = 0;
    if (arg->Length == 0 || arg->Length > 5u) return 0;
    for (i = 0; i < arg->Length; ++i) {
        if (arg->Text[i] < (PPW_WCHAR)'0' || arg->Text[i] > (PPW_WCHAR)'9') return 0;
        number = number * 10u + (arg->Text[i] - (PPW_WCHAR)'0');
    }
    if (number > 65535u) return 0;
    *value = (PPW_U16)number;
    return 1;
}

static void ppw_parse_plan(PPW_RESTORE_PLAN *plan)
{
    PPW_ARGUMENT args[7];
#define PPW_ARG_REQUIRE(label, expression) \
    do { if (!(expression)) ppw_fatal(label, "DATA", PPW_ERROR_INVALID_DATA); } while (0)
    PPW_ARG_REQUIRE("Arguments-count", ppw_arguments(GetCommandLineW(), args));
    if (ppw_argument_equal(&args[0], "--check-restore")) plan->CheckOnly = 1;
    else if (ppw_argument_equal(&args[0], "--restore-intervals")) plan->CheckOnly = 0;
    else ppw_fatal("Arguments-mode", "DATA", PPW_ERROR_INVALID_DATA);
    PPW_ARG_REQUIRE("Arguments-mask", args[1].Length == 1u &&
        args[1].Text[0] >= (PPW_WCHAR)'1' && args[1].Text[0] <= (PPW_WCHAR)'3');
    plan->Mask = args[1].Text[0] - (PPW_WCHAR)'0';
    PPW_ARG_REQUIRE("Arguments-MaximumPasswordAge", ppw_argument_interval(&args[2], &plan->MaximumPasswordAge));
    PPW_ARG_REQUIRE("Arguments-MinimumPasswordAge", ppw_argument_interval(&args[3], &plan->MinimumPasswordAge));
    PPW_ARG_REQUIRE("Arguments-LockoutDuration", ppw_argument_interval(&args[4], &plan->LockoutDuration));
    PPW_ARG_REQUIRE("Arguments-ResetLockoutCount", ppw_argument_interval(&args[5], &plan->ResetLockoutCount));
    PPW_ARG_REQUIRE("Arguments-threshold", ppw_argument_threshold(&args[6], &plan->LockoutThreshold));
    PPW_ARG_REQUIRE("Arguments-MaximumPasswordAge-relative", plan->MaximumPasswordAge.HighPart < 0);
    PPW_ARG_REQUIRE("Arguments-MinimumPasswordAge-relative", ppw_is_relative(&plan->MinimumPasswordAge));
    PPW_ARG_REQUIRE("Arguments-MinimumPasswordAge-infinite", !ppw_is_infinite(&plan->MinimumPasswordAge));
    PPW_ARG_REQUIRE("Arguments-LockoutDuration-relative", ppw_is_relative(&plan->LockoutDuration));
    PPW_ARG_REQUIRE("Arguments-LockoutDuration-zero-active",
        plan->LockoutThreshold == 0 || !ppw_is_zero(&plan->LockoutDuration));
    PPW_ARG_REQUIRE("Arguments-ResetLockoutCount-relative", ppw_is_relative(&plan->ResetLockoutCount));
    PPW_ARG_REQUIRE("Arguments-ResetLockoutCount-infinite", !ppw_is_infinite(&plan->ResetLockoutCount));
    /* Отрицательные интервалы сравниваются в обратном порядке: минимальная длительность <= максимальная длительность. */
    PPW_ARG_REQUIRE("Arguments-age-order",
        ppw_compare_interval(&plan->MinimumPasswordAge, &plan->MaximumPasswordAge) >= 0);
    PPW_ARG_REQUIRE("Arguments-lockout-order", plan->LockoutThreshold == 0 ||
        ppw_compare_interval(&plan->ResetLockoutCount, &plan->LockoutDuration) >= 0);
#undef PPW_ARG_REQUIRE
}

static void ppw_load_restore_api(PPW_RESTORE_API *api)
{
    PPW_HANDLE lsa = ppw_load_system_library("advapi32.dll");
    PPW_HANDLE sam = ppw_load_system_library("samlib.dll");
    api->LsaOpen = (PPW_LSA_OPEN)ppw_resolve(lsa, "LsaOpenPolicy");
    api->LsaQuery = (PPW_LSA_QUERY)ppw_resolve(lsa, "LsaQueryInformationPolicy");
    api->LsaFree = (PPW_LSA_FREE)ppw_resolve(lsa, "LsaFreeMemory");
    api->LsaClose = (PPW_LSA_CLOSE)ppw_resolve(lsa, "LsaClose");
    api->SamConnect = (PPW_SAM_CONNECT)ppw_resolve(sam, "SamConnect");
    api->SamOpen = (PPW_SAM_OPEN)ppw_resolve(sam, "SamOpenDomain");
    api->SamQuery = (PPW_SAM_QUERY)ppw_resolve(sam, "SamQueryInformationDomain");
    api->SamSet = (PPW_SAM_SET)ppw_resolve(sam, "SamSetInformationDomain");
    api->SamFree = (PPW_SAM_FREE)ppw_resolve(sam, "SamFreeMemory");
    api->SamClose = (PPW_SAM_CLOSE)ppw_resolve(sam, "SamCloseHandle");
}

static PPW_I32 ppw_restore_intervals(const PPW_RESTORE_PLAN *plan)
{
    PPW_RESTORE_API api;
    PPW_OBJECT_ATTRIBUTES attributes;
    PPW_HANDLE policy = PPW_NULL, server = PPW_NULL, domain = PPW_NULL;
    void *account_buffer = PPW_NULL, *password_buffer = PPW_NULL, *lockout_buffer = PPW_NULL;
    void *verify_password_buffer = PPW_NULL, *verify_lockout_buffer = PPW_NULL;
    PPW_POLICY_ACCOUNT_DOMAIN_INFO *account;
    PPW_DOMAIN_PASSWORD_INFORMATION *password, *verify_password, expected_password;
    PPW_DOMAIN_LOCKOUT_INFORMATION *verify_lockout, expected_lockout;
    PPW_U32 code = 0, cleanup_code;
    PPW_I32 success = 0;
    const char *stage = "RestoreIntervals", *kind = "NTSTATUS";
    ppw_load_restore_api(&api);
    ppw_zero(&attributes, sizeof(attributes));
    attributes.Length = sizeof(attributes);
    ppw_zero(&expected_password, sizeof(expected_password));
    ppw_zero(&expected_lockout, sizeof(expected_lockout));

#define PPW_CHECK_NT(label, expression) \
    do { stage = label; kind = "NTSTATUS"; code = (PPW_U32)(expression); \
         if (code != 0) goto cleanup; } while (0)
#define PPW_REQUIRE(label, condition) \
    do { if (!(condition)) { stage = label; kind = "DATA"; \
         code = PPW_ERROR_INVALID_DATA; goto cleanup; } } while (0)
    PPW_CHECK_NT("LsaOpenPolicy", api.LsaOpen(PPW_NULL, &attributes, 1u, &policy));
    PPW_REQUIRE("LsaOpenPolicy-null", policy != PPW_NULL);
    PPW_CHECK_NT("LsaQueryInformationPolicy-5", api.LsaQuery(policy, 5, &account_buffer));
    account = (PPW_POLICY_ACCOUNT_DOMAIN_INFO *)account_buffer;
    PPW_REQUIRE("PolicyAccountDomainInformation-null", account != PPW_NULL && account->DomainSid != PPW_NULL);
    PPW_CHECK_NT("SamConnect", api.SamConnect(PPW_NULL, &server, 0x21u, &attributes));
    PPW_REQUIRE("SamConnect-null", server != PPW_NULL);
    /* READ_PASSWORD_PARAMETERS | WRITE_PASSWORD_PARAMS, в том числе в режиме проверки. */
    PPW_CHECK_NT("SamOpenDomain", api.SamOpen(server, 3u, account->DomainSid, &domain));
    PPW_REQUIRE("SamOpenDomain-null", domain != PPW_NULL);

    /* Все выбранные группы текущих параметров считываются до первого вызова функции изменения политики. */
    if (plan->Mask & 1u) {
        PPW_CHECK_NT("SamQueryInformationDomain-1", api.SamQuery(domain, 1, &password_buffer));
        PPW_REQUIRE("DomainPasswordInformation-null", password_buffer != PPW_NULL);
        password = (PPW_DOMAIN_PASSWORD_INFORMATION *)password_buffer;
        expected_password.MinPasswordLength = password->MinPasswordLength;
        expected_password.PasswordHistoryLength = password->PasswordHistoryLength;
        expected_password.PasswordProperties = password->PasswordProperties;
        expected_password.MaxPasswordAge = plan->MaximumPasswordAge;
        expected_password.MinPasswordAge = plan->MinimumPasswordAge;
    }
    if (plan->Mask & 2u) {
        PPW_CHECK_NT("SamQueryInformationDomain-12", api.SamQuery(domain, 12, &lockout_buffer));
        PPW_REQUIRE("DomainLockoutInformation-null", lockout_buffer != PPW_NULL);
        expected_lockout.LockoutDuration = plan->LockoutDuration;
        expected_lockout.LockoutObservationWindow = plan->ResetLockoutCount;
        expected_lockout.LockoutThreshold = plan->LockoutThreshold;
    }
    if (!plan->CheckOnly) {
        if (plan->Mask & 1u) {
            PPW_CHECK_NT("SamSetInformationDomain-1", api.SamSet(domain, 1, &expected_password));
            PPW_CHECK_NT("SamQueryInformationDomain-1-verify", api.SamQuery(domain, 1, &verify_password_buffer));
            PPW_REQUIRE("DomainPasswordInformation-verify-null", verify_password_buffer != PPW_NULL);
            verify_password = (PPW_DOMAIN_PASSWORD_INFORMATION *)verify_password_buffer;
            PPW_REQUIRE("Verify-password-ages", ppw_same_interval(&verify_password->MaxPasswordAge, &plan->MaximumPasswordAge) &&
                ppw_same_interval(&verify_password->MinPasswordAge, &plan->MinimumPasswordAge));
            PPW_REQUIRE("Verify-password-preserved", verify_password->MinPasswordLength == expected_password.MinPasswordLength &&
                verify_password->PasswordHistoryLength == expected_password.PasswordHistoryLength &&
                verify_password->PasswordProperties == expected_password.PasswordProperties);
        }
        if (plan->Mask & 2u) {
            PPW_CHECK_NT("SamSetInformationDomain-12", api.SamSet(domain, 12, &expected_lockout));
            PPW_CHECK_NT("SamQueryInformationDomain-12-verify", api.SamQuery(domain, 12, &verify_lockout_buffer));
            PPW_REQUIRE("DomainLockoutInformation-verify-null", verify_lockout_buffer != PPW_NULL);
            verify_lockout = (PPW_DOMAIN_LOCKOUT_INFORMATION *)verify_lockout_buffer;
            PPW_REQUIRE("Verify-lockout", ppw_same_interval(&verify_lockout->LockoutDuration, &plan->LockoutDuration) &&
                ppw_same_interval(&verify_lockout->LockoutObservationWindow, &plan->ResetLockoutCount) &&
                verify_lockout->LockoutThreshold == plan->LockoutThreshold);
        }
    }
    success = 1;

cleanup:
#define PPW_CLEAN(label, expression) \
    do { cleanup_code = (PPW_U32)(expression); \
         if (cleanup_code != 0 && success) { success = 0; stage = label; \
             kind = "NTSTATUS"; code = cleanup_code; } } while (0)
    if (verify_lockout_buffer != PPW_NULL) PPW_CLEAN("SamFreeMemory-verify-lockout", api.SamFree(verify_lockout_buffer));
    if (verify_password_buffer != PPW_NULL) PPW_CLEAN("SamFreeMemory-verify-password", api.SamFree(verify_password_buffer));
    if (lockout_buffer != PPW_NULL) PPW_CLEAN("SamFreeMemory-lockout", api.SamFree(lockout_buffer));
    if (password_buffer != PPW_NULL) PPW_CLEAN("SamFreeMemory-password", api.SamFree(password_buffer));
    if (domain != PPW_NULL) PPW_CLEAN("SamCloseHandle-domain", api.SamClose(domain));
    if (server != PPW_NULL) PPW_CLEAN("SamCloseHandle-server", api.SamClose(server));
    if (account_buffer != PPW_NULL) PPW_CLEAN("LsaFreeMemory", api.LsaFree(account_buffer));
    if (policy != PPW_NULL) PPW_CLEAN("LsaClose", api.LsaClose(policy));
    if (!success) ppw_error(stage, kind, code);
    return success;
#undef PPW_CHECK_NT
#undef PPW_REQUIRE
#undef PPW_CLEAN
}

PPW_NORETURN void ppw_restore_entry(void)
{
    PPW_RESTORE_PLAN plan = {0};
    const char *message;
    PPW_U32 length, error;
    ppw_stdout = GetStdHandle((PPW_U32)-11);
    ppw_stderr = GetStdHandle((PPW_U32)-12);
    ppw_parse_plan(&plan);
    if (!ppw_restore_intervals(&plan)) ExitProcess(1);
    if (plan.CheckOnly) {
        message = "PPW-RESTORE-CHECK-OK\r\n";
        length = sizeof("PPW-RESTORE-CHECK-OK\r\n") - 1u;
    } else {
        message = "PPW-RESTORE-OK\r\n";
        length = sizeof("PPW-RESTORE-OK\r\n") - 1u;
    }
    if (!ppw_write_all(ppw_stdout, message, length, &error))
        ppw_fatal("WriteFile-stdout", "WIN32", error);
    ExitProcess(0);
}
```
