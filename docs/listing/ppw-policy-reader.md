# `ppw_policy_reader.c`

[К оглавлению листинга](../listing.md) · [К инструкции](../../README.md)

```c
/*
 * Модуль чтения локальной политики без изменения параметров для Windows XP x86 и более поздних версий.
 * Точка входа ppw_entry. Аргументы командной строки, функции изменения политики и права записи не используются.
 * Общий заголовочный файл задаёт структуры ABI и автономные вспомогательные функции на основе Kernel32.
 * При успешном выполнении stdout содержит снимок политики PPW-LOCAL-SAM-3 в ASCII; формат INF не используется.
 * В интервалах SAM сохраняются все 64 исходных бита. Значения NetAPI в секундах используются только для диагностики.
 * Для доступа к домену используется право DOMAIN_READ_PASSWORD_PARAMETERS (1).
 * Определения ABI функций SAM: https://github.com/winsiderss/phnt/blob/master/ntsam.h
 * Описание интервалов:
 * https://learn.microsoft.com/openspecs/windows_protocols/ms-samr/d275ab19-10b0-40e0-94bb-45b7fc130025
 * https://learn.microsoft.com/openspecs/windows_protocols/ms-samr/7b2aeb27-92fc-41f6-8437-deb65d950921
 */
#include "ppw_policy_native_common.h"

typedef struct {
    PPW_I32 MinimumPasswordLength;
    PPW_I32 PasswordComplexity;
    PPW_I32 PasswordHistorySize;
    PPW_I32 LockoutBadCount;
    PPW_I32 ClearTextPassword;
    PPW_U32 MaximumPasswordAgeSeconds;
    PPW_U32 MinimumPasswordAgeSeconds;
    PPW_U32 LockoutDurationSeconds;
    PPW_U32 ResetLockoutCountSeconds;
    PPW_LARGE_PARTS MaximumPasswordAge;
    PPW_LARGE_PARTS MinimumPasswordAge;
    PPW_LARGE_PARTS LockoutDuration;
    PPW_LARGE_PARTS ResetLockoutCount;
} PPW_VALUES;

static void ppw_load_api(PPW_API *api)
{
    PPW_HANDLE net = ppw_load_system_library("netapi32.dll");
    PPW_HANDLE lsa = ppw_load_system_library("advapi32.dll");
    PPW_HANDLE sam = ppw_load_system_library("samlib.dll");
    api->NetGet = (PPW_NET_GET)ppw_resolve(net, "NetUserModalsGet");
    api->NetFree = (PPW_NET_FREE)ppw_resolve(net, "NetApiBufferFree");
    api->LsaOpen = (PPW_LSA_OPEN)ppw_resolve(lsa, "LsaOpenPolicy");
    api->LsaQuery = (PPW_LSA_QUERY)ppw_resolve(lsa, "LsaQueryInformationPolicy");
    api->LsaFree = (PPW_LSA_FREE)ppw_resolve(lsa, "LsaFreeMemory");
    api->LsaClose = (PPW_LSA_CLOSE)ppw_resolve(lsa, "LsaClose");
    api->SamConnect = (PPW_SAM_CONNECT)ppw_resolve(sam, "SamConnect");
    api->SamOpen = (PPW_SAM_OPEN)ppw_resolve(sam, "SamOpenDomain");
    api->SamQuery = (PPW_SAM_QUERY)ppw_resolve(sam, "SamQueryInformationDomain");
    api->SamFree = (PPW_SAM_FREE)ppw_resolve(sam, "SamFreeMemory");
    api->SamClose = (PPW_SAM_CLOSE)ppw_resolve(sam, "SamCloseHandle");
}

/*
 * Диагностика содержит только числовые параметры политики; сведения об учётных записях, пароли и хеши не выводятся.
 * Точные представления NetAPI и SAM записываются до проверки значений политики.
 * Поток stderr предназначен для диагностики; ошибка записи в него не изменяет результат формирования снимка.
 */
static void ppw_info_time(const char *field, PPW_U32 seconds,
    const PPW_LARGE_PARTS *sam)
{
    PPW_TEXT text;
    PPW_U32 ignored;
    text.Length = 0;
    text.Overflow = 0;
    ppw_string(&text, "PPW_READER_INFO field=");
    ppw_string(&text, field);
    ppw_string(&text, " net_seconds=");
    ppw_unsigned(&text, seconds);
    ppw_string(&text, " sam_high=");
    ppw_hex(&text, (PPW_U32)sam->HighPart);
    ppw_string(&text, " sam_low=");
    ppw_hex(&text, sam->LowPart);
    ppw_string(&text, "\r\n");
    ppw_write_all(ppw_stderr, text.Data, text.Length, &ignored);
}

static void ppw_info_discrete(const PPW_USER_MODALS_INFO_0 *modals0,
    const PPW_USER_MODALS_INFO_3 *modals3,
    const PPW_DOMAIN_PASSWORD_INFORMATION *password,
    const PPW_DOMAIN_LOCKOUT_INFORMATION *lockout)
{
    PPW_TEXT text;
    PPW_U32 ignored;
    text.Length = 0;
    text.Overflow = 0;
    ppw_string(&text, "PPW_READER_INFO field=Discrete net_minlength=");
    ppw_unsigned(&text, modals0->MinimumLength);
    ppw_string(&text, " sam_minlength=");
    ppw_unsigned(&text, password->MinPasswordLength);
    ppw_string(&text, " net_history=");
    ppw_unsigned(&text, modals0->HistoryLength);
    ppw_string(&text, " sam_history=");
    ppw_unsigned(&text, password->PasswordHistoryLength);
    ppw_string(&text, " net_threshold=");
    ppw_unsigned(&text, modals3->Threshold);
    ppw_string(&text, " sam_threshold=");
    ppw_unsigned(&text, lockout->LockoutThreshold);
    ppw_string(&text, " sam_properties=");
    ppw_hex(&text, password->PasswordProperties);
    ppw_string(&text, "\r\n");
    ppw_write_all(ppw_stderr, text.Data, text.Length, &ignored);
}

static PPW_I32 ppw_read_policy(PPW_VALUES *values)
{
    PPW_API api;
    PPW_OBJECT_ATTRIBUTES attributes;
    /* Используются предусмотренные API типы выходных указателей; T ** не подменяется типом void **. */
    PPW_U8 *modals0_buffer = PPW_NULL, *modals3_buffer = PPW_NULL;
    void *account_buffer = PPW_NULL, *password_buffer = PPW_NULL, *lockout_buffer = PPW_NULL;
    PPW_USER_MODALS_INFO_0 *modals0 = PPW_NULL;
    PPW_USER_MODALS_INFO_3 *modals3 = PPW_NULL;
    PPW_POLICY_ACCOUNT_DOMAIN_INFO *account = PPW_NULL;
    PPW_DOMAIN_PASSWORD_INFORMATION *password = PPW_NULL;
    PPW_DOMAIN_LOCKOUT_INFORMATION *lockout = PPW_NULL;
    PPW_HANDLE policy = PPW_NULL, server = PPW_NULL, domain = PPW_NULL;
    PPW_U32 code = 0, cleanup_code;
    PPW_I32 success = 0;
    const char *stage = "ReadPolicy", *kind = "WIN32";

    ppw_load_api(&api);
    ppw_zero(&attributes, sizeof(attributes));
    attributes.Length = sizeof(attributes);

#define PPW_CHECK_NET(label, expression) \
    do { stage = label; kind = "WIN32"; code = (PPW_U32)(expression); \
         if (code != 0) goto cleanup; } while (0)
#define PPW_CHECK_NT(label, expression) \
    do { stage = label; kind = "NTSTATUS"; code = (PPW_U32)(expression); \
         if (code != 0) goto cleanup; } while (0)
#define PPW_REQUIRE(label, condition) \
    do { if (!(condition)) { stage = label; kind = "DATA"; \
         code = PPW_ERROR_INVALID_DATA; goto cleanup; } } while (0)

    PPW_CHECK_NET("NetUserModalsGet-0", api.NetGet(PPW_NULL, 0, &modals0_buffer));
    modals0 = (PPW_USER_MODALS_INFO_0 *)modals0_buffer;
    PPW_REQUIRE("NetUserModalsGet-0-null", modals0 != PPW_NULL);
    PPW_CHECK_NET("NetUserModalsGet-3", api.NetGet(PPW_NULL, 3, &modals3_buffer));
    modals3 = (PPW_USER_MODALS_INFO_3 *)modals3_buffer;
    PPW_REQUIRE("NetUserModalsGet-3-null", modals3 != PPW_NULL);
    /* POLICY_VIEW_LOCAL_INFORMATION = 1; класс 5 содержит сведения о домене локальных учётных записей. */
    PPW_CHECK_NT("LsaOpenPolicy", api.LsaOpen(PPW_NULL, &attributes, 1u, &policy));
    PPW_REQUIRE("LsaOpenPolicy-null", policy != PPW_NULL);
    PPW_CHECK_NT("LsaQueryInformationPolicy-5", api.LsaQuery(policy, 5, &account_buffer));
    account = (PPW_POLICY_ACCOUNT_DOMAIN_INFO *)account_buffer;
    PPW_REQUIRE("PolicyAccountDomainInformation-null",
        account != PPW_NULL && account->DomainSid != PPW_NULL);
    /* CONNECT | LOOKUP_DOMAIN; эти права не разрешают изменение политики. */
    PPW_CHECK_NT("SamConnect", api.SamConnect(PPW_NULL, &server, 0x21u, &attributes));
    PPW_REQUIRE("SamConnect-null", server != PPW_NULL);
    /* DOMAIN_READ_PASSWORD_PARAMETERS = 1; права записи и чтения учётных записей не запрашиваются. */
    PPW_CHECK_NT("SamOpenDomain", api.SamOpen(server, 1u, account->DomainSid, &domain));
    PPW_REQUIRE("SamOpenDomain-null", domain != PPW_NULL);
    PPW_CHECK_NT("SamQueryInformationDomain-1", api.SamQuery(domain, 1, &password_buffer));
    password = (PPW_DOMAIN_PASSWORD_INFORMATION *)password_buffer;
    PPW_REQUIRE("DomainPasswordInformation-null", password != PPW_NULL);
    PPW_CHECK_NT("SamQueryInformationDomain-12", api.SamQuery(domain, 12, &lockout_buffer));
    lockout = (PPW_DOMAIN_LOCKOUT_INFORMATION *)lockout_buffer;
    PPW_REQUIRE("DomainLockoutInformation-null", lockout != PPW_NULL);

    ppw_info_time("MaximumPasswordAge", modals0->MaximumAgeSeconds, &password->MaxPasswordAge);
    ppw_info_time("MinimumPasswordAge", modals0->MinimumAgeSeconds, &password->MinPasswordAge);
    ppw_info_time("LockoutDuration", modals3->DurationSeconds, &lockout->LockoutDuration);
    ppw_info_time("ResetLockoutCount", modals3->ObservationSeconds, &lockout->LockoutObservationWindow);
    ppw_info_discrete(modals0, modals3, password, lockout);

    /* Общие поля проверяются на совпадение; несогласованные результаты чтения не объединяются. */
    PPW_REQUIRE("MinimumPasswordLength-mismatch", modals0->MinimumLength == password->MinPasswordLength);
    PPW_REQUIRE("PasswordHistorySize-mismatch", modals0->HistoryLength == password->PasswordHistoryLength);
    PPW_REQUIRE("LockoutBadCount-mismatch", modals3->Threshold == lockout->LockoutThreshold);
    values->MinimumPasswordLength = (PPW_I32)modals0->MinimumLength;
    values->PasswordHistorySize = (PPW_I32)modals0->HistoryLength;
    values->LockoutBadCount = (PPW_I32)modals3->Threshold;
    values->PasswordComplexity = (password->PasswordProperties & 1u) ? 1 : 0;
    values->ClearTextPassword = (password->PasswordProperties & 16u) ? 1 : 0;

    /* SAM сохраняет точные интервалы со знаком в единицах 100 нс, включая дробные
     * части секунд и суток. Значения NetAPI типа DWORD в секундах сохраняются для диагностики.
     * При чтении исходные значения не округляются до целых суток или минут. */
    PPW_REQUIRE("MaximumPasswordAge-relative", password->MaxPasswordAge.HighPart < 0);
    PPW_REQUIRE("MinimumPasswordAge-relative", ppw_is_relative(&password->MinPasswordAge));
    PPW_REQUIRE("MinimumPasswordAge-infinite", !ppw_is_infinite(&password->MinPasswordAge));
    PPW_REQUIRE("LockoutDuration-relative", ppw_is_relative(&lockout->LockoutDuration));
    PPW_REQUIRE("LockoutDuration-zero-active",
        lockout->LockoutThreshold == 0 || !ppw_is_zero(&lockout->LockoutDuration));
    PPW_REQUIRE("ResetLockoutCount-relative", ppw_is_relative(&lockout->LockoutObservationWindow));
    PPW_REQUIRE("ResetLockoutCount-infinite", !ppw_is_infinite(&lockout->LockoutObservationWindow));
    values->MaximumPasswordAgeSeconds = modals0->MaximumAgeSeconds;
    values->MinimumPasswordAgeSeconds = modals0->MinimumAgeSeconds;
    values->LockoutDurationSeconds = modals3->DurationSeconds;
    values->ResetLockoutCountSeconds = modals3->ObservationSeconds;
    values->MaximumPasswordAge = password->MaxPasswordAge;
    values->MinimumPasswordAge = password->MinPasswordAge;
    values->LockoutDuration = lockout->LockoutDuration;
    values->ResetLockoutCount = lockout->LockoutObservationWindow;
    success = 1;

cleanup:
    /* Исходная ошибка сохраняется; выполняются все применимые операции освобождения ресурсов. */
#define PPW_CLEAN(label, error_kind, expression) \
    do { cleanup_code = (PPW_U32)(expression); \
         if (cleanup_code != 0 && success) { success = 0; stage = label; \
             kind = error_kind; code = cleanup_code; } } while (0)
    if (lockout_buffer != PPW_NULL) PPW_CLEAN("SamFreeMemory-lockout", "NTSTATUS", api.SamFree(lockout_buffer));
    if (password_buffer != PPW_NULL) PPW_CLEAN("SamFreeMemory-password", "NTSTATUS", api.SamFree(password_buffer));
    if (domain != PPW_NULL) PPW_CLEAN("SamCloseHandle-domain", "NTSTATUS", api.SamClose(domain));
    if (server != PPW_NULL) PPW_CLEAN("SamCloseHandle-server", "NTSTATUS", api.SamClose(server));
    if (account_buffer != PPW_NULL) PPW_CLEAN("LsaFreeMemory", "NTSTATUS", api.LsaFree(account_buffer));
    if (policy != PPW_NULL) PPW_CLEAN("LsaClose", "NTSTATUS", api.LsaClose(policy));
    if (modals3_buffer != PPW_NULL) PPW_CLEAN("NetApiBufferFree-3", "WIN32", api.NetFree(modals3_buffer));
    if (modals0_buffer != PPW_NULL) PPW_CLEAN("NetApiBufferFree-0", "WIN32", api.NetFree(modals0_buffer));
    if (!success) ppw_error(stage, kind, code);
    return success;
#undef PPW_CHECK_NET
#undef PPW_CHECK_NT
#undef PPW_REQUIRE
#undef PPW_CLEAN
}

static void ppw_line(PPW_TEXT *text, const char *name, PPW_U32 value)
{
    ppw_string(text, name);
    ppw_string(text, " = ");
    ppw_unsigned(text, value);
    ppw_string(text, "\r\n");
}

static void ppw_interval_line(PPW_TEXT *text, const char *name,
    const PPW_LARGE_PARTS *value)
{
    ppw_string(text, name);
    ppw_string(text, " = ");
    ppw_raw_interval(text, value);
    ppw_string(text, "\r\n");
}

PPW_NORETURN void ppw_entry(void)
{
    PPW_VALUES values = {0};
    PPW_TEXT text;
    PPW_U32 error;
    ppw_stdout = GetStdHandle((PPW_U32)-11);
    ppw_stderr = GetStdHandle((PPW_U32)-12);
    if (!ppw_read_policy(&values)) ExitProcess(1);
    text.Length = 0;
    text.Overflow = 0;
    ppw_string(&text, "PPW-LOCAL-SAM-3\r\n[Policy]\r\n");
    ppw_line(&text, "MinimumPasswordLength", (PPW_U32)values.MinimumPasswordLength);
    ppw_line(&text, "PasswordComplexity", (PPW_U32)values.PasswordComplexity);
    ppw_line(&text, "PasswordHistorySize", (PPW_U32)values.PasswordHistorySize);
    ppw_line(&text, "LockoutBadCount", (PPW_U32)values.LockoutBadCount);
    ppw_line(&text, "ClearTextPassword", (PPW_U32)values.ClearTextPassword);
    ppw_line(&text, "MaximumPasswordAgeSeconds", values.MaximumPasswordAgeSeconds);
    ppw_line(&text, "MinimumPasswordAgeSeconds", values.MinimumPasswordAgeSeconds);
    ppw_line(&text, "LockoutDurationSeconds", values.LockoutDurationSeconds);
    ppw_line(&text, "ResetLockoutCountSeconds", values.ResetLockoutCountSeconds);
    ppw_string(&text, "[Raw Intervals]\r\n");
    ppw_interval_line(&text, "MaximumPasswordAge", &values.MaximumPasswordAge);
    ppw_interval_line(&text, "MinimumPasswordAge", &values.MinimumPasswordAge);
    ppw_interval_line(&text, "LockoutDuration", &values.LockoutDuration);
    ppw_interval_line(&text, "ResetLockoutCount", &values.ResetLockoutCount);
    if (text.Overflow) ppw_fatal("SnapshotBuffer", "WIN32", PPW_ERROR_INSUFFICIENT_BUFFER);
    if (!ppw_write_all(ppw_stdout, text.Data, text.Length, &error))
        ppw_fatal("WriteFile-stdout", "WIN32", error);
    ExitProcess(0);
}
```
