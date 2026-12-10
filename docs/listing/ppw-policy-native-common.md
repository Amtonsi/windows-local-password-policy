# `ppw_policy_native_common.h`

[К оглавлению листинга](../listing.md) · [К инструкции](../../README.md)

```c
/* Общие определения 32-разрядного ABI Windows и вспомогательные функции автономного кода. Функции изменения политики отсутствуют. */
#ifndef PPW_POLICY_NATIVE_COMMON_H
#define PPW_POLICY_NATIVE_COMMON_H
#ifndef PPW_ERROR_PREFIX
#define PPW_ERROR_PREFIX "PPW_READER_ERROR"
#endif

#if !defined(__i386__)
#error This source requires a 32-bit x86 target.
#endif

#define PPW_CALL __attribute__((stdcall))
#define PPW_NORETURN __attribute__((noreturn))
#define PPW_NULL ((void *)0)
#define PPW_TIMEQ_FOREVER 0xffffffffu
#define PPW_ERROR_INVALID_DATA 13u
#define PPW_ERROR_WRITE_FAULT 29u
#define PPW_ERROR_INSUFFICIENT_BUFFER 122u

typedef unsigned char PPW_U8;
typedef unsigned short PPW_U16;
typedef unsigned int PPW_U32;
typedef signed int PPW_I32;
typedef PPW_U16 PPW_WCHAR;
typedef void *PPW_HANDLE;
typedef void (PPW_CALL *PPW_PROC)(void);

extern PPW_NORETURN void PPW_CALL ExitProcess(PPW_U32 code);
extern PPW_HANDLE PPW_CALL GetStdHandle(PPW_U32 which);
extern PPW_I32 PPW_CALL WriteFile(PPW_HANDLE file, const void *data,
    PPW_U32 size, PPW_U32 *written, void *overlapped);
extern PPW_U32 PPW_CALL GetSystemDirectoryW(PPW_WCHAR *buffer, PPW_U32 size);
extern PPW_HANDLE PPW_CALL LoadLibraryW(const PPW_WCHAR *path);
extern PPW_PROC PPW_CALL GetProcAddress(PPW_HANDLE module, const char *name);
extern PPW_U32 PPW_CALL GetLastError(void);

typedef struct {
    PPW_U16 Length;
    PPW_U16 MaximumLength;
    PPW_WCHAR *Buffer;
} PPW_UNICODE_STRING;

typedef struct {
    PPW_U32 Length;
    PPW_HANDLE RootDirectory;
    PPW_UNICODE_STRING *ObjectName;
    PPW_U32 Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} PPW_OBJECT_ATTRIBUTES;

typedef struct {
    PPW_UNICODE_STRING DomainName;
    void *DomainSid;
} PPW_POLICY_ACCOUNT_DOMAIN_INFO;

typedef struct {
    PPW_U32 MinimumLength;
    PPW_U32 MaximumAgeSeconds;
    PPW_U32 MinimumAgeSeconds;
    PPW_U32 ForceLogoffSeconds;
    PPW_U32 HistoryLength;
} PPW_USER_MODALS_INFO_0;

typedef struct {
    PPW_U32 DurationSeconds;
    PPW_U32 ObservationSeconds;
    PPW_U32 Threshold;
} PPW_USER_MODALS_INFO_3;

/* Явный доступ к двум 32-разрядным половинам значения; вспомогательные функции компилятора для 64-разрядного деления не используются. */
typedef struct {
    PPW_U32 LowPart;
    PPW_I32 HighPart;
} PPW_LARGE_PARTS;

typedef struct {
    PPW_U16 MinPasswordLength;
    PPW_U16 PasswordHistoryLength;
    PPW_U32 PasswordProperties;
    PPW_LARGE_PARTS MaxPasswordAge;
    PPW_LARGE_PARTS MinPasswordAge;
} PPW_DOMAIN_PASSWORD_INFORMATION;

typedef struct __attribute__((aligned(8))) {
    PPW_LARGE_PARTS LockoutDuration;
    PPW_LARGE_PARTS LockoutObservationWindow;
    PPW_U16 LockoutThreshold;
} PPW_DOMAIN_LOCKOUT_INFORMATION;

#define PPW_ASSERT(name, condition) typedef char name[(condition) ? 1 : -1]
PPW_ASSERT(ppw_pointer_is_32_bits, sizeof(void *) == 4);
PPW_ASSERT(ppw_word_is_16_bits, sizeof(PPW_U16) == 2);
PPW_ASSERT(ppw_dword_is_32_bits, sizeof(PPW_U32) == 4);
PPW_ASSERT(ppw_unicode_layout, sizeof(PPW_UNICODE_STRING) == 8);
PPW_ASSERT(ppw_object_attributes_layout, sizeof(PPW_OBJECT_ATTRIBUTES) == 24);
PPW_ASSERT(ppw_account_domain_layout, sizeof(PPW_POLICY_ACCOUNT_DOMAIN_INFO) == 12);
PPW_ASSERT(ppw_modals0_layout, sizeof(PPW_USER_MODALS_INFO_0) == 20);
PPW_ASSERT(ppw_modals3_layout, sizeof(PPW_USER_MODALS_INFO_3) == 12);
PPW_ASSERT(ppw_password_layout, sizeof(PPW_DOMAIN_PASSWORD_INFORMATION) == 24);
PPW_ASSERT(ppw_password_flags_offset,
    __builtin_offsetof(PPW_DOMAIN_PASSWORD_INFORMATION, PasswordProperties) == 4);
PPW_ASSERT(ppw_password_maxage_offset,
    __builtin_offsetof(PPW_DOMAIN_PASSWORD_INFORMATION, MaxPasswordAge) == 8);
PPW_ASSERT(ppw_password_minage_offset,
    __builtin_offsetof(PPW_DOMAIN_PASSWORD_INFORMATION, MinPasswordAge) == 16);
PPW_ASSERT(ppw_lockout_layout, sizeof(PPW_DOMAIN_LOCKOUT_INFORMATION) == 24);
PPW_ASSERT(ppw_lockout_threshold_offset,
    __builtin_offsetof(PPW_DOMAIN_LOCKOUT_INFORMATION, LockoutThreshold) == 16);

typedef PPW_U32 (PPW_CALL *PPW_NET_GET)(const PPW_WCHAR *, PPW_U32, PPW_U8 **);
typedef PPW_U32 (PPW_CALL *PPW_NET_FREE)(void *);
typedef PPW_I32 (PPW_CALL *PPW_LSA_OPEN)(PPW_UNICODE_STRING *,
    PPW_OBJECT_ATTRIBUTES *, PPW_U32, PPW_HANDLE *);
typedef PPW_I32 (PPW_CALL *PPW_LSA_QUERY)(PPW_HANDLE, PPW_I32, void **);
typedef PPW_I32 (PPW_CALL *PPW_LSA_FREE)(void *);
typedef PPW_I32 (PPW_CALL *PPW_LSA_CLOSE)(PPW_HANDLE);
typedef PPW_I32 (PPW_CALL *PPW_SAM_CONNECT)(const PPW_UNICODE_STRING *,
    PPW_HANDLE *, PPW_U32, const PPW_OBJECT_ATTRIBUTES *);
typedef PPW_I32 (PPW_CALL *PPW_SAM_OPEN)(PPW_HANDLE, PPW_U32, void *, PPW_HANDLE *);
typedef PPW_I32 (PPW_CALL *PPW_SAM_QUERY)(PPW_HANDLE, PPW_I32, void **);
typedef PPW_I32 (PPW_CALL *PPW_SAM_FREE)(void *);
typedef PPW_I32 (PPW_CALL *PPW_SAM_CLOSE)(PPW_HANDLE);

typedef struct {
    PPW_NET_GET NetGet;
    PPW_NET_FREE NetFree;
    PPW_LSA_OPEN LsaOpen;
    PPW_LSA_QUERY LsaQuery;
    PPW_LSA_FREE LsaFree;
    PPW_LSA_CLOSE LsaClose;
    PPW_SAM_CONNECT SamConnect;
    PPW_SAM_OPEN SamOpen;
    PPW_SAM_QUERY SamQuery;
    PPW_SAM_FREE SamFree;
    PPW_SAM_CLOSE SamClose;
} PPW_API;

typedef struct {
    char Data[768];
    PPW_U32 Length;
    PPW_U32 Overflow;
} PPW_TEXT;

static PPW_HANDLE ppw_stdout;
static PPW_HANDLE ppw_stderr;

static inline void ppw_zero(void *object, PPW_U32 size)
{
    volatile PPW_U8 *p = (volatile PPW_U8 *)object;
    while (size != 0) { *p++ = 0; --size; }
}

static inline void ppw_char(PPW_TEXT *text, char value)
{
    if (text->Length < sizeof(text->Data)) text->Data[text->Length++] = value;
    else text->Overflow = 1;
}

static inline void ppw_string(PPW_TEXT *text, const char *value)
{
    while (*value != 0) ppw_char(text, *value++);
}

static inline void ppw_unsigned(PPW_TEXT *text, PPW_U32 value)
{
    char digits[10];
    PPW_U32 count = 0;
    do { digits[count++] = (char)('0' + value % 10u); value /= 10u; } while (value);
    while (count != 0) ppw_char(text, digits[--count]);
}

static inline void ppw_signed(PPW_TEXT *text, PPW_I32 value)
{
    if (value < 0) { ppw_char(text, '-'); ppw_unsigned(text, 0u - (PPW_U32)value); }
    else ppw_unsigned(text, (PPW_U32)value);
}

static inline void ppw_hex_digits(PPW_TEXT *text, PPW_U32 value)
{
    static const char digits[] = "0123456789ABCDEF";
    PPW_I32 shift;
    for (shift = 28; shift >= 0; shift -= 4)
        ppw_char(text, digits[(value >> shift) & 15u]);
}

static inline void ppw_hex(PPW_TEXT *text, PPW_U32 value)
{
    ppw_string(text, "0x");
    ppw_hex_digits(text, value);
}

static inline void ppw_raw_interval(PPW_TEXT *text, const PPW_LARGE_PARTS *value)
{
    ppw_hex_digits(text, (PPW_U32)value->HighPart);
    ppw_hex_digits(text, value->LowPart);
}

static inline PPW_I32 ppw_write_all(PPW_HANDLE file, const char *data,
    PPW_U32 size, PPW_U32 *error)
{
    PPW_U32 done;
    if (file == PPW_NULL || file == (PPW_HANDLE)0xffffffffu) {
        *error = 6u;
        return 0;
    }
    while (size != 0) {
        done = 0;
        if (!WriteFile(file, data, size, &done, PPW_NULL)) {
            *error = GetLastError();
            if (*error == 0) *error = PPW_ERROR_WRITE_FAULT;
            return 0;
        }
        if (done == 0 || done > size) {
            *error = PPW_ERROR_WRITE_FAULT;
            return 0;
        }
        data += done;
        size -= done;
    }
    *error = 0;
    return 1;
}

static inline void ppw_error(const char *stage, const char *kind, PPW_U32 code)
{
    PPW_TEXT text;
    PPW_U32 ignored;
    text.Length = 0;
    text.Overflow = 0;
    ppw_string(&text, PPW_ERROR_PREFIX " stage=");
    ppw_string(&text, stage);
    ppw_string(&text, " kind=");
    ppw_string(&text, kind);
    ppw_string(&text, " code=");
    ppw_hex(&text, code);
    ppw_string(&text, "\r\n");
    ppw_write_all(ppw_stderr, text.Data, text.Length, &ignored);
}

static inline PPW_NORETURN void ppw_fatal(const char *stage, const char *kind, PPW_U32 code)
{
    ppw_error(stage, kind, code);
    ExitProcess(1);
}

static inline PPW_HANDLE ppw_load_system_library(const char *name)
{
    PPW_WCHAR path[520];
    PPW_U32 count, index;
    PPW_HANDLE module;
    count = GetSystemDirectoryW(path, sizeof(path) / sizeof(path[0]));
    if (count == 0) ppw_fatal("GetSystemDirectoryW", "WIN32", GetLastError());
    if (count >= sizeof(path) / sizeof(path[0]))
        ppw_fatal("GetSystemDirectoryW", "WIN32", PPW_ERROR_INSUFFICIENT_BUFFER);
    if (path[count - 1] != (PPW_WCHAR)'\\') {
        if (count + 1 >= sizeof(path) / sizeof(path[0]))
            ppw_fatal("SystemDllPath", "WIN32", PPW_ERROR_INSUFFICIENT_BUFFER);
        path[count++] = (PPW_WCHAR)'\\';
    }
    index = 0;
    while (name[index] != 0) {
        if (count + 1 >= sizeof(path) / sizeof(path[0]))
            ppw_fatal("SystemDllPath", "WIN32", PPW_ERROR_INSUFFICIENT_BUFFER);
        path[count++] = (PPW_WCHAR)(PPW_U8)name[index++];
    }
    path[count] = 0;
    module = LoadLibraryW(path);
    if (module == PPW_NULL) ppw_fatal(name, "LoadLibraryW", GetLastError());
    return module;
}

static inline PPW_PROC ppw_resolve(PPW_HANDLE module, const char *name)
{
    PPW_PROC proc = GetProcAddress(module, name);
    if (proc == PPW_NULL) ppw_fatal(name, "GetProcAddress", GetLastError());
    return proc;
}

static inline PPW_I32 ppw_is_infinite(const PPW_LARGE_PARTS *value)
{
    return value->LowPart == 0 && (PPW_U32)value->HighPart == 0x80000000u;
}

static inline PPW_I32 ppw_is_zero(const PPW_LARGE_PARTS *value)
{
    return value->LowPart == 0 && value->HighPart == 0;
}

static inline PPW_I32 ppw_is_relative(const PPW_LARGE_PARTS *value)
{
    return value->HighPart < 0 || ppw_is_zero(value);
}

static inline PPW_I32 ppw_same_interval(const PPW_LARGE_PARTS *a,
    const PPW_LARGE_PARTS *b)
{
    return a->LowPart == b->LowPart && a->HighPart == b->HighPart;
}

/* Сравнение двух 64-разрядных значений со знаком без вспомогательных функций среды выполнения для long long. */
static inline PPW_I32 ppw_compare_interval(const PPW_LARGE_PARTS *a,
    const PPW_LARGE_PARTS *b)
{
    if (a->HighPart < b->HighPart) return -1;
    if (a->HighPart > b->HighPart) return 1;
    if (a->LowPart < b->LowPart) return -1;
    if (a->LowPart > b->LowPart) return 1;
    return 0;
}

#endif
```
