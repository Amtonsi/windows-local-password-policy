# Полный листинг PasswordPolicy Universal

[К описанию утилиты](../README.md)

Показываю весь код версии `2026.12.09-WIN7PLUS1` с комментариями на русском языке. Листинг включает BAT-загрузчик, JScript с обоими массивами Base64, исходники на C и сценарии сборки нативных модулей. Для запуска используется [оригинальный BAT](../PasswordPolicy_Universal.bat). В справочном JScript ниже русские строки раскрыты для чтения.

| Встроенный модуль | Размер, байт | SHA-256 |
| --- | ---: | --- |
| `ppw_policy_reader_x86.exe` | 10752 | `4e929e340bdc349a329e21bd5a3cfaf22c1e04e7c7ff4b8ca5a20083fefb802c` |
| `ppw_policy_restore_x86.exe` | 9728 | `d8b9320dea73bc59018a004b129edb9317856b2070d8114ab9dfbc3168099fdc` |

[Весь листинг одним Markdown-файлом](listing-full.md). Для цветового предпросмотра на GitHub откройте нужный раздел ниже.

## BAT-загрузчик

[BAT-загрузчик](listing/launcher.md)

## JScript

1. [Общие объекты и встроенные модули Base64](listing/js-01.md)
2. [Параметры парольной политики](listing/js-02.md)
3. [Файлы, журналы и административный запуск](listing/js-03.md)
4. [Реестр и точные интервалы SAM](listing/js-04.md)
5. [Шаблоны INF и снимки политики](listing/js-05.md)
6. [Окна ввода и подтверждения](listing/js-06.md)
7. [Определение Windows и сведения об учётных записях](listing/js-07.md)
8. [Подготовка и применение плана](listing/js-08.md)
9. [Восстановление исходных значений](listing/js-09.md)
10. [HTML-отчёт и восстановление отчёта после прерывания](listing/js-10.md)
11. [Основная последовательность и завершение](listing/js-11.md)

## Код C и сценарии сборки

- [`ppw_policy_native_common.h`](listing/ppw-policy-native-common.md)
- [`ppw_policy_reader.c`](listing/ppw-policy-reader.md)
- [`ppw_policy_restore.c`](listing/ppw-policy-restore.md)
- [`build_ppw_policy_reader.py`](listing/build-ppw-policy-reader.md)
- [`build_ppw_policy_restore.py`](listing/build-ppw-policy-restore.md)
