# BAT-загрузчик

[К оглавлению листинга](../listing.md) · [К инструкции](../../README.md)

```batch
@echo off
rem ПАРОЛЬНАЯ ПОЛИТИКА — ОДНОФАЙЛОВЫЙ ЗАГРУЗЧИК
rem Сценарий проверяет системный доступ и при необходимости вызывает штатное окно административного запуска Windows.
rem План изменений подлежит проверке перед подтверждением. Файл не запрашивает и не сохраняет пароль администратора.
rem BAT контролирует выполнение сценария JScript, сохраняет ошибки хоста и открывает отчёт после подтверждения завершения его формирования.
rem Русскоязычные вопросы и ответы отображаются в окнах Unicode. Сообщения консоли и комментарии исполняемого файла используют ASCII.
rem Полный листинг с русскими комментариями содержится в PasswordPolicy_Universal_Comments_RU.txt.
rem ШАГ A. Изменения окружения ограничиваются текущим запуском; восклицательные знаки в путях сохраняются.
setlocal EnableExtensions DisableDelayedExpansion
rem Фиксированная метка предотвращает повторные запросы прав; новый процесс повторно проверяет фактический доступ.
set "PPW_ADMIN_RETRY=0"
if /I "%~1"=="--ppw-admin-retry" set "PPW_ADMIN_RETRY=1"
echo Checking Windows. Russian prompts will open in a Unicode window.
rem ШАГ B. Выбираются системные средства требуемой разрядности. Псевдоним Sysnative исключает выбор 32-разрядного хоста при наличии данного псевдонима.
rem Встроенный сценарий проверяет версию ОС и прекращает выполнение при несовместимом хосте сценариев.
set "PPW_SYS=%SystemRoot%\System32"
if exist "%SystemRoot%\Sysnative\cscript.exe" set "PPW_SYS=%SystemRoot%\Sysnative"
rem ШАГ C. Рядом с BAT создаётся новая папка для отчёта, снимков, шаблонов и журналов операций.
rem Два случайных числа уменьшают вероятность совпадения имён. Существующая папка повторно не используется.
set "PPW_WORK=%~dp0PasswordPolicy_Report_%RANDOM%_%RANDOM%"
if exist "%PPW_WORK%" goto PPW_TEMP
md "%PPW_WORK%" 2>nul
if exist "%PPW_WORK%" goto PPW_READY
rem Если создание папки рядом с BAT невозможно, выполняется попытка создания новой папки во временном каталоге пользователя.
:PPW_TEMP
set "PPW_WORK=%TEMP%\PasswordPolicy_Report_%RANDOM%_%RANDOM%"
if exist "%PPW_WORK%" goto PPW_NOFOLDER
md "%PPW_WORK%" 2>nul
if not exist "%PPW_WORK%" goto PPW_NOFOLDER
rem ШАГ D. Запуск считается неуспешным до завершения сценария и получения его кода возврата.
:PPW_READY
set "PPW_RC=1"
if not exist "%PPW_SYS%\cscript.exe" goto PPW_REPORT
if not exist "%PPW_SYS%\more.com" goto PPW_REPORT
rem ШАГ E. Встроенный JScript, расположенный после загрузчика, извлекается в папку отчёта.
rem Число после знака плюс равно количеству строк загрузчика и автоматически рассчитывается сборщиком.
rem При ручном изменении числа строк загрузчика требуется повторная сборка BAT либо корректировка указанного числа.
"%PPW_SYS%\more.com" +82 "%~f0" > "%PPW_WORK%\engine.js"
if errorlevel 1 goto PPW_REPORT
if not exist "%PPW_WORK%\engine.js" goto PPW_REPORT
for %%F in ("%PPW_WORK%\engine.js") do if %%~zF EQU 0 goto PPW_REPORT
rem ШАГ F. Сценарий запускается с ожиданием завершения; передаются путь BAT, папка отчёта и метка повторного административного запуска.
rem Сценарий считывает настройки, запрашивает значения, проверяет подтверждение, применяет изменения и проверяет результат.
rem Перенаправленная диагностика хоста в Unicode сохраняет текст ошибок в русской и английской версиях Windows.
rem Для текущего запуска ограничение времени работы хоста отключено, что исключает применение ранее сохранённого тайм-аута WSH; реестр не изменяется.
"%PPW_SYS%\cscript.exe" //nologo //E:JScript //U //T:0 "%PPW_WORK%\engine.js" "%~f0" "%PPW_WORK%" "%PPW_ADMIN_RETRY%" 1>"%PPW_WORK%\engine_stdout.txt" 2>"%PPW_WORK%\engine_stderr.txt"
set "PPW_RC=%ERRORLEVEL%"
> "%PPW_WORK%\engine_exit.txt" echo %PPW_RC%
rem Код 23 означает передачу Windows запроса запуска и не подтверждает изменение политики.
rem Исходный загрузчик завершается без открытия второго окна отчёта; новый процесс формирует отдельный отчёт.
if "%PPW_RC%"=="23" exit /b 0
rem Существующий HTML может быть промежуточным; завершение формирования отчёта подтверждается только маркером engine.completed.
if exist "%PPW_WORK%\engine.completed" goto PPW_REPORT
if not exist "%PPW_WORK%\recovery-before.txt" if not exist "%PPW_WORK%\recovery-apply.txt" if not exist "%PPW_WORK%\report.html" goto PPW_REPORT
echo The main script did not finish. Reading the current policy for an interruption report.
"%PPW_SYS%\cscript.exe" //nologo //E:JScript //U //T:0 "%PPW_WORK%\engine.js" "%~f0" "%PPW_WORK%" "%PPW_ADMIN_RETRY%" "--ppw-recover" "%PPW_RC%" 1>"%PPW_WORK%\recovery_stdout.txt" 2>"%PPW_WORK%\recovery_stderr.txt"
> "%PPW_WORK%\recovery_exit.txt" echo %ERRORLEVEL%
set "PPW_RC=1"
if exist "%PPW_WORK%\engine.completed" goto PPW_REPORT
rem Промежуточный отчёт сохраняется для диагностики и не обозначается как результат успешного применения.
if exist "%PPW_WORK%\report.html" copy /y "%PPW_WORK%\report.html" "%PPW_WORK%\report_checkpoint.html" >nul
> "%PPW_WORK%\report.html" echo ^<!DOCTYPE html^>^<html^>^<head^>^<meta charset="utf-8"^>^<title^>Password policy - interrupted^</title^>^</head^>^<body^>^<h1^>Execution interrupted^</h1^>^<p^>No final completion marker was produced. The current settings and successful application are NOT confirmed.^</p^>^<p^>Review engine_exit.txt, engine_stdout.txt, engine_stderr.txt, recovery_exit.txt, recovery_stderr.txt, operations.txt and command process logs in this folder.^</p^>^<p^>The previous checkpoint, if present, was preserved as report_checkpoint.html.^</p^>^</body^>^</html^>
rem ШАГ G. Используется завершённый отчёт сценария; при его отсутствии создаётся страница ошибки запуска или прерывания.
rem Резервная страница использует ASCII для формирования без сценария, обеспечивающего обработку Unicode.
:PPW_REPORT
if exist "%PPW_WORK%\report.html" goto PPW_OPEN
if "%PPW_RC%"=="0" set "PPW_RC=1"
> "%PPW_WORK%\report.html" echo ^<!DOCTYPE html^>^<html^>^<head^>^<meta http-equiv="Content-Type" content="text/html; charset=utf-8"^>^<title^>Password policy - startup error^</title^>^</head^>^<body^>^<h1^>Script startup failed^</h1^>^<p^>Windows Script Host/JScript could not complete the task. Check cscript.exe, WSH policy and administrator permissions.^</p^>^<p^>No policy changes were confirmed. Before: not read. After: not read.^</p^>^<p^>Review engine_stderr.txt for the host error.^</p^>^<p^>Exit code: %PPW_RC%^</p^>^</body^>^</html^>
rem ШАГ H. Отчёт открывается в приложении для HTML; консоль остаётся открытой до нажатия клавиши.
rem Пустой аргумент заголовка позволяет START обработать путь отчёта, заключённый в кавычки и содержащий пробелы.
:PPW_OPEN
echo.
echo Opening the HTML report. Detailed results are inside the report.
start "" "%PPW_WORK%\report.html"
pause
rem Вызывающей программе возвращается код сценария. Завершение загрузчика исключает выполнение расположенного ниже JScript средствами CMD.
exit /b %PPW_RC%
rem Если создание папки отчёта невозможно, выполнение прекращается до извлечения сценария и обращения к политике.
:PPW_NOFOLDER
echo ERROR: cannot create a report folder next to this BAT or in TEMP.
pause
exit /b 1
```
