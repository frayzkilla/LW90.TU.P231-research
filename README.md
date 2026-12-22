# Дизассемблирование и декомпиляция прошивок Lexmark

Сценарий извлекает код из сервисной прошивки, сохраняет листинги ARM и псевдокод Ghidra, разбирает архивы JVM и экспортирует сценарии SWF. Инструкция рассчитана на Windows x64.

Для запуска на другой машине перенесите `firmware_audit.py`, `audit/__init__.py`, `audit/extract.py`, каталог `audit/scripts/` с файлами `*.java`, `toolchain.example.toml`, `requirements.txt` и входные файлы прошивки. Для результатов создайте пустой каталог на целевой машине.

## Поддерживаемые входные файлы

В каталоге, переданном через `--input`, должны находиться следующие файлы.

```text
service_firmware/
├── section_flasher.bin
├── section_main.bin
└── main/
    └── 00_FFAA00CB.bin
```

`section_flasher.bin` должен содержать ARM ELF с порядком байтов little-endian. `section_main.bin` должен иметь 16-байтную оболочку Lexmark `|BIN` и структуру секций, совместимую с прошивкой MX711de. Файл `main/00_FFAA00CB.bin` необязателен. Если он присутствует, сценарий сверяет его с содержимым `section_main.bin` после оболочки.

Для другой версии используйте тот же набор секций, если их формат совпадает. Если исходная поставка содержит установщик или контейнер другого формата, сначала извлеките соответствующие секции. Имя устройства или версия прошивки сами по себе совместимость формата не гарантируют.

## Предварительная установка

| Компонент | Что установить |
| --- | --- |
| Python | CPython 3.11 или новее, x64, с `pip`. [Загрузки Python для Windows](https://www.python.org/downloads/windows/) |
| JDK | JDK 25 x64 с `bin/java.exe`, `bin/javac.exe` и `bin/javap.exe`. [Eclipse Temurin](https://adoptium.net/) |
| Ghidra | Распакуйте полный дистрибутив Ghidra 12.2. Сценарий запускает Ghidra через Java. В дистрибутиве должны присутствовать `support/LaunchSupport.jar`, `Ghidra/Framework/Utility/lib/Utility.jar` и `Ghidra/Framework/Utility/Module.manifest`. [Выпуск Ghidra 12.2](https://github.com/NationalSecurityAgency/ghidra/releases/tag/Ghidra_12.2_build) |
| GNU Binutils для ARM | Установите `arm-none-eabi-objdump.exe`. В MSYS2 UCRT64 установите пакет `mingw-w64-ucrt-x86_64-arm-none-eabi-binutils` через `pacman -S mingw-w64-ucrt-x86_64-arm-none-eabi-binutils`. [Пакет MSYS2](https://packages.msys2.org/packages/mingw-w64-ucrt-x86_64-arm-none-eabi-binutils) |
| CFR | Загрузите `cfr-0.152.jar`. [Выпуски CFR](https://www.benf.org/other/cfr/) |
| JPEXS Free Flash Decompiler | Распакуйте FFDec 26.6.0 и используйте `ffdec-cli.jar` из дистрибутива вместе с остальными файлами дистрибутива. [Выпуск FFDec 26.6.0](https://github.com/jindrapetrik/jpexs-decompiler/releases/tag/version26.6.0) |

Установите Python-зависимости из PowerShell в корне проекта. Файл [requirements.txt](requirements.txt) фиксирует версии `vmlinux-to-elf` и `peewee`. Сценарий передаёт конвертеру уже распакованное ядро, поэтому для этого запуска достаточно пакетов из списка. [vmlinux-to-elf 1.4.0 на PyPI](https://pypi.org/project/vmlinux-to-elf/1.4.0/)

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --no-deps -r requirements.txt
```

Скопируйте шаблон [toolchain.example.toml](toolchain.example.toml).

```powershell
Copy-Item .\toolchain.example.toml .\tools.toml
```

Укажите в `tools.toml` пути к установленным инструментам. Относительные пути вычисляются от каталога `tools.toml`. При отсутствии поля `vmlinux_to_elf` сценарий запускает модуль `vmlinux-to-elf` тем же Python, которым запущен сам сценарий. Укажите это поле, если конвертер установлен в отдельном окружении.

```toml
[tools]
ghidra = 'C:/tools/ghidra_12.2_PUBLIC'
java_home = 'C:/tools/jdk-25'
objdump = 'C:/msys64/ucrt64/bin/arm-none-eabi-objdump.exe'
cfr = 'C:/tools/cfr-0.152.jar'
ffdec = 'C:/tools/ffdec/ffdec-cli.jar'
vmlinux_to_elf = 'C:/lexmark-audit/.venv/Scripts/vmlinux-to-elf.exe'
```

## Запуск одной командой

Из корня проекта запустите в PowerShell следующую команду.

```powershell
.\.venv\Scripts\python.exe firmware_audit.py run --input .\service_firmware --output .\results\P231 --toolchain .\tools.toml --workers 2
```

Каталог `--output` должен находиться вне `--input`. Для первого запуска укажите пустой или ещё не созданный каталог. После прерывания повторите команду с теми же входными файлами и выходным каталогом. Сценарий сверит контрольные суммы и использует готовые результаты. Для другого набора входных файлов укажите новый каталог.

| Параметр | Действие | Значение по умолчанию |
| --- | --- | --- |
| `--workers N` | Ограничивает число параллельных обработчиков. Укажите `1`, если не хватает оперативной памяти. | До 4, с учётом числа логических процессоров |
| `--ghidra-heap-mb N` | Задаёт максимальную кучу Java для каждого процесса Ghidra. | 3072 МиБ |
| `--analysis-timeout N` | Ограничивает время автоматического анализа Ghidra для каждого ARM-образа. | 1800 секунд |

## Результаты

Откройте `analysis.csv` в выходном каталоге. В нём перечислены бинарные образы, статусы, профили Ghidra и пути к экспортам. `modules.csv` связывает извлечённые ELF с путями или смещениями во входных файлах. `inputs.csv` содержит контрольные суммы входных файлов.

| Результат | Где смотреть |
| --- | --- |
| Извлечённые ARM ELF и загрузочные образы | `elf/`, `raw-elf/`, `images/`. Восстановленный ELF ядра находится в `images/vmlinux.elf` |
| Листинги GNU objdump | `objdump/` |
| Листинги Ghidra, псевдокод и списки функций | `export/`, файлы `disassembly.asm`, `decompiled.c` и `functions.tsv` |
| Проекты Ghidra | `projects/` |
| Байткод JVM и декомпилированный Java | `jvm-export/` |
| ActionScript и P-code SWF | `swf-source/`, `swf-pcode/` |
| Журналы этапов | `logs/` |

Для ELF размером от 20 МиБ сценарий сразу выбирает профиль `reduced` с сокращённым набором анализаторов. Для образов, которые не удалось экспортировать со стандартным профилем, он повторяет анализ с профилем `reduced`. Для восстановленного ELF ядра применяется отдельный профиль `kernel`.

Сообщение `Audit complete` и код завершения `0` подтверждают завершение этапов. При коде `1` проверьте сообщение, журналы и строки со статусом `pending` в `analysis.csv`, если индекс создан. Если сработал лимит анализа Ghidra, увеличьте `--analysis-timeout` и повторите команду.

Проверяйте статус отдельных функций в `functions.tsv`. Статус `unavailable` означает, что Ghidra не построила псевдокод этой функции. Имена, типы и адреса в псевдокоде могут требовать ручной проверки.
