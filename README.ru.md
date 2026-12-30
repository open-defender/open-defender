# Open Defender

![coverage](https://img.shields.io/endpoint?url=https://gist.githubusercontent.com/fridalif/7fa26c09b8c489d79bbbaf8d53726345/raw/open-defender-coverage.json)
[![GitHub Stars](https://img.shields.io/github/stars/open-defender/open-defender?color=yellow&logo=github)](https://github.com/open-defender/open-defender/stargazers)
[![Release](https://img.shields.io/github/v/release/open-defender/open-defender)](https://github.com/open-defender/open-defender/releases/latest)
[![License](https://img.shields.io/github/license/open-defender/open-defender)](https://github.com/open-defender/open-defender/blob/main/LICENSE)
[![Downloads](https://img.shields.io/github/downloads/open-defender/open-defender/total)](https://github.com/open-defender/open-defender/releases)
![Linux](https://img.shields.io/badge/platform-Linux-blue?logo=linux)
![Architectures](https://img.shields.io/badge/arch-amd64%20%7C%20arm64%20%7C%20386%20%7C%20arm32-blue)
![eBPF](https://img.shields.io/badge/runtime-eBPF-orange)
![EDR](https://img.shields.io/badge/security-EDR-blue)
![Standalone](https://img.shields.io/badge/deployment-standalone-brightgreen)
[![IP-1000 blocker RAM](https://img.shields.io/badge/IP--1000%20blocker%20RAM-24.86%20MiB-brightgreen)](https://github.com/open-defender/open-defender-benchmarks/blob/main/docs/results/ip-1000/README.ru.md)
[![IP-1000 blocker CPU](https://img.shields.io/badge/IP--1000%20blocker%20CPU-6.87%25%20of%20one%20core-brightgreen)](https://github.com/open-defender/open-defender-benchmarks/blob/main/docs/results/ip-1000/README.ru.md)
[![Govulncheck](https://github.com/open-defender/open-defender/actions/workflows/govulncheck.yml/badge.svg?branch=main&event=push)](https://github.com/open-defender/open-defender/actions/workflows/govulncheck.yml)
[![Gosec](https://github.com/open-defender/open-defender/actions/workflows/gosec.yml/badge.svg?branch=main&event=push)](https://github.com/open-defender/open-defender/actions/workflows/gosec.yml)

<p align="center">
  <img src="./open-defender.webp" width="240" alt="Open Defender">
</p>

Open Defender - бесплатный автономный агент с открытым исходным кодом для защиты Linux-серверов. Он обнаруживает угрозы и реагирует на них (EDR), отслеживает активность в системе с помощью eBPF и защищает от перебора паролей.

Агент может отправлять события с нескольких серверов в [панель Light Defender Dashboard](https://light-defender.ru/light-defender-dashboard/) по WebSocket со сквозным шифрованием. Экспорт настраивается в разделе `exporter` файла `config.yaml`. Если панель недоступна, агент продолжает обнаруживать угрозы и блокировать IP-адреса на сервере. Подробнее см. [протокол экспорта](./CLIENT.ru.md) и [страницу Open Defender](https://light-defender.ru/open-defender/).

**Light Defender Dashboard доступен бесплатно.**

## Возможности

- **Управление службой** - установка агента как системной службы.
- **Защита SSH** - обнаружение и пресечение попыток перебора паролей.
- **Защита веб-сервера** - защита от разведки и перебора паролей.
- **Защита базы данных** - защита от перебора паролей.
- **Мониторинг ресурсов** - выявление процессов, потребляющих больше всего ресурсов при перегрузке системы.
- **Защита с помощью eBPF** - обнаружение сетевой разведки, отслеживание запуска команд и блокировка их запуска для выбранных пользователей.

## Потребление ресурсов

В серии IP-1000 от 22 декабря 2026 года Open Defender 1.7.3 работал со всеми включёнными мониторами и generic XDP. Для каждого режима выполнили один 15-минутный прогон с фиксированной нагрузкой от 1 000 сетевых источников на виртуальной машине с Ubuntu 24.04 и одним vCPU.

Генератор по расписанию подавал 1 000 синтетических строк журналов, 10 попыток TCP-подключения и 10 запусков команд в секунду. В каждом потоке 10% событий имитировали атаки или нарушения политики. В сценарий входили веб-разведка, перебор паролей к SSH, веб-приложениям и базам данных, сетевая разведка и запуск команд, запрещённых политикой стенда.

| Режим | Средняя загрузка CPU, % одного ядра | Среднее потребление памяти, МиБ |
| --- | ---: | ---: |
| `logger` | 1,44 | 24,23 |
| `blocker` | 6,87 | 24,86 |

Память измеряли по cgroup службы с учётом кэша. Потребление ресурсов зависит от конфигурации и нагрузки.

По сравнению с прогоном 19 декабря потребление памяти в режиме blocker снизилось на 51%. Медиана задержки сетевой блокировки осталась около 25 мс, а p95 вырос примерно с 37 до 98 мс. Прогоны различались конфигурацией хоста и числом воркеров.

- [Репозиторий бенчмарков Open Defender](https://github.com/open-defender/open-defender-benchmarks)
- [Отчёт IP-1000 и CSV](https://github.com/open-defender/open-defender-benchmarks/blob/main/docs/results/ip-1000/README.ru.md)

## Планы развития

Запланированные функции защиты.

- [ ] Обнаружение выхода из контейнера
- [ ] Обнаружение бесфайловых вредоносных программ
- [ ] Обнаружение закрепления в системе
- [ ] Обнаружение Reverse Shell
- [ ] Firewall для исходящего трафика
- [ ] Обнаружение шифровальщиков
- [ ] Обнаружение повышения привилегий

## Установка

### Быстрая установка

Загрузите последний релиз для вашей архитектуры в `/usr/bin/open-defender`:

```sh
ARCH=$(uname -m)
case "$ARCH" in
  x86_64)        ARCH=amd64 ;;
  i386|i686)     ARCH=386 ;;
  aarch64|arm64) ARCH=arm64 ;;
  armv7l|armv6l) ARCH=arm32 ;;
  *) echo "Неизвестная архитектура: $ARCH"; exit 1 ;;
esac
sudo curl -L -o /usr/bin/open-defender \
  https://github.com/open-defender/open-defender/releases/latest/download/open-defender_$ARCH
sudo chmod +x /usr/bin/open-defender
```

Затем установите программу как службу systemd и запустите её:

```sh
sudo open-defender -i
```

Служба читает `/etc/open-defender/config.yaml`; проверьте его с `-t` и посмотрите активные мониторы с `-s` (см. [Использование](#использование) ниже). Последующие релизы устанавливаются командой `sudo open-defender -u`.

## Использование

```
Использование: open-defender [параметры]

Параметры:
  -i, --install    установить open-defender как службу systemd и запустить её
  -u, --update     обновить установленный бинарный файл из последнего релиза GitHub
  -t, --test       проверить текущую конфигурацию и завершить работу
  -s, --status     вывести включённые мониторы и завершить работу
  -r, --restart    перезапустить службу open-defender
  -h, --help       вывести это сообщение
  -l, --language en|ru|zh      Язык сообщений для этого запуска (по умолчанию en)
      --set-language en|ru|zh  Сохранить язык и обновить комментарии YAML
```

Команда `open-defender -s -l ru` покажет состояние модулей на русском. Команда `sudo open-defender --set-language zh` переведёт комментарии в существующем конфиге на китайский. Чтобы агент сохранил этот язык при следующем обновлении настроек из панели, перезапустите его командой `sudo open-defender -r`.

Для `-t`, `-s` и `-h` права root не требуются; для остальных параметров требуются.

### Включённые мониторы (`-s`)

```sh
open-defender -s
```

```
/etc/open-defender/config.yaml

MONITOR           MODE     ENGINE   SOURCE                   TRIES
ssh_monitor       blocker  syslog   /var/log/auth.log        5 in 300s, ban 900s
database_monitor  logger   journal  postgresql               5 in 300s
resource_monitor  enabled  -        /var/log/open-defender/  cpu 60/90, ram 60/90

disabled: web_recon_monitor, web_brute_monitor
```

Монитор с `mode: disabled` никогда не запускается, поэтому он указан только внизу. `SOURCE` - файл журнала для движка `syslog` или модуль для движков `journal` и `docker`. Пределы монитора ресурсов выводятся как `warning/alert`; пределы со значением ноль отключены и не показываются. Как и при `-t`, конфигурация только читается и никогда не перезаписывается.

### Проверка конфигурации (`-t`)

Читает `/etc/open-defender/config.yaml`, сразу сообщает обо всех найденных проблемах и завершается с ненулевым статусом при наличии хотя бы одной. Конфигурация только читается и никогда не перезаписывается, поэтому команду безопасно запускать на работающей установке:

```sh
open-defender -t
```

Команда выявляет неизвестный `mode` или `engine`, `pattern`, который не компилируется или не содержит группу `(?P<ip>...)`, недоступный для чтения `log_path`, отсутствующий `unit_name`, нулевые `tries`, `window_seconds` или `ban_seconds`, предел `warning` выше `alert`, а также адрес в `ip_whitelist`, который не является адресом. Монитор с `disabled` пропускается, так как он никогда не запускается.

### Обновление (`-u`)

```sh
sudo open-defender -u
```

Последняя версия берётся из [version.txt](./version.txt) репозитория, а архитектура - из запущенного бинарного файла (`amd64`, `386`, `arm64`, `arm32`); оба значения предлагаются как варианты: пустая строка подтверждает предложение, введённое значение его заменяет. Если определить любое из них не удаётся, программа запросит его явно.

Затем релиз загружается из `https://github.com/open-defender/open-defender/releases/download/<version>/open-defender_<arch>`, служба останавливается, бинарный файл `/usr/bin/open-defender` заменяется, а затем служба снова запускается. Загрузка происходит до остановки службы; предыдущий бинарный файл сохраняется отдельно и восстанавливается, если новый не запустится.

### Перезапуск (`-r`)

```sh
sudo open-defender -r
```

## Контроль запуска команд

`ebpf_monitors.user_command_controller` проверяет попытки запуска исполняемых файлов через BPF LSM (`bprm_check_security`). Требуются Linux с BTF и активным BPF LSM, запуск агента от root в начальном user namespace хоста. Если подключение или обновление контроллера завершается ошибкой, контроллер отключается с записью ошибки; другие мониторы продолжают работать.

```yaml
ebpf_monitors:
  user_command_controller:
    mode: logger
    block_type: positive
    target_users_ids: ["1000"]
    target_commands: ["curl", "wget"]
```

- `mode`: `disabled`, `logger`, `blocker`. Отсутствующий раздел отключает контроллер, в том числе при перезагрузке конфигурации.
- UID в списке задаются относительно user namespace процесса. Команды сопоставляются по basename, максимум 63 байта; путь в настройках нормализуется до basename. Встроенные команды оболочки без отдельного exec не отслеживаются.
- Если заданы оба списка, должны совпасть пользователь **и** команда. Пустой список не ограничивает соответствующий критерий. При обоих пустых списках совпадений нет.
- `positive` выбирает совпадения со списками; `negative` выбирает всё, кроме совпадений. Поэтому `negative` с обоими пустыми списками выбирает все попытки, кроме безусловных исключений.
- `logger` разрешает выбранные попытки и экспортирует `result=logged`, критичность **Критичный (4)**. Это попытка запуска, а не подтверждение успешного исполнения.
- `blocker` запрещает выбранные попытки с `EPERM` и экспортирует `result=blocked`, критичность **Высокий (3)**. Остальные попытки не экспортируются.

### Безусловные исключения

Real или effective UID 0 на хосте либо внутри user namespace всегда исключён из политики и событий, независимо от режима и списков. UID 0 в конфигурации не отменяет исключение.

Неизвестный user namespace или mount namespace разрешает все попытки и не создаёт событий. Сканирование выполняется перед подключением контроллера и затем каждые 150 секунд без одновременных обходов. Каждому обнаруженному namespace даётся ещё 150 секунд на настройку, включая namespace, существующие при запуске агента. Политика включается только после готовности обоих namespace. Их дескрипторы удерживаются во время ожидания и действия политики, чтобы исключить повторное использование номеров. Непустой UID map без отображения UID 0 больше не отключает политику для остальных пользователей. Пустой, ещё не настроенный UID map остаётся без ограничений до обнаружения окончательного отображения. Root всегда исключён.

Каждый Docker-контейнер получает отдельную отсрочку по своему mount namespace, в том числе при использовании user namespace хоста. От создания контейнера до включения политики проходит примерно от 2,5 до 5 минут: ожидание обнаружения и ещё 2,5 минуты на настройку.

На тестовом Linux-хосте с BPF LSM и поддержкой user namespaces:

```sh
sudo go test -tags integration ./pkg/ebpfmonitors -run '^TestCommandControllerLSM$' -v
```

Интеграционные тесты активируют политику только для собственных user namespaces. Они проверяют неизвестный namespace, блокировку, logger и контейнерный root с remap UID. Компиляция не подтверждает фактическую работу LSM.

## Протокол агента

Сообщения, которыми агент обменивается с конечной точкой экспортёра по WebSocket, формат конверта, шифрование и все операции описаны в [CLIENT.ru.md](./CLIENT.ru.md).

## Сборка

Требуются Go 1.25+ и компилятор C (`gcc`), поскольку драйвер SQLite использует пакет cgo.

Соберите бинарный файл в `build/open-defender`:

```sh
make build
```

### Тесты

```sh
make test          # запустить все тесты
make test-verbose  # то же, с выводом по каждому тесту
make test-race     # запустить тесты с детектором гонок
make cover         # запустить тесты и вывести отчёт о покрытии по функциям
make cover-html    # то же, затем открыть отчёт о покрытии в браузере
make vet           # запустить go vet
make check         # go vet + тесты
make sec-test      # запустить govulncheck и gosec
make clean         # удалить артефакты сборки и очистить кэш тестов
```

Для `make sec-test` установите `govulncheck` и `gosec` и убедитесь, что обе команды доступны через `PATH`.

## Сравнение инструментов защиты Linux

✓ Штатная поддержка · × Нет штатной поддержки · ~ Частичная поддержка или требуются дополнительные компоненты

| Возможность | Open Defender | Fail2Ban | CrowdSec | Falco | Wazuh |
| --- | :---: | :---: | :---: | :---: | :---: |
| Анализ журналов событий безопасности | ✓ | ✓ | ✓ | ~ | ✓ |
| Защита от перебора паролей | ✓ | ✓ | ✓ | × | ✓ |
| Автоматическая блокировка IP-адресов | ✓ | ✓ | ~ | ~ | ✓ |
| Мониторинг активности с помощью eBPF | ✓ | × | × | ✓ | × |
| Обнаружение подозрительной активности в системе | ✓ | ~ | ~ | ✓ | ✓ |
| Блокировка запуска команд по заданным правилам | ✓ | × | × | × | × |
| Автоматическое реагирование | ✓ | ✓ | ~ | ~ | ✓ |
| Мониторинг загрузки процессора и использования памяти | ✓ | × | × | × | ~ |
| Единая панель мониторинга | ~ | ~ | ~ | ~ | ✓ |
| Общий список вредоносных IP-адресов на основе данных сообщества | × | × | ✓ | × | × |
| Контроль целостности файлов (FIM) | × | × | × | × | ✓ |
| Работа основных функций без управляющего сервера | ✓ | ✓ | ✓ | ✓ | × |
| Обнаружение и блокировка угроз одним агентом | ✓ | ✓ | ~ | ~ | × |
| Основной сценарий | Автономная защита Linux-серверов | Защита сетевых служб от перебора паролей | Коллективная защита сервисов, доступных из интернета | Обнаружение угроз по правилам во время работы системы | Централизованная SIEM/XDR, аудит и расследования |

Open Defender экспортирует события в отдельную панель Light Defender Dashboard. Для блокировки IP-адресов CrowdSec использует компонент bouncer. Falco может реагировать на угрозы в Kubernetes через Falco Talon. Wazuh может собирать метрики ресурсов, если настроить запуск системных команд.

Open Defender и Fail2Ban работают на сервере как отдельные службы. В таблице сравниваются архитектура развёртывания и возможности инструментов. Результаты замеров производительности в сравнение не входят, а одна и та же функция у разных инструментов может охватывать разные сценарии.

**Документация проектов** · [Open Defender](https://light-defender.ru/open-defender/docs/) · [Fail2Ban](https://github.com/fail2ban/fail2ban) · [CrowdSec](https://docs.crowdsec.net/) · [Falco](https://falco.org/docs/) · [Wazuh](https://documentation.wazuh.com/)

## Лицензия

Copyright (c) 2026 Fridalif

Open Defender распространяется по [лицензии GNU GPL версии 3](LICENSE) (`GPL-3.0-only`).
