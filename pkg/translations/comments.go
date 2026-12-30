package translations

import "strings"

var comments = map[string][3]string{
	"mode":                    {"disabled, logger, blocker", "Режим работы: disabled, logger, blocker", "运行模式: disabled, logger, blocker"},
	"engine":                  {"syslog, journal, docker", "Источник журналов: syslog, journal, docker", "日志来源: syslog, journal, docker"},
	"log_path":                {"path to the log file, used by the syslog engine only", "Путь к файлу журнала. Только для syslog", "日志文件路径，仅用于 syslog"},
	"unit_name":               {"systemd unit or container name, used by the journal and docker engines", "Имя службы systemd для journal или контейнера для docker", "journal 使用 systemd 单元名，docker 使用容器名"},
	"tries":                   {"how many hits within the window get the ip banned", "Сколько совпадений за заданное время приводят к блокировке IP", "在指定时间内触发 IP 封禁的匹配次数"},
	"window_seconds":          {"the hits are counted over this window, the counters are dropped afterwards", "Период подсчёта в секундах. По его окончании счётчик обнуляется", "统计周期（秒），周期结束后计数归零"},
	"ban_seconds":             {"how long the ip stays banned, the blocker mode only", "Время блокировки IP в секундах. Только для режима blocker", "IP 封禁时长（秒），仅用于 blocker 模式"},
	"pattern":                 {"the line is a hit when it matches, the address is taken from the (?P<ip>...) group", "Регулярное выражение для поиска в журнале. IP берётся из группы (?P<ip>...)", "匹配日志行的正则表达式，从 (?P<ip>...) 分组提取 IP"},
	"warning":                 {"logged as a warning once the usage reaches it, zero turns the check off", "Порог предупреждения. Укажите 0, чтобы отключить проверку", "警告阈值，设为 0 可关闭此检查"},
	"alert":                   {"logged as an alert and saves a snapshot of the processes, zero turns the check off", "При достижении порога агент запишет тревогу и сохранит снимок процессов. 0 отключает проверку", "达到阈值时记录告警并保存进程快照，设为 0 可关闭此检查"},
	"ports_count":             {"different ports count in window before ban", "Сколько разных портов нужно опросить за заданное время для блокировки IP", "在统计周期内触发 IP 封禁的不同端口数量"},
	"whitelist_ports":         {"ports which not relations with recons (exp. 22, 80, 443 and other)", "Порты, которые не учитываются при поиске сканирований, например 22, 80, 443", "检测扫描时忽略的端口，例如 22、80、443"},
	"blacklist_ports":         {"ports which must ban ip when scanned at once", "При обращении к любому из этих портов IP блокируется сразу", "访问任一所列端口时立即封禁 IP"},
	"block_type":              {"positive(acknowledge all not in block), negative(acknowledge only exceptions)", "positive блокирует перечисленное, negative разрешает только исключения", "positive 禁止列表中的项目，negative 仅允许例外项目"},
	"target_users_ids":        {"target uids for block or ignore (addiction block_type)", "UID пользователей для блокировки или исключения в зависимости от block_type", "根据 block_type 阻止或豁免的用户 UID"},
	"target_commands":         {"target commands for block or ignore (addiction block_type)", "Команды для блокировки или исключения в зависимости от block_type", "根据 block_type 阻止或豁免的命令"},
	"cpu_usage_persentage":    {"cpu usage of the whole machine, percents", "Загрузка процессора на сервере в процентах", "服务器 CPU 使用率（%）"},
	"ram_usage_persentage":    {"ram usage of the whole machine, percents", "Использование оперативной памяти в процентах", "服务器内存使用率（%）"},
	"traffic_usage_mbs":       {"network traffic in and out, megabytes per second", "Входящий и исходящий трафик в МБ/с", "入站和出站流量（MB/s）"},
	"disk_usage_iops":         {"disk reads and writes, operations per second", "Число операций чтения и записи на диск в секунду", "每秒磁盘读写次数"},
	"output_top_snaphot_dir":  {"the snapshots of the processes are written here, one <datetime>.sp file per alert", "Каталог снимков процессов. На каждую тревогу создаётся файл <datetime>.sp", "进程快照目录，每次告警生成一个 <datetime>.sp 文件"},
	"network_antirecon":       {"tcp and udp port antiscan", "Обнаружение сканирования портов TCP и UDP", "检测 TCP 和 UDP 端口扫描"},
	"user_command_controller": {"command execution controller. can block or log command execution from definite users and commands", "Контроль запуска команд. Можно записывать или блокировать запуск по имени команды и UID", "按命令名和用户 UID 记录或阻止命令执行"},
	"endpoint_address":        {"WebSocket URL from the dashboard, e.g. wss://connector.light-defender.ru/", "Адрес WebSocket из панели, например wss://connector.light-defender.ru/", "控制面板中的 WebSocket 地址，例如 wss://connector.light-defender.ru/"},
	"user_id":                 {"your user_id from dashboard", "Идентификатор пользователя из панели", "控制面板中的用户 ID"},
	"config_id":               {"your config_id from dashboard", "Идентификатор конфигурации из панели", "控制面板中的配置 ID"},
	"endpoint_rsa_public_key": {"dashboard public key for e2e encryption", "Открытый ключ панели для сквозного шифрования", "用于端到端加密的控制面板公钥"},
	"language":                {"Comment language: en (English, default), ru (Russian), zh (Chinese)", "Язык комментариев: en (английский по умолчанию), ru (русский), zh (китайский)", "配置注释语言: en（英语，默认）、ru（俄语）、zh（中文）"},
	"ip_whitelist":            {"these addresses are never banned, the addresses of the machine itself are put here on the first run", "Эти IP не блокируются. При первом запуске агент добавляет сюда адреса сервера", "永不封禁的 IP，首次运行时自动加入本机地址"},
	"blocked_ips_database":    {"the bans outlive a restart of the daemon, they are kept here", "Файл для хранения блокировок между перезапусками агента", "保存封禁记录的文件，代理重启后仍然有效"},
	"firewall_engine":         {"iptables, nftables, firewalld, xdp", "Механизм блокировки: iptables, nftables, firewalld, xdp", "封禁方式: iptables, nftables, firewalld, xdp"},
	"firewall_chains":         {"your firewall chains to ban, for example (INPUT, DOCKER-USER, etc.)", "Цепочки для блокировки адресов, например INPUT и DOCKER-USER", "用于封禁 IP 的防火墙链，例如 INPUT 和 DOCKER-USER"},
	"exporter":                {"settings for export events to dashboard", "Отправка событий в панель", "向控制面板发送事件"},
	"ssh_monitor":             {"failed ssh logins", "Неудачные попытки входа по SSH", "SSH 登录失败"},
	"web_recon_monitor":       {"scanning of the web server for the paths that are not there", "Поиск несуществующих путей на веб-сервере", "扫描 Web 服务器上不存在的路径"},
	"web_brute_monitor":       {"brute force of the login pages of the web server", "Подбор паролей на страницах входа", "登录页面的暴力破解检测"},
	"database_monitor":        {"failed logins into the database", "Неудачные попытки входа в базу данных", "数据库登录失败"},
	"resource_monitor":        {"cpu, ram, traffic and disk of the machine, alerts only, nothing is ever banned by it", "Загрузка процессора, памяти, сети и диска. Только оповещения, без блокировок", "监控 CPU、内存、网络和磁盘，仅告警，不封禁"},
	"ebpf_monitors":           {"kernel level monitors", "Мониторинг на уровне ядра", "内核级监控"},
}

func (l Language) Comment(key string) string {
	values, ok := comments[key]
	if !ok {
		return key
	}
	switch l {
	case "ru":
		return values[1]
	case "zh":
		return values[2]
	}
	return values[0]
}

func (l Language) RefreshComment(key, previous string) string {
	hint := l.Comment(key)
	if previous == "" {
		return hint
	}
	var notes []string
	for _, line := range strings.Split(previous, "\n") {
		text := strings.TrimSpace(strings.TrimPrefix(line, "#"))
		values := comments[key]
		if text == values[0] || text == values[1] || text == values[2] || (key == "language" && text == "Language: en (English, default), ru (Russian), zh (Chinese)") {
			continue
		}
		notes = append(notes, line)
	}
	return strings.Join(append(notes, hint), "\n")
}
