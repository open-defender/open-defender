package translations

import "strings"

type Language string

func (l Language) Valid() bool { return l == "en" || l == "ru" || l == "zh" }

var messages = map[string][2]string{
	"Usage: open-defender [options]":                               {"Использование: open-defender [параметры]", "用法: open-defender [选项]"},
	"Options:":                                                     {"Параметры:", "选项:"},
	"Install and start the systemd service":                        {"Установить и запустить службу systemd", "安装并启动 systemd 服务"},
	"Update from GitHub Releases":                                  {"Обновить агент из GitHub Releases", "从 GitHub Releases 更新代理"},
	"Check the configuration":                                      {"Проверить конфигурацию", "检查配置"},
	"Show monitor status":                                          {"Показать состояние модулей", "显示监控模块状态"},
	"Restart the service":                                          {"Перезапустить службу", "重启服务"},
	"Show help":                                                    {"Показать справку", "显示帮助"},
	"Message language for this run (default en)":                   {"Язык сообщений для этого запуска (по умолчанию en)", "本次运行的消息语言（默认 en）"},
	"Save the language and refresh YAML comments":                  {"Сохранить язык и обновить комментарии YAML", "保存注释语言并更新 YAML 注释"},
	"Run this command as root":                                     {"Запустите команду от имени root", "请以 root 身份运行此命令"},
	"YAML comment language saved: %s":                              {"Язык комментариев YAML сохранён: %s", "已保存 YAML 注释语言: %s"},
	"%s installed and started, check it with: systemctl status %s": {"Служба %s установлена и запущена. Проверка: systemctl status %s", "服务 %s 已安装并启动。查看状态: systemctl status %s"},
	"%s restarted, check it with: systemctl status %s":             {"Служба %s перезапущена. Проверка: systemctl status %s", "服务 %s 已重启。查看状态: systemctl status %s"},
	"%s is valid":                                                  {"В файле %s ошибок нет", "配置文件 %s 检查通过"},
	"MONITOR\tMODE\tENGINE\tSOURCE\tTRIES":                         {"МОДУЛЬ\tРЕЖИМ\tДВИЖОК\tИСТОЧНИК\tПОРОГ", "监控模块\t模式\t引擎\t来源\t阈值"},
	"%d in %ds":                                                    {"%d за %d с", "%d 次 / %d 秒"},
	", ban %ds":                                                    {", блокировка на %d с", "，封禁 %d 秒"},
	"%d ports in %ds":                                              {"%d портов за %d с", "%d 个端口 / %d 秒"},
	"enabled":                                                      {"включён", "已启用"},
	"disabled":                                                     {"отключены", "已停用"},
	"no limits":                                                    {"пороги не заданы", "未设置阈值"},
	"traffic":                                                      {"трафик", "流量"},
	"disk":                                                         {"диск", "磁盘"},
	"version":                                                      {"версия", "版本"},
	"architecture (%s)":                                            {"архитектура (%s)", "架构 (%s)"},
	"downloading %s":                                               {"Загрузка %s", "正在下载 %s"},
	"SHA-256 checksum verified":                                    {"Контрольная сумма SHA-256 совпадает", "SHA-256 校验通过"},
	"%s updated to %s, check it with: systemctl status %s": {"Служба %s обновлена до %s. Проверка: systemctl status %s", "服务 %s 已更新至 %s。查看状态: systemctl status %s"},
	"%v, enter the version by hand":                        {"%v. Введите версию вручную", "%v。请手动输入版本"},
	"%v, enter the architecture by hand":                   {"%v. Введите архитектуру вручную", "%v。请手动输入架构"},
	"%v, rolling back to the previous binary":              {"%v. Восстанавливаем предыдущую версию", "%v。正在回退到上一版本"},
	"updater: remove previous binary: %v":                  {"Не удалось удалить предыдущую версию: %v", "无法删除旧版本: %v"},
	"updater: remove downloaded file: %v":                  {"Не удалось удалить скачанный файл: %v", "无法删除下载的文件: %v"},
	"warning: %s is missing. SSH monitoring will wait for the file. If SSH logs go to journald, set ssh_monitor.engine to journal and unit_name to your SSH service.": {"Файл %s отсутствует. Мониторинг SSH начнётся, когда файл появится. Если записи идут в journald, задайте ssh_monitor.engine значение journal и укажите имя службы SSH в unit_name.", "找不到 %s。文件出现后将开始监控 SSH。如果日志写入 journald，请将 ssh_monitor.engine 设为 journal，并在 unit_name 中填写 SSH 服务名。"},
	"BPF LSM may be disabled. User Command Controller requires it.":                                                                                      {"Для контроля запуска команд нужен BPF LSM. Возможно, он отключён.", "命令执行控制需要 BPF LSM，当前可能未启用。"},
	"1. Check /sys/kernel/security/lsm for bpf.":                                                                                                         {"1. Проверьте, есть ли bpf в /sys/kernel/security/lsm.", "1. 检查 /sys/kernel/security/lsm 中是否包含 bpf。"},
	"2. If using GRUB, back up /etc/default/grub and /etc/default/grub.d before editing.":                                                                {"2. Если используете GRUB, сделайте резервную копию /etc/default/grub и /etc/default/grub.d.", "2. 如果使用 GRUB，请先备份 /etc/default/grub 和 /etc/default/grub.d。"},
	"3. Add bpf to lsm=, keeping the existing modules. If lsm= is absent, use the active module list from /sys/kernel/security/lsm as a starting point.": {"3. Добавьте bpf в список lsm=, сохранив остальные модули. Если параметра нет, возьмите список активных модулей из /sys/kernel/security/lsm.", "3. 在 lsm= 列表中添加 bpf，保留原有模块。如果没有 lsm=，请以 /sys/kernel/security/lsm 中的活动模块列表为基础。"},
	"4. Run update-grub if supported and reboot. For help, open a GitHub issue.":                                                                         {"4. Выполните update-grub, если команда доступна, и перезагрузите сервер. За помощью можно обратиться в GitHub Issues.", "4. 如果系统支持，请运行 update-grub 并重启。如需帮助，请在 GitHub 上提交 issue。"},
}

func (l Language) Text(en string) string {
	pair, ok := messages[en]
	if ok {
		switch l {
		case "ru":
			return pair[0]
		case "zh":
			return pair[1]
		}
	}
	return en
}
func (l Language) Usage() string {
	t := l.Text
	return strings.Join([]string{t("Usage: open-defender [options]"), "", t("Options:"),
		"  -i, --install                 " + t("Install and start the systemd service"),
		"  -u, --update                  " + t("Update from GitHub Releases"),
		"  -t, --test                    " + t("Check the configuration"),
		"  -s, --status                  " + t("Show monitor status"),
		"  -r, --restart                 " + t("Restart the service"),
		"  -h, --help                    " + t("Show help"),
		"  -l, --language en|ru|zh       " + t("Message language for this run (default en)"),
		"      --set-language en|ru|zh   " + t("Save the language and refresh YAML comments"),
		""}, "\n")
}
func (l Language) LSMHelp() string {
	return strings.Join([]string{
		l.Text("BPF LSM may be disabled. User Command Controller requires it."),
		l.Text("1. Check /sys/kernel/security/lsm for bpf."),
		l.Text("2. If using GRUB, back up /etc/default/grub and /etc/default/grub.d before editing."),
		l.Text("3. Add bpf to lsm=, keeping the existing modules. If lsm= is absent, use the active module list from /sys/kernel/security/lsm as a starting point."),
		l.Text("4. Run update-grub if supported and reboot. For help, open a GitHub issue."),
	}, "\n")
}
