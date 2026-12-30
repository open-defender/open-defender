package translations

import (
	"errors"
	"fmt"
	"strings"
)

var diagnostics = map[string][2]string{
	"failed to create config directory":                                   {"Не удалось создать каталог конфигурации", "无法创建配置目录"},
	"failed to marshal config":                                            {"Не удалось сформировать YAML", "无法生成 YAML"},
	"failed to write config file":                                         {"Не удалось записать конфигурацию", "无法写入配置文件"},
	"failed to stat config file":                                          {"Не удалось получить сведения о файле конфигурации", "无法获取配置文件信息"},
	"failed to read config file":                                          {"Не удалось прочитать конфигурацию", "无法读取配置文件"},
	"failed to parse config file":                                         {"Не удалось разобрать конфигурацию", "无法解析配置文件"},
	"failed to get network interfaces":                                    {"Не удалось получить список сетевых интерфейсов", "无法获取网络接口"},
	"unknown argument":                                                    {"Неизвестный аргумент", "未知参数"},
	"--set-language must be run separately":                               {"Запустите --set-language отдельно от других команд", "请单独运行 --set-language"},
	"config file does not exist":                                          {"Файл конфигурации не найден", "找不到配置文件"},
	"config is invalid":                                                   {"Ошибка конфигурации", "配置无效"},
	"must not be empty":                                                   {"значение не может быть пустым", "不能为空"},
	"must not be zero":                                                    {"значение не может быть нулевым", "不能为零"},
	"unexpected value":                                                    {"недопустимое значение", "无效的值"},
	"not an ip address":                                                   {"некорректный IP-адрес", "无效的 IP 地址"},
	"failed to compile pattern":                                           {"ошибка регулярного выражения", "正则表达式编译失败"},
	"pattern has no named ip group":                                       {"в выражении нет группы ip", "正则表达式缺少命名组 ip"},
	"log file cannot be read":                                             {"не удалось прочитать журнал", "无法读取日志文件"},
	"warning limit is above the alert limit":                              {"порог предупреждения выше порога тревоги", "警告阈值高于告警阈值"},
	"no limits are set":                                                   {"пороги не заданы", "未设置阈值"},
	"failed to get current executable path":                               {"Не удалось определить путь к программе", "无法获取当前程序路径"},
	"failed to open current executable":                                   {"Не удалось открыть исполняемый файл", "无法打开当前程序"},
	"failed to create binary directory":                                   {"Не удалось создать каталог программы", "无法创建程序目录"},
	"failed to replace installed binary":                                  {"Не удалось заменить исполняемый файл", "无法替换已安装的程序"},
	"failed to write binary":                                              {"Не удалось записать исполняемый файл", "无法写入程序文件"},
	"failed to create systemd unit directory":                             {"Не удалось создать каталог служб systemd", "无法创建 systemd 单元目录"},
	"failed to write systemd unit file":                                   {"Не удалось записать файл службы systemd", "无法写入 systemd 单元文件"},
	"failed to reload systemd daemon":                                     {"Не удалось перечитать настройки systemd", "无法重新加载 systemd 配置"},
	"failed to enable systemd service":                                    {"Не удалось включить службу systemd", "无法启用 systemd 服务"},
	"failed to start systemd service":                                     {"Не удалось запустить службу systemd", "无法启动 systemd 服务"},
	"failed to stop systemd service":                                      {"Не удалось остановить службу systemd", "无法停止 systemd 服务"},
	"failed to restart systemd service":                                   {"Не удалось перезапустить службу systemd", "无法重启 systemd 服务"},
	"failed to fetch the latest version":                                  {"Не удалось узнать последнюю версию", "无法获取最新版本"},
	"version must not be empty":                                           {"Укажите версию", "版本不能为空"},
	"version may only hold letters, digits, dots, dashes and underscores": {"В версии допустимы только буквы, цифры, точки, дефисы и подчёркивания", "版本号只能包含字母、数字、点、连字符和下划线"},
	"architecture is not one of the released ones":                        {"Нет сборки для указанной архитектуры", "此架构没有可用版本"},
	"failed to read the input":                                            {"Не удалось прочитать ввод", "无法读取输入"},
	"failed to download the release":                                      {"Не удалось скачать обновление", "无法下载发行版"},
	"the release is not there":                                            {"Версия не найдена", "找不到发行版"},
	"failed to write the downloaded binary":                               {"Не удалось сохранить скачанный файл", "无法保存下载的程序"},
	"failed to replace the installed binary":                              {"Не удалось заменить установленную версию", "无法替换已安装的程序"},
	"failed to write the status":                                          {"Не удалось вывести состояние модулей", "无法输出监控状态"},
	"invalid SHA-256 digest":                                              {"Некорректная контрольная сумма SHA-256", "无效的 SHA-256 摘要"},
	"release checksum not found":                                          {"Контрольная сумма версии не найдена", "未找到发行版校验值"},
	"cant create database directory":                                      {"Не удалось создать каталог базы данных", "无法创建数据库目录"},
	"cant open database":                                                  {"Не удалось открыть базу данных", "无法打开数据库"},
	"cant create bans table":                                              {"Не удалось создать таблицу блокировок", "无法创建封禁表"},
	"firewall engine not found":                                           {"Не найден механизм блокировки", "找不到防火墙引擎"},
	"%s: %w: %q, expected en, ru or zh":                                   {"%s: %w: %q, укажите en, ru или zh", "%s: %w: %q, 请使用 en、ru 或 zh"},
	"language: %w: %q, expected en, ru or zh":                             {"language: %w: %q, укажите en, ru или zh", "language: %w: %q, 请使用 en、ru 或 zh"},
	"%w: %q is not a regular file":                                        {"%w: %q не является обычным файлом", "%w: %q 不是普通文件"},
	"%w: %d seconds exceeds the maximum of %d":                            {"%w: %d с превышает допустимый максимум %d с", "%w: %d 秒超过上限 %d 秒"},
	"%w: invalid firewall chain name %q":                                  {"%w: недопустимое имя цепочки %q", "%w: 无效的防火墙链名 %q"},
	"%w: invalid journal unit selector %q":                                {"%w: недопустимое имя службы для journal %q", "%w: 无效的日志单元选择器 %q"},
	"exporter.endpoint_address: %w, copy the full ws:// or wss:// URL from the dashboard": {"exporter.endpoint_address: %w, скопируйте полный адрес ws:// или wss:// из панели", "exporter.endpoint_address: %w, 请从控制面板复制完整的 ws:// 或 wss:// 地址"},
	"exporter.%s: %w, copy the ID from the dashboard":                                     {"exporter.%s: %w, скопируйте идентификатор из панели", "exporter.%s: %w, 请从控制面板复制 ID"},
	"exporter.endpoint_rsa_public_key: %w, copy the public key from the dashboard":        {"exporter.endpoint_rsa_public_key: %w, скопируйте открытый ключ из панели", "exporter.endpoint_rsa_public_key: %w, 请从控制面板复制公钥"},
	"firewall_engine: %w: %q, expected one of: %s":                                        {"firewall_engine: %w: %q, допустимые значения: %s", "firewall_engine: %w: %q, 可选值: %s"},
	"%s.mode: %w: %q, expected one of: %s":                                                {"%s.mode: %w: %q, допустимые значения: %s", "%s.mode: %w: %q, 可选值: %s"},
	"%s.engine: %w: %q, expected one of: %s":                                              {"%s.engine: %w: %q, допустимые значения: %s", "%s.engine: %w: %q, 可选值: %s"},
	"%s.log_path: %w: the syslog engine reads it":                                         {"%s.log_path: %w: укажите путь к журналу для syslog", "%s.log_path: %w: 请指定 syslog 日志路径"},
	"%s.unit_name: %w: the %s engine reads it":                                            {"%s.unit_name: %w: укажите источник для %s", "%s.unit_name: %w: 请指定 %s 的来源"},
	"%s.tries: %w: every address would be caught on its first hit":                        {"%s.tries: %w: иначе достаточно одного совпадения", "%s.tries: %w: 否则首次匹配就会触发"},
	"%q is not a regular file":                                                            {"%q не является обычным файлом", "%q 不是普通文件"},
	"%s.ban_seconds: %w: a ban of the blocker mode would be lifted at once":               {"%s.ban_seconds: %w: иначе блокировка сразу снимется", "%s.ban_seconds: %w: 否则封禁将立即解除"},
	"%s.pattern: %w: the address is taken from a (?P<%s>...) group":                       {"%s.pattern: %w: адрес берётся из группы (?P<%s>...)", "%s.pattern: %w: 地址取自 (?P<%s>...) 分组"},
	"%s.output_top_snaphot_dir: %w: the snapshots of an alert are written there":          {"%s.output_top_snaphot_dir: %w: укажите каталог снимков процессов", "%s.output_top_snaphot_dir: %w: 请指定进程快照目录"},
	"%s.%s: %w: warning is %d, alert is %d":                                               {"%s.%s: %w: предупреждение %d, тревога %d", "%s.%s: %w: 警告 %d，告警 %d"},
	"%s: %w: it is enabled, yet every limit is zero":                                      {"%s: %w: модуль включён, но все пороги равны нулю", "%s: %w: 模块已启用，但所有阈值均为零"},
	"%s.%s: %w: %d must be between 0 and %d":                                              {"%s.%s: %w: %d вне диапазона от 0 до %d", "%s.%s: %w: %d 必须在 0 到 %d 之间"},
	"user_command_controller: invalid mode %q":                                            {"user_command_controller: недопустимый режим %q", "user_command_controller: 无效模式 %q"},
	"user_command_controller: invalid block_type %q":                                      {"user_command_controller: недопустимый block_type %q", "user_command_controller: 无效的 block_type %q"},
	"user_command_controller: too many commands (max 4096)":                               {"user_command_controller: слишком много команд (не более 4096)", "user_command_controller: 命令过多（最多 4096 条）"},
	"app.Initialize() -> %w: %s: %d problem(s)":                                           {"app.Initialize() -> %w: %s: ошибок: %d", "app.Initialize() -> %w: %s: 错误数: %d"},
	"app.TestConfig() -> %w: %s: %d problem(s)":                                           {"app.TestConfig() -> %w: %s: ошибок: %d", "app.TestConfig() -> %w: %s: 错误数: %d"},
	"installer.installBinary() -> %w: %q is not a directory":                              {"installer.installBinary() -> %w: %q не является каталогом", "installer.installBinary() -> %w: %q 不是目录"},
	"checksum mismatch: expected %s, got %s":                                              {"Контрольная сумма не совпадает. Ожидалась %s, получена %s", "校验值不匹配，预期 %s，实际 %s"},
	"updater.swapBinary() -> %w: %v, the previous binary is left at %s":                   {"updater.swapBinary() -> %w: %v, предыдущая версия сохранена в %s", "updater.swapBinary() -> %w: %v, 旧版本保存在 %s"},
	"updater.fetchVersion() -> %w: %s is empty":                                           {"updater.fetchVersion() -> %w: %s пуст", "updater.fetchVersion() -> %w: %s 为空"},
	"updater.resolveArch() -> %w: %q, expected one of: %s":                                {"updater.resolveArch() -> %w: %q, допустимые значения: %s", "updater.resolveArch() -> %w: %q, 可选值: %s"},
	"invalid UID %q":     {"недопустимый UID %q", "无效 UID %q"},
	"invalid command %q": {"недопустимая команда %q", "无效命令 %q"},
	"invalid/too long command %q (max basename: 63 bytes)": {"недопустимая или слишком длинная команда %q (имя до 63 байт)", "命令 %q 无效或过长（文件名最多 63 字节）"},
}

// Keep errors.Is and the English diagnostic for background logs. Render the
// original arguments only at the CLI boundary, without translating user data.
type diagnostic struct {
	cause  error
	format string
	args   []any
}

func (d diagnostic) Error() string { return d.cause.Error() }
func (d diagnostic) Unwrap() error { return d.cause }
func Errorf(format string, args ...any) error {
	return &diagnostic{fmt.Errorf(format, args...), format, args}
}

func (l Language) ErrorText(err error) string {
	if l != "ru" && l != "zh" {
		return err.Error()
	}
	if d, ok := err.(*diagnostic); ok {
		args := append([]any(nil), d.args...)
		for i, v := range args {
			if e, ok := v.(error); ok {
				args[i] = errors.New(l.ErrorText(e))
			}
		}
		return fmt.Errorf(l.translateDiagnostic(d.format), args...).Error()
	}
	if inner := errors.Unwrap(err); inner != nil {
		return strings.Replace(err.Error(), inner.Error(), l.ErrorText(inner), 1)
	}
	return l.translateDiagnostic(err.Error())
}

func (l Language) translateDiagnostic(en string) string {
	if pair, ok := diagnostics[en]; ok {
		if l == "ru" {
			return pair[0]
		}
		return pair[1]
	}
	return en
}
