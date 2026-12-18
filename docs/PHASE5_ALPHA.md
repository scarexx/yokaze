# Phase 5 · Windows x64 alpha

База разработки — 15bee7e, Rust 1.100.1. Основной способ управления в этой версии — CLI и IPC v2. Окно GPUI по-прежнему читает статус. Проверка на физической сети отложена. Перед реальным переключением подготовьте отдельный тестовый хост и локальный доступ к командам восстановления.

## Локальные файлы

Положите приложение и конфигурацию службы в каталог, который обычные пользователи не могут изменять. Служба SCM работает от LocalSystem. Ограничьте доступ к файлам с ключами, URL, HWID, кешу и журналу администратором и учётной записью службы. Автоматического шифрования этих файлов в alpha нет. Используйте отдельные абсолютные пути для каждой роли.

Минимальный профиль HTTP для проверки без изменения Windows можно сохранить в C:\Yokaze\http.json. При использовании Remnawave правила выбирают выход через общий маршрутизатор. Первый выход базового профиля используется в том числе для внутренних DNS-запросов.

~~~json
{"inbounds":[{"protocol":"http","tag":"http","listen":"127.0.0.1","port":17871}],"outbounds":[{"tag":"base","protocol":"freedom"}]}
~~~

Пример C:\Yokaze\network.local.json для System Proxy. Укажите собственный проверочный URL и точное имя группы. Удалите selector и health_url, если не нужно ручное переключение. Путь selections предназначен для одного набора групп.

~~~json
{
  "backend":{"mode":"system_proxy"},
  "core_profile":"C:\\Yokaze\\http.json",
  "settings":"C:\\Yokaze\\settings.local.json",
  "selector":"My group",
  "health_url":"https://example.com/",
  "remnawave":{
    "profile":"C:\\Yokaze\\profile.local.yaml",
    "subscription_source":"C:\\Yokaze\\source.local.json",
    "refresh_seconds":21600,
    "provider_cache":"C:\\Yokaze\\cache",
    "selections":"C:\\Yokaze\\groups.local.json",
    "import_dns":true
  }
}
~~~

В source.local.json задайте строку url с HTTPS-адресом подписки. Допустимы строки user_agent и hwid. Адрес и ключи остаются вне командной строки и IPC. Начальная загрузка выполняется командой refresh-profile. Для готового локального YAML можно удалить subscription_source и refresh_seconds. Поддерживаются файлы Mihomo с inline VLESS и провайдерами правил MRS, YAML, text и inline. Подписки со списком URI в Base64 и внешние proxy-providers не поддерживаются.

~~~powershell
Set-Location C:\Yokaze
.\yokaze-cli.exe refresh-profile C:\Yokaze\network.local.json C:\Yokaze\source.local.json
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
.\yokaze-service.exe --foreground --network-config C:\Yokaze\network.local.json --control-sid $sid
~~~

В другом окне используйте PID запущенного процесса службы. Для установленной службы опустите --server-pid.

~~~powershell
.\yokaze-cli.exe --server-pid 1234 connect
.\yokaze-cli.exe --server-pid 1234 groups
.\yokaze-cli.exe --server-pid 1234 connections
.\yokaze-cli.exe --server-pid 1234 export-diagnostics C:\Yokaze\report.json
.\yokaze-cli.exe --server-pid 1234 disconnect
~~~

Период обновления задаётся в секундах от 60 до 2592000. При заданном периоде служба начинает фоновую проверку при запуске. Команда refresh-subscription запускает ту же проверку для основного профиля. При ошибке сохраняется прежний YAML. Активные соединения продолжают работать, новый YAML вступает в силу при следующем подключении. Провайдеры правил обновляются в активной сессии. Изменение выбора через select или select-group влияет только на новые соединения после успешной проверки кандидата. Группы fallback и url-test требуют успешных измерений. При отсутствии подходящего участника поток отклоняется.

## System Proxy и Gaming Mode

По умолчанию connect открывает только локальный HTTP-прокси. Приложение может явно использовать выданный proxy_address. Отдельная команда system-proxy PATH в пользовательской сессии включает системный LAN-прокси WinINet до Ctrl+C, отключения или потери связи со службой. PATH должен указывать на новый файл журнала в закрытом каталоге пользователя. Это изменение Windows **experimental**. При аварийном выходе помощника выполните recover-proxy PATH от того же пользователя. При постороннем изменении настроек восстановление останавливается.

Игра, которая игнорирует системный прокси, использует обычный сетевой путь Windows. UDP через HTTP-прокси не передаётся. В режиме Wintun список remnawave.gaming_apps содержит полные пути к EXE. Команда preferences --gaming true --auto-connect false активирует DIRECT внутри TUN для новых потоков этих процессов. В этом режиме игра зависит от службы. Настоящий обход TUN по AppID не гарантируется. Если задан settings, служба сохраняет обе настройки и выбранный профиль. Автоподключение относится к управляемой через IPC службе.

Правила PROCESS-NAME, PROCESS-PATH и поддерживаемые regex используют владельца сокета Windows. Объект remnawave.services сопоставляет короткое имя службы SCM с DIRECT, тегом узла или группой. Применяется только для запущенных служб с отдельным процессом. Приоритет после запрета правила имеют явно настроенный сервис и затем игровой список. Общий svchost и неоднозначный UDP endpoint не получают исключение.

## Wintun и защита сети · experimental

Для TUN используйте отдельный core_profile с одним inbound протокола tun и настроенным выходом для DNS. Внешняя DLL должна совпадать с закреплённой AMD64 Wintun 0.14.1. Замените backend следующим объектом только на изолированном стенде. Индекс 12 приведён как пример.

~~~json
{
  "mode":"wintun",
  "dll":"C:\\Yokaze\\wintun.dll",
  "uplink_index":12,
  "routes":{
    "journal":"C:\\Yokaze\\lease.local.json",
    "addresses":["198.18.0.2/30","fd32:4::2/126"],
    "dns_ipv4":["198.18.0.1"],
    "full_tun":true
  }
}
~~~

Явный full_tun устанавливает четыре маршрута /1. Обычные конфигурации с явным списком routes сохраняют запрет полного покрытия. Другие более специфичные маршруты Windows остаются в силе. Служба привязывает исходящие сокеты к разрешённому uplink. При Full TUN без импортированного bootstrap используйте IP-адреса серверов или статические записи hosts в ядре. Системное разрешение имён для bootstrap ядра в этом режиме закрыто. Настройки DNS Windows изменяются только для IPv4 интерфейса Yokaze. Запросы AAAA поддерживаются при разрешённом IPv6. Синтетический пул остаётся IPv4.

Поддерживаются enhanced-mode fake-ip и redir-host, nameserver, отдельные default-nameserver и proxy-server-nameserver, nameserver-policy по домену или rule-set, fake-ip-filter с режимами blacklist, whitelist и rule. Для bootstrap начните с IP-адресов. Фильтры понимают точные имена, +.domain, *.domain, rule-set:name и упорядоченные DOMAIN, DOMAIN-SUFFIX, DOMAIN-KEYWORD, RULE-SET, MATCH в режиме rule. Неподдержанные параметры DNS, включая самостоятельные базы GEOSITE и fallback-filter, отклоняются при import_dns. [Синтаксис Mihomo](https://wiki.metacubex.one/en/config/dns/)

Добавьте в backend массив guard_apps с абсолютными путями приложений для динамического WFP. Дополнительный kill_switch со значением true включает постоянные блокировки для этих приложений и временное разрешение на интерфейс TUN. Это экспериментальная защита выбранных приложений для новых подключений, без гарантии блокировки всех потоков хоста. До 16 приложений. При обычном отключении служба снимает блокировки после отката сети. При аварийном завершении блокировки могут остаться. Перезапуск с оставшимися фильтрами может потребовать независимого восстановления.

## Standalone AmneziaWG · experimental

Вместо core_profile, selector, health_url и remnawave укажите верхнеуровневый awg_profile с абсолютным путём к однопировому .conf или YAML с одним узлом wireguard и amnezia-wg-option. Оставьте Wintun, uplink и журнал. Согласуйте адреса интерфейса и DNS с профилем AWG. Для Full TUN нужны оба семейства адресов и оба полных AllowedIPs. Для узкого маршрута укажите явные префиксы из AllowedIPs. Через Wintun идут сырые IP-пакеты. До публикации маршрутов требуется успешное рукопожатие.

Реализованы PSK, keepalive, H1–H4 с диапазонами, S1–S4 и ограниченный Jc/Jmin/Jmax. Непустые I1–I5 отклоняются. MTU проверяется, изменение MTU Windows пока не реализовано. Переключение между AWG и VLESS требует нового подключения. Для AWG доступны агрегированные счётчики IP, без поимённого реестра TCP и UDP внутри туннеля.

## Управление и независимый откат

Установка службы и настройка автозапуска требуют прав администратора. Укажите SID интерактивного оператора. Команда install не запускает службу. Управление SCM и восстановление не зависят от работающего IPC.

~~~powershell
.\yokaze-cli.exe service install C:\Yokaze\network.local.json $sid --auto
.\yokaze-cli.exe service start
.\yokaze-cli.exe service status
.\yokaze-cli.exe service autostart false
.\yokaze-cli.exe service stop
~~~

После остановки проверьте состояние службы. Сохраните исходный network.local.json до окончания восстановления. Команда journal-status только читает журнал. Восстановление сверяет исходную конфигурацию, LUID и владение строками. При неопределённом владельце оставьте журнал для проверки. Удаление подтверждённых блокировок WFP снимает защиту выбранных приложений.

~~~powershell
.\yokaze-cli.exe journal-status C:\Yokaze\lease.local.json
.\yokaze-cli.exe recover-network C:\Yokaze\network.local.json
.\yokaze-cli.exe guard-recover --isolated-lab
~~~

Для удаления остановленной службы предусмотрена команда service uninstall. Системные команды, аварийное восстановление на реальном хосте, внешний AWG, личная подписка и CDN остаются **unverified**. Проверка UI и античитов отложена.
