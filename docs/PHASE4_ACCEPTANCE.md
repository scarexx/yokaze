# Phase 4. Приёмка Windows

## Wintun

Для запуска сетевого сценария нужен отдельный Windows-хост или VM со снимком и доступом администратора. Второй хост должен иметь контролируемые TCP, UDP и DNS endpoints. На основной машине выполнен read-only preflight. Проверка реальных маршрутов остаётся **BLOCKED**.

1. Соберите `vpn-host` в release. Скопируйте на стенд `yokaze-cli.exe`, `yokaze-service.exe`, `yokaze-net-lab.exe` и официальный Wintun 0.14.1 AMD64. Создайте `C:\lab\network.local.json` и локальный Rust core profile. Для первого прогона используйте один TUN inbound, два контролируемых outbounds, селектор и локальный URL health check. Профиль и журнал должны находиться в локальном каталоге пользователя стенда. [Поля конфигурации](TEST_PLAN.md#wintun-acceptance-in-an-isolated-windows-lab)
2. Выберите uplink по `Get-NetAdapter` и подготовьте только выделенные префиксы для захвата. Настройте физический TCP/UDP/DNS-пир за пределами этих префиксов. Зафиксируйте состояние Windows через `Get-NetRoute`, `Get-NetIPAddress`, `Get-DnsClientServerAddress` и `Get-NetAdapter`. Отдельно приготовьте второй набор адресов для захвата IPv4/IPv6 и wildcard-зону с известным ответом.
3. Проверьте конфигурацию без её применения. Поля `dll_verified`, `scoped_routes` и `approved_uplink_up` должны иметь значение `true`.

```powershell
.\yokaze-cli.exe wintun-preflight C:\lab\network.local.json
```

4. На соседнем хосте запустите `.\yokaze-net-lab.exe --serve PEER_IP`. Подставьте три напечатанных адреса в команду ниже. Поднимите параллельный клиент с авторизованным HTTPS/WSS origin в захваченном префиксе. Для подтверждения выбранного транспорта запишите входящий tag и адрес на удалённом сервере. Для прямого потока сохраните исходный адрес и выбранный физический интерфейс. Повторите с IPv6.

```powershell
.\yokaze-net-lab.exe C:\lab\network.local.json node-a node-b --isolated-wintun `
  --cycles 100 --switches 100 --tcp-peer TCP_ENDPOINT --udp-peer UDP_ENDPOINT `
  --dns-peer DNS_ENDPOINT --windows-dns-suffix LAB_WILDCARD_ZONE --windows-dns-ip EXPECTED_IP |
  Set-Content C:\lab\continuity.local.json
```

5. Сверьте 100 пар Connect/Disconnect, 100 подтверждённых переключений, `wintun_adapter_reused`, TCP/UDP и независимый Windows DNS. Повторите с отказом кандидата, падением службы, сменой интерфейса, отключением сети и сном. После завершения сравните снимки сети, проверьте статус журнала и сохранность чужих записей. Сопоставьте активные и новые проксируемые соединения по отчётам обоих концов.

### Постоянная защита для стенда

Соберите узкий стендовый комплект через `cargo build -p vpn-host --release --locked --features experimental-persistent-guard`. Укажите `persistent_guard_lab: true` и `guard_apps` с путём к отдельному тестовому клиенту. Запускайте только на стенде. Сохраните сборку CLI отдельно от службы для аварийного восстановления.

Сначала проверьте штатный выход приложения, затем принудительное завершение службы. Проверьте попытки новых внешних TCP/UDP-подключений защищённого приложения и существующий поток. Сверьте обычный прямой трафик неподконтрольного приложения, ограничения DNS, условия повторного запуска BFE и сохранность стороннего фильтра. С остановленной службой выполните `yokaze-cli guard-recover --isolated-lab`, повторите вызов для проверки идемпотентности и проверьте сеть. Для основной Windows этот сценарий не запускался. [Модель объектов BFE](https://learn.microsoft.com/en-us/windows/win32/fwp/object-management)

## Remnawave

`yokaze-cli refresh-profile C:\lab\network.local.json C:\lab\subscription-source.local.json` получает YAML по HTTPS с системным маршрутом. Исходный JSON содержит `url`, необязательные `user_agent` и `hwid`. Значение User-Agent по умолчанию `mihomo`. HWID подставляется в `X-HWID`. CLI отдаёт только сводные числа. Профиль проверяется тем же компилятором outbounds, групп, DNS и правил, который использует TUN. Ранее сохранённый профиль остаётся на диске при ошибке. Проверенное обновление будет использовано при следующем подключении. Активный `ProviderManager` сам обновляет поддерживаемые MRS независимо от команды обновления подписки.

Профиль панели содержит `AND`, `NETWORK`, `DST-PORT` и `PROCESS-NAME-REGEX`. Их вычисление учитывает протокол, порт, порядок правил, вложенные зависимости `RULE-SET` и `no-resolve`. Полная приёмка профиля остаётся PARTIAL. Фильтры `fake-ip-filter` с доменными шаблонами и провайдерами, альтернативные DNS bootstrap, YAML/text rule-providers и AWG требуют поддержки и отдельной проверки. Загрузка узла в локальном browser proxy применяется только для ручного VLESS-теста. [Однокнопочный тест](WINDOWS_TEST_HANDOFF.md)

## AWG, CDN и игры

- **AWG.** Команда `yokaze-cli preview-awg FILE` проверяет поля одного inline-узла Mihomo или одного peer в `.conf` и выводит сводку без ключей и адресов. Нужен изолированный peer с зафиксированной версией AWG, MTU и параметрами obfuscation. Используйте контролируемые HTTPS и UDP echo внутри туннеля. Для приёмки нужны SHA-256 больших ответов, UDP в обе стороны, размеры возле MTU, потеря и возврат сети, повторное подключение и активный TCP до смены VLESS ↔ AWG. Подтверждение handshake записывается отдельно. Текущая Rust сборка такого outbound не предоставляет. [Формат WireGuard в Mihomo](https://wiki.metacubex.one/en/config/proxies/wg/) · [Параметры AWG](https://docs.amnezia.org/documentation/amnezia-wg/)
- **Yandex CDN.** Запустите `yokaze-cdn-lab serve` на авторизованном origin и выставьте его `/bytes/` через контролируемый CDN. Запустите `yokaze-cdn-lab probe --origin TEST_CDN --proxy http://127.0.0.1:PORT --label TEST_CASE` с Yokaze и Go Xray, по очереди для одинаковых XHTTP `stream-one`, `stream-up` и `packet-up`. Сверьте `received_bytes`, `sha256`, `first_body_ms`, `last_body_ms` и `tail_complete_ms`. Последнее поле оценивает интервал от последнего прочитанного чанка перед хвостом 8 КиБ до полного тела. Погрешность зависит от границ полученных чанков. Локальный вариант подготовлен в `tests/vless_interop_windows.py --compare-go`.
- **Gaming.** System Proxy даёт обычный маршрут Windows приложениям, которые не используют HTTP proxy. В TUN политика `DIRECT` остаётся действием ядра при захвате пакета. Для обхода нужны маршруты Windows, оставляющие тестовые назначения вне захваченных префиксов. Проверьте адрес и интерфейс на игровом соединении при переключении и остановке службы. Проверки Ricochet, Vanguard, FACEIT AC, EAC и BattlEye выполняются с обычными настройками каждой игры. [Сценарий игр](TEST_PLAN.md#wintun-acceptance-in-an-isolated-windows-lab)
