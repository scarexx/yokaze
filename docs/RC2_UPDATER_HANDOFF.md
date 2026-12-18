# Yokaze RC2 · передача на отдельный стенд

Эта итерация не публикуется и не устанавливается на рабочий VPN. Пакеты с маркировкой TEST-UNSIGNED служат для локальной сверки состава. Пользовательские профили, настройки и текущая служба не входят в область изменения.

## Что согласует владелец до первого настоящего обновления

1. **Приватный релизный источник.** Зарегистрировать GitHub App с device flow и установить только в разрешённый приватный репозиторий. Для чтения релизов нужны Contents: Read; тестер также должен иметь право читать этот репозиторий. В клиент передаётся публичный Client ID, не App ID и не client secret. Не включать права записи, администрирования, Issues или Actions для клиентского updater. [Device Flow для GitHub Apps](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-user-access-token-for-a-github-app) · [Чтение release assets](https://docs.github.com/en/rest/releases/assets).
2. **Авторизация.** Тестировать отдельно, сначала на разрешённой учётной записи с минимальными правами. Публичный клиент не хранит client secret. Ротация device-flow refresh должна заменить и access, и refresh вместе, поскольку предыдущая пара после успешного refresh больше не действует. Отвязывание очищает локальные токены и кеш, но не следует выдавать это за отзыв разрешения на GitHub. [Expiring and refreshing user access tokens](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/refreshing-user-access-tokens).
3. **Доверенная подпись.** Согласовать способ подписи манифеста, хранящий закрытый ключ вне клиента. В исходники попадает только заранее доверенный открытый ключ. Подписывать точные байты манифеста после выделения приватному черновику числового release ID; затем проверять версию и SHA каждого пакета. Не публиковать частные артефакты открыто. Неподписанная сборка не является источником автоматического обновления.
4. **Изолированное окружение.** Согласовать отдельный Windows-хост и тестовый пир. До проведения обновления проверить состояние туннеля, создать воспроизводимый план возврата, сохранить старую версию и журналы. Проверки реальной службы, системного прокси, Wintun, WFP, DNS, IPv6 и перезагрузки не запускать на рабочем компьютере пользователя. Не проверять UAC или параметры установки от имени обычного запущенного клиента.
5. **Финальный выпуск.** После проверки точного SHA, пакетов, установки, работающего туннеля и восстановления передать результаты на независимое ревью. Отдельно согласовать push/PR, тег и приватную публикацию. Этот локальный этап их не выполняет.

## Границы предварительной проверки

- RC1 не умеет обновлять себя автоматически. Первый переход RC1→RC2 в MSI и portable нужно проверять отдельно.
- Mock/observer, проверка ZIP/MSI без запуска и тесты целостности не доказывают живые Device Flow, обновление службы, бесшовность и восстановление после сбоя питания.
- Нажатие «Обновить сейчас» не разрешает незаметно отключать VPN. При активном, неизвестном или восстанавливающемся туннеле установка откладывается.
- Без назначенных открытых ключей, одобренной конфигурации и доверенного Windows-помощника клиент остаётся закрытым для применения обновлений. Не обходить эти условия test mode, временным токеном или настройкой в профиле.

## Local candidate provenance

Base: e823028. C: 2195120 + 0388378 + 8f50daf (device-flow/release adapters, verified staging, cancelable queue, and apply/recovery contracts). D: 66b0ecb + 2eaf8d7 (capability-aware GUI and release factory). E: b21c3ca (offline prebuilt packaging and stand plan).

This candidate still constructs an offline port by default. The separate C4 driver (3a2b27b) can connect device login, authenticated releases, streaming downloads and refresh only through explicit configuration, the Windows HTTPS feature and compile-time owner provisioning. The candidate contains no App Client ID or trusted signer pins. It neither contacts GitHub nor executes an update as shipped.

The d3cf11f hardening binds staged downloads to the selected release and asset IDs plus exact signed-manifest digest, and serializes the WinCred actor across instances. Before activation, prove lease, cancellation, refresh and lock release on an isolated two-process Windows test; simultaneous independent Windows users may conservatively be denied because the lease is named by App target. Also verify the selected manifest does not silently follow a changed release in real GitHub access. Keep downloads and applying an update separate. The driver refuses Install; real Auth/UAC flows and a signed private release have not been tested.

The separate journal (096e353d) is now an unused API for a future helper, not a Windows implementation or proof of recovery after power loss. A native helper still needs private staging, protected ACLs, revalidation at the actual write boundary, a verified backup, a durable transaction and an independently validated service/IPC restart. Do not route update commands through the old service setup/elevation entry point.

Compile-only scope: default Windows workspace, updater github-https compile path and test targets (cargo test --no-run). This list specifies commands to run, not their results. Local artifact receipts are outside Git. See [updater behavior](../crates/updater/WORKER.md) and [offline packaging and stand plan](../packaging/RC2-STAND.md).
