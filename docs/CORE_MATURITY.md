# Зрелость сетевого ядра, SLO и синхронизация транспортов

Документ задаёт порядок регрессионных замеров канала данных (Layer 3), проверки межъядерной совместимости протоколов и маршрутизации (Layer 4), целевые показатели производительности и чеклист обновления `vendor/xray-transport`, `vendor/xray-core-rs` и AmneziaWG при изменении профилей DPI.

Все автоматические прогоны работают строго на `127.0.0.1:0` и временных именованных каналах `\\.\pipe\yokaze-*`. Тесты не изменяют системные маршруты Windows, DNS, настройки прокси WinINet или фильтры WFP и генерируют одноразовые ключи, сертификаты и UUID во время запуска.

## 1. Запуск стендов производительности и совместимости

Перед запуском убедитесь, что в `target\release` (или `target\debug`) собраны `yokaze-service.exe`, `yokaze-cli.exe` и `yokaze-cdn-lab.exe`. Скрипты автоматически выбирают `target\release`, если бинарные файлы присутствуют.

### Бенчмарк канала данных (`tests/core_benchmark_suite.py`)

Быстрый прогон для CI и локальной проверки перед коммитом (однопоточный и многопоточный TCP 16/64 потока, 200+ быстрых подключений, замер Working Set RAM и CPU мс/ГиБ):

```powershell
py -3 -B tests\core_benchmark_suite.py --mode quick --json-out artifacts\core-bench-quick.json; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
```

Полный нагрузочный прогон с увеличенным объёмом передач (до 640 МиБ в одном потоке, 512 МиБ на 64 параллельных потоках и 600 быстрых установлений сессии):

```powershell
py -3 -B tests\core_benchmark_suite.py --mode full --io-workers 4 --json-out artifacts\core-bench-full.json; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
```

Прямое сравнение с эталонными ядрами Go `xray-core` и `mihomo` на одном и том же локальном VLESS-пире и TCP-источнике (через явные флаги, `PATH` или переменные окружения `YOKAZE_XRAY_BIN` / `YOKAZE_MIHOMO_BIN`):

```powershell
$env:YOKAZE_XRAY_BIN = "C:\lab\xray.exe"; $env:YOKAZE_MIHOMO_BIN = "C:\lab\mihomo.exe"; py -3 -B tests\core_benchmark_suite.py --mode full --json-out artifacts\core-bench-head2head.json; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
```

Или с явным указанием путей без переменных окружения:

```powershell
py -3 -B tests\core_benchmark_suite.py --mode quick --compare-xray C:\lab\xray.exe --compare-mihomo C:\lab\mihomo.exe; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
```

### Матрица протоколов и маршрутизации (`tests/protocol_interop_matrix.py`)

Автономный прогон встроенных локальных пиров (`VLESS RAW`, `VLESS TLS`, `VLESS REALITY` с проверкой Chrome/Firefox/Safari и постквантового `X25519MLKEM768`, `VLESS XHTTP` в режимах `packet-up`, `stream-up` и `GET`+`header`, `Trojan WS/TLS`), обрыва потока с немедленным переподключением, а также паритета маршрутизации (`RULE-SET` `.mrs`/YAML/text, `AND`/`OR`/`NOT`, `no-resolve`, Gaming Mode, `DomainRule`, `RouteMode`) и контрактов AmneziaWG:

```powershell
py -3 -B tests\protocol_interop_matrix.py --json-out artifacts\protocol-interop-matrix.json; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
```

Кросс-бинарный прогон с внешними `xray.exe`, `mihomo.exe` и `amneziawg.exe` (автоматически активируется при наличии бинарных файлов в `PATH` или переменных окружения):

```powershell
$env:YOKAZE_XRAY_BIN = "C:\lab\xray.exe"; $env:YOKAZE_MIHOMO_BIN = "C:\lab\mihomo.exe"; $env:YOKAZE_AWG_BIN = "C:\lab\amneziawg.exe"; py -3 -B tests\protocol_interop_matrix.py --json-out artifacts\protocol-interop-cross.json; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
```

## 2. Целевые SLO и инварианты целостности данных

Нормативы ниже относятся к release-сборке (`target\release`, Rust 1.100.1, `--io-workers 4`) на эталонном стенде Windows x64 в режиме изолированного loopback (`HTTP CONNECT -> VLESS`). Физический маршрут Wintun и внешние CDN оцениваются отдельно по `docs/PHASE4_ACCEPTANCE.md`.

| Показатель | Целевой SLO (Release Loopback) | Критерий отказа в CI |
|---|---|---|
| Пропускная способность TCP (1 поток) | `>= 2 500 Мбит/с` (паритет `>= 85%` от Go `xray-core`) | `< 1 000 Мбит/с` или расхождение SHA-256 |
| Пропускная способность TCP (16 потоков) | `>= 2 000 Мбит/с` суммарно | Ошибка хотя бы на одном потоке или усечение тела |
| Пропускная способность TCP (64 потока) | `>= 1 500 Мбит/с` суммарно | Таймаут потока, сброс дескриптора или ошибка SHA-256 |
| Задержка установления соединения (`p50` / `p95` / `p99`) | `p50 <= 3 мс`, `p95 <= 10 мс`, `p99 <= 25 мс` (на выборке `>= 200` сессий) | `p99 > 60 мс` или ненулевая доля отказов `CONNECT` |
| Скорость открытия новых сессий | `>= 800 соед./с` (пакетный режим `200+` подключений) | Исчерпание эфемерных портов или `< 300 соед./с` |
| Бюджет памяти (Working Set RAM) | Холостой ход `<= 25 МиБ`; прирост `<= 25 МиБ` на `1 000` активных сокетов (`~20–25 КиБ/поток`, `< 250 МиБ` при `10 000` сокетах) | Неограниченный рост RSS после закрытия потоков |
| Бюджет CPU канала данных | `<= 2 500 мс CPU / ГиБ` проверенного трафика | Деградация `> 2x` относительно базового release-замера |

### Инвариант нулевого усечения потока (0-byte Truncation SHA-256 Invariant)

1. Код ответа `HTTP 200 OK` или успешное завершение рукопожатия **никогда** не считаются доказательством работоспособности транспорта. На разделённых трактах (особенно XHTTP `packet-up` / `stream-up` через CDN и промежуточные HTTP/2-прокси) типовой сбой проявляется как обрыв последних килобайтов тела при уже полученных заголовках `200 OK`.
2. Каждый тестовый поток обязан сверять **точную длину полезной нагрузки** и **итоговый SHA-256** позиционно-маркированного потока (`stream_block(seed, block_index)`). Недостача или лишний 1 байт переводят результат в жёсткую ошибку `IntegrityError`.
3. Оба набора (`core_benchmark_suite.py` и `protocol_interop_matrix.py`) включают негативную самопроверку: искусственно оборванный поток `/truncated/` или `/abrupt/` обязан вызывать `IntegrityError`, после чего следующее соединение через тот же экземпляр `yokaze-service.exe` обязано пройти полную передачу `2 МиБ` с валидным SHA-256.

## 3. Чеклист синхронизации транспортов при эволюции DPI

При обновлении ревизии `xray-rust` в `vendor/xray-transport` и `vendor/xray-core-rs` либо адаптации под новые сигнатуры ТСПУ/DPI выполните следующие проверки.

### uTLS `ClientHello` и постквантовый обмен ключами (`X25519MLKEM768`)

- **Ручное сопровождение `utls_profiles.rs`:** файл `vendor/xray-transport/src/utls_profiles.rs` поддерживается вручную и не должен перезаписываться старым кодогенератором (иначе теряется выбор случайного современного отпечатка на уровень процесса для `random` и `randomized`).
- **Актуальность браузерных профилей:** проверяйте соответствие `chrome` (`HelloChrome_155`), `firefox` (`HelloFirefox_148`) и `safari` (`HelloSafari_26_3`) актуальному `uTLS` / `Xray-core`:
  - наличие гибридной постквантовой группы `X25519MLKEM768` (`0x11ec`, длина `key_share` ровно `1216` байт, провайдер `aws-lc-rs`) вместе с классическим `X25519` (`0x001d`, `32` байта);
  - для `HelloChrome_155` — алгоритмы подписи ML-DSA (`0x0904`, `0x0905`, `0x0906`), расширение `trust_anchors` (`0xca34`), `application_settings` (`0x44cd`, ALPN `h2`), перестановка расширений (`ShuffleChromeTLSExtensions`) и длины GREASE ECH `{186, 218, 250, 282}`;
  - для `HelloFirefox_148` — случайный выбор AEAD в GREASE ECH между `AES-128-GCM` и `ChaCha20-Poly1305` при фиксированной длине `281` байт и `delegated_credentials`;
  - отключение TLS session resumption на профилированных соединениях, чтобы повторный `ClientHello` не добавлял непредусмотренный профилем `pre_shared_key`.
- **Автоматическая верификация:** `protocol_interop_matrix.py` инспектирует сырой `ClientHello` на проводе и проверяет присутствие `0x11ec` (`1216` байт) для `chrome` и `firefox`.

### REALITY (`reality.rs`, `reality_rustls.rs`)

- **Криптографическая привязка сессии:** `auth_key` выводится через `HKDF-SHA256` (`salt = ClientHello.Random[..20]`, `info = "REALITY"`) из общего секрета X25519; `SessionId` (32 байта) запечатывается `AES-256-GCM` с `nonce = Random[20..32]` и AAD по обнулённому диапазону `SessionId` в сыром `ClientHello`.
- **Проверка сертификата и защита от активного зондирования:** временный Ed25519-сертификат сервера обязан нести `HMAC-SHA512(auth_key, ed25519_pub)` в поле подписи X.509 (и при наличии `mldsa65Verify` — валидную подпись ML-DSA-65 в расширении по транскрипту `ClientHello || ServerHello`). Если узел предъявляет обычный WebPKI-сертификат (перехват или fallback), клиент обязан отработать обход `spiderX` и завершить попытку ошибкой `RealCertificate`, не передав ни одного байта пользовательских данных.

### XHTTP (`vendor/xray-transport/src/stream/xhttp/`, `UPSTREAM.md`)

- **Сохранение локальных патчей (`vendor/xray-transport/UPSTREAM.md`):** при любом переносе изменений из upstream проверяйте, что в `send_h2_packet_inner` запрос `packet-up` с пустым телом (`uplinkHTTPMethod: "GET"` и `uplinkDataPlacement: "header" | "cookie"`) открывает поток через `start_fixed(..., Bytes::new())` с флагом `END_STREAM` на кадре `HEADERS`, а не отправляет `RST_STREAM(CANCEL)` при закрытии `H2Upload`. Этот сценарий покрыт кейсом `vless-xhttp-get-header` в `protocol_interop_matrix.py`.
- **Мультиплексирование `xmux` и буферизация CDN:** проверяйте работу `packet-up` (переупорядочивание пакетов по `seq`), `stream-up` и `stream-one` под параллельной нагрузкой, соблюдение `xPaddingBytes` / `Referer` (`QueryInHeader` и `xPaddingObfsMode`), а также отсутствие зависаний окна приёма HTTP/2 (`h2StreamReceiveWindow`, по умолчанию 4 МиБ). Для диагностики задержки хвостовых чанков на внешнем CDN используйте `yokaze-cdn-lab.exe probe`.

### AmneziaWG (`crates/subscription/src/awg.rs`, `crates/host/src/network/awg.rs`)

- **Параметры обфускации AWG 1.5 / 2.0:** проверяйте разбор и валидацию как inline-узлов Mihomo (`amnezia-wg-option`), так и нативных `.conf`:
  - мусорные пакеты перед рукопожатием (`Jc`, `Jmin <= Jmax`);
  - префиксы выравнивания длины пакетов (`S1..S4`);
  - динамические диапазоны заголовков типов сообщений `H1..H4` с обязательным запретом пересечения интервалов (`overlapping AWG header ranges`);
  - сигнатурные пакеты CPS `I1..I5` (`<b 0x...>`, `<rc N>`, `<t>`, `<c>`): проверяйте совместимость между `preview-awg`, inline-транспортом `AwgNetstackOutbound` и ограничениями standalone-режима;
  - запас MTU (`1280..=1420`) с учётом заголовков обфускации `S1..S4` во избежание фрагментации UDP на физическом uplink.
- **Проверка без утечки ключей:** ошибки парсера и вывод `yokaze-cli.exe preview-awg` никогда не должны содержать `PrivateKey`, `PublicKey`, `PresharedKey` или URL подписки.
