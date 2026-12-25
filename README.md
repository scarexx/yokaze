<div align="center">

# yokaze (夜風)

**Нативный VPN-клиент для Windows 11 на Rust и GPUI**  
*Native Windows 11 VPN client built with Rust, GPUI, official Wintun, and an embedded Xray/AmneziaWG core*

[![Platform](https://img.shields.io/badge/Windows%2011-x64-0078D6?style=flat-square&logo=windows11&logoColor=white)](https://github.com/scarexx/yokaze/releases)
[![Rust](https://img.shields.io/badge/Rust-1.100.1-orange?style=flat-square&logo=rust&logoColor=white)](rust-toolchain.toml)
[![License: MPL-2.0](https://img.shields.io/badge/License-MPL--2.0-brightgreen?style=flat-square)](LICENSE)
[![Releases](https://img.shields.io/github/v/release/scarexx/yokaze?include_prereleases&style=flat-square&label=Release)](https://github.com/scarexx/yokaze/releases)

[Скачать релиз](https://github.com/scarexx/yokaze/releases) · [Возможности](#возможности) · [Установка](#установка) · [Сборка из исходников](#сборка-из-исходников) · [Документация](#архитектура-и-документация)

<br>

<img src="docs/images/home.png" alt="yokaze — главный экран" width="820">

</div>

---

**yokaze** — быстрый нативный клиент для подписок **Remnawave / Mihomo** и кастомных профилей без Electron и WebView.  
Интерфейс работает на GPU через [GPUI](https://crates.io/crates/gpui), а сетевой стек и туннель вынесены в изолированную системную службу Windows (SCM) с журналируемым откатом маршрутов, DNS и MTU.

## Возможности

- **Нативный интерфейс без лишнего веса** — GPUI 0.3.0 (RU / EN, сворачивание в трей, тёмная и чистая AMOLED-темы, увеличенный текст, режим уменьшения анимации).
- **Современные протоколы и транспорты** — VLESS (RAW, REALITY, Vision, XHTTP `packet-up` / `stream-up` / `stream-one`, HTTP/2 и HTTP/3), Trojan, Shadowsocks и AmneziaWG (включая UDP GSO/GRO на Windows 11).
- **Гибкая маршрутизация (Split-Tunneling)** — режимы **«По правилам»**, **«Весь трафик»** и **«Без VPN»**; правила по приложениям (`.exe` и папки игр), по сайтам и каталогу сервисов, а также выбор узлов в группах подписки с сохранением между перезапусками.
- **Совместимость с Remnawave и Mihomo** — импорт подписок по HTTPS и локальных YAML-профилей, бинарных правил `.mrs`, автоматическое обновление подписок по расписанию и встроенная **Проверка маршрута** (показывает точное сработавшее правило и итоговый узел).
- **Устойчивый сетевой стек** — официальный подписанный драйвер **Wintun 0.14.1** (Full TUN) и режим системного прокси, защита приложений через **WFP User Mode**, защита от перехвата публичного UDP/53 DNS (DoH / DoT / TCP), параллельный DNS с SWR-кэшем и автопереключение узлов при сбое.
- **Честные обновления в один клик** — автоматическая проверка публичных GitHub Releases без входа в аккаунт, криптографическая проверка Ed25519-подписи манифеста (`update-manifest.sig`), проверка `SHA256SUMS.txt` и автоматический откат при сбое установки.

## Скриншоты

<table>
  <tr>
    <td align="center" width="50%">
      <img src="docs/images/routes-sites.png" alt="yokaze — маршруты по сайтам и сервисам">
      <br><sub><b>Маршруты</b> — правила для сайтов, программ и групп подписки</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/images/route-trace.png" alt="yokaze — проверка маршрута">
      <br><sub><b>Проверка маршрута</b> — разбор сработавшего правила и таблицы маршрутизации</sub>
    </td>
  </tr>
</table>

## Установка

Скачайте последний релиз со страницы **[GitHub Releases](https://github.com/scarexx/yokaze/releases)**:

- **`yokaze-<версия>-windows-x64.msi`** *(рекомендуется)* — стандартный установщик Windows.
- **`yokaze-<версия>-windows-x64-portable.zip`** — портативный архив (распакуйте целиком в отдельную папку и запустите `yokaze.exe`).

> [!NOTE]
> **Windows SmartScreen:** исполняемые файлы `yokaze` пока не подписаны коммерческим сертификатом Windows Authenticode, поэтому при первом запуске Windows может показать предупреждение SmartScreen (*«Подробнее» → «Выполнить в любом случае»*).
> При этом драйвер `wintun.dll` поставляется с официальной цифровой подписью, а целостность каждого релиза можно проверить по `SHA256SUMS.txt` и встроенной Ed25519-подписи манифеста (`update-manifest.json` + `update-manifest.sig`).

### Быстрый старт

1. Откройте `yokaze.exe` и вставьте ссылку на подписку **Remnawave / Mihomo** (или выберите локальный `.yaml` файл).
2. Подтвердите установку системной службы Windows (потребуется UAC один раз при установке/обновлении службы).
3. Нажмите **«Подключить»**. В разделе **«Маршруты»** можно направить отдельные программы или сайты напрямую или через нужный узел.

## Проверка целостности

```powershell
# Проверка контрольной суммы скачанного MSI или ZIP
Get-FileHash .\yokaze-*-windows-x64.msi -Algorithm SHA256
# Сравните вывод с файлом SHA256SUMS.txt из того же релиза
```

## Сборка из исходников

Требуется **Windows 11 x64** и зафиксированная версия Rust (`1.100.1`, подхватывается автоматически через [rust-toolchain.toml](rust-toolchain.toml)).

```powershell
# Проверка форматирования, сборка и тесты всего workspace
cargo fmt --all -- --check
cargo build --workspace --locked
cargo test --workspace --locked
```

Запуск из исходников в режиме отладки:

```powershell
target\debug\yokaze-service.exe --foreground
target\debug\yokaze-cli.exe status
target\debug\yokaze.exe
```

Для сборки распространяемого Windows-архива поместите официальные `wintun.dll` (Wintun 0.14.1 AMD64) и `WINTUN-LICENSE.txt` в `target/release` и выполните:

```powershell
py -3 tests/build_windows_bundle.py
```

CLI также включает оффлайн-инструменты диагностики профилей и маршрутов:

```powershell
target\debug\yokaze-cli.exe preview-profile path\to\profile.yaml
target\debug\yokaze-cli.exe explain-route path\to\profile.yaml --host example.com
```

## Архитектура и документация

| Документ | Описание |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Разделение GUI, IPC, SCM-службы, Wintun TUN и WFP User Mode |
| [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md) | Поддерживаемые профили Remnawave/Mihomo, `.mrs`, VLESS/XHTTP и AWG |
| [docs/IPC.md](docs/IPC.md) | Протокол локального IPC между интерфейсом, CLI и службой |
| [docs/SECURITY.md](docs/SECURITY.md) · [SECURITY.md](SECURITY.md) | Модель безопасности и порядок приватного репорта уязвимостей |
| [docs/PERFORMANCE.md](docs/PERFORMANCE.md) | Профилирование TUN/TCP/UDP и замеры производительности |
| [docs/THIRD_PARTY.md](docs/THIRD_PARTY.md) | Сторонние компоненты и лицензии |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Руководство для контрибьюторов и обязательные проверки |

## Лицензия

Проект распространяется под лицензией **[Mozilla Public License 2.0 (MPL-2.0)](LICENSE)**.  
Список сторонних зависимостей, вендорных крейтов (`xray-rust`, `shaped-rustls`) и условия распространения официального `wintun.dll` приведены в [docs/THIRD_PARTY.md](docs/THIRD_PARTY.md).
