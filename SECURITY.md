# Security Policy / Политика безопасности

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.2.x` | Yes |
| `< 0.2.0` | No |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues, discussions, or pull requests.

Use GitHub's private vulnerability reporting channel instead:

- **GitHub Security Advisories:** <https://github.com/scarexx/yokaze/security/advisories/new>

Include a clear description of the issue, affected version, reproduction steps, and potential impact.

### What NOT to include in reports or issues

Never attach or paste sensitive user or server secrets anywhere in public issues or private reports unless explicitly requested in a redacted form:

- Real subscription URLs or panel tokens
- VLESS UUIDs, REALITY private keys / short IDs, or AmneziaWG private keys / preshared keys
- Raw Remnawave / Mihomo profile YAML files or unredacted network configs

## Supply-Chain & Binary Verification

- **Signed update manifests:** Official releases include canonical `update-manifest.json` and detached 64-byte Ed25519 `update-manifest.sig`, verified by `yokaze` against compiled trusted public-key pins before any package is accepted.
- **Release checksums:** Every release publishes `SHA256SUMS.txt` covering the MSI installer, portable ZIP, manifest, and signature.
- **Wintun driver verification:** `yokaze` ships only the official signed Wintun `0.14.1` AMD64 DLL, verified by pinned SHA-256 and Windows Authenticode during release packaging and before adapter setup.
- **Service pinning:** Release builds bind `yokaze.exe` to the exact SHA-256 of the packaged `yokaze-service.exe`.

For the full threat model, IPC boundary, WFP/TUN rollback controls, and release security gates, see [`docs/SECURITY.md`](docs/SECURITY.md).

---

## Поддерживаемые версии

Поддерживается ветка **`0.2.x`**. Более ранние версии не получают исправлений безопасности.

## Как сообщить об уязвимости

Пожалуйста, **не публикуйте** уязвимости в открытых GitHub Issues или Pull Requests. Отправляйте отчёты приватно через GitHub Security Advisories:

- **Приватный отчёт:** <https://github.com/scarexx/yokaze/security/advisories/new>

Опишите затронутую версию, шаги воспроизведения и возможное влияние проблемы.

### Что НЕльзя прикладывать к отчётам и баг-репортам

- Реальные ссылки на подписки и токены панели
- VLESS UUID, приватные ключи REALITY / AmneziaWG и PSK
- Сырые YAML-профили Remnawave / Mihomo без обезличивания

## Проверка подлинности сборок и обновлений

- **Ed25519-подпись обновлений:** официальные релизы содержат `update-manifest.json` и подпись `update-manifest.sig`, проверяемые клиентом по вшитым доверенным публичным ключам.
- **Контрольные суммы:** целостность MSI, portable ZIP, манифеста и подписи фиксируется в `SHA256SUMS.txt`.
- **Подписанный Wintun:** используется только официальная библиотека `wintun.dll` (`0.14.1` AMD64) с проверкой SHA-256 и подписи Authenticode.

Подробная модель угроз, границы локального IPC и требования к выпуску описаны в [`docs/SECURITY.md`](docs/SECURITY.md).
