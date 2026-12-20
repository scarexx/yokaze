# Провижининг и подпись обновлений Yokaze

По умолчанию (без переменных окружения сборки) клиент собирается в **fail-closed** режиме (`UpdateState::Unavailable`): сетевой код и WinCred не запускаются, доверенных ключей нет.

Чтобы включить **авторизацию через GitHub Device Flow, проверку релизов, верифицированное скачивание и установку с откатом**, выполните шаги ниже.

> [!NOTE]
> В Этапе 2 подключён нативный `WindowsUpdateApplier` с 5-слотовым журналом `WindowsJournalIo`, верифицированным бэкапом (escrow), откатом при сбое или краше и отдельным elevated-помощником `--update-helper` (отдельным от `--admin`). При активном VPN или неизвестном состоянии службы установка откладывается (`DeferredVpn`) без скрытого разрыва соединения. Первое живое обновление MSI/portable всё равно следует прогнать на изолированном Windows-стенде перед массовым выпуском.

---

## 1. Создать GitHub App (один раз)

1. Откройте **GitHub → Settings → Developer settings → GitHub Apps → New GitHub App**.
2. Включите **Enable Device Flow**.
3. В разделе **Repository permissions** выдайте **только** `Contents: Read-only` (никаких write/admin/Actions/Issues).
4. Установите приложение **только** в репозиторий `scarexx/yokaze`.
5. Скопируйте публичный **Client ID** (например, `Iv23li...`). **Client Secret не нужен и в клиент не добавляется.**

---

## 2. Сгенерировать ключ подписи Ed25519 (один раз, вне репозитория)

Храните закрытый ключ **вне Git** (например, в защищённой папке или на отдельном носителе):

```powershell
cargo run --locked -p vpn-updater --bin yokaze-sign -- `
  keygen --key-id release-2026 --out D:\secrets\yokaze-release-2026.pkcs8
```

Утилита создаст файл закрытого ключа и выведет строку для сборки клиента:

```text
YOKAZE_UPDATE_TRUSTED_KEYS=release-2026=<64-hex-публичного-ключа>
```

Повторно получить публичный pin из существующего ключа:

```powershell
cargo run --locked -p vpn-updater --bin yokaze-sign -- `
  pubkey --key-id release-2026 --key D:\secrets\yokaze-release-2026.pkcs8
```

---

## 3. Собрать клиент с провижинингом

Задайте **обе** переменные окружения перед `cargo build` (если задать только одну или допустить ошибку формата, `crates/updater/build.rs` остановит сборку):

```powershell
$env:YOKAZE_UPDATE_APP_CLIENT_ID = "Iv23li_ВАШ_CLIENT_ID"
$env:YOKAZE_UPDATE_TRUSTED_KEYS  = "release-2026=<64-hex-публичного-ключа>"

cargo build --release --workspace --locked
```

### Ротация ключей

Передайте старый и новый публичные ключи через запятую при сборке переходного релиза:

```powershell
$env:YOKAZE_UPDATE_TRUSTED_KEYS = "release-2026=<hex1>,release-2027=<hex2>"
```

После обновления клиентов переключите подпись на `release-2027`, а затем уберите `release-2026` в следующем релизе.

---

## 4. Подписать релиз на GitHub

1. Соберите релизную пару (`yokaze-<ver>-windows-x64.msi` и `yokaze-<ver>-windows-x64-portable.zip`) и создайте **Draft release** в `scarexx/yokaze` с нужным тегом (`v0.2.0-rc.3` и т. п.).
2. Узнайте числовой `release_id` этого черновика (например, через `gh api repos/scarexx/yokaze/releases --jq '.[0].id'`).
3. Сгенерируйте точные байты `update-manifest.json`:

```powershell
python -B packaging/audit_rc.py `
  --version 0.2.0-rc.2 `
  --assets <папка_с_артефактами> `
  --draft-id <ЧИСЛОВОЙ_RELEASE_ID> `
  --key-id release-2026 `
  --write-unsigned <папка_с_артефактами>\update-manifest.json
```

4. Подпишите **точные байты** манифеста (не форматируйте и не пересохраняйте JSON после генерации):

```powershell
cargo run --locked -p vpn-updater --bin yokaze-sign -- `
  sign `
  --key D:\secrets\yokaze-release-2026.pkcs8 `
  --manifest <папка_с_артефактами>\update-manifest.json `
  --out <папка_с_артефактами>\update-manifest.sig
```

5. Сверьте подпись тем же публичным pin, с которым собран клиент:

```powershell
cargo run --locked -p vpn-updater --bin yokaze-sign -- `
  verify `
  --pin "release-2026=<64-hex>" `
  --manifest <папка_с_артефактами>\update-manifest.json `
  --sig <папка_с_артефактами>\update-manifest.sig
```

6. Загрузите в черновик все 4 файла (`*.msi`, `*-portable.zip`, `update-manifest.json`, `update-manifest.sig`) и опубликуйте релиз.

---

## 4.1. Автоматический подписанный релиз через GitHub Actions

В репозитории настроен отдельный workflow [`.github/workflows/release.yml`](../.github/workflows/release.yml) (при этом [`.github/workflows/windows.yml`](../.github/workflows/windows.yml) остаётся verify-only для PR).

### Однократная настройка репозитория (`Settings → Secrets and variables → Actions`)

**Variables (вкладка `Variables` — публичные значения):**
- `YOKAZE_UPDATE_APP_CLIENT_ID` — Client ID GitHub App (например, `Iv23li...`).
- `YOKAZE_UPDATE_KEY_ID` — идентификатор активного ключа подписи (например, `release-2026`).
- `YOKAZE_UPDATE_TRUSTED_KEYS` — список доверенных публичных pin-ов через запятую (`release-2026=<64-hex>`).

**Secrets (вкладка `Secrets` — закрытый ключ):**
- `YOKAZE_SIGNING_KEY_PKCS8_B64` — содержимое файла `.pkcs8`, закодированное в Base64 одной строкой.

Скопировать Base64 в буфер обмена на Windows **без вывода ключа на экран** можно командой:

```powershell
[Convert]::ToBase64String([IO.File]::ReadAllBytes("D:\secrets\yokaze-release-2026.pkcs8")) | Set-Clipboard
```

После вставки в GitHub Secret очистите буфер обмена: `Set-Clipboard -Value $null`.

### Как выпустить релиз

1. Обновите версию в `Cargo.toml` и синхронизируйте `Cargo.lock` (`cargo check --workspace`), убедитесь что `python packaging/release.py --check-project --tag vX.Y.Z[-rc.N]` проходит.
2. Поставьте тег `vX.Y.Z` (или `vX.Y.Z-rc.N`) и отправьте его в `origin`.
3. Workflow `Windows Signed Release` автоматически:
   - прогонит полный `verify` (`fmt`, `build --locked`, `test --locked`, `packaging` и `tests/test_net01*`);
   - проверит, что закрытый ключ из `YOKAZE_SIGNING_KEY_PKCS8_B64` соответствует публичному pin в `YOKAZE_UPDATE_TRUSTED_KEYS`;
   - создаст черновик GitHub Release (или откажется перезаписывать уже опубликованный);
   - соберёт provisioned MSI и portable ZIP с проверкой подписи `wintun.dll`, сгенерирует и подпишет `update-manifest.json` → `update-manifest.sig`, перепроверит подпись и `SHA256SUMS.txt`;
   - загрузит все 5 файлов в релиз и снимет флаг Draft.

---

## 5. Проверка перед публикацией (изолированный стенд)

- [ ] Авторизация Device Flow под тестовым аккаунтом с правами `Contents: Read`.
- [ ] Проверка обновления (`Check`) находит новый релиз, валидирует подпись и открывает `Download`.
- [ ] Скачивание (`Download`) сохраняет и проверяет пакет в `%LOCALAPPDATA%\yokaze\updates\staging`, кнопка `Install` остаётся отключённой.
- [ ] Изменение канала и переключателей сохраняется в `%LOCALAPPDATA%\yokaze\updates\settings.json` между перезапусками.
- [ ] Запуск двух экземпляров проверяет сериализацию WinCred lease (второй экземпляр блокируется, не повреждая токены).
