---
name: vpn-rust-architecture
description: Работает с границами Rust-клиента Nexus, разделением службы, процессов и транспорта.
---

# vpn-rust-architecture

Читайте `docs/ARCHITECTURE.md`. GUI обновляет состояние только по IPC, а транспорт возвращает данные и ошибки службе, не подменяя выбранную ею политику. Пример разделения — `vpn-cli status` читает ту же структуру, что и окно. Проверяйте, что закрытие GUI не меняет состояние процесса службы, а несовпадение версий IPC отклоняется.

[Первичный источник](https://learn.microsoft.com/en-us/windows/win32/services/interactive-services)
