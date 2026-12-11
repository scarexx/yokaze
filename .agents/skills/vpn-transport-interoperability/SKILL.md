---
name: vpn-transport-interoperability
description: Проверяет совместимость VLESS, XHTTP, XUDP и AmneziaWG для Rust-службы Nexus.
---

# vpn-transport-interoperability

Фиксируйте версии клиента, сервера и режим транспорта. Сравнивайте полный полезный ответ, разъединение и повторное подключение. Пример — `cdn-lab probe` сравнивает длину и SHA-256, так что HTTP 200 с обрезанным хвостом считается ошибкой. Утверждение о совместимости требует прогона с независимой серверной реализацией.

[Первичный источник](https://github.com/aimalygin/xray-rust/blob/v0.11.0/docs/status.md)
