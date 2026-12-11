---
name: windows-wfp-engineering
description: Применяется к WFP callout, метаданным перенаправления и установке драйвера Nexus.
---

# windows-wfp-engineering

Модель метаданных находится в `crates/driver-contract`. Перед добавлением вызова найдите определение и ограничения IRQL в WDK. Контекст кодируется фиксированными байтами, а opaque redirect records обрабатываются отдельно. Пример проверки — оригинальные IPv4 и scoped IPv6 проходят круговой тест, неизвестная версия отклоняется. Загружайте драйвер только в тестовой VM и протоколируйте TCP, connected UDP и sendto раздельно.

[Первичный источник](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/using-bind-or-connect-redirection)
