# T-DEMO-001 — Проверка трёх записей

**Synthetic sample, fixed illustrative state. Query live service for a real task/card.**

- Project/scope: demo
- Цель: проверить три строки синтетического каталога.
- Критерии: оригинал сохранён; все три строки проверены; при недостающем прайсе не выдумывать цены.
- Ограничения: никаких реальных внешних действий; не переносить прежнее разрешение.
- Статус: blocked
- Последний записанный результат: в искусственном наборе отсутствует утверждённый прайс (actor-reported synthetic evidence).
- Следующий шаг: дождаться Owner с синтетическим прайсом, не выполнять устаревшую CSV-проверку.
- Blocking: approved price list missing.
- Artifacts: [source brief](../05-sources/brief.md) and [fixture CSV](../05-sources/fixture.csv); size/digest on source page.
- Unfinished operations: none in this static sample; absence in old backup would not prove no later effect.
- State epoch: 5 (illustrative, not a current epoch).
- Updated: 2026-01-01T00:00:00Z (arbitrary fixture).
- Historical record: [D-001](../03-decisions/D-001-superseded.md); current [D-002](../03-decisions/D-002-current.md).

Portable packet never transfers permission to execute a side effect.
