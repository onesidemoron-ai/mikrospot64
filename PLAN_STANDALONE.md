# План реализации: HotSpot Auth Standalone

**Версия:** 1.0 · **Дата:** 2026-11-16
**Платформа:** `linux/amd64` · **БД:** SQLite · **Поставка:** один контейнер

Standalone-редакция сервиса авторизации гостевого Wi-Fi на MikroTik HotSpot. Один контейнер, одна SQLite-база, без PostgreSQL, ClickHouse, Redis и внешних очередей. Наружу сервис ходит только в API SMS-провайдеров и SIP-оператора.

## 1. Что входит

- Авторизация по **SMS-коду** и по **входящему звонку** (flash-call).
- **Приоритет способа** переключается вручную в админке: по умолчанию **звонок**, резерв — SMS; автоматический fallback по таймауту.
- Подключение **SIP-оператора**: сервис регистрируется на транке, слушает входящие INVITE, сверяет номер звонящего, сбрасывает вызов и авторизует клиента.
- **SMS-шлюзы** через подключаемые адаптеры, без привязки к стране; поддержка РФ-номеров (+7, 8, 10 цифр), E.164, настраиваемый default country.
- **Ваучеры** с ручным/пакетным заведением логина и пароля.
- **Купоны** на продление трафика/времени/скорости для платного доступа.
- **Мини-биллинг**: тарифы, баланс, ручные платежи, лимиты времени и трафика, ограничение скорости, CoA/Disconnect.
- Шаблонизируемый портал и реклама из полной версии — сохраняются.
- NetFlow — **опционально** в lite-режиме: агрегаты в SQLite, по умолчанию выключен.
- Мастер первой настройки, встроенная справка по SMS-шлюзам и SIP.
- Контейнер **только `linux/amd64`**; ARM64 в этой редакции не поддерживается.

## 2. Отличия от полной версии

| Параметр | Полная версия (`PLAN.md`) | Standalone |
|---|---|---|
| БД | PostgreSQL + ClickHouse | **SQLite (WAL)** |
| Контейнеры | app + PG + CH | **один app-контейнер** |
| Архитектуры | amd64 + arm64 | **только amd64** |
| Масштаб | до 3 000+ клиентов, HA | до ~500 клиентов, один узел |
| NetFlow | полноценное хранилище | опционально, только rollups |
| SMS | адаптеры + failover | адаптеры + generic HTTP + failover |
| Звонок | flash-call через провайдера | **SIP-транк, входящий INVITE** |
| Ваучеры | опционально | **обязательно** |
| Купоны | опционально | **обязательно** |
| Биллинг | вынесен за MVP | **входит: баланс, лимиты, скорость** |
| Установка | multi-container | **docker run / compose / CHR** |

## 3. Требования

### 3.1. Функциональные

| ID | Требование |
|---|---|
| FR-01 | Портал входа с шаблонами и рекламой |
| FR-02 | SMS OTP: ввод номера, отправка, проверка, повтор, лимиты |
| FR-03 | Входящий звонок: SIP-транк, приём INVITE, сверка номера, сброс, авторизация |
| FR-04 | Ручной выбор приоритета `call`/`sms`, по умолчанию `call`; fallback |
| FR-05 | Подключение SMS-шлюзов через адаптеры; generic HTTP-адаптер |
| FR-06 | Нормализация РФ-номеров `8...`, `7...`, `+7...`, 10 цифр |
| FR-07 | Ваучеры: ручное заведение, генерация партий, вход по логину/паролю |
| FR-08 | Купоны: продление трафика/времени/скорости, погашение в статусе сессии |
| FR-09 | Тарифы: бесплатный/платный/ваучерный; цена, время, трафик, скорость |
| FR-10 | Мини-биллинг: баланс, ручные платежи, списания, возвраты, ledger |
| FR-11 | Лимиты: сессионные и дневные; CoA/Disconnect при исчерпании |
| FR-12 | Админка: сессии, пользователи, ваучеры, купоны, платежи, отчёты |
| FR-13 | Мастер настройки и встроенная справка по SMS/SIP |
| FR-14 | Бэкап/восстановление SQLite, экспорт CSV |
| FR-15 | Health/metrics/аудит; работа в CHR и Docker на amd64 |

### 3.2. Нефункциональные

- **ОС/архитектура:** Linux `amd64`; CHR x86_64; Docker/OCI.
- **Ресурсы:** 1 vCPU, 512 МБ–1 ГБ RAM, 2–5 ГБ диска; до ~500 клиентов.
- **Доступность:** один узел; RTO после рестарта ≤ 2 минут, RPO ≤ 24 часов (бэкап).
- **Безопасность:** OWASP ASVS L2, rate limiting, 2FA для админа, шифрование секретов.
- **Приватность:** телефоны в шифротексте, маскирование логов, retention.
- **Локализация:** RU/EN; РФ-номера и формат `+7`.
- **Совместимость:** RouterOS 7.x с пакетом `container` на amd64/CHR.

### 3.3. Вне scope Standalone

- ARM64/ARMv7, HA, мультисайт-SaaS, кластеризация.
- Онлайн-эквайринг и карточные платежи (только ручные/офлайн; адаптер — позже).
- Полное хранилище сырых NetFlow (только агрегаты, опционально).
- Автоматическая продажа ваучеров через внешний магазин.

---

## 4. Архитектура Standalone

### 4.1. Схема

```mermaid
flowchart TB
  subgraph CLIENTS["Клиенты"]
    C["Телефон / ноутбук<br/>гостевая сеть"]
  end

  subgraph RTR["MikroTik / CHR amd64"]
    HS["HotSpot"]
    RC["RADIUS client"]
    VETH["veth 172.17.0.1"]
  end

  subgraph APP["hotspot-auth standalone 172.17.0.2"]
    P["Portal + шаблоны + реклама"]
    AUTH["Auth / SMS OTP / Call auth"]
    SIP["SIP listener<br/>UDP/TCP 5060"]
    RAD["RADIUS server<br/>1812/1813/3799"]
    BILL["Billing / quotas / CoA"]
    ADMIN["Admin + setup wizard + help"]
    DB[("SQLite<br/>/data/auth.db")]
  end

  SMS["SMS API providers"]
  SIPOP["SIP operator / DID"]

  C -->|"HTTP"| HS
  HS -->|"redirect"| P
  C -->|"POST /login"| HS
  HS -->|"Access-Request"| RAD
  RAD --> BILL
  BILL -->|"CoA / Disconnect"| HS
  P --> AUTH
  AUTH -->|"HTTPS"| SMS
  SMS -->|"webhook"| AUTH
  SIPOP -->|"INVITE"| SIP
  SIP --> AUTH
  AUTH --> DB
  BILL --> DB
  P --> DB
  ADMIN --> DB
  AUTH -->|"grant"| P
```

### 4.2. Один процесс — один контейнер

`hotspotd` запускает все роли в одном процессе:

- HTTP-портал и реклама;
- API авторизации и админка;
- RADIUS auth/accounting/CoA;
- SIP-клиент и обработчик входящих звонков;
- биллинг, квоты, воркеры (SMS outbox, expiry, retention);
- опциональный NetFlow-lite коллектор.

Нет Redis, нет брокера, нет отдельной БД. Внутренние очереди — таблицы `sms_outbox` и `jobs` + in-memory worker pool с восстановлением при старте.

### 4.3. Порты

| Порт | Протокол | Назначение | Доступ |
|---|---|---|---|
| 8080 | TCP | Портал, публичный API | HotSpot clients + LAN |
| 8081 | TCP | Админка, setup wizard | Только LAN/VPN |
| 1812 | UDP | RADIUS auth | Только `172.17.0.1` |
| 1813 | UDP | RADIUS accounting | Только `172.17.0.1` |
| 3799 | UDP | CoA/Disconnect | Только `172.17.0.1` |
| 5060 | UDP/TCP | SIP (регистрация и INVITE) | SIP-оператор + NAT |
| 5061 | TCP | SIP/TLS (опционально) | SIP-оператор |
| 2055 | UDP | NetFlow-lite (опционально) | Только `172.17.0.1` |
| 9090 | TCP | Prometheus metrics | Только LAN |

### 4.4. SQLite: режим работы

- Драйвер `modernc.org/sqlite` (pure Go, без CGO) — статическая сборка amd64.
- WAL, `busy_timeout=5000`, `synchronous=NORMAL`, `foreign_keys=ON`.
- Один writer: все записи через очередь/`database/sql` с `MaxOpenConns(1)` для write-пула; чтения — отдельный пул или тот же с `cache=shared`.
- Короткие транзакции; никаких долгих операций в транзакции (SMS/HTTP — вне).
- Миграции embedded (`goose`), применяются при старте; перед миграцией — авто-бэкап.
- Файл БД: `/data/auth.db`; бэкапы: `/data/backups/auth-YYYYMMDD-HHMMSS.db`.
- Шифрование чувствительных полей на уровне приложения (AES-GCM).
- При исчерпании диска — read-only режим портала и алерт; запись сессий — приоритет.

### 4.5. Состав образа

- Статический бинарник `hotspotd` (CGO off).
- Встроенные шаблоны, статика, миграции, i18n, help.
- `ca-certificates`, `tzdata`.
- Non-root UID 65532.
- Distroless/static; том `/data` — единственное место записи.
- `--platform=linux/amd64`; multi-arch manifest **не собирается**.

---

## 5. Сценарии авторизации

### 5.1. SMS OTP

```mermaid
sequenceDiagram
    autonumber
    participant C as Клиент
    participant HS as HotSpot
    participant P as Портал
    participant A as Auth
    participant G as SMS gateway
    participant R as RADIUS

    C->>HS: HTTP-запрос
    HS-->>C: 302 /login?mac=...&ip=...
    C->>P: GET /portal
    P-->>C: HTML + portal_token
    C->>A: POST /auth/start {phone, method=sms}
    A->>A: нормализация +7, rate limit
    A->>G: send SMS (adapter)
    G-->>A: message_id / delivery webhook
    C->>A: POST /auth/verify {request_id, code}
    A-->>C: grant {username, password, expires_at}
    C->>HS: POST /login
    HS->>R: Access-Request (PAP)
    R-->>HS: Access-Accept (time, speed, traffic)
    HS-->>C: redirect
```

Детали:

- Нормализация: `8XXXXXXXXXX` → `+7XXXXXXXXXX`; `7XXXXXXXXXX` → `+7...`; 10 цифр → `+7...` (если default country = RU); `+...` — как есть.
- Код 6 цифр, TTL 5 минут, 5 попыток, resend 60 секунд, лимит SMS на номер/сутки.
- В БД — Argon2id-хэш кода, не сам код.
- Провайдер выбирается по приоритету и доступности; при ошибке — следующий.
- В SMS: только код, срок и название сети; без ссылок, если провайдер не поддерживает.
- Ответ портала не раскрывает, существует ли номер: одинаковый ответ для нового/старого.

### 5.2. Входящий звонок через SIP

```mermaid
sequenceDiagram
    autonumber
    participant C as Клиент
    participant P as Портал
    participant A as Auth
    participant S as SIP listener
    participant O as SIP operator
    participant HS as HotSpot
    participant R as RADIUS

    C->>P: «Позвонить» + номер
    P->>A: POST /auth/start {method=call}
    A->>A: pending call_auth, TTL 120 c
    A-->>P: {sip_number, request_id, expires_in}
    C->>O: вызов на SIP-номер, сброс
    O->>S: INVITE From: +7...
    S->>S: проверка источника, To, From, времени
    S-->>O: 486 Busy Here / 603 Decline
    S->>A: verified(phone, request_id)
    A-->>P: status=verified
    P->>A: GET grant
    A-->>P: grant
    P->>C: автологин в HotSpot
    C->>HS: POST /login (grant)
    HS->>R: Access-Request
    R-->>HS: Access-Accept
```

Детали:

- Сервис подключается к SIP-транку: `digest` (REGISTER + keepalive) или `ip` (доверенный статический IP оператора).
- Входящий INVITE принимается только с IP/подсети оператора; опционально — digest-аутентификация.
- Номер звонящего берётся из `From`, `P-Asserted-Identity` или `Remote-Party-ID`; приоритет — доверенный заголовок от оператора.
- Сверка: нормализованный номер = телефон в `call_auth`, `To` = настроенный DID, запрос активен, окно не истекло.
- Сброс: `486 Busy Here` или `603 Decline`; если оператор уже установил диалог — `BYE`. Режим настраивается (`reject` / `answer_then_bye`).
- Аудио/RTP не нужно: сервис не отвечает и не принимает медиа.
- При совпадении — `call_auth.status=verified`, выдаётся grant; портал опрашивает статус и логинит.
- При несовпадении — отказ, запись CDR-метаданных, rate limit по номеру/IP; звонок не раскрывает, зарегистрирован ли номер.
- Если звонок не пришёл за 120 секунд — предложить SMS (если приоритет `call`) или повторить.

### 5.3. Приоритет и fallback

Настройка в админке: **«Основной способ входа»**:

- `call` — по умолчанию; портал показывает номер SIP и таймер.
- `sms` — портал сразу предлагает SMS; звонок доступен как альтернатива.

Правила:

- Приоритет глобальный + переопределение на сайте/тарифе (в standalone — один сайт, но поле есть).
- Переключение вручную, без перезапуска: настройка читается из БД, кэш 5 секунд.
- Если основной способ недоступен (SIP не зарегистрирован / SMS-провайдер down), автоматический fallback на второй.
- Если пользователь не завершил основной способ за TTL — показываем кнопку «Попробовать иначе», без автоматического списания SMS.
- В справке админки — как проверить SIP-регистрацию и тестовую SMS.

### 5.4. Ваучеры (логин/пароль)

Ваучер — это готовые учётные данные для входа, которые можно выдать на ресепшене, распечатать или продать офлайн.

Создание:

- Вручную: логин, пароль, тариф, срок действия, лимит времени/трафика, скорость, комментарий.
- Партией: количество, длина логина/пароля, алфавит без похожих символов (`0/O`, `1/I/l`), префикс, тариф, expiry.
- Импорт CSV: `login,password,plan_code,expires_at,comment`.
- Экспорт CSV/PDF-карточек; опционально QR со ссылкой на портал.

Вход:

1. На портале вкладка «Ваучер».
2. Логин/пароль → `POST /auth/voucher`.
3. Сервис проверяет хэш, статус, срок, лимит использований, привязку к MAC (если включена).
4. Создаётся grant/сессия; RADIUS возвращает лимиты.
5. Ваучер помечается использованным или уменьшает счётчик.

Состояния: `active`, `used`, `expired`, `revoked`, `exhausted`.

Безопасность:

- Пароли — Argon2id; после создания открытый пароль показывается один раз.
- Rate limit на логин/IP/MAC; lockout после N ошибок.
- Запрет повторного использования после исчерпания, если `max_uses=1`.
- Аудит: кто создал/отозвал/изменил.
- Опциональная привязка к первому MAC (защита от передачи ваучера).

### 5.5. Купоны на продление

Купон — код для пополнения уже авторизованного пользователя: трафик, время, скорость или баланс.

Типы:

| Тип | Действие |
|---|---|
| `traffic` | +N МБ/ГБ к дневному или сессионному лимиту |
| `time` | +N минут/часов к сессии или дню |
| `speed` | Апгрейд скорости до `X/Y` кбит/с |
| `balance` | Зачисление на баланс |
| `plan` | Перевод на другой тариф |

Погашение:

1. Пользователь на странице статуса вводит код.
2. Сервис находит купон по `code_hmac`, проверяет код через Argon2id, срок, лимит погашений, тариф, устройство.
3. Начисление: `coupon_redemptions` + `ledger_entries` (если баланс) + `usage_bonus`.
4. При активной сессии — CoA с новым `Session-Timeout`/скоростью; при закрытой — применяется к следующему входу.
5. Код становится использованным (или уменьшает счётчик).

Защита: Argon2id, rate limit, один код — один пользователь, запрет погашения чужим устройством, аудит, отзыв партии.

### 5.6. Мини-биллинг

Модель:

- **Тариф** (`plans`): код, название, цена, валюта, срок, трафик, скорость, дневной лимит, тип (`free`, `paid`, `voucher`).
- **Право доступа** (`entitlements`): что именно куплено/выдано пользователю, срок, остаток.
- **Кошелёк** (`wallets`): баланс пользователя.
- **Ledger** (`ledger_entries`): двойная запись, чтобы баланс не «уплывал». Счета: `user_wallet`, `revenue`, `coupon_expense`, `sms_expense`, `adjustment`; каждая операция — две проводки с одним `tx_id`.
- **Заказ** (`orders`) и **платёж** (`payments`): ручные способы — наличные, терминал, банковский перевод, ваучер, купон, корректировка админа.
- **Возврат** (`refunds`): обратная проводка, аудит.

Платный доступ:

1. Пользователь выбирает тариф на портале.
2. Если баланса хватает — списание и активация entitlement.
3. Если нет — инструкция «оплатить на ресепшене» / купить ваучер / ввести купон.
4. Админ подтверждает оплату → зачисление → активация.
5. Онлайн-эквайринг в standalone не входит; адаптер можно добавить позже.

Лимиты:

- **Время:** `Session-Timeout` из RADIUS; остаток считается по Accounting.
- **Трафик:** `Acct-Input-Octets + Acct-Output-Octets` (настраиваемо: сумма или максимум); дневной и сессионный.
- **Скорость:** `WISPr-Bandwidth-Max-Down/Up`; смена — CoA. В БД скорость в кбит/с, в RADIUS — в бит/с; альтернативно `Mikrotik-Rate-Limit` (`rx/tx`).
- **Дневной лимит:** сброс в таймзоне сайта.
- При исчерпании — Disconnect/CoA → страница «Пополнить» с купоном/тарифом.
- Бесплатный тариф может требовать просмотр рекламы (опционально).

Отчёты: выручка, платежи, возвраты, продажи ваучеров/купонов, средний чек, расход SMS, активные сессии, топ пользователей по трафику.

---

## 6. SIP: авторизация входящим звонком

### 6.1. Компоненты

- **SIP listener** — UDP/TCP 5060, опционально TLS 5061.
- **Registrar client** — REGISTER на SIP-транк оператора, digest auth, refresh до истечения.
- **Call matcher** — разбор INVITE, нормализация номера, поиск `call_auth`.
- **Hangup** — отказ или ответ с немедленным BYE.
- **CDR-лог** — call-id, from/to, время, результат; без аудио.
- **Health** — статус регистрации, последний INVITE, ошибки.

Библиотека: `github.com/emiago/sipgo` (Go, SIP stack, транзакции, диалоги). RTP не используется.

Примеры SIP-операторов для теста (не рекомендация): Zadarma, Mango Office, MTS Exolve, Telfin, Sipuni, Twilio Elastic SIP Trunking, Telnyx. Главное — оператор должен передавать номер звонящего при неотвеченном вызове и давать DID.

### 6.2. Настройки транка

В админке: **SMS/SIP → SIP-транк → Добавить**.

| Поле | Пример | Комментарий |
|---|---|---|
| Название | `mango-main` | Произвольное |
| SIP server | `sip.provider.tld` | Хост оператора |
| Port | `5060` | 5060/5061 |
| Transport | `udp` / `tcp` / `tls` | TLS рекомендуется |
| Registration mode | `digest` | `digest` (REGISTER) или `ip` (статический IP) |
| Username / Auth ID | `79990000000` | Логин транка |
| Password | `********` | Шифруется в БД |
| DID / внешний номер | `+74990000000` | Номер, на который звонят |
| Outbound proxy | `sip.provider.tld` | Если требуется |
| External IP | `203.0.113.10` | Для Contact/Via за NAT |
| Registration expiry | `300` | Секунды |
| Hangup mode | `reject` | `reject` или `answer_then_bye` |
| Allowed source IP/CIDR | `203.0.113.0/24` | Ограничение INVITE |
| Enabled | `yes` | Вкл/выкл |

Секреты хранятся в БД в AES-GCM; в логах — маска. Пароль можно заменить без перезапуска.

### 6.3. Регистрация, NAT, firewall

- `registration_mode=digest`: REGISTER с digest auth; при 401/407 — повтор с nonce. `registration_mode=ip`: транк доверяет статическому IP, REGISTER не нужен, но входящие всё равно проверяются по source CIDR.
- Refresh за 30–60 секунд до expiry; keepalive OPTIONS, если оператор поддерживает.
- За NAT нужен `External IP` и/или `Outbound proxy`; на роутере — `dst-nat` UDP/TCP 5060 → `172.17.0.2:5060`, опционально 5061.
- Разрешить входящие только с IP оператора; остальное — drop.
- **SIP ALG/helper** на RouterOS может искажать заголовки — для трафика контейнера отключить helper или проверить, что INVITE приходит без изменений.
- Порты RTP не открываются: медиа не используется. Если оператор требует RTP для завершения вызова — используем `answer_then_bye` и минимальный RTP-порт (редкий случай).
- NTP обязателен: проверка времени окна, TLS, digest nonce.

### 6.4. Обработка входящего INVITE

1. Проверить source IP/CIDR, метод, `To` (DID), наличие `From`.
2. Извлечь номер: `P-Asserted-Identity` → `From` → `Remote-Party-ID` (только от доверенного оператора).
3. Нормализовать в E.164; отбросить `anonymous`, `restricted`, `unknown`, пустой номер.
4. Найти активный `call_auth` по номеру и `site_id`, проверить TTL (120 с), статус `pending`, `to_did`.
5. Защита: один активный запрос на номер; лимит INVITE с IP; блок-лист; опционально — совпадение с IP/MAC клиента, который инициировал вход.
6. Пометить `verified`, сохранить `call_id`, `from`, `to`, `received_at`; выдать grant.
7. Ответить `486 Busy Here` (или `603 Decline`) и, если диалог установлен, `BYE`.
8. Если совпадения нет — отказ, CDR, инкремент метрики; не раскрывать причину.

### 6.5. Режимы сброса

| Режим | Поведение | Когда использовать |
|---|---|---|
| `reject` | `486 Busy Here` / `603 Decline`, без ответа | Большинство flash-call сценариев |
| `answer_then_bye` | `200 OK`, сразу `BYE` | Если оператор не фиксирует «недозвон» без ответа |
| `silent` | `180 Ringing` → `486` | Если оператору нужен ringing перед отказом |

Режим настраивается на транке; по умолчанию `reject`. Тест с реальным оператором обязателен: некоторые SIP-транки не передают caller ID для неотвеченных вызовов.

### 6.6. Поддержка нескольких номеров

- Несколько транков/DID: таблица `sip_trunks`, выбор по `To`.
- Один DID может быть общим для сайта; несколько — для разных локаций.
- Приоритет транка: основной/резервный; при падении регистрации — переключение.
- В портале показывается номер активного транка.

### 6.7. Диагностика

- Статус REGISTER, код ответа, next refresh.
- Последние 20 INVITE: from/to, matched, result, latency.
- Тестовая кнопка «Позвонить на DID» (если оператор позволяет) и «Симулировать INVITE» (dev).
- Логи SIP с маскированием номера; pcap — только вручную и с согласия.
- Метрики: `sip_registered`, `sip_invite_total{result}`, `sip_match_duration`, `sip_errors`.

### 6.8. Ограничения и риски

- **Caller ID spoofing**: номер можно подделать; защита — доверенный оператор, rate limit, привязка к устройству/IP, fallback на SMS при риске.
- Некоторые операторы не передают номер при сбросе или скрывают его (`Privacy: id`) — такой транк не подходит для flash-call.
- SIP-транк может тарифицировать неотвеченные вызовы; уточнить у оператора.
- NAT/ALG и блокировки SIP на стороне провайдера — тестировать на целевом транке.
- Если SIP-оператор недоступен, основной способ `call` временно переключается на SMS вручную или автоматически по health-check.

---

## 7. SMS: шлюзы и справка

### 7.1. Модель адаптеров

Каждый SMS-шлюз — запись в `sms_gateways`:

- `code` (например, `smsru`), `name`, `enabled`, `priority`;
- `api_type`: `http_json`, `http_form`, `smpp` (опционально), `generic_http`;
- `base_url`, `method`, `headers_json`, `body_template`, `auth_type`;
- `api_key` / `login` / `password` (шифруются);
- `sender` / `sender_id`;
- `webhook_secret`, `status_mapping_json`;
- `country_allowlist`, `daily_budget`, `cost_per_sms`;
- `test_number`, `last_test_at`, `last_error`.

Интерфейс:

```go
type SMSGateway interface {
    Send(ctx context.Context, msg Message) (Result, error)
    ParseWebhook(r *http.Request) (Event, error)
    Health(ctx context.Context) error
}
```

Страна не зашита в адаптер: номер уже нормализован в E.164, провайдер выбирается по приоритету/тарифу/лимитам. Ограничения по странам — настройка, не код.

### 7.2. Generic HTTP-адаптер

Для любого провайдера без отдельного адаптера:

- URL, метод, заголовки, тело с шаблоном:
  ```json
  {"to":"{{phone_e164}}","text":"{{text}}","sender":"{{sender}}"}
  ```
- Подстановки: `{{phone_e164}}`, `{{phone_national}}`, `{{text}}`, `{{sender}}`, `{{code}}`, `{{site}}`.
- Авторизация: Bearer, Basic, API key в header/query, HMAC.
- Разбор ответа: JSONPath/поле `message_id`, `status`, `error`.
- Маппинг статусов: `queued`, `sent`, `delivered`, `failed`, `rejected`, `expired`.
- Webhook: путь `/webhooks/sms/{gateway_code}`, проверка HMAC/IP, идемпотентность.
- Тестовая кнопка: отправить на `test_number`, показать request/response с маской секретов.

Этого достаточно, чтобы подключить практически любой SMS API без изменения кода.

### 7.3. Примерный список SMS-провайдеров

Список ориентировочный, не реклама и не гарантия актуальности API. Перед подключением проверить документацию, тарифы и требования к sender ID.

| Провайдер | Регион | API | Авторизация | Webhook | Примечание |
|---|---|---|---|---|---|
| SMS.RU | РФ | HTTP JSON/XML | `api_id` | Есть | Популярный РФ-шлюз, простой API |
| SMSC.ru | РФ/СНГ | HTTP, SMPP | login/password | Есть | Sender ID, статусы |
| MTS Exolve | РФ | HTTP JSON | API key | Есть | Российский операторский шлюз |
| Devino Telecom | РФ | HTTP, SMPP | login/password | Есть | Транзакционные SMS |
| T2 / Tele2 | РФ | Через агрегатора | По договору | Есть | Обычно через партнёра |
| Beeline / MegaFon | РФ | Через агрегатора/SMPP | По договору | Есть | Прямое подключение сложнее |
| Twilio | Мир | REST JSON | Account SID + Token | Есть | Гибкий, дороже в РФ |
| Vonage (Nexmo) | Мир | REST JSON | API key/secret | Есть | Международные номера |
| MessageBird / Bird | Мир | REST JSON | Access key | Есть | EU/глобально |
| Sinch | Мир | REST JSON | Key/secret | Есть | Международный |
| Infobip | Мир | REST JSON | API key | Есть | Enterprise |
| Plivo | Мир | REST JSON | Auth ID/Token | Есть | Голос+SMS |
| Telnyx | Мир | REST JSON | API key | Есть | SIP+SMS |
| AWS SNS | Мир | AWS API | SigV4 | SNS | Облачная интеграция |
| Bandwidth | US | REST JSON | Login/password | Есть | US/Canada |
| Telesign | Мир | REST JSON | API key | Есть | Верификация |
| SMPP-агрегатор | Мир | SMPP 3.4 | System ID/password | Delivery receipts | Для крупных объёмов |

Если провайдера нет в списке — использовать **Generic HTTP** или добавить адаптер в `internal/providers/sms/`.

### 7.4. Справка: настройка шлюза в админке

Пошаговый сценарий (он же — встроенная страница Help):

1. **Получить доступ.** Создать аккаунт у провайдера, получить API key/login, согласовать sender ID (в РФ часто требуется регистрация).
2. **Добавить шлюз.** `Админка → SMS → Добавить шлюз`:
   - выбрать адаптер (например, `smsru`) или `Generic HTTP`;
   - заполнить `base_url`, авторизацию, sender;
   - для Generic — тело запроса и путь к `message_id` в ответе.
3. **Указать webhook.** Скопировать URL вида `https://portal.example.com/webhooks/sms/smsru` в кабинет провайдера; включить подпись/HMAC, если есть.
4. **Проверить.** Нажать «Тест»: сервис отправит SMS на `test_number` и покажет статус, `message_id`, ошибку (секреты маскируются).
5. **Настроить приоритет.** Перетащить шлюзы: 1-й — основной, 2-й — резерв. Включить failover по ошибке/таймауту.
6. **Шаблоны.** Проверить текст: `{{code}}`, срок действия, название сети; длина GSM-7/UCS-2.
7. **Лимиты.** Дневной бюджет, максимум SMS на номер, cooldown, блок-лист стран.
8. **Мониторинг.** Включить алерты: ошибки доставки, расход бюджета, `last_error`.

Поля Generic-адаптера:

```yaml
base_url: https://api.example.com/sms
method: POST
headers:
  Authorization: "Bearer {{api_key}}"
  Content-Type: application/json
body: |
  {"to":"{{phone_e164}}","message":"{{text}}","from":"{{sender}}"}
response:
  message_id: "$.id"
  status: "$.status"
status_mapping:
  queued: queued
  sent: sent
  delivered: delivered
  error: failed
```

### 7.5. Поддержка РФ-номеров

- Ввод: `8 999 123-45-67`, `+7 999 123-45-67`, `79991234567`, `9991234567`.
- Нормализация: `8...` → `+7...`; `7...` → `+7...`; 10 цифр → `+7...` при `default_country=RU`.
- Хранение: E.164 (`+79991234567`); отображение — `+7 (999) 123-45-67`.
- Настройки: `default_country`, `allowed_country_codes` (например, `RU,KZ,BY`), `allow_international`.
- Опционально: проверка оператора/региона (HLR/lookup) через отдельный адаптер; в standalone не обязательно.
- Sender ID: буквенный sender в РФ требует регистрации; использовать согласованный.
- Не отправлять ссылки/рекламу без согласия; шаблоны SMS согласовать с провайдером.
- 152-ФЗ: согласие на обработку номера, минимизация, хранение в РФ (если применимо).

### 7.6. Шаблоны, статусы, failover

- Шаблоны: `otp`, `voucher`, `coupon`, `welcome`, `limit_reached`.
- Подстановки: `{{code}}`, `{{ttl}}`, `{{site}}`, `{{plan}}`, `{{support_phone}}`.
- Длина: GSM-7 160 символов, UCS-2 70; считать сегменты и стоимость.
- Outbox: запись в `sms_outbox`, воркер с retry (3 попытки, backoff), dead-letter, алерт.
- Идемпотентность: `provider_message_id`, `idempotency_key`.
- Статусы: `queued → sent → delivered` / `failed` / `expired`; маппинг на провайдера.
- Failover: при 5xx/таймауте/ошибке авторизации — следующий шлюз; при 4xx (неверный номер) — не повторять.
- Бюджет: дневной лимит в валюте/сообщениях; при исчерпании — только call-auth/ваучеры, алерт.

### 7.7. Безопасность SMS

- API-ключи и пароли — AES-GCM, не в логах, маска в UI.
- Webhook: HMAC/подпись, timestamp ±5 минут, nonce, IP allowlist, идемпотентность.
- Rate limit: номер, IP, MAC, устройство; CAPTCHA после 3 неудач.
- Анти-бомбинг: максимум SMS на номер/сутки, глобальный бюджет, блок-лист, алерт.
- Тестовый режим: фиксированный код только в `APP_ENV=dev`, в prod запрещён.
- PII: телефон в логах маскируется; полный номер — только в БД в шифротексте.

---

## 8. Модель данных SQLite

### 8.1. Таблицы

| Таблица | Назначение | Ключевые поля |
|---|---|---|
| `settings` | Настройки | `key`, `value_json`, `updated_at` |
| `admin_users` | Админы | `id`, `login`, `password_hash`, `role`, `totp_secret_enc`, `disabled` |
| `sms_gateways` | SMS-шлюзы | `id`, `code`, `name`, `api_type`, `base_url`, `auth_json_enc`, `sender`, `priority`, `enabled`, `budget`, `status_mapping_json` |
| `sms_messages` | SMS | `id`, `gateway_id`, `phone_hmac`, `template`, `status`, `provider_message_id`, `cost`, `created_at` |
| `sms_outbox` | Очередь | `id`, `message_id`, `attempts`, `next_at`, `last_error`, `state` |
| `sip_trunks` | SIP-транки | `id`, `name`, `host`, `port`, `transport`, `registration_mode`, `username`, `password_enc`, `did`, `external_ip`, `expiry`, `hangup_mode`, `allowed_cidr`, `enabled` |
| `call_auth_requests` | Ожидание звонка | `id`, `phone_hmac`, `site_id`, `trunk_id`, `did`, `status`, `expires_at`, `call_id`, `from_number_enc`, `created_at` |
| `auth_requests` | SMS/общие попытки | `id`, `phone_hmac`, `method`, `code_hash`, `status`, `expires_at`, `attempts`, `ip_hash`, `mac_hash` |
| `grants` | Одноразовый доступ | `id`, `auth_request_id`, `call_auth_id`, `username`, `password_hash`, `plan_id`, `expires_at`, `used_at`, `session_id` |
| `users` | Субъекты доступа | `id`, `kind` (`phone`/`voucher`/`guest`), `login`, `phone_hmac`, `phone_enc`, `status`, `consent_at`, `created_at` |
| `devices` | Устройства | `id`, `user_id`, `mac_hash`, `trusted_until`, `revoked_at` |
| `plans` | Тарифы | `id`, `code`, `name`, `type`, `price`, `currency`, `duration_sec`, `traffic_bytes`, `speed_down_kbps`, `speed_up_kbps`, `daily_bytes`, `ad_required` |
| `entitlements` | Купленный доступ | `id`, `user_id`, `plan_id`, `starts_at`, `ends_at`, `traffic_left`, `speed_down_kbps`, `speed_up_kbps`, `source` |
| `wallets` | Баланс | `id`, `user_id`, `balance_minor`, `currency` |
| `ledger_entries` | Проводки | `id`, `tx_id`, `wallet_id`, `account`, `debit_minor`, `credit_minor`, `ref_type`, `ref_id`, `created_at` |
| `orders` | Заказы | `id`, `user_id`, `plan_id`, `amount_minor`, `status`, `created_at` |
| `payments` | Платежи | `id`, `order_id`, `method`, `amount_minor`, `status`, `operator_id`, `comment`, `created_at` |
| `refunds` | Возвраты | `id`, `payment_id`, `amount_minor`, `reason`, `created_at` |
| `vouchers` | Ваучеры | `id`, `batch_id`, `login`, `password_hash`, `plan_id`, `status`, `max_uses`, `used_count`, `expires_at`, `bound_mac_hash` |
| `voucher_batches` | Партии | `id`, `name`, `plan_id`, `count`, `prefix`, `expires_at`, `created_by`, `created_at` |
| `coupon_batches` | Партии купонов | `id`, `name`, `type`, `value`, `plan_id`, `count`, `valid_from`, `valid_to`, `created_by` |
| `coupons` | Купоны | `id`, `batch_id`, `code_hmac`, `code_hash`, `type`, `value`, `plan_id`, `max_uses`, `used_count`, `valid_from`, `valid_to` |
| `coupon_redemptions` | Погашения | `id`, `coupon_id`, `user_id`, `device_id`, `applied_at`, `result_json` |
| `radius_sessions` | Accounting | `id`, `acct_session_id`, `username`, `mac_hash`, `ip`, `started_at`, `updated_at`, `input_octets`, `output_octets`, `session_time`, `terminate_cause` |
| `usage_daily` | Расход | `user_id`, `date`, `seconds`, `bytes_in`, `bytes_out`, `bonus_bytes`, `bonus_seconds` |
| `audit_log` | Аудит | `id`, `actor`, `action`, `entity`, `before_json`, `after_json`, `ip`, `ts` |
| `jobs` | Внутренние задачи | `id`, `kind`, `run_at`, `state`, `payload_json`, `attempts`, `last_error` |
| `netflow_rollups` | NetFlow-lite | `site_id`, `ts`, `user_id`, `dst_prefix`, `proto`, `bytes`, `packets` |

### 8.2. Индексы и ограничения

- `auth_requests(phone_hmac, created_at)`, `(status, expires_at)`.
- `call_auth_requests(phone_hmac, status, expires_at)`, `(call_id)`.
- `vouchers(login)` unique, `(batch_id)`, `(status, expires_at)`.
- `coupons(code_hmac)` unique, `(batch_id)`, `(valid_to)`; `code_hash` — Argon2id для проверки.
- `grants(username)` unique, `(expires_at, used_at)`.
- `ledger_entries(tx_id)`, `(wallet_id, created_at)`.
- `users(phone_hmac)` unique (partial, where not null), `users(login)` unique (partial, where not null).
- Ваучеры и гости получают строку `users` с `kind=voucher`/`guest`, чтобы `entitlements`, `usage_daily` и отчёты работали единообразно; `vouchers.login` совпадает с `users.login`.
- `radius_sessions(acct_session_id)` unique, `(username, updated_at)`.
- `usage_daily(user_id, date)` unique.
- `orders(user_id, status)`, `payments(order_id)`, `refunds(payment_id)`.
- `sms_outbox(state, next_at)`, `jobs(state, run_at)`.
- Все суммы — в минорных единицах (`balance_minor`, `amount_minor`), валюта — ISO 4217.
- Время — UTC в БД, отображение — таймзона сайта.

### 8.3. Retention

- `auth_requests`, `call_auth_requests`, `sms_messages` — 30 дней (маскированные).
- `radius_sessions`, `ledger_entries`, `payments` — 1 год и более (финансы — не удалять автоматически).
- `audit_log` — 1 год.
- `netflow_rollups` — 90 дней (если включено).
- `sms_outbox` — 7 дней после успеха; ошибки — 30 дней.

### 8.4. SQLite-практики

- Один writer, WAL, `busy_timeout`.
- Бэкап: `VACUUM INTO '/data/backups/auth-...db'` или online backup API; шифрование.
- Проверка целостности: `PRAGMA integrity_check` перед бэкапом/после восстановления.
- Не хранить blob-ассеты в БД: шаблоны/картинки — файлы в `/data/assets`, в БД — пути.
- Ротация: `VACUUM` по расписанию (ночью), retention-job.
- При старте: миграции → проверка целостности → auto-backup перед миграцией.

---

## 9. API Standalone

### 9.1. Публичный API

| Метод | Путь | Назначение |
|---|---|---|
| GET | `/portal` | Страница входа |
| GET | `/api/v1/portal/context` | Параметры HotSpot, тарифы, приоритет входа |
| POST | `/api/v1/auth/start` | Начать вход: `call` или `sms` |
| POST | `/api/v1/auth/verify` | Проверить SMS-код |
| GET | `/api/v1/auth/status/{id}` | Статус звонка/SMS, grant |
| POST | `/api/v1/auth/resend` | Повтор SMS |
| POST | `/api/v1/auth/voucher` | Вход по ваучеру |
| POST | `/api/v1/coupon/redeem` | Погасить купон |
| GET | `/api/v1/session/status` | Остаток времени/трафика, скорость |
| POST | `/api/v1/session/logout` | Выход + Disconnect |
| GET | `/api/v1/plans` | Тарифы |
| POST | `/api/v1/billing/order` | Создать заказ (оплата офлайн) |
| GET | `/api/v1/ads/slot/{code}` | Реклама |

`POST /api/v1/auth/start`:

```json
{
  "phone": "89991234567",
  "method": "call",
  "mac": "AA:BB:CC:DD:EE:FF",
  "ip": "10.5.50.23",
  "link_login": "http://10.5.50.1/login?dst=...",
  "consent": true
}
```

Ответ для звонка:

```json
{
  "request_id": "ca_01J...",
  "method": "call",
  "sip_number": "+74990000000",
  "expires_in": 120,
  "fallback_method": "sms"
}
```

Ответ для SMS:

```json
{"request_id":"ar_01J...","method":"sms","expires_in":300,"resend_after":60}
```

`GET /api/v1/auth/status/{id}`:

```json
{"status":"verified","grant":{"username":"g_...","password":"...","expires_at":"..."}}
```

`POST /api/v1/auth/voucher`:

```json
{"login":"guest-001","password":"X7K2-9Q","mac":"AA:BB:CC:DD:EE:FF"}
```

`POST /api/v1/coupon/redeem`:

```json
{"code":"TOPUP-10GB","mac":"AA:BB:CC:DD:EE:FF"}
```

### 9.2. Админский API

- `POST /admin/api/setup` — мастер (только до завершения).
- CRUD: `sms-gateways`, `sip-trunks`, `plans`, `vouchers`, `voucher-batches`, `coupons`, `coupon-batches`.
- `POST /admin/api/sms-gateways/{id}/test` — тест SMS.
- `POST /admin/api/sip-trunks/{id}/test` — проверка регистрации/тестовый INVITE.
- `GET /admin/api/sessions`, `POST /admin/api/sessions/{id}/disconnect`.
- `POST /admin/api/users/{id}/topup`, `/charge`, `/refund`.
- `GET /admin/api/reports/{revenue|traffic|sms|conversion}`.
- `POST /admin/api/backup`, `GET /admin/api/backup/download`.
- `GET /admin/api/help/{sms|sip}` — справка.

### 9.3. Вебхуки и служебные порты

- `POST /webhooks/sms/{gateway}` — статусы доставки; HMAC/IP/идемпотентность.
- SIP UDP/TCP 5060 — REGISTER/INVITE; без HTTP.
- RADIUS 1812/1813/3799.
- `GET /healthz`, `/readyz` на 8080; `GET /metrics` — отдельный listener 9090 (только LAN).

### 9.4. Соглашения

- Ошибки: `{"error":{"code":"...","message":"...","request_id":"..."}}`.
- Коды: `rate_limited`, `otp_invalid`, `call_expired`, `call_not_found`, `voucher_invalid`, `coupon_invalid`, `quota_exceeded`, `payment_required`.
- Идемпотентность: `Idempotency-Key`.
- CSRF для форм, SameSite=Lax, подписанный `portal_token` (15 минут).
- Все ответы — с `request_id`; телефоны — маскированы.

---

## 10. Админка, мастер установки и справка

### 10.1. Мастер первой настройки

Открывается на `:8081/setup`, доступен только с LAN/VPN и только пока не создан админ.

1. **Админ:** логин, пароль (≥ 12 символов), TOTP (опционально, рекомендуется).
2. **Сайт:** название, таймзона, валюта, язык, URL портала.
3. **HotSpot:** gateway IP, сеть, DNS-имя, ссылка на RADIUS-секрет (или сгенерировать).
4. **SMS:** добавить первый шлюз (или пропустить), тест.
5. **SIP:** добавить транк, проверить REGISTER, тест входящего звонка.
6. **Тарифы:** бесплатный/платный/ваучерный, скорость, трафик.
7. **Проверка:** чек-лист, кнопка «Завершить»; setup блокируется.

Пароли/секреты шифруются; `config.yaml` пишется в `/data` с правами `0600`.

### 10.2. Разделы админки

- **Dashboard:** активные сессии, входы, ошибки SMS/SIP, выручка, расход.
- **Sessions:** кто в сети, IP/MAC, остаток, disconnect, CoA.
- **Users/Devices:** поиск по маске, блокировка, отзыв устройства.
- **Plans/Billing:** тарифы, заказы, платежи, возвраты, ledger, сверка.
- **Vouchers:** ручное создание, партии, экспорт, отзыв.
- **Coupons:** партии, типы, лимиты, погашения.
- **SMS:** шлюзы, приоритет, шаблоны, outbox, статусы, бюджет.
- **SIP:** транки, регистрация, DID, режим сброса, CDR, тест.
- **Templates/Ads:** шаблоны портала, слоты, кампании.
- **Reports:** выручка, трафик, конверсия, SMS, топ направлений (если NetFlow).
- **Help:** справка по SMS/SIP, troubleshooting.
- **Settings/Audit/Backup:** общие настройки, журнал, бэкап.

### 10.3. Встроенная справка

Страница Help содержит:

- список SMS-провайдеров и типов API (раздел 7.3);
- пошаговую настройку шлюза (7.4);
- настройку SIP-транка (6.2), NAT/firewall (6.3), проверку INVITE (6.7);
- форматы номеров РФ (7.5);
- частые ошибки: 401/407 SIP, нет caller ID, SMS не доставляется, webhook 403, `database is locked`;
- кнопки «Тест SMS» и «Проверить SIP»;
- ссылки на документацию провайдеров (внешние, открываются в новой вкладке).

---

## 11. Контейнер: только amd64

### 11.1. Требования к образу

- Базовая платформа: **`linux/amd64`**; ARM64/ARMv7 не собираются и не поддерживаются.
- Статический бинарник, `CGO_ENABLED=0`, `GOARCH=amd64`.
- Non-root UID 65532, distroless/static, без shell.
- Единственный volume: `/data` (SQLite, assets, backups, config, master key).
- Порт 8080 — портал, 8081 — админка (LAN), 1812/1813/3799 UDP, 5060/5061 SIP, 2055 NetFlow-lite, 9090 — metrics (LAN).
- Healthcheck через `hotspotd healthcheck` (не требует curl/wget).
- Логи — stdout JSON; без секретов/PII.
- Размер образа — цель ≤ 60 МБ.

### 11.2. Dockerfile

```dockerfile
# syntax=docker/dockerfile:1

# Сборка только под amd64
FROM --platform=linux/amd64 golang:1.24-alpine AS build
WORKDIR /src
RUN apk add --no-cache git ca-certificates
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath -ldflags="-s -w" -o /out/hotspotd ./cmd/hotspotd

FROM --platform=linux/amd64 gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/hotspotd /hotspotd
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt

VOLUME ["/data"]
EXPOSE 8080 8081 1812/udp 1813/udp 3799/udp 5060/udp 5060/tcp 5061/tcp 2055/udp 9090
USER nonroot:nonroot
HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD ["/hotspotd", "healthcheck"]
ENTRYPOINT ["/hotspotd"]
```

Шаблоны, статика, миграции и i18n встраиваются через `go:embed`; отдельный volume для них не нужен. Пользовательские шаблоны/ассеты — в `/data/assets` (переопределяют встроенные).

Сборка:

```bash
docker build --platform linux/amd64 -t ghcr.io/acme/hotspot-auth:standalone-1.0.0 .
docker push ghcr.io/acme/hotspot-auth:standalone-1.0.0
```

`docker buildx` с двумя платформами **не использовать**: это отдельная amd64-редакция.

### 11.3. docker-compose.yml

```yaml
services:
  hotspot-auth:
    image: ghcr.io/acme/hotspot-auth:standalone-1.0.0
    platform: linux/amd64
    container_name: hotspot-auth
    restart: unless-stopped
    env_file: .env
    ports:
      - "8080:8080"          # портал
      - "127.0.0.1:8081:8081" # админка только локально
      - "1812:1812/udp"
      - "1813:1813/udp"
      - "3799:3799/udp"
      - "5060:5060/udp"
      - "5060:5060/tcp"
      - "5061:5061/tcp"
      - "2055:2055/udp"      # опционально NetFlow-lite
      - "127.0.0.1:9090:9090" # Prometheus metrics
    volumes:
      - ./data:/data
    read_only: true
    tmpfs:
      - /tmp:size=64m
    security_opt:
      - no-new-privileges:true
    healthcheck:
      test: ["CMD", "/hotspotd", "healthcheck"]
      interval: 30s
      timeout: 3s
      retries: 3
```

`127.0.0.1:8081` — админка только с самого Docker-хоста. Если нужен доступ с LAN, замените на `<lan-ip>:8081` и ограничьте firewall; в WAN не публиковать.

### 11.4. docker run

```bash
docker run -d --name hotspot-auth \
  --platform linux/amd64 \
  --restart unless-stopped \
  --env-file .env \
  -p 8080:8080 \
  -p 127.0.0.1:8081:8081 \
  -p 1812:1812/udp -p 1813:1813/udp -p 3799:3799/udp \
  -p 5060:5060/udp -p 5060:5060/tcp -p 5061:5061/tcp \
  -p 127.0.0.1:9090:9090 \
  -v "$PWD/data:/data" \
  ghcr.io/acme/hotspot-auth:standalone-1.0.0
```

### 11.5. Установка в CHR (amd64)

```routeros
# 1. Пакет container и внешний диск ext4
/system/device-mode/update container=yes
/disk/format-drive disk1 file-system=ext4 label=container

# 2. veth и адресация
/interface/veth/add name=veth-auth address=172.17.0.2/24 gateway=172.17.0.1
/ip/address/add address=172.17.0.1/24 interface=veth-auth
/ip/firewall/nat/add chain=srcnat src-address=172.17.0.0/24 action=masquerade

# 3. Контейнер (образ только amd64)
/container/config/set registry-url=https://ghcr.io tmpdir=disk1/pull
/container/envs/add name=auth-env key=APP_ENV value=prod
/container/envs/add name=auth-env key=TZ value=Europe/Moscow
/container/mounts/add name=auth-data src=disk1/auth dst=/data
/container/add remote-image=ghcr.io/acme/hotspot-auth:standalone-1.0.0 \
    interface=veth-auth root-dir=disk1/auth-root \
    envlist=auth-env mounts=auth-data hostname=hotspot-auth
/container/start [find where hostname=hotspot-auth]

# 4. Публикация портала и админки
/ip/firewall/nat/add chain=dstnat protocol=tcp dst-port=80 \
    action=dst-nat to-addresses=172.17.0.2 to-ports=8080
/ip/firewall/nat/add chain=dstnat protocol=tcp dst-port=8081 \
    src-address=192.168.88.0/24 action=dst-nat to-addresses=172.17.0.2 to-ports=8081

# 5. SIP: проброс 5060/5061 на контейнер (для входящих INVITE)
/ip/firewall/nat/add chain=dstnat protocol=udp dst-port=5060 \
    action=dst-nat to-addresses=172.17.0.2 to-ports=5060
/ip/firewall/nat/add chain=dstnat protocol=tcp dst-port=5060 \
    action=dst-nat to-addresses=172.17.0.2 to-ports=5060
/ip/firewall/nat/add chain=dstnat protocol=tcp dst-port=5061 \
    action=dst-nat to-addresses=172.17.0.2 to-ports=5061
```

> `192.168.88.0/24` замените на вашу LAN. SIP-провайдер должен иметь возможность достучаться до 5060/5061; если CHR за NAT — проброс на внешнем роутере.

HotSpot/RADIUS/walled garden — как в полной версии:

```routeros
/ip/hotspot/profile/add name=hs-prof \
    login-by=http-pap,mac-cookie \
    use-radius=yes radius-accounting=yes radius-interim-update=5m \
    radius-mac-authentication=yes

/radius/add service=hotspot address=172.17.0.2 secret="CHANGE_ME" timeout=3s
/radius/incoming/add accept=yes port=3799

/ip/hotspot/walled-garden/add dst-host=login.example.com action=allow
/ip/hotspot/walled-garden/add dst-address=172.17.0.2 action=allow
/ip/dns/static/add name=login.example.com address=172.17.0.2

/ip/traffic-flow/set enabled=no   # включить, если нужен NetFlow-lite
```

### 11.6. Данные, бэкап, обновление

- Volume `/data`:
  - `auth.db`, `auth.db-wal`, `auth.db-shm`;
  - `config.yaml`, `master.key` (0600);
  - `assets/`, `templates/`, `backups/`, `logs/`.
- Бэкап: админка → Backup, или `docker exec hotspot-auth /hotspotd backup`; файл `auth-YYYYMMDD-HHMMSS.db`.
- Обновление:
  1. Бэкап.
  2. `docker pull` нового тега.
  3. `docker compose up -d` (или stop/start в RouterOS).
  4. Миграции при старте; при ошибке — rollback на предыдущий тег + restore.
- Не монтировать `/data` на сетевую FS; только локальный SSD.
- Не запускать два контейнера на одном `/data` — SQLite не поддерживает multi-writer.

### 11.7. Ресурсы

| Параметр | Значение |
|---|---|
| CPU | 1 vCPU (2 рекомендуется) |
| RAM | 512 МБ минимум, 1 ГБ рекомендуется |
| Диск | 2–5 ГБ + бэкапы |
| Клиенты | до ~500 одновременных |
| SMS | до ~10 000/мес (зависит от провайдера) |
| SIP | до ~50 INVITE/мин |

---

## 12. Установка Standalone

### 12.1. Вариант A: Linux-хост с Docker

1. Установить Docker Engine/Compose на amd64-хост.
2. Скопировать `docker-compose.yml` и `.env`.
3. Задать `TZ`, `PORTAL_BASE_URL`, `ADMIN_BASE_URL`.
4. `docker compose up -d`.
5. Открыть `http://<host>:8081/setup` с LAN/VPN, пройти мастер.
6. Настроить HotSpot/RADIUS на MikroTik (раздел 11.5) и SIP-транк.
7. Проверить: SMS-тест, SIP-регистрация, вход клиента, accounting, CoA.
8. Включить бэкап и алерты.

Для TLS — reverse proxy (Caddy/Traefik/nginx) перед 8080/8081. Помнить про mixed content: если портал HTTPS, форма HotSpot должна быть HTTPS (см. полную версию, п. 5.8), иначе MVP — HTTP.

### 12.2. Вариант B: CHR amd64

1. CHR x86_64, RouterOS 7.x, пакет `container`, диск ext4.
2. Выполнить команды раздела 11.5.
3. Проверить `/container/print`, `/log` — контейнер `started`.
4. Открыть `http://<chr-lan>:8081/setup`, пройти мастер.
5. Настроить HotSpot, RADIUS, walled garden, DNS, NTP.
6. Пробросить SIP 5060/5061; проверить регистрацию.
7. Включить watchdog и бэкап.

### 12.3. Watchdog CHR

```routeros
/system/script/add name=auth-watchdog source={
  :local ok false
  :do {
    /tool/fetch url="http://172.17.0.2:8080/healthz" mode=http output=user as-value
    :set ok true
  } on-error={ :set ok false }
  :if (!$ok) do={
    /log/warning "hotspot-auth health failed, restarting"
    /container/stop [find where hostname="hotspot-auth"]
    :delay 5s
    /container/start [find where hostname="hotspot-auth"]
  }
}
/system/scheduler/add name=auth-watchdog interval=1m on-event=auth-watchdog
```

### 12.4. Сеть и firewall

- Портал: 8080 доступен клиентам HotSpot (walled garden) и LAN.
- Админка: 8081 только LAN/VPN; **не** публиковать в WAN.
- RADIUS: 1812/1813/3799 — только с адреса роутера.
- SIP: 5060/5061 — только с IP оператора (по возможности).
- NetFlow: 2055 — только с роутера.
- Исходящие: HTTPS к SMS-провайдерам, SIP REGISTER к оператору, NTP, DNS.
- NTP обязателен: OTP, JWT, SIP digest, TLS.
- Не включать SIP ALG/helper, если он искажает INVITE.

### 12.5. Первый запуск

- Если `/data/auth.db` отсутствует — миграции и мастер.
- Мастер доступен только до создания первого админа.
- После завершения — `/setup` возвращает 404, настройки меняются в админке.
- Логи первого старта: версия, миграции, порты, предупреждения (нет SIP/SMS).
- Секреты генерируются автоматически, если не заданы: `master.key`, RADIUS secret, session secret.

### 12.6. Обновление и откат

1. Бэкап (`/data/backups`).
2. Скачать новый amd64-тег.
3. Остановить контейнер.
4. Запустить новый; миграции применяются автоматически.
5. Проверить `/healthz`, вход, SIP, SMS.
6. При ошибке — предыдущий тег и restore бэкапа.

Миграции — только вперёд; перед каждой — авто-бэкап. Не откатывать код на старую схему без restore.

---

## 13. NetFlow-lite (опционально)

- По умолчанию **выключен**; включается в настройках.
- Коллектор v9/IPFIX на 2055, только с IP роутера.
- Хранение — `netflow_rollups` в SQLite: 1-минутные агрегаты по `user_id`/`dst_prefix`/`proto`; сырые flow не хранятся.
- Retention 90 дней; батч-вставка; при нагрузке — сэмплирование на роутере.
- Квоты и биллинг — **только RADIUS Accounting**, не NetFlow.
- Отчёты: топ направлений, протоколы, аномалии; экспорт CSV.
- На 1 ГБ RAM включать осторожно; следить за `database is locked`, размером БД и CPU.
- Если NetFlow не нужен — не включать traffic-flow на роутере и не открывать 2055.

---

## 14. Безопасность

### 14.1. Угрозы и меры

| Угроза | Мера |
|---|---|
| Toll fraud через SIP | Только входящие INVITE; исходящие вызовы запрещены; allowlist IP оператора; digest; лимиты |
| Подмена caller ID | Доверенный оператор, `P-Asserted-Identity`, риск-скор, fallback SMS, лимиты |
| SIP-сканеры/флуд | Allowlist, rate limit INVITE, drop anonymous, fail2ban/address-list, TLS |
| SMS-бомбинг | Лимиты на номер/IP, CAPTCHA, бюджет, блок-лист, алерты |
| Подбор ваучера | Argon2id, rate limit, lockout, привязка MAC, аудит |
| Подбор купона | Длинные коды, Argon2id, rate limit, one-time, лимит попыток |
| Фальшивые платежи | Ручное подтверждение, ledger, идемпотентность, аудит, сверка |
| Отрицательный баланс | Транзакции, проверка баланса, запрет списания в минус |
| XSS в шаблонах/рекламе | Автоэкранирование, sanitize, CSP, sandbox |
| Взлом админки | LAN/VPN, 2FA, RBAC, lockout, короткие сессии |
| Утечка SQLite | Права `0600`, шифрование PII, шифрованные бэкапы |
| Утечка API-ключей | AES-GCM, маска в UI/логах, ротация |
| DoS портала | Rate limit, таймауты, кэш статики, лимиты соединений |

### 14.2. Правила

- Админка — только LAN/VPN; 2FA обязательна для `owner`.
- Пароли — Argon2id; сессии — HttpOnly/Secure/SameSite.
- Ваучеры/купоны — хэши, не хранить открытый код после выдачи.
- SMS/SIP-секреты — шифрование, не логировать.
- Финансовые операции — только через ledger; каждая — с `ref_type/ref_id`.
- Идемпотентность платежей/погашений.
- Аудит: кто, что, когда, до/после.
- Бэкапы — шифрованные, вне `/data` (скачать/в S3).
- NTP и корректное время — обязательны.

### 14.3. Приватность

- Телефон: HMAC для поиска + AES-GCM для отображения; маска в логах.
- IP/MAC в аналитике — хэши; сырые — только для активной сессии.
- Согласие на SMS/обработку номера; 152-ФЗ.
- Retention и удаление по запросу.
- Рекламодателям — только агрегаты.

---

## 15. Наблюдаемость и эксплуатация

### 15.1. Метрики

- `auth_start_total{method,result}`, `auth_verify_total{result}`
- `sms_sent_total{gateway,result}`, `sms_cost_total{gateway}`
- `sms_delivery_seconds{gateway}`, `sms_budget_used_ratio`
- `sip_registered{trunk}`, `sip_invite_total{trunk,result}`
- `sip_match_seconds`, `sip_errors_total{code}`
- `radius_auth_total{result}`, `radius_acct_total{status}`
- `active_sessions`, `quota_exceeded_total{plan}`
- `coa_total{action,result}`
- `voucher_login_total{result}`, `coupon_redeem_total{result}`
- `billing_payments_total{method}`, `billing_revenue_minor`
- `sqlite_busy_total`, `sqlite_size_bytes`, `sqlite_wal_bytes`
- `http_request_duration_seconds{route}`
- `backup_last_success_timestamp`

### 15.2. Логи

- JSON: `ts`, `level`, `service`, `request_id`, `session_id`, `event`, `duration_ms`.
- Маска телефона, никаких OTP/паролей/API-ключей/SIP-пароля.
- Отдельный аудит: платежи, ваучеры, купоны, настройки SMS/SIP, вход админа.
- Ротация; не забивать `/data`; выгрузка в syslog/S3 опционально.

### 15.3. Алерты

- SIP-транк не зарегистрирован > 2 минут.
- SMS delivery failure > 10% за 5 минут.
- SMS-бюджет > 80%.
- `database is locked` > 10/мин или ошибки записи.
- Диск > 80%, WAL > 512 МБ, бэкап не удался.
- Контейнер перезапускался > 3 раз за 15 минут.
- Всплеск попыток ваучеров/купонов/OTP.
- Отрицательный баланс/аномалия ledger.
- Сертификат истекает < 14 дней.

### 15.4. Runbook

- **SIP не регистрируется:** проверить хост/порт/транспорт, 401/407, NAT/external IP, firewall, логи оператора.
- **Нет INVITE:** проверить DID, проброс 5060, SIP ALG, allowlist, регистрацию.
- **Нет caller ID:** включить `P-Asserted-Identity` у оператора; проверить `Privacy`; временно переключить приоритет на SMS.
- **SMS не идёт:** тест шлюза, ключ, sender, баланс, webhook, статус.
- **`database is locked`:** проверить writer, длинные транзакции, WAL, диск; перезапуск.
- **Биллинг:** остановить подозрительные операции, сверить ledger, восстановить из бэкапа при необходимости.
- **Диск:** retention, очистка бэкапов/логов, расширение.

---

## 16. Тестирование

### 16.1. Уровни

| Уровень | Что проверяем |
|---|---|
| Unit | нормализация РФ-номеров, OTP, ваучеры, купоны, ledger, квоты |
| Integration | SQLite, RADIUS, SMS fake, SIPp, CoA |
| Contract | вебхуки SMS, RADIUS-атрибуты, SIP-заголовки |
| E2E | CHR amd64 + HotSpot + клиент + SIP-транк + SMS fake |
| Load | 500 клиентов, 50 auth/s, 50 INVITE/мин, 1 000–2 000 flow/s (если NetFlow, с сэмплированием) |
| Security | gosec, govulncheck, Trivy, ZAP, fuzz, brute-force тесты |
| Recovery | бэкап/restore, upgrade/rollback, disk full, kill -9 |

### 16.2. SIP-тесты

- `sipp` сценарии: INVITE с известным/неизвестным номером, `Privacy: id`, `anonymous`, неверный DID, повторный INVITE, CANCEL, BYE.
- Проверить `486`/`603`, `answer_then_bye`, отсутствие RTP.
- Регистрация: 401/407, refresh, потеря сети, reconnect.
- Нагрузка: 50 INVITE/мин, latency < 200 мс.

### 16.3. SMS-тесты

- Fake gateway: success, 4xx, 5xx, timeout, duplicate webhook, bad signature.
- Нормализация: `8`, `7`, `+7`, 10 цифр, международный, мусор.
- Лимиты: 5 SMS/номер/сутки, cooldown, бюджет.
- Webhook: delivered/failed/expired, идемпотентность.

### 16.4. Биллинг-тесты

- Пополнение, списание, возврат, корректировка, отрицательный баланс.
- Купон traffic/time/speed/balance/plan; CoA при активной сессии.
- Ваучер: one-time, expiry, revoke, привязка MAC.
- Сверка ledger: сумма проводок = баланс + доход.
- Идемпотентность платежей и погашений.

### 16.5. E2E-приёмка

- CHR amd64 + контейнер + HotSpot; клиент iOS/Android/Windows.
- Вход по звонку: звонок с номера → сброс → интернет.
- Вход по SMS: код → интернет.
- Переключение приоритета в админке без перезапуска.
- Ваучер, купон, платный тариф, лимит, CoA.
- Бэкап → удалить том → restore → всё работает.
- Обновление на новый тег и откат.

---

## 17. Этапы

| Этап | Срок | Результат | Приёмка |
|---|---|---|---|
| 0. Стенд и решения | 3–5 дней | CHR amd64 + контейнер, тестовый SIP-транк, SMS-аккаунт, ADR | Health, REGISTER, тест SMS |
| 1. Каркас и SQLite | 1,5 недели | `hotspotd`, миграции, Dockerfile amd64, setup wizard, config/secrets | Контейнер стартует, `/setup` работает, бэкап |
| 2. RADIUS + портал + SMS | 2 недели | Auth/acct/CoA, портал, 2 SMS-адаптера + generic, приоритет/fallback | Вход по SMS, лимиты, CoA |
| 3. SIP-звонок | 2 недели | SIP listener, REGISTER, INVITE, match, hangup, CDR | Звонок с номера → автологин |
| 4. Ваучеры и купоны | 1 неделя | Ручные/партии, вход, погашение, CoA | Ваучер и купон работают |
| 5. Мини-биллинг | 1,5 недели | Тарифы, баланс, ledger, платежи, лимиты скорости/трафика | Платный доступ и продление |
| 6. Админка и справка | 1 неделя | Разделы, отчёты, Help, тесты SMS/SIP | Оператор работает без SQL |
| 7. Hardening и релиз | 1 неделя | Нагрузка, безопасность, docs, образ 1.0 | Чек-лист приёмки |

**MVP** — этапы 0–5: ~8 недель. Полный объём — 9–10 недель для 2 разработчиков + 0,5 DevOps/QA. Один разработчик — 12–14 недель.

**Команда:** Go-разработчик (RADIUS/SIP/SQLite), fullstack (портал/админка/биллинг), DevOps/QA 0,5.

---

## 18. Критерии приёмки

- [ ] Контейнер `linux/amd64` запускается на CHR и Linux Docker; ARM64 не требуется.
- [ ] SQLite сохраняет данные после рестарта; бэкап/restore проверены.
- [ ] Мастер настройки создаёт админа, сайт, SMS/SIP, тарифы.
- [ ] SMS: РФ-номер `8...`/`+7...`/10 цифр нормализуется; код приходит; вход работает.
- [ ] SMS: минимум 2 шлюза + generic; failover и бюджет.
- [ ] SIP: транк REGISTER; входящий звонок с номера сбрасывается и авторизует.
- [ ] SIP: чужой номер/неверный DID/просроченный запрос отклоняются.
- [ ] Приоритет `call` по умолчанию; переключение на `sms` в админке без рестарта; fallback.
- [ ] Ваучер: ручное создание, вход по логину/паролю, revoke/expiry.
- [ ] Купон: продление трафика/времени, CoA, ledger.
- [ ] Биллинг: тариф, баланс, ручной платёж, возврат, сверка ledger.
- [ ] Лимиты: скорость и трафик; Disconnect при исчерпании; страница пополнения.
- [ ] Админка: сессии, пользователи, ваучеры, купоны, платежи, отчёты, аудит.
- [ ] Help: список SMS-провайдеров, настройка шлюза, настройка SIP, troubleshooting.
- [ ] Безопасность: админка только LAN, 2FA, rate limits, секреты не в логах.
- [ ] Обновление/откат и миграции проверены.

---

## 19. Риски

| Риск | Влияние | Мера |
|---|---|---|
| SIP-оператор не передаёт caller ID при сбросе | Высокое | Тест до выбора оператора; `P-Asserted-Identity`; fallback SMS |
| SIP ALG/NAT искажает INVITE | Высокое | Отключить helper; проброс 5060; external IP; pcap-диагностика |
| Оператор тарифицирует неотвеченные вызовы | Среднее | Уточнить тариф; `reject` вместо answer; лимиты |
| SMS-провайдер меняет API | Среднее | Generic-адаптер, тесты, мониторинг, второй шлюз |
| RF sender ID не согласован | Высокое | Начать регистрацию заранее; fallback на согласованный sender |
| SQLite write contention | Среднее | Один writer, короткие транзакции, WAL, метрики |
| Износ диска/рост БД | Среднее | Retention, SSD, бэкапы, мониторинг |
| Ошибки ручного биллинга | Высокое | Ledger, идемпотентность, аудит, сверка, права |
| Подбор ваучеров/купонов | Высокое | Argon2id, rate limit, lockout, длинные коды |
| amd64-only не подходит заказчику | Среднее | Явно зафиксировать; ARM64 — отдельная версия |
| Юридические требования (152-ФЗ, SMS-реклама) | Высокое | Юрист, consent, sender, retention |
| Потеря времени/NTP | Среднее | NTP, алерты, мониторинг |
| Расползание scope | Среднее | MVP-границы, ADR, этапы |

---

## 20. Открытые вопросы

| № | Вопрос | Дефолт |
|---|---|---|
| 1 | SIP-оператор, тип транка (REGISTER/IP), DID, caller ID | REGISTER + DID, тест caller ID |
| 2 | SMS-провайдеры для РФ и резерв | SMS.RU + SMSC.ru + generic |
| 3 | Валюта, способы оплаты, кто подтверждает | RUB, наличные/терминал, админ |
| 4 | Публичный домен и TLS | HTTP в MVP, TLS позже |
| 5 | Сколько клиентов и какое железо | ≤ 500, CHR 2 vCPU/1 ГБ |
| 6 | Печать ваучеров/QR | CSV + PDF-карточки |
| 7 | Нужен ли NetFlow-lite | Выключен, включить при необходимости |
| 8 | Юридические требования и sender ID | Уточнить до запуска |

---

## Приложение A. Пример `.env`

```env
APP_ENV=prod
APP_ROLES=all
SITE_NAME=Cafe Wi-Fi
TZ=Europe/Moscow
PORTAL_BASE_URL=http://login.example.com
ADMIN_BASE_URL=http://192.168.88.10:8081
ADMIN_ALLOW_CIDR=192.168.88.0/24

DATA_DIR=/data
DB_PATH=/data/auth.db
MASTER_KEY_FILE=/data/master.key

RADIUS_SECRET=CHANGE_ME_32_CHARS
RADIUS_AUTH_PORT=1812
RADIUS_ACCT_PORT=1813
RADIUS_COA_PORT=3799

AUTH_PRIMARY=call
AUTH_FALLBACK=sms
CALL_TTL=120s
OTP_TTL=5m
OTP_MAX_ATTEMPTS=5
OTP_RESEND_COOLDOWN=60s
GRANT_TTL=2m

SMS_DEFAULT_COUNTRY=RU
SMS_ALLOWED_COUNTRIES=RU,KZ,BY
SMS_DAILY_BUDGET_MINOR=50000
SMS_MAX_PER_PHONE_DAY=5

SIP_ENABLED=true
SIP_EXTERNAL_IP=203.0.113.10
SIP_LISTEN=:5060
SIP_TLS_LISTEN=:5061
SIP_ALLOW_OUTBOUND=false

NETFLOW_ENABLED=false
NETFLOW_LISTEN=:2055
NETFLOW_ALLOWED_SOURCES=172.17.0.1/32

METRICS_LISTEN=:9090
METRICS_ALLOW_CIDR=192.168.88.0/24

LOG_LEVEL=info
```

Секреты SMS/SIP хранятся в БД (AES-GCM), а не в `.env`; `.env` — только bootstrap и пути.

## Приложение B. ADR Standalone

- **ADR-S01.** Один контейнер, один процесс, SQLite WAL; без PG/CH/Redis.
- **ADR-S02.** Только `linux/amd64`; ARM64 — отдельная редакция.
- **ADR-S03.** RADIUS — источник правды по доступам и квотам.
- **ADR-S04.** SIP-транк + входящий INVITE; исходящие вызовы запрещены.
- **ADR-S05.** Приоритет входа `call` по умолчанию, ручное переключение, fallback SMS.
- **ADR-S06.** SMS-адаптеры + Generic HTTP; страна не зашита в код.
- **ADR-S07.** Ваучеры — доступ, купоны — продление; разные сущности.
- **ADR-S08.** Мини-биллинг с ledger и ручными платежами; без эквайринга.
- **ADR-S09.** NetFlow-lite опционален, только агрегаты в SQLite.
- **ADR-S10.** Setup wizard + встроенная справка по SMS/SIP.

---

*Standalone-версия плана. Полная версия с PostgreSQL/ClickHouse и ARM64 — в `PLAN.md`.*


