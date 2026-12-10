# План реализации: HotSpot Auth

**Версия:** 0.1 · **Дата:** 2026-11-16 · **Статус:** черновик для согласования

> **Standalone-редакция (SQLite, один контейнер, только amd64):** см. [PLAN_STANDALONE.md](PLAN_STANDALONE.md).

Сервис авторизации гостевого Wi-Fi на MikroTik HotSpot: вход по SMS-коду и по звонку (flash-call / voice OTP), шаблонизируемый портал с рекламой, сбор NetFlow, работа в контейнере на ARM64 и AMD64 (RouterOS или CHR).

---

## 1. Резюме решения

Предлагается **гибридная архитектура**:

1. **RADIUS-сервер внутри контейнера** — единственный источник правды по доступу, сессиям и квотам. HotSpot сам отправляет Access-Request и Accounting на наш сервис.
2. **Внешний портал на контейнере** — брендированная страница входа, шаблоны, реклама, сценарии SMS/звонка. На роутере остаётся только минимальная страница-загрузчик, передающая параметры HotSpot на портал.
3. **RouterOS API-агент** — чтение активных сессий, создание/удаление пользователей, диагностика, экстренный disconnect.
4. **NetFlow-коллектор** — аналитика трафика по пользователям, направлениям и протоколам. Квоты считаются по RADIUS Accounting, NetFlow — для аналитики, отчётов и обнаружения аномалий.
5. **Модульный монолит на Go** — один бинарник и один образ для ролей `portal`, `radius`, `collector`, `worker`, `admin`; статическая сборка; профили `lite` (SQLite) и `standard` (PostgreSQL + ClickHouse).

Ключевые принципы:

- **Не биллингуем по NetFlow.** NAT, сэмплирование и потери UDP делают его ненадёжным для квот и денег. Квоты — RADIUS Accounting + CoA/Disconnect.
- **Не храним пароли и OTP в открытом виде.** Вход по PAP с одноразовым паролем, в БД — только хэш. CHAP не используем, чтобы не хранить восстановимый пароль.
- **Портал не доверяет `mac`/`ip` из query string.** Эти параметры нужны для UX; доверенная привязка — `Calling-Station-Id` / `Framed-IP-Address` из RADIUS.
- **Реклама не ломает captive portal.** Креативы проксируются через сервис, внешние скрипты по умолчанию запрещены, все ресурсы отдаются с контейнера или из walled garden.
- **Один образ — два профиля.** На ARM64-роутере с 1 ГБ RAM работает `lite`; на CHR или мощном ARM64 — `standard`.

**MVP:** один сайт, SMS OTP + flash-call, RADIUS auth/acct/CoA, портал с двумя шаблонами, house-реклама, NetFlow v9, базовый админ-раздел, multi-arch образ и установочный скрипт RouterOS. Платёжи, соцвход, визуальный редактор и HA — после MVP.

---

## 2. Требования и допущения

### 2.1. Функциональные требования

| ID | Требование |
|---|---|
| FR-01 | Captive portal: клиент после подключения видит брендированную страницу входа |
| FR-02 | Авторизация по SMS-коду (OTP) на номер телефона |
| FR-03 | Авторизация по звонку: flash-call (сброс вызова) или voice OTP |
| FR-04 | Одноразовые учётные данные для HotSpot, короткий TTL, привязка к попытке входа |
| FR-05 | Тарифы/квоты: время, трафик, скорость; дневные лимиты |
| FR-06 | Повторный вход без SMS по mac-cookie / доверенному устройству |
| FR-07 | Шаблоны портала: версии, локали, брендинг, preview, rollback |
| FR-08 | Реклама: слоты, кампании, ротация, показы/клики, rewarded-реклама |
| FR-09 | NetFlow v9/IPFIX: приём, декодирование, обогащение, хранение, отчёты |
| FR-10 | Админ-панель: сессии, пользователи, тарифы, шаблоны, кампании, отчёты, аудит |
| FR-11 | Мультисайтовость в модели данных; MVP — один сайт |
| FR-12 | Экспорт данных (CSV/Parquet), retention-политики |
| FR-13 | Журнал действий администраторов и вебхуков провайдеров |
| FR-14 | Fallback-сценарии: провайдер недоступен, RADIUS недоступен, БД недоступна |

### 2.2. Нефункциональные требования

- **Платформы:** `linux/arm64` и `linux/amd64`; опционально `linux/arm/v7` (32-битные ARM-роутеры) отдельным решением.
- **Среда:** RouterOS 7.x с пакетом `container` на ARM64-устройстве или CHR; внешний диск ext4.
- **Ресурсы `lite`:** ≤ 256 МБ RAM приложения, ≤ 8 ГБ диска, до ~300 одновременных клиентов.
- **Ресурсы `standard`:** CHR 4 vCPU / 6–8 ГБ RAM / 32–64 ГБ SSD, до ~3 000 клиентов.
- **Доступность:** ≥ 99,5% в месяц для портала и RADIUS; деградация без потери уже выданных сессий.
- **Безопасность:** OWASP ASVS L2 для портала/админки, rate limiting, 2FA для админов, аудит.
- **Приватность:** минимизация PII, шифрование телефонов, маскирование в логах, retention.
- **Локализация:** RU/EN из коробки, добавление языков без изменения кода.
- **Доступность интерфейса:** контраст, клавиатура, screen reader, работа в CNA mini-browser.

### 2.3. Допущения

- Есть публичный домен и DNS для портала (рекомендуется) либо используется локальный IP/имя.
- SMS/voice-провайдеры имеют HTTP API и webhooks; для РФ — SMSC.ru/Exolve и т.п., для международных — Twilio/Vonage.
- Администратор имеет доступ к RouterOS и может включить `container`, создать veth, изменить HotSpot-профиль.
- Платёжи, интеграция с биллингом и социальные сети в MVP не входят.
- Юридические требования (152-ФЗ, 38-ФЗ/ОРД, хранение метаданных) уточняются отдельно; архитектура оставляет поля и retention-настройки.

---

## 3. Архитектура

### 3.1. Схема

```mermaid
flowchart TB
  subgraph CLIENTS["Клиенты"]
    C["Телефон / ноутбук<br/>в гостевой сети"]
  end

  subgraph RTR["MikroTik RouterOS / CHR"]
    HS["HotSpot<br/>10.5.50.1"]
    RC["RADIUS client<br/>auth + accounting"]
    TF["Traffic Flow<br/>NetFlow v9 / IPFIX"]
    VETH["veth<br/>172.17.0.1"]
  end

  subgraph APP["Контейнер hotspot-auth 172.17.0.2"]
    P["Portal + шаблоны"]
    A["Auth / OTP / anti-fraud"]
    R["RADIUS server<br/>1812/1813/3799"]
    AG["RouterOS agent"]
    Q["Quota / sessions"]
    NF["NetFlow collector<br/>2055"]
    ADS["Ad server"]
    W["Worker / outbox"]
    DB[("SQLite / PostgreSQL")]
    CH[("ClickHouse / rollups")]
  end

  EXT["SMS / Voice providers"]
  S3["S3 / backup"]

  C -->|"HTTP"| HS
  HS -->|"redirect"| P
  C -->|"HTTP POST /login"| HS
  HS -->|"Access-Request"| R
  R --> Q
  Q -->|"CoA / Disconnect"| HS
  P --> A
  A -->|"HTTPS API"| EXT
  EXT -->|"webhook"| A
  P --> ADS
  P --> DB
  A --> DB
  Q --> DB
  ADS --> DB
  AG -->|"RouterOS API"| HS
  TF -->|"UDP flows"| NF
  NF --> CH
  W --> DB
  DB -->|"backup"| S3
```

### 3.2. Почему RADIUS + RouterOS API, а не что-то одно

| Вариант | Плюсы | Минусы | Решение |
|---|---|---|---|
| Только RouterOS API (создавать hotspot-пользователей) | Просто, нет RADIUS | Нет стандартного accounting, polling, гонки, сложно масштабировать, пароли в RouterOS | Только как вспомогательный канал |
| Только RADIUS | Стандарт, accounting, CoA, MAC-auth, нет polling | Нет страницы/рекламы, нужен внешний портал | Основа |
| Гибрид RADIUS + API | Всё выше + активные сессии, диагностика, шаблоны | Два канала, нужен API-пользователь | **Рекомендуется** |

RADIUS отвечает за: аутентификацию, авторизацию (скорость, время, квоты), accounting (байты/время), MAC-auth, CoA/Disconnect.
RouterOS API отвечает за: чтение `/ip/hotspot/active`, диагностику, экстренный disconnect, синхронизацию bootstrap-страницы, health-проверки.

### 3.3. Профили развёртывания

| Профиль | Железо | Компоненты | Ограничения |
|---|---|---|---|
| `lite` | ARM64-роутер 1–2 ГБ RAM, USB/SATA SSD 8 ГБ | Один контейнер: portal + radius + collector + worker, SQLite (WAL), rollups, raw flows → Parquet (опционально) | До ~300 клиентов; без ClickHouse; сырые flow-записи 24–72 ч |
| `standard` | CHR 4 vCPU / 6–8 ГБ RAM / 32–64 ГБ SSD | app + PostgreSQL + ClickHouse (3 контейнера или app на хосте) | До ~3 000 клиентов; сырые flows 3–7 дней, rollups 1 год |
| `scale` | Внешний Linux / VM, 2+ app | app ×2, PostgreSQL HA, ClickHouse cluster, LB | 10 000+ клиентов, мультисайт |

В одном процессе роли включаются флагом `--roles=portal,radius,collector,worker,admin`; в `standard` роли можно разнести по контейнерам.

### 3.4. Адресация и порты

| Что | Адрес/порт |
|---|---|
| Гостевая сеть HotSpot | `10.5.50.0/24`, шлюз `10.5.50.1` |
| veth на роутере | `172.17.0.1/24` |
| Контейнер | `172.17.0.2/24` |
| Портал | `:8080` (HTTP), опционально `:8443` (HTTPS) |
| Админка | `:8081` (только LAN/VPN, не через HotSpot) |
| RADIUS auth/acct | `1812/udp`, `1813/udp` |
| RADIUS CoA/Disconnect | `3799/udp` |
| NetFlow | `2055/udp` (v9), `4739/udp` (IPFIX) |
| RouterOS API | `8728/tcp` (только с `172.17.0.2`) |
| Метрики | `:9090` (внутренняя сеть) |

Порты < 1024 не используем: контейнер работает non-root, а `80/443` публикуются через `dst-nat` RouterOS на `8080/8443`.

---

## 4. Ключевые сценарии

### 4.1. Первый вход по SMS

```mermaid
sequenceDiagram
    autonumber
    participant C as Клиент
    participant HS as HotSpot
    participant P as Портал
    participant A as Auth
    participant S as SMS-провайдер
    participant R as RADIUS

    C->>HS: HTTP-запрос на произвольный сайт
    HS-->>C: 302 на /login?mac=...&ip=...&link-login=...
    C->>P: GET /portal (walled garden)
    P-->>C: HTML + подписанный portal-токен
    C->>A: POST /auth/start {phone, method=sms}
    A->>A: rate limit, нормализация, consent
    A->>S: отправка OTP
    S-->>A: webhook о доставке (опционально)
    C->>A: POST /auth/verify {request_id, code}
    A->>A: проверка кода, создание grant
    A-->>C: {username, password, link_login, expires_at}
    C->>HS: POST /login (username, password, dst)
    HS->>R: Access-Request (PAP)
    R->>R: проверка grant, расчёт квоты
    R-->>HS: Access-Accept (Session-Timeout, WISPr, Class)
    HS-->>C: redirect на исходный URL
    HS->>R: Accounting Start / Interim
```

Особенности:

- Пользователь не вводит логин/пароль HotSpot — портал подставляет одноразовые данные в скрытую форму и отправляет её на `link-login-only`.
- `username` — непрозрачный идентификатор (`g_<random>`), не телефон; телефон остаётся только в БД.
- Пароль — случайные 32 символа, TTL 2 минуты, одно использование. В БД хранится Argon2id-хэш.
- `mac`/`ip` из query не считаются доверенными; привязка сессии — по `Calling-Station-Id` из RADIUS.

### 4.2. Авторизация по звонку (flash-call)

1. Клиент выбирает «Позвонить», вводит номер.
2. Сервис создаёт `auth_request` со случайным `call_reference`, показывает номер провайдера и таймер (например, 120 секунд).
3. Клиент звонит и сбрасывает вызов.
4. Провайдер присылает webhook с `From`, `To`, `CallSid`, `status`.
5. Сервис проверяет подпись, находит активный `auth_request` по номеру и времени, сверяет `To` с выданным номером.
6. Создаётся grant, клиент автоматически логинится в HotSpot (портал опрашивает `/auth/status`).
7. Если звонок не пришёл — fallback на SMS или voice OTP.

Защита: окно 120 секунд, один активный запрос на номер, лимит попыток, блок-лист номеров, проверка страны, защита от подмены caller ID (риск-скор + fallback на SMS).

### 4.3. Voice OTP (опционально)

- Вариант A: сервис звонит клиенту и проговаривает код; клиент вводит его на портале.
- Вариант B: клиент звонит в IVR и вводит код/SMS-код в DTMF.
- Используется как альтернатива, если SMS не доставляется, или для премиум-сценария.

### 4.4. Повторный вход без SMS

1. После успешного входа сервис запоминает `phone ↔ device` (хэш MAC) с согласием пользователя.
2. HotSpot при следующем подключении отправляет MAC-auth запрос (`User-Name` = MAC, `Calling-Station-Id` = MAC).
3. RADIUS проверяет доверенное устройство и срок действия, возвращает Access-Accept с лимитами.
4. Если устройство не доверено — обычная страница входа.
5. Пользователь может отозвать устройство в личном кабинете/на странице статуса.

### 4.5. Исчерпание квоты и CoA

1. Accounting Interim (каждые 5 минут) обновляет `input_octets` / `output_octets` / `session_time`.
2. Сервис считает дневной и сессионный расход.
3. При превышении: `Disconnect-Request` (RFC 5176) или `CoA-Request` с новым `Session-Timeout`/скоростью.
4. HotSpot завершает сессию, клиент видит страницу «Лимит исчерпан» с предложением тарифа/рекламы.
5. Если CoA не сработал — повтор с backoff, затем запись в `session_actions` и алерт.

### 4.6. Rewarded-реклама

1. Клиент на странице статуса нажимает «+15 минут».
2. Сервис выдаёт подписанный `reward_token` и запускает таймер.
3. Показывается рекламный ролик/баннер (проксированный креатив), клиент подтверждает просмотр.
4. Сервер проверяет токен, минимальное время, частоту и выдаёт бонус через CoA (новый `Session-Timeout`) или новый grant.
5. Событие пишется в `ad_events`, начисление — в `usage_bonus`.

### 4.7. Деградация и отказы

| Отказ | Поведение |
|---|---|
| SMS-провайдер недоступен | Failover на второго провайдера; предложить flash-call; очередь outbox с retry |
| Flash-call не приходит | Таймер → предложить SMS; ручной код у поддержки |
| RADIUS не отвечает | HotSpot использует локальных аварийных пользователей (voucher); алерт |
| БД недоступна | Портал отдаёт кэшированную страницу с ошибкой; RADIUS не выдаёт новые сессии, существующие живут |
| ClickHouse недоступен | Буферизация flow-файлов на диске; аналитика деградирует, доступ не страдает |
| Контейнер упал | RouterOS watchdog перезапускает; сессии HotSpot продолжают работать по выданным лимитам |

---

## 5. Интеграция с MikroTik

> Все команды ниже — **примеры для лаборатории**. Синтаксис отдельных свойств зависит от версии RouterOS; перед продакшеном обязательна проверка на целевой прошивке.

### 5.1. Подготовка RouterOS

1. Установить пакет `container` (ARM64/CHR), включить режим:
   ```routeros
   /system/device-mode/update container=yes
   ```
   На части устройств требуется физическое подтверждение кнопкой.
2. Подготовить внешний диск ext4 (USB/SATA/NVMe):
   ```routeros
   /disk/format-drive disk1 file-system=ext4 label=container
   ```
3. Создать veth и адресацию:
   ```routeros
   /interface/veth/add name=veth-auth address=172.17.0.2/24 gateway=172.17.0.1
   /ip/address/add address=172.17.0.1/24 interface=veth-auth
   /ip/firewall/nat/add chain=srcnat src-address=172.17.0.0/24 action=masquerade comment="auth container outbound"
   ```
4. Включить NTP и DNS:
   ```routeros
   /system/ntp/client/set enabled=yes servers=pool.ntp.org
   /ip/dns/set servers=1.1.1.1,8.8.8.8 allow-remote-requests=yes
   ```

### 5.2. HotSpot + RADIUS

```routeros
/ip/hotspot/profile/add name=hs-prof \
    login-by=http-pap,mac-cookie \
    use-radius=yes radius-accounting=yes radius-interim-update=5m \
    radius-mac-authentication=yes \
    html-directory=hotspot

/ip/hotspot/add name=hs-guest interface=bridge-guest address-pool=hs-pool \
    profile=hs-prof disabled=no

/radius/add service=hotspot address=172.17.0.2 secret="CHANGE_ME_32_CHARS" timeout=3s
/radius/incoming/add accept=yes port=3799
```

Почему `http-pap`:

- PAP позволяет хранить в БД только хэш пароля (сервер получает пароль и сравнивает).
- CHAP требует хранить восстановимый пароль — нежелательно.
- Одноразовый пароль и короткий TTL компенсируют риск PAP в локальной сети.
- Для HTTPS-варианта см. п. 5.8.

`mac-cookie` даёт повторный вход без SMS; `radius-mac-authentication` включает MAC-auth запросы.

### 5.3. Walled garden, DNS и TLS

До авторизации клиент должен иметь доступ только к порталу и его ресурсам:

```routeros
/ip/hotspot/walled-garden/add server=hs-guest dst-host=login.example.com action=allow
/ip/hotspot/walled-garden/add server=hs-guest dst-address=172.17.0.2 action=allow
/ip/hotspot/walled-garden/add server=hs-guest dst-address=172.17.0.2 protocol=tcp dst-port=8080 action=allow
```

Рекомендуемая схема с публичным доменом и split-horizon DNS:

```routeros
/ip dns/static/add name=login.example.com address=172.17.0.2
```

- Клиенты получают DNS от роутера → имя резолвится в контейнер, трафик не выходит в WAN.
- TLS-сертификат для `login.example.com` — Let's Encrypt DNS-01 или импортированный; кладётся в контейнер.
- Если публичного домена нет — используем `http://172.17.0.2:8080`, но без валидного TLS (см. 5.8).

**Не добавляйте в walled garden** CNA-эндпоинты (`captive.apple.com`, `connectivitycheck.gstatic.com`, `www.msftconnecttest.com` и т.п.) — иначе ОС решит, что интернет есть, и не покажет окно входа.

### 5.4. Контейнер

```routeros
/container/config/set registry-url=https://ghcr.io tmpdir=disk1/pull

/container/envs/add name=auth-env key=APP_ENV value=prod
/container/envs/add name=auth-env key=RADIUS_SECRET value="CHANGE_ME_32_CHARS"
/container/envs/add name=auth-env key=DATABASE_URL value="file:/data/auth.db"
/container/envs/add name=auth-env key=PORTAL_BASE_URL value="https://login.example.com"

/container/mounts/add name=auth-data src=disk1/auth dst=/data

/container/add remote-image=ghcr.io/acme/hotspot-auth:1.0.0 \
    interface=veth-auth root-dir=disk1/auth-root \
    envlist=auth-env mounts=auth-data hostname=hotspot-auth

/container/start [find where hostname=hotspot-auth]
```

Требования к образу:

- non-root (UID 65532), без `privileged`, без лишних capabilities;
- только `/data` для записи, остальное — read-only по соглашению;
- health endpoints `/healthz`, `/readyz`; метрики `/metrics`;
- статическая сборка (`CGO_ENABLED=0`), distroless/scratch + CA-сертификаты + tzdata;
- логи в stdout (JSON), без секретов и полных номеров телефонов.

RouterOS не умеет Docker healthcheck/restart policy. Watchdog-скрипт:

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

(Проверить поведение `fetch` при ошибке на целевой версии; при необходимости использовать `check-certificate=no` и обработку кода ответа.)

### 5.5. NetFlow

```routeros
/ip/traffic-flow/set enabled=yes interfaces=bridge-guest \
    cache-entries=16k active-flow-timeout=1m inactive-flow-timeout=15s

/ip/traffic-flow/target/add dst-address=172.17.0.2 port=2055 version=9
```

- Для RouterOS 7 проверить доступные версии: `9` или `ipfix`; при `ipfix` коллектор слушает `4739`.
- Начинать с 1:1 без сэмплирования; при высокой нагрузке — сэмплирование и масштабирование байтов.
- **FastTrack** может обходить очереди/mangle и влиять на учёт. Для гостевой сети проверить, что hotspot-трафик не попадает под fasttrack, либо добавить bypass-правило.
- Если flows экспортируются после NAT и содержат адрес роутера, привязка к клиенту по IP невозможна — в этом случае NetFlow остаётся агрегированной аналитикой, а квоты считает только RADIUS.

### 5.6. CoA / Disconnect

```routeros
/radius/incoming/add accept=yes port=3799
```

- Сервис отправляет `Disconnect-Request` (код 40) или `CoA-Request` (код 43) на `172.17.0.1:3799`.
- Идентификация сессии: `User-Name`, `Acct-Session-Id`, `Framed-IP-Address`, `Calling-Station-Id`.
- Секрет — тот же, что для RADIUS; проверить требования MikroTik к `Message-Authenticator`.
- Обязательные тесты: disconnect по квоте, смена скорости, продление после rewarded-рекламы.

### 5.7. Пользователь RouterOS API

```routeros
/user/group/add name=hotspot-auth policy=read,write,api,rest-api,test
/user/add name=hotspot-auth group=hotspot-auth password="CHANGE_ME" address=172.17.0.2/32

/ip/service/enable api
/ip/service/set api address=172.17.0.2/32
```

- API доступен только с адреса контейнера, только из veth, не из WAN.
- Агент использует API для `/ip/hotspot/active/print`, диагностики, аварийного disconnect и синхронизации bootstrap-страницы.
- Пароль API хранится в секрете, ротация по расписанию.

### 5.8. Важно: mixed content и HTTPS

Если портал открыт по **HTTPS**, а форма логина отправляется на **HTTP**-адрес HotSpot, современные браузеры блокируют отправку формы как mixed content. Варианты:

| Вариант | Плюсы | Минусы |
|---|---|---|
| **A. Портал по HTTP** (MVP) | Просто, работает в CNA, нет проблем с формой | Нет валидного TLS; одноразовый пароль виден в локальной сети |
| **B. Портал HTTPS + HotSpot HTTPS** | Полный TLS | Нужен сертификат для шлюза, `login-by=https`, предупреждения CNA, сложнее |
| **C. Авторизация без form POST** | Портал может быть HTTPS | Требует проверки API-команды логина клиента; нестандартно |

**Рекомендация для MVP:** вариант A + одноразовые пароли с TTL 2 минуты + привязка к попытке входа + rate limiting. Для продакшена с публичным доменом — вариант B, отдельным этапом, с тестом на iOS/Android/Windows.

Дополнительно:

- HTML портала отдавать с `Cache-Control: no-store`.
- Статику — с `immutable`, long max-age, content hash.
- CSP: `default-src 'self'; img-src 'self' data:; script-src 'self'; frame-src 'self'; form-action http://10.5.50.1 https://10.5.50.1;`
- Никаких внешних шрифтов и скриптов на странице входа.

### 5.9. Чек-лист лаборатории

- [ ] CHR + HotSpot + клиент (телефон/ноутбук), редирект на портал.
- [ ] RADIUS Access-Accept, интернет появляется, Accounting Start/Interim/Stop виден.
- [ ] CoA/Disconnect завершает сессию.
- [ ] MAC-auth и mac-cookie работают после перезагрузки клиента.
- [ ] NetFlow приходит в контейнер; проверить src/dst до и после NAT.
- [ ] FastTrack не ломает учёт.
- [ ] Walled garden не пропускает лишнее и не блокирует портал.
- [ ] CNA на iOS, Android, Windows: показывается страница входа.
- [ ] Контейнер переживает reboot роутера и стартует автоматически.
- [ ] ARM64-устройство: тот же образ, `lite`-профиль, память в норме.
- [ ] IPv6 в гостевой сети отключён или покрыт отдельным тестом.

---

## 6. Технологический стек

### 6.1. Выбор

| Слой | Выбор | Обоснование |
|---|---|---|
| Язык | **Go 1.24+** | Статический бинарник, multi-arch, низкий RSS, хорошие библиотеки RADIUS/NetFlow, простой деплой |
| HTTP | `net/http` + `chi` | Минимум зависимостей, middleware, понятные таймауты |
| Шаблоны | `html/template` + кастомные функции | Автоэкранирование, sandbox, версионирование; без произвольного кода |
| Админка | Server-side HTML + **htmx** + Tailwind (сборка) | Быстро, без SPA, работает на слабом железе |
| OLTP | **SQLite** (`modernc.org/sqlite`, pure Go) / **PostgreSQL** (`pgx`) | `lite` без CGO; `standard` — конкурентность и бэкапы |
| Аналитика | **ClickHouse** (standard) / SQLite rollups + Parquet (lite) | Потоковые вставки, TTL, сжатие |
| RADIUS | `layeh.com/radius` | Проверенная реализация, кастомные атрибуты |
| NetFlow | `netsampler/goflow2/v2` | v9/IPFIX/sFlow, шаблоны, высокая производительность |
| RouterOS API | `go-routeros/routeros` | Активные сессии, диагностика, файлы |
| Крипто | `x/crypto/argon2`, `crypto/aes-gcm`, `crypto/hmac` | OTP-хэши, шифрование телефонов, подписи |
| HTML-санитайзер | `microcosm-cc/bluemonday` | Рекламные креативы и пользовательский HTML |
| Метрики | Prometheus client | Стандарт, Grafana |
| Трассировка | OpenTelemetry (опционально) | Диагностика цепочек SMS/звонок |
| Миграции | `pressly/goose` (embedded) | Версионирование схемы в образе |
| Сборка | Docker buildx, distroless/static | `linux/amd64`, `linux/arm64`, non-root |

Почему не Python + FreeRADIUS: два стека, больше RAM, сложнее упаковать в один контейнер и статически собрать под ARM64. FreeRADIUS хорош, но для нашей модели (OTP, реклама, NetFlow, админка) Go-монолит проще сопровождать.

### 6.2. RADIUS-атрибуты

| Направление | Атрибуты |
|---|---|
| Access-Request (от HotSpot) | `User-Name`, `User-Password`, `Calling-Station-Id`, `Called-Station-Id`, `NAS-IP-Address`, `NAS-Identifier`, `Framed-IP-Address`, `Message-Authenticator` |
| Access-Accept (ответ) | `Session-Timeout`, `Idle-Timeout`, `Acct-Interim-Interval=300`, `WISPr-Bandwidth-Max-Down`, `WISPr-Bandwidth-Max-Up`, `Class`, `Reply-Message` |
| Access-Reject | `Reply-Message` (без внутренних деталей) |
| Accounting | `Acct-Status-Type`, `Acct-Session-Id`, `Acct-Input-Octets`, `Acct-Output-Octets`, `Acct-Input-Gigawords`, `Acct-Output-Gigawords`, `Acct-Session-Time`, `Acct-Terminate-Cause` |
| CoA/Disconnect | `User-Name`, `Acct-Session-Id`, `Framed-IP-Address`, `Calling-Station-Id`, `Event-Timestamp` |

`WISPr-Bandwidth-Max-*` предпочтительнее `Mikrotik-Rate-Limit`, потому что явно задаёт направления. `Mikrotik-Rate-Limit` оставить как fallback; направление rx/tx проверить в лаборатории.

### 6.3. Производительность и память

- Размер образа: цель ≤ 60 МБ (distroless + статический бинарник).
- RSS `lite`: 80–150 МБ при 200 клиентах и 1–2 тыс. flow/s.
- RADIUS: 1 000+ запросов/с на одном ядре (реально hotspot даёт десятки/сотни).
- NetFlow: цель 5 000 flow/s без потерь; батчи 1 с / 10 000 строк; backpressure и счётчики дропа.
- SQLite: WAL, `synchronous=NORMAL`, батч-коммит 5 с, ограничение WAL, периодический `VACUUM` и retention.
- ClickHouse: async inserts, партиции по дню, TTL, сжатие; не включать тяжёлые логи.

---

## 7. Модель данных

### 7.1. Основные таблицы

| Таблица | Назначение | Ключевые поля |
|---|---|---|
| `sites` | Сайт/локация | `id`, `name`, `domain`, `timezone`, `settings_json` |
| `routers` | Роутеры сайта | `id`, `site_id`, `name`, `api_host`, `api_user`, `secret_ref`, `last_seen` |
| `plans` | Тарифы | `id`, `site_id`, `code`, `session_seconds`, `daily_bytes`, `speed_down_kbps`, `speed_up_kbps`, `ad_required` |
| `users` | Пользователи | `id`, `phone_hmac`, `phone_enc`, `status`, `consent_at`, `created_at` |
| `devices` | Устройства | `id`, `user_id`, `mac_hash`, `first_seen`, `last_seen`, `trusted_until`, `revoked_at` |
| `auth_requests` | Попытки входа | `id`, `site_id`, `phone_hmac`, `method`, `code_hash`, `provider_id`, `status`, `expires_at`, `attempts`, `ip_hash`, `mac_hash`, `call_reference` |
| `grants` | Одноразовый доступ | `id`, `auth_request_id`, `username`, `password_hash`, `plan_id`, `expires_at`, `used_at`, `session_id` |
| `radius_sessions` | Accounting | `id`, `acct_session_id`, `username`, `site_id`, `mac_hash`, `ip`, `started_at`, `updated_at`, `input_octets`, `output_octets`, `session_time`, `terminate_cause` |
| `usage_daily` | Агрегаты квот | `user_id`, `device_id`, `date`, `seconds`, `bytes_in`, `bytes_out`, `bonus_seconds` |
| `sms_messages` | SMS | `id`, `provider`, `phone_hmac`, `template`, `status`, `provider_message_id`, `cost`, `created_at` |
| `call_verifications` | Звонки | `id`, `provider`, `phone_hmac`, `call_reference`, `status`, `duration`, `created_at` |
| `webhook_events` | Вебхуки | `id`, `provider`, `signature_ok`, `payload_hash`, `received_at`, `processed_at` |
| `templates` | Шаблоны портала | `id`, `site_id`, `code`, `version`, `status`, `manifest_json`, `files_json`, `published_at` |
| `ad_slots` | Рекламные места | `id`, `site_id`, `code`, `format`, `settings_json` |
| `ad_campaigns` | Кампании | `id`, `site_id`, `name`, `status`, `start_at`, `end_at`, `weight`, `targeting_json`, `budget`, `erid` |
| `ad_creatives` | Креативы | `id`, `campaign_id`, `type`, `asset_path`, `click_url`, `html_sanitized`, `status` |
| `ad_events` | Показы/клики | `id`, `ts`, `slot_id`, `campaign_id`, `creative_id`, `event`, `device_hash`, `ip_hash`, `revenue` |
| `flows_1m` | Агрегаты NetFlow | `site_id`, `ts`, `user_id`, `dst_prefix`, `proto`, `bytes`, `packets` |
| `audit_log` | Аудит | `id`, `actor`, `action`, `entity`, `before_json`, `after_json`, `ip`, `ts` |
| `session_actions` | CoA/Disconnect | `id`, `session_id`, `action`, `result`, `attempts`, `last_error`, `ts` |

### 7.2. Приватность и retention

- Телефон: `phone_enc` = AES-GCM (KEK из env/secret store), `phone_hmac` = HMAC-SHA256 с pepper для поиска и дедупликации. В логах — `+7 *** 1234`.
- OTP: Argon2id-хэш + pepper; TTL 5 минут; после использования запись обнуляется.
- MAC/IP в аналитике — хэши с солью; сырые значения только в активной сессии, затем очистка.
- Retention по умолчанию:
  - `auth_requests`, `grants`, `sms_messages` — 30 дней (маскированные);
  - `radius_sessions` — 1 год (настраивается; для оператора связи может требоваться больше);
  - raw flows — 24–72 часа (`lite`) / 3–7 дней (`standard`);
  - `flows_1m` — 90 дней; `flows_1h` — 1 год;
  - `ad_events` — 90 дней;
  - `audit_log` — 1 год.
- API удаления/экспорта данных пользователя; consent с версией текста.

---

## 8. API

### 8.1. Публичный API портала

| Метод | Путь | Назначение |
|---|---|---|
| GET | `/portal` | HTML страницы входа (site, locale, device) |
| GET | `/api/v1/portal/context` | Параметры HotSpot, тарифы, тексты, feature-flags |
| POST | `/api/v1/auth/start` | Начать вход: SMS / flash-call / voice |
| POST | `/api/v1/auth/verify` | Проверить OTP |
| POST | `/api/v1/auth/resend` | Повторная отправка с cooldown |
| GET | `/api/v1/auth/status/{id}` | Статус попытки (для flash-call polling) |
| POST | `/api/v1/auth/cancel` | Отмена |
| GET | `/api/v1/session/status` | Статус сессии, остаток квоты |
| POST | `/api/v1/session/logout` | Выход + CoA Disconnect |
| GET | `/api/v1/plans` | Тарифы сайта |
| GET | `/api/v1/ads/slot/{code}` | Рекламный блок |
| GET | `/a/i/{token}` | Пиксель показа |
| GET | `/a/c/{token}` | Клик и redirect |
| POST | `/api/v1/ads/reward/start` | Начать rewarded-просмотр |
| POST | `/api/v1/ads/reward/complete` | Подтвердить просмотр |

Пример `POST /api/v1/auth/start`:

```json
{
  "site": "cafe-1",
  "phone": "+79991234567",
  "method": "sms",
  "mac": "AA:BB:CC:DD:EE:FF",
  "ip": "10.5.50.23",
  "link_login": "http://10.5.50.1/login?dst=...",
  "consent": true,
  "captcha_token": "..."
}
```

Ответ:

```json
{
  "request_id": "ar_01J...",
  "method": "sms",
  "expires_in": 300,
  "resend_after": 60
}
```

`POST /api/v1/auth/verify` возвращает:

```json
{
  "status": "ok",
  "grant": {
    "username": "g_7f3c...",
    "password": "x9K...",
    "expires_at": "2026-11-16T12:02:00Z"
  },
  "link_login": "http://10.5.50.1/login?dst=..."
}
```

### 8.2. Вебхуки провайдеров

| Метод | Путь | Проверка |
|---|---|---|
| POST | `/webhooks/sms/{provider}` | HMAC/подпись провайдера, timestamp, idempotency key |
| POST | `/webhooks/voice/{provider}` | подпись + сверка `To`/`From`/времени |

Требования: идемпотентность по `provider_event_id`, сохранение сырого хэша payload, повторная обработка из очереди, алерт при массовых ошибках подписи.

### 8.3. Админский API и UI

- CRUD: сайты, роутеры, тарифы, шаблоны, слоты, кампании, креативы.
- Сессии: список, принудительный disconnect, продление, изменение скорости.
- Пользователи/устройства: поиск по маскированному телефону, отзыв устройства, блокировка.
- Отчёты: конверсия, расход SMS, трафик, топ-направления, доход рекламы.
- Экспорт: CSV, Parquet, ссылка на S3.
- Аудит: фильтры по актору/действию/дате.

### 8.4. Соглашения

- Ошибки:
  ```json
  {"error":{"code":"otp_invalid","message":"Неверный код","request_id":"..."}}
  ```
- Коды: `rate_limited`, `otp_expired`, `otp_invalid`, `phone_blocked`, `provider_unavailable`, `quota_exceeded`, `session_not_found`.
- Идемпотентность: `Idempotency-Key` для start/verify/reward.
- CSRF для портальных форм; SameSite=Lax cookie; подписанный `portal_token` (JWT, 15 минут).
- Rate limit по телефону, IP, MAC, устройству; заголовки `Retry-After`.
- Все публичные ответы — с `request_id` для поддержки.

---

## 9. Шаблонизация страницы авторизации

### 9.1. Формат шаблона (bundle)

Шаблон — это версионированный пакет, а не один HTML-файл:

```text
templates/default/
  manifest.yaml
  login.html
  status.html
  error.html
  logout.html
  partials/
    brand.html
    phone-form.html
    ad-slot.html
  assets/
    theme.css
    portal.js
    logo.svg
  i18n/
    ru.json
    en.json
```

`manifest.yaml`:

```yaml
id: default
version: 1.2.0
engine: 1
locales: [ru, en]
settings:
  primary_color: {type: color, default: "#0ea5e9"}
  logo: {type: asset, default: "logo.svg"}
  show_phone_mask: {type: bool, default: true}
slots: [login_top, login_bottom, status_side]
files:
  - login.html
  - status.html
  - error.html
  - logout.html
  - partials/brand.html
  - partials/phone-form.html
  - partials/ad-slot.html
  - assets/theme.css
  - assets/portal.js
  - i18n/ru.json
  - i18n/en.json
```

### 9.2. Контекст рендеринга

```go
type PageContext struct {
    Site        Site
    Template    TemplateRef
    Locale      string
    Theme       string
    Device      DeviceInfo
    Hotspot     HotspotParams // mac, ip, link_login, link_orig, error
    Plans       []Plan
    Features    map[string]bool
    Ads         map[string]*Ad
    CSRF        string
    PortalToken string
    Legal       LegalLinks
}
```

Доступные функции (whitelist, без произвольного кода):

- `t(key, args...)` — перевод;
- `asset(path)` — URL с content hash;
- `url(name, params...)` — именованные маршруты;
- `ad(slot)` — рекламный блок или `nil`;
- `csrf_token`, `portal_token`;
- `mask_phone`, `format_bytes`, `format_duration`;
- `feature(name)`;
- `json(value)` для безопасной передачи данных в JS.

### 9.3. Безопасность шаблонов

- `html/template` с автоэкранированием; `template.HTML` только для доверенных partials.
- Запрет `{{.RawHTML}}`, произвольных `eval`, внешних `<script src>`.
- CSP и sanitize на этапе публикации: whitelist тегов/атрибутов, запрет inline-скриптов (кроме nonce).
- Лимиты: HTML ≤ 256 КБ, assets ≤ 2 МБ на файл, общий bundle ≤ 10 МБ.
- Валидация при публикации: парсинг, рендер с mock-контекстом, проверка ссылок, размера, наличия обязательных partials.
- Шаблоны — доверенный контент администратора, но всё равно проходят санитайз и review.

### 9.4. Жизненный цикл

1. `draft` — загрузка/редактирование.
2. `validated` — парсинг и тестовый рендер.
3. `published` — активная версия для сайта; предыдущая сохраняется.
4. `archived` — rollback в один клик.
5. A/B: две версии с весами; cookie-группа; метрики конверсии.

Все изменения — в `audit_log`; публикация — атомарная смена указателя версии.

### 9.5. Доставка на роутер

- Основной портал отдаёт контейнер; на роутере — только `login.html`-загрузчик:

```html
<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>Wi-Fi</title>
  <script>
    const q = new URLSearchParams({
      mac: '$(mac)',
      ip: '$(ip)',
      link_login: '$(link-login-only)',
      link_orig: '$(link-orig)',
      error: '$(error)'
    });
    location.replace('https://login.example.com/?' + q.toString());
  </script>
</head>
<body>Перенаправление на страницу входа…</body>
</html>
```

- Схема (`http`/`https`) зависит от выбранного варианта из п. 5.8; для MVP используйте `http://`.
- Загрузчик меняется редко; обновление — через API-агент или `fetch` с контейнера.
- Если публичного домена нет: `http://172.17.0.2:8080/?...`.
- Ошибки HotSpot (`errors.txt`) можно брендировать отдельно, но не обязательно для MVP.

### 9.6. Производительность и UX

- Бюджет первой загрузки: HTML + CSS + JS ≤ 120 КБ (gzip), LCP ≤ 2,5 с на 3G.
- Критический CSS inline, JS defer, изображения WebP/AVIF, системные шрифты.
- Страница работает в CNA mini-browser: без hover-зависимых сценариев, крупные tap-targets, автофокус на поле телефона.
- Тёмная/светлая тема, контраст WCAG AA, клавиатурная навигация.
- i18n: JSON-словари, fallback `ru → en`, плюрализация, маски телефонов по стране.
- Отдельные шаблоны для ошибок: просроченный код, лимит, провайдер недоступен, заблокированный номер.

### 9.7. Пример login.html

```html
<!doctype html>
<html lang="{{ .Locale }}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{{ t "login.title" }}</title>
  <link rel="stylesheet" href="{{ asset "assets/theme.css" }}">
</head>
<body class="theme-{{ .Theme }}">
  {{ template "brand" . }}
  <main class="card">
    {{ with ad "login_top" }}
      {{ template "ad-slot" . }}
    {{ end }}

    <h1>{{ t "login.heading" }}</h1>
    <p>{{ t "login.subtitle" }}</p>

    <form id="auth-form" data-portal-token="{{ .PortalToken }}">
      <label for="phone">{{ t "login.phone" }}</label>
      <input id="phone" name="phone" inputmode="tel" autocomplete="tel" required>
      <button type="submit">{{ t "login.send_code" }}</button>
    </form>

    <form id="otp-form" hidden>
      <label for="code">{{ t "login.code" }}</label>
      <input id="code" name="code" inputmode="numeric" autocomplete="one-time-code" required>
      <button type="submit">{{ t "login.submit" }}</button>
      <button type="button" data-action="resend">{{ t "login.resend" }}</button>
    </form>

    {{ with ad "login_bottom" }}
      {{ template "ad-slot" . }}
    {{ end }}
  </main>
  <script src="{{ asset "assets/portal.js" }}" defer></script>
</body>
</html>
```

`portal.js` — небольшой модуль: отправка форм, polling flash-call, показ ошибок, автосабмит скрытой формы на `link_login` после получения grant.

---

## 10. Реклама

### 10.1. Модель

- **Слот** (`ad_slot`): `login_top`, `login_bottom`, `status_side`, `rewarded`.
- **Кампания** (`ad_campaign`): период, вес, бюджет, таргетинг, статус, `erid`.
- **Креатив** (`ad_creative`): баннер (изображение), HTML (санитайз), видео, нативный блок.
- **События** (`ad_event`): impression, viewable, click, complete, skip, error.
- **Правила**: частота, приоритет, fallback, house-реклама, запрет на конкурентов.

Приоритет отдачи:

1. Прямая кампания с максимальным eCPM/весом и подходящим таргетингом.
2. House-реклама (собственные акции, тарифы, партнёры).
3. Внешняя сеть — только если разрешена для сайта и проходит модерацию.
4. Пустой слот (не ломать вёрстку).

### 10.2. Отдача креатива

- Портал запрашивает `/api/v1/ads/slot/login_top`; сервер возвращает JSON с готовым HTML/данными.
- Все изображения/видео проксируются через `/a/creative/{id}/{hash}.webp` и кэшируются.
- Внешние домены не нужны → не расширяем walled garden и не зависим от блокировок.
- HTML-креативы проходят `bluemonday`, запрещены `<script>`, `on*`, `iframe` на внешние домены, `javascript:`.
- Для rich-media — sandboxed iframe с `sandbox="allow-scripts allow-popups"` и собственным CSP; по умолчанию выключено.
- Лейбл «Реклама» обязателен; `rel="sponsored noopener"`.

### 10.3. Показы и клики

- Токен показа: HMAC/JWT с `slot`, `campaign`, `creative`, `device_hash`, `exp`, `nonce`.
- `GET /a/i/{token}` — пиксель 1×1; дедупликация по устройству/слоту/часу.
- `GET /a/c/{token}` — проверка, запись клика, 302 на `click_url` с `utm`.
- Viewability: `IntersectionObserver`, ≥ 50% площади ≥ 1 с; событие `viewable`.
- Частотные капы: на устройство, на сессию, на день; хранятся в БД и cookie.
- Защита от накрутки: rate limit, проверка referer/origin, аномалии по IP/UA, подписанные токены, лимит кликов.

### 10.4. Rewarded-реклама

- Пользователь получает бонус (время/трафик) за просмотр.
- Сервер выдаёт `reward_token` (TTL 5 минут), клиент показывает креатив, затем `POST /complete`.
- Сервер проверяет: токен, минимальную длительность, факт показа, частоту, лимит бонусов в день.
- Начисление: запись в `usage_bonus` + CoA с увеличенным `Session-Timeout` (или новый grant, если сессия уже закрыта).
- Обязательный fallback: если реклама не загрузилась — бонус не начисляется, показываем понятную ошибку (без обмана пользователя).

### 10.5. Таргетинг и отчётность

- Таргетинг: сайт, тариф, тип устройства, язык, время суток, день недели, частота, гео (по сайту).
- **Запрещено** передавать рекламодателю телефон, MAC, IP или иные PII; только агрегаты.
- Отчёты: показы, viewable, клики, CTR, fill rate, eCPM, доход, расход бюджета, конверсия в вход.
- Экспорт CSV; API для бухгалтерии; сверка с логами кампаний.
- Бюджет и pacing: дневной лимит, остановка при исчерпании, уведомление админу.

### 10.6. Ограничения captive portal

- Рекламные сети (AdSense, Yandex Ads) часто требуют публичный сайт, модерацию и внешние скрипты — на captive portal это рискованно.
- Внешние скрипты могут не загрузиться до авторизации, блокироваться CNA или ломать CSP.
- Поэтому базовая модель — **собственный ad server + house-реклама + прямые кампании**; внешняя сеть — опциональный адаптер.
- Не показывать рекламу, если это нарушает правила площадки/оператора; учитывать возрастную и тематическую политику.

### 10.7. Правовые нюансы РФ

- 38-ФЗ: маркировка интернет-рекламы, `erid`, передача данных в ОРД — предусмотреть поля и экспорт.
- 152-ФЗ: согласие на обработку данных, минимизация, хранение в РФ (если применимо).
- Реклама алкоголя/табака/финансовых услуг — ограничения; модерация креативов.
- Это не юридическая консультация: перед запуском — проверка юристом.

### 10.8. Пример слота

```html
{{ with ad "login_top" }}
<aside class="ad" data-campaign="{{ .CampaignID }}">
  <a href="{{ .ClickURL }}" target="_blank" rel="sponsored noopener">
    <img src="{{ .ImageURL }}" alt="{{ .Alt }}" width="{{ .Width }}" height="{{ .Height }}" loading="lazy">
  </a>
  <span class="ad-label">{{ t "ads.label" }}</span>
</aside>
{{ end }}
```

---

## 11. NetFlow

### 11.1. Конвейер

```text
RouterOS traffic-flow
      │ UDP :2055 / :4739
      ▼
UDP listener (multi-goroutine)
      ▼
Decoder v9/IPFIX/sFlow (goflow2)
      ▼
Валидация: только известные роутеры, лимит pps
      ▼
Enrichment: session map (IP/MAC → user/site/plan), GeoIP/ASN (опционально)
      ▼
Batch buffer (1 с / 10 000 строк)
      ├── ClickHouse (standard)
      └── SQLite rollups + Parquet (lite)
      ▼
Rollups: 1 минута, 1 час, 1 день
```

### 11.2. Привязка flow к пользователю

- Основной ключ — `src_ip` клиента + временное окно.
- Карта сессий обновляется:
  - из RADIUS Accounting (Start/Interim/Stop) — приоритет;
  - из `/ip/hotspot/active` каждые 15–30 с — fallback;
  - TTL записи 2–5 минут после последнего подтверждения.
- Если клиент за NAT и flow содержит адрес роутера — привязка по IP невозможна. В этом случае:
  - квоты и биллинг — только RADIUS Accounting;
  - NetFlow — агрегированная аналитика по сайту/интерфейсу;
  - при необходимости — отдельный режим экспорта до NAT (проверить в лабе).
- IPv6: отдельные поля/префиксы; если guest IPv6 не используется — отключить, чтобы не терять видимость.

### 11.3. Хранение

**ClickHouse (standard):**

```sql
CREATE TABLE flows_raw (
  ts DateTime,
  site_id UInt32,
  router_id UInt32,
  user_id Nullable<UInt64>,
  src_ip IPv6,
  dst_ip IPv6,
  src_port UInt16,
  dst_port UInt16,
  proto UInt8,
  bytes UInt64,
  packets UInt64,
  tcp_flags UInt8,
  input_if UInt32,
  output_if UInt32,
  session_id String
)
ENGINE = MergeTree
PARTITION BY toDate(ts)
ORDER BY (site_id, ts, user_id, dst_ip)
TTL ts + INTERVAL 7 DAY;
```

Rollups:

- `flows_1m` — `(site_id, ts, user_id, dst_prefix, proto)` + bytes/packets; TTL 90 дней.
- `flows_1h` — TTL 1 год.
- `sessions_usage` — по сессиям и дням.

**SQLite (lite):**

- `flows_1m` с батч-вставкой; индексы `(site_id, ts)`, `(user_id, ts)`.
- Опционально raw flows в Parquet-файлы по часам (`/data/flows/YYYY/MM/DD/HH.parquet`) с retention 24–72 ч.
- WAL, `synchronous=NORMAL`, ограничение размера WAL, периодический retention-job.
- Предупреждение: активная запись на USB-флешку изнашивает носитель; рекомендуется SSD и батчи.

### 11.4. Отчёты и дашборды

- Топ пользователей по трафику за период.
- Топ направлений/ASN/стран (если включён GeoIP).
- Протоколы и порты: web, video, P2P, DNS, прочее.
- Динамика по часам/дням; сравнение сайтов.
- Аномалии: резкий рост, P2P, сканы, превышение fair-use.
- Конверсия: показ портала → отправка телефона → подтверждение → вход → удержание.
- Экспорт: CSV, Parquet, ссылка на S3 с TTL.

### 11.5. Производительность и backpressure

- Цель: 5 000 flow/s на 2 vCPU; при перегрузке — сэмплирование на роутере и масштабирование байтов.
- Буфер: ring buffer + disk spool при недоступности ClickHouse.
- Счётчики: `received`, `decoded`, `dropped`, `decode_errors`, `insert_errors`, `queue_depth`.
- Алерт при дропе > 0,5% или задержке вставки > 30 с.
- Не блокировать RADIUS/портал при перегрузке коллектора: отдельные пулы, приоритеты, circuit breaker.

### 11.6. Приватность

- NetFlow не содержит payload; храним только метаданные.
- IP-адреса в долгих rollups — усечённые префиксы (`/24`, `/48`) или хэши.
- Доступ к сырым flows — только роль `analyst`/`security`, аудит запросов.
- Retention настраивается; для оператора связи — отдельная политика хранения метаданных.

### 11.7. Технический spike (обязательно до реализации)

1. Включить traffic-flow на CHR, направить в тестовый коллектор.
2. Проверить, какие адреса в flow: клиентские или после NAT.
3. Включить/выключить FastTrack, сравнить учёт.
4. Сравнить байты RADIUS Accounting и NetFlow за 10 минут.
5. Проверить IPv6, TCP-флаги, шаблоны v9/IPFIX.
6. Зафиксировать вывод в ADR: «NetFlow — аналитика, квоты — RADIUS».

---

## 12. Безопасность и приватность

### 12.1. Модель угроз и меры

| Угроза | Вектор | Меры |
|---|---|---|
| Подбор OTP | Ботнет, перебор 6 цифр | TTL 5 мин, 5 попыток, Argon2id, rate limit по телефону/IP/MAC, captcha после 3 неудач, блокировка |
| SMS-бомбинг | Массовые запросы на чужие номера | Лимит на номер/день, лимит на IP, глобальный бюджет провайдера, алерт, CAPTCHA |
| Подмена caller ID | Flash-call | Риск-скор, проверка страны/оператора, fallback на SMS, блок-лист, ограничение окна |
| Кража/повтор grant | Перехват пароля | TTL 2 мин, одно использование, привязка к попытке, rate limit, HTTPS-вариант |
| Подделка RADIUS | UDP-спуф | Секрет 32+ символа, firewall, bind только veth, проверка `Message-Authenticator`, известные NAS |
| XSS через шаблон/рекламу | HTML креативы, поля | Автоэкранирование, bluemonday, CSP, запрет inline JS, sandbox iframe |
| Взлом админки | Слабый пароль | 2FA/TOTP, RBAC, IP allowlist/VPN, lockout, аудит, короткие сессии |
| Отравление NetFlow | UDP-спуф | Приём только с IP роутеров, лимит pps, валидация шаблонов, дроп аномалий |
| Утечка PII | Логи, БД, бэкапы | Шифрование телефонов, маскирование логов, RBAC, шифрованные бэкапы, retention |
| Побег из контейнера | Уязвимость/privileged | Non-root, read-only rootfs, drop caps, distroless, обновления, без docker.sock |
| DoS портала | Флуд HTTP | Rate limit, таймауты, кэш статики, лимиты соединений, address-list/rate-limit на роутере |
| Мошенничество с rewarded | Автоматизация | Подписанные токены, минимальная длительность, лимит бонусов, аномалии |

### 12.2. Базовые контроли

- OTP: 6 цифр, TTL 300 с, максимум 5 попыток, повтор не чаще 60 с, не более 5 SMS/сутки на номер (настраивается).
- Телефон: E.164, страна/оператор, блок-лист виртуальных номеров, проверка длины.
- Портал: CSRF, SameSite cookie, подписанный `portal_token` (15 мин), `Origin`/`Referer` проверки.
- Webhooks: HMAC-подпись, timestamp ±5 мин, nonce/idempotency, сохранение хэша payload.
- Админка: отдельный порт/интерфейс, 2FA, RBAC (`owner`, `operator`, `analyst`, `advertiser`), аудит.
- Секреты: env/secret-файлы, не в образе, не в логах; ротация RADIUS/API-секретов.
- Зависимости: `govulncheck`, Trivy, SBOM, pin версий, автоматические PR обновлений.
- Сеть: RADIUS/NetFlow/API/метрики — только veth; WAN закрыт; админка — только LAN/VPN.
- Резервный доступ: локальные voucher-пользователи HotSpot на случай падения RADIUS.

### 12.3. Приватность

- Согласие на обработку номера и показ рекламы; версионированный текст.
- Телефон в БД — шифротекст + HMAC для поиска; в интерфейсе — маска.
- Логи: `request_id`, без OTP, без полного номера, без пароля; PII-redaction.
- Экспорт/удаление по запросу; сроки хранения; доступ по ролям.
- Рекламодателям — только агрегированная статистика.
- Для РФ: 152-ФЗ (локализация/согласие), 38-ФЗ/ОРД (маркировка), при статусе оператора связи — требования к хранению метаданных. Нужна юридическая проверка.

---

## 13. Развёртывание и эксплуатация

### 13.1. Профили и sizing

| Профиль | Клиенты | CPU | RAM | Диск | Компоненты |
|---|---|---|---|---|---|
| `lite` | ≤ 300 | 2–4 ядра ARM64 | 1–2 ГБ | 8 ГБ SSD | app (portal+radius+collector+worker), SQLite, rollups, Parquet |
| `standard` | ≤ 3 000 | 4 vCPU | 6–8 ГБ | 32–64 ГБ | app (512 МБ), PostgreSQL (1–2 ГБ), ClickHouse (3–4 ГБ) |
| `scale` | 10 000+ | 8+ vCPU | 16+ ГБ | 200+ ГБ | app ×2, PG HA, CH cluster, LB, внешнее хранилище |

Оценки ориентировочные; после MVP — нагрузочный тест и корректировка. На ARM64-роутере с 1 ГБ RAM `standard` не запускать.

### 13.2. Порядок установки (standard на CHR)

1. Подготовить CHR: 4 vCPU, 8 ГБ RAM, 64 ГБ диск, RouterOS 7.x.
2. Установить пакет `container`, включить device-mode, отформатировать диск ext4.
3. Создать veth `172.17.0.2/24`, адрес на роутере, srcnat.
4. Развернуть PostgreSQL и ClickHouse (отдельные контейнеры или внешний хост).
5. Запустить миграции: `hotspotd migrate`.
6. Запустить app с ролями `portal,radius,collector,worker,admin`.
7. Настроить HotSpot, RADIUS, walled garden, traffic-flow.
8. Загрузить bootstrap `login.html` на роутер.
9. Создать API-пользователя, проверить `/ip/hotspot/active`.
10. Прогнать e2e: SMS, вход, accounting, CoA, NetFlow, реклама.
11. Включить watchdog, бэкапы, алерты.

Для `lite` шаги 4–5 заменяются SQLite-миграцией при старте.

### 13.3. Обновления и rollback

- Образы тегируются semver + digest; в RouterOS указывается конкретный тег, не `latest`.
- Миграции — expand/contract: сначала совместимая схема, потом код, потом удаление старого.
- Rollback: предыдущий тег + обратная миграция (если безопасна) или restore БД.
- Canary: сначала тест на CHR, затем ARM64-устройство, затем парк.
- Подпись образов (cosign), SBOM, проверка Trivy в CI.

### 13.4. Бэкапы

- SQLite: online backup API или `VACUUM INTO`, шифрование, выгрузка в S3/HTTP.
- PostgreSQL: `pg_dump`/WAL-G, ежедневно + перед обновлением.
- ClickHouse: бэкап rollups (raw flows можно не бэкапить).
- RouterOS: `/system/backup/save` + `/export` (без секретов в репозитории).
- Тест восстановления раз в квартал.
- Шифрование бэкапов; ключи — вне устройства.

### 13.5. Отказоустойчивость

- MVP: один экземпляр, watchdog, быстрый рестарт; существующие сессии HotSpot продолжают работать.
- Standard HA: два app-инстанса за LB, общая БД; RADIUS — оба инстанса в списке `/radius` (осторожно с дублированием accounting).
- NetFlow: два target на роутере → дубли; дедупликация по `(router, кортеж flow, время)` или один target + disk spool.
- PostgreSQL: streaming replication; ClickHouse: реплики/шарды.
- План восстановления: RTO ≤ 30 мин, RPO ≤ 15 мин (standard).

### 13.6. Особенности ARM64 и RouterOS

- Не все ARM-устройства MikroTik — ARM64; 32-битные (`arm`) требуют отдельного образа `linux/arm/v7`.
- Пакет `container` доступен не на всех моделях/версиях; проверить матрицу совместимости.
- Внешний диск обязателен; ext4; не использовать внутреннюю flash для БД.
- 1 ГБ RAM — только `lite`; следить за OOM и размером SQLite/WAL.
- CHR поддерживает контейнеры, но ClickHouse требует ресурсов и CPU-флагов; при проблемах — вынести БД на внешний хост.
- Время: NTP на роутере обязателен (OTP/JWT/подписи).
- Логи контейнера видны в `/log`; настроить ротацию и не забивать диск.

---

## 14. Наблюдаемость

### 14.1. Метрики (Prometheus)

- `hotspot_auth_start_total{method,result}`
- `hotspot_auth_verify_total{result}`
- `hotspot_otp_sent_total{provider,result}`
- `hotspot_sms_cost_total{provider}`
- `hotspot_call_flash_total{provider,result}`
- `hotspot_radius_auth_total{result}`
- `hotspot_radius_auth_duration_seconds`
- `hotspot_radius_acct_total{status}`
- `hotspot_active_sessions{site}`
- `hotspot_quota_exceeded_total{plan}`
- `hotspot_coa_total{action,result}`
- `hotspot_netflow_packets_total{version}`
- `hotspot_netflow_decode_errors_total`
- `hotspot_netflow_dropped_total`
- `hotspot_flow_insert_duration_seconds`
- `hotspot_ad_impressions_total{slot,campaign}`
- `hotspot_ad_clicks_total{slot,campaign}`
- `hotspot_template_render_duration_seconds`
- `hotspot_db_connections{state}`
- `hotspot_disk_usage_bytes{mount}`

### 14.2. Логи

- JSON, `ts`, `level`, `service`, `request_id`, `site_id`, `session_id`, `event`, `duration_ms`.
- Без OTP, паролей, полных телефонов, секретов; телефон — маска.
- Отдельный аудит-лог для действий админов и финансовых событий.
- Ротация, лимит размера, выгрузка в syslog/S3 (опционально).
- Корреляция RADIUS ↔ portal по `request_id`/`Class`.

### 14.3. Алерты

- OTP delivery failure rate > 10% за 5 минут.
- SMS spend > 80% дневного бюджета.
- RADIUS auth failure rate > 20% или latency p95 > 1 с.
- Нет Accounting Interim от активной сессии > 15 минут.
- NetFlow drop > 0,5% или коллектор не получает пакеты > 5 минут.
- Диск > 80%, WAL > 1 ГБ, БД недоступна.
- Контейнер перезапускался > 3 раз за 15 минут.
- Сертификат истекает < 14 дней.
- Всплеск запросов OTP на один номер/IP.
- Кампания исчерпала бюджет / креатив не отдаётся.

Каналы: Telegram/email/webhook; дежурный runbook.

### 14.4. Runbook (минимум)

- **SMS-провайдер down:** переключить adapter на резервный, проверить outbox, включить flash-call, уведомить поддержку.
- **RADIUS down:** проверить контейнер/порт/секрет; включить аварийные voucher-аккаунты; не перезагружать роутер без необходимости.
- **CoA не работает:** проверить `/radius/incoming`, секрет, firewall; временно завершать сессию через API.
- **NetFlow не идёт:** проверить target/интерфейс/версию, `torch`/sniffer, firewall; не влиять на доступ.
- **Диск заполнен:** retention-job, очистка Parquet/логов, расширение диска; алерт.
- **Аномалия OTP:** включить captcha, временно ограничить страну/оператора, заблокировать номера, уведомить.

---

## 15. Тестирование

### 15.1. Уровни

| Уровень | Что проверяем |
|---|---|
| Unit | OTP, квоты, шаблоны, ротация рекламы, парсинг flow, подписи вебхуков |
| Integration | RADIUS client/server, PostgreSQL/ClickHouse, fake SMS/voice, RouterOS API mock |
| Contract | Форматы вебхуков провайдеров, RADIUS-атрибуты, NetFlow pcap |
| E2E | CHR + HotSpot + реальный клиент + портал + SMS-заглушка + реклама |
| Load | k6 (портал), radclient (RADIUS), replay pcap (NetFlow) |
| Security | gosec, govulncheck, Trivy, ZAP, fuzz OTP/flow-декодера |
| Compatibility | iOS, Android, Windows, macOS; RouterOS 7.x; arm64/amd64 |

### 15.2. Лаборатория

- CHR в QEMU/KVM или на отдельном хосте; гостевая сеть в изолированном bridge.
- Тестовый клиент (ноутбук + телефон), fake SMS-провайдер, тестовый номер.
- Эталонные pcaps NetFlow v9/IPFIX для regression.
- Скрипт развёртывания лабы в репозитории (`deploy/lab/`).
- Nightly e2e на CHR; по возможности — на реальном ARM64-устройстве.

### 15.3. Нагрузка

- 500 одновременных portal-сессий, 50 auth/s, 5 000 flow/s.
- Проверить p95 latency портала < 500 мс, RADIUS < 100 мс, отсутствие дропа flow.
- Тест на 1 ГБ RAM: не допустить OOM, проверить деградацию.
- Тест диска: запись flow/логов на USB SSD в течение 24 часов.

### 15.4. Приёмочные сценарии

- Первый вход по SMS → интернет → повторный вход по mac-cookie.
- Flash-call → автологин без ввода кода.
- Неверный код 5 раз → блокировка, повтор через 15 минут.
- Исчерпание времени/трафика → disconnect → страница лимита.
- Rewarded-реклама → +15 минут → CoA.
- Падение SMS-провайдера → fallback.
- Перезагрузка роутера → контейнер стартует, сессии/клиенты восстанавливаются.
- ARM64 и AMD64: одинаковый функционал.

---

## 16. CI/CD и структура репозитория

### 16.1. Структура

```text
cmd/hotspotd/              # единая точка входа, роли через --roles
internal/
  config/                  # env/file, валидация
  httpapi/                 # portal, admin, webhooks
  radius/                  # server, attributes, coa
  auth/                    # OTP, grants, sessions, quota
  providers/               # sms/, voice/ адаптеры
  portal/                  # рендеринг, шаблоны, i18n
  ads/                     # слоты, кампании, трекинг
  routeros/                # API-клиент, active sessions
  netflow/                 # collector, decoder, enrichment
  storage/                 # sqlite, postgres, clickhouse, migrations
  workers/                 # outbox, retention, expiry
  telemetry/               # metrics, logs, tracing
migrations/
templates/base/            # базовый шаблон
web/admin/                 # htmx + tailwind
deploy/
  docker/                  # Dockerfile, compose
  routeros/                # install.rsc, watchdog.rsc, login.html
  lab/                     # CHR + тестовый клиент
docs/
  adr/                     # ADR-001..00N
  runbooks/
  api/
tests/
```

### 16.2. Пайплайн

1. `golangci-lint`, `go test -race`, `govulncheck`.
2. Юнит/интеграционные тесты; testcontainers для PG/CH (если доступны на runner).
3. Сборка `linux/amd64,linux/arm64` через buildx; кэш; проверка размера.
4. Trivy scan, SBOM (syft), cosign sign, push в GHCR.
5. Генерация release notes, тега semver, образа с digest.
6. Публикация установочных скриптов RouterOS и compose.
7. Nightly e2e на CHR (отдельный job).

### 16.3. Релизы

- Каналы: `dev`, `rc`, `stable`.
- Для RouterOS — фиксированный тег/digest; никакого `latest` в продакшене.
- Changelog с миграциями и breaking changes.
- Инструкция rollback в каждом релизе.

---

## 17. План по этапам

| Этап | Срок | Результат | Приёмка |
|---|---|---|---|
| 0. Решения и лаборатория | 3–5 дней | ADR, CHR + HotSpot + контейнер, тестовые аккаунты провайдеров | Клиент получает страницу, контейнер отвечает health |
| 1. Каркас и CI | 1,5 недели | Репозиторий, конфиг, миграции, multi-arch образ, watchdog | Образ запускается на CHR и ARM64, логи/метрики |
| 2. RADIUS и HotSpot | 2 недели | Auth/acct/CoA, grants, квоты, MAC-auth | Вход по тестовому grant, интернет, disconnect по квоте |
| 3. Портал и шаблоны | 1,5 недели | Портал, шаблонизатор, i18n, bootstrap, preview | Брендированная страница, смена шаблона без релиза |
| 4. SMS и звонок | 2 недели | Адаптеры SMS/flash-call/voice, антифрод, вебхуки | Вход по SMS и звонку, fallback, лимиты |
| 5. Реклама | 1 неделя | Слоты, кампании, показы/клики, rewarded | Ротация, отчёты, бонус через CoA |
| 6. NetFlow | 2 недели | Коллектор, storage, rollups, дашборды, экспорт | 5 000 flow/s, отчёты по пользователям |
| 7. Админка и отчёты | 1 неделя | CRUD, сессии, аудит, экспорт | Оператор управляет без SQL |
| 8. Hardening и релиз | 1,5 недели | Нагрузка, безопасность, docs, установщик | Чек-лист MVP, релиз 1.0 |

**MVP** — этапы 0–5: ~8–9 недель для команды из 2 разработчиков + 0,5 DevOps/QA. Полный объём — 12–13 недель. Сроки уточняются после этапа 0.

**Команда:** backend Go (RADIUS, NetFlow, RouterOS), frontend/fullstack (портал, админка, шаблоны), DevOps 0,5 (CHR, CI, образы), QA 0,5 (e2e, нагрузка).

**Что можно урезать в MVP:** voice OTP, внешние рекламные сети, A/B шаблонов, GeoIP, HA, мультисайт-UI, платежи.

---

## 18. Риски и меры

| Риск | Влияние | Вероятность | Мера |
|---|---|---|---|
| Flash-call не приходит / подмена caller ID | Высокое | Средняя | SMS-fallback, риск-скор, блок-лист, второй провайдер |
| SMS-провайдер недоступен или дорог | Высокое | Средняя | Два адаптера, failover, бюджеты, алерты, кэш тарифов |
| NetFlow после NAT не привязывается к клиенту | Среднее | Высокая | Квоты — RADIUS; spike до реализации; аналитика по сайту |
| Ограничения контейнера на ARM64 (RAM/диск/CPU) | Высокое | Средняя | `lite`-профиль, внешняя БД, лимиты, тест на реальном устройстве |
| Износ USB/SSD | Среднее | Средняя | SSD, батчи, retention, WAL-лимиты, мониторинг SMART (где доступно) |
| Mixed content HTTPS→HTTP | Высокое | Высокая | MVP по HTTP + одноразовые пароли; HTTPS-вариант отдельным этапом |
| Разное поведение CNA (iOS/Android/Windows) | Среднее | Высокая | Матрица тестов, минималистичный HTML, RFC 8908 опционально |
| Рекламные сети не принимают captive portal | Среднее | Высокая | Собственный ad server, house-реклама, прямые кампании |
| Юридические требования (152-ФЗ, ОРД, метаданные) | Высокое | Средняя | Юрист, consent, retention, поля `erid`, хостинг в РФ |
| Потери RADIUS UDP | Среднее | Низкая | Таймауты/retry, два сервера, мониторинг, аварийные voucher |
| Абуз OTP/SMS | Высокое | Высокая | Лимиты, CAPTCHA, бюджеты, блок-листы, алерты |
| XSS через шаблон/рекламу | Высокое | Низкая | Автоэкранирование, sanitize, CSP, sandbox |
| Изменения RouterOS API/свойств | Среднее | Средняя | Pin версий, интеграционные тесты, матрица совместимости |
| Расползание scope | Среднее | Высокая | MVP-границы, ADR, этапы, отдельный backlog |

---

## 19. Критерии приёмки MVP

- [ ] Клиент подключается к гостевой сети и видит брендированный портал < 3 с.
- [ ] Вход по SMS: код приходит, ввод, интернет работает; неверный код блокируется после 5 попыток.
- [ ] Вход по flash-call: звонок и сброс → автологин; таймаут → SMS-fallback.
- [ ] Одноразовый grant: TTL 2 минуты, повторное использование отклоняется.
- [ ] Повторный вход по mac-cookie без SMS; устройство можно отозвать.
- [ ] RADIUS Accounting Start/Interim/Stop; квота по времени и трафику работает.
- [ ] CoA/Disconnect завершает сессию; rewarded-бонус продлевает.
- [ ] Шаблон меняется через админку без релиза; preview и rollback работают.
- [ ] Реклама: минимум 2 кампании, ротация, показы/клики, отчёт.
- [ ] NetFlow: топ-направления по пользователю за период; дроп < 0,5%.
- [ ] Админка: сессии, пользователи, тарифы, кампании, аудит, экспорт.
- [ ] Образ работает на `linux/amd64` (CHR) и `linux/arm64`; `lite` ≤ 256 МБ RAM.
- [ ] Контейнер переживает reboot; watchdog перезапускает при сбое.
- [ ] Секреты не в образе/логах; админка с 2FA; RADIUS/API закрыты от WAN.
- [ ] Документация: установка, конфиг, runbook, API, восстановление.
- [ ] Юридический чек-лист согласован (consent, реклама, retention).

---

## 20. Открытые вопросы

| № | Вопрос | Влияние | Предлагаемый дефолт |
|---|---|---|---|
| 1 | Страны/операторы, SMS- и voice-провайдеры? | Адаптеры, стоимость, compliance | РФ: SMSC.ru/Exolve + резерв; мир: Twilio |
| 2 | Сколько клиентов на сайт и сколько сайтов? | Профиль, БД, железо | ≤ 500 клиентов, 1 сайт в MVP |
| 3 | Реклама: своя/партнёрская, нужна ли rewarded? | Ad server, юридические требования | Свои кампании + house; rewarded — да |
| 4 | Нужны ли платежи/тарифы с оплатой? | Биллинг, PCI DSS | Вне MVP; позже hosted payment page |
| 5 | Мультитенантность (SaaS для операторов)? | Модель данных, UI, изоляция | Схема мультисайтовая, UI — один оператор |
| 6 | Публичный домен и TLS для портала? | HTTPS, mixed content, брендинг | Да для prod; MVP может быть HTTP, TLS — этап 2 |
| 7 | Требования к хранению NetFlow/метаданных? | Retention, стоимость, юридика | 1 год rollups, 7 дней raw |
| 8 | Модели роутеров и версии RouterOS? | Матрица совместимости | CHR + 1–2 ARM64-модели |
| 9 | Языки и брендинг? | Шаблоны, i18n | RU + EN, лого/цвета заказчика |
| 10 | Кто модерирует рекламу и поддержку? | Процессы, SLA | Оператор сайта |

---

## 21. Ближайшие шаги (5 дней)

1. **День 1.** Ответить на вопросы раздела 20; зафиксировать ADR-001…008.
2. **День 2.** Поднять CHR + HotSpot + контейнер `hello-world`; проверить veth, NAT, DNS, время.
3. **День 3.** Spike RADIUS: PAP Access-Accept, Accounting, CoA/Disconnect; зафиксировать атрибуты.
4. **День 4.** Spike NetFlow: приходит ли поток, какие адреса до/после NAT, влияние FastTrack; тест-аккаунты SMS/voice.
5. **День 5.** Каркас репозитория, CI multi-arch, health/metrics, демо-портал с одной страницей и house-рекламой.

**Результат недели:** подтверждённая архитектура, работающий лабораторный стенд, оценки сроков и бюджет провайдеров.

---

## Приложение A. Пример переменных окружения

```env
APP_ENV=prod
APP_ROLES=portal,radius,collector,worker,admin
SITE_ID=cafe-1
# MVP: http://; для HTTPS-режима — https://login.example.com
PORTAL_BASE_URL=http://login.example.com
ADMIN_BASE_URL=http://172.17.0.2:8081
DATABASE_URL=file:/data/auth.db
# DATABASE_URL=postgres://user:pass@172.17.0.3:5432/hotspot?sslmode=disable
CLICKHOUSE_DSN=clickhouse://172.17.0.4:9000/flows

RADIUS_SECRET=CHANGE_ME_32_CHARS
RADIUS_AUTH_PORT=1812
RADIUS_ACCT_PORT=1813
RADIUS_COA_PORT=3799

NETFLOW_LISTEN=:2055
NETFLOW_ALLOWED_SOURCES=172.17.0.1/32

SMS_PROVIDER=exolve
SMS_FALLBACK_PROVIDER=smsc
SMS_API_KEY=...
VOICE_PROVIDER=twilio
VOICE_API_KEY=...

PHONE_KEK=base64:...
PHONE_HMAC_PEPPER=...
SESSION_SECRET=...
PORTAL_TOKEN_TTL=15m
GRANT_TTL=2m
OTP_TTL=5m
OTP_MAX_ATTEMPTS=5
OTP_RESEND_COOLDOWN=60s

RETENTION_RAW_FLOWS=72h
RETENTION_ROLLUPS=8760h
LOG_LEVEL=info
```

## Приложение B. ADR, которые нужно принять на этапе 0

- **ADR-001.** Гибрид RADIUS + RouterOS API; RADIUS — источник правды по доступу.
- **ADR-002.** Go-монолит с ролями; один образ, профили `lite`/`standard`.
- **ADR-003.** SQLite для `lite`, PostgreSQL + ClickHouse для `standard`.
- **ADR-004.** Портал на контейнере; на роутере — только bootstrap-страница.
- **ADR-005.** NetFlow — аналитика; квоты — RADIUS Accounting + CoA.
- **ADR-006.** PAP + одноразовые пароли; CHAP не используем.
- **ADR-007.** Собственный ad server; внешние сети — опционально.
- **ADR-008.** HTTP-портал в MVP; HTTPS/HotSpot HTTPS — отдельный этап.

---

*План — рабочий документ. После этапа 0 обновить сроки, бюджет и матрицу совместимости.*
