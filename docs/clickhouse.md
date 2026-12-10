# ClickHouse: авторизации и NetFlow

MikroSpot64 умеет отправлять в ClickHouse два независимых потока:

- **NetFlow** — журнал подключений;
- **авторизации** — события RADIUS/портала (accept, reject, CoA, лимиты, ошибки).

Оба потока необязательны. Без ClickHouse работают портал, тарифы, сессии и буфер авторизаций в SQLite. NetFlow без ClickHouse не собирается.

## 1. Установка ClickHouse на Debian

```bash
sudo apt-get update
sudo apt-get install -y apt-transport-https ca-certificates curl gnupg

curl -fsSL 'https://packages.clickhouse.com/rpm/lts/repodata/repomd.xml.key' \
  | sudo gpg --dearmor -o /usr/share/keyrings/clickhouse-keyring.gpg

ARCH=$(dpkg --print-architecture)
echo "deb [signed-by=/usr/share/keyrings/clickhouse-keyring.gpg arch=${ARCH}] https://packages.clickhouse.com/deb stable main" \
  | sudo tee /etc/apt/sources.list.d/clickhouse.list

sudo apt-get update
sudo apt-get install -y clickhouse-server clickhouse-client
sudo systemctl enable --now clickhouse-server
```

Проверка:

```bash
systemctl status clickhouse-server
clickhouse-client --query "SELECT version()"
```

## 2. Доступ по HTTP

Приложению нужен HTTP-порт ClickHouse, по умолчанию `8123`.

Если ClickHouse и MikroSpot64 на разных машинах, разрешите прослушивание не только localhost:

```bash
sudo mkdir -p /etc/clickhouse-server/config.d
sudo tee /etc/clickhouse-server/config.d/listen.xml >/dev/null <<'EOF'
<clickhouse>
  <listen_host>0.0.0.0</listen_host>
</clickhouse>
EOF
sudo systemctl restart clickhouse-server
```

Проверка с машины, где работает MikroSpot64:

```bash
curl 'http://IP-CLICKHOUSE:8123/?query=SELECT%201'
```

Не открывайте `8123` в интернет. Доступ должен быть только с сервера MikroSpot64 или через VPN.

## 3. База, таблицы и пользователь

Можно дать приложению создать базу и таблицу самостоятельно. Для этого пользователь ClickHouse должен иметь права на `CREATE DATABASE`, `CREATE TABLE` и `INSERT`.

Если права выдаются вручную:

```sql
CREATE DATABASE IF NOT EXISTS hotspot;

CREATE TABLE IF NOT EXISTS hotspot.auth_events (
  event_id   String,
  created_at DateTime('UTC'),
  user_id    String,
  username   String,
  kind       String,
  reason     String,
  detail     String,
  ip         String,
  mac        String
) ENGINE = ReplacingMergeTree
ORDER BY (created_at, event_id);

CREATE TABLE IF NOT EXISTS hotspot.session_logs (
  session_id       String,
  acct_session_id  String,
  username         String,
  phone            String,
  user_id          String,
  mac              String,
  ip               String,
  nas_ip           String,
  nas_name         String,
  plan_name        String,
  started_at       DateTime('UTC'),
  ended_at         DateTime('UTC'),
  session_time     Int64,
  input_octets     Int64,
  output_octets    Int64,
  terminate_cause  String,
  user_agent       String
) ENGINE = ReplacingMergeTree
ORDER BY (started_at, session_id);

CREATE USER IF NOT EXISTS hotspot IDENTIFIED WITH sha256_password BY 'СИЛЬНЫЙ-ПАРОЛЬ';
GRANT ALTER, CREATE TABLE, INSERT, SELECT ON hotspot.* TO hotspot;
```

Для NetFlow используется отдельная таблица:

```sql
CREATE TABLE IF NOT EXISTS hotspot.netflow (
  received_at DateTime,
  first_seen  DateTime,
  last_seen   DateTime,
  exporter    String,
  src_addr    String,
  dst_addr    String,
  src_port    UInt16,
  dst_port    UInt16,
  protocol    UInt8,
  packets     UInt64,
  octets      UInt64,
  input_if    UInt32,
  output_if   UInt32,
  next_hop    String,
  tcp_flags   UInt8,
  user_id     String,
  username    String,
  phone       String,
  mac         String
) ENGINE = MergeTree
PARTITION BY toYYYYMM(received_at)
ORDER BY (received_at, src_addr, dst_addr);
```

## 4. Настройки MikroSpot64

Добавьте переменные окружения контейнера.

Если используется тот же ClickHouse, что и для NetFlow, достаточно задать `AUTH_EXPORT_TABLE`. `AUTH_EXPORT_URL`, пользователь и пароль возьмутся из `NETFLOW_EXPORT_*`.

```text
AUTH_EXPORT_URL=http://IP-CLICKHOUSE:8123
AUTH_EXPORT_TABLE=hotspot.auth_events
AUTH_EXPORT_USER=hotspot
AUTH_EXPORT_PASSWORD=СИЛЬНЫЙ-ПАРОЛЬ
AUTH_EXPORT_INTERVAL=30s
AUTH_EXPORT_BATCH=500
AUTH_LOG_BUFFER_HOURS=24
SESSION_EXPORT_TABLE=hotspot.session_logs
```

Если ClickHouse только для авторизаций, `NETFLOW_EXPORT_*` можно не задавать.

Для контейнера MikroTik:

```text
/container/envs add list=ENV_HS key=AUTH_EXPORT_URL value="http://IP-CLICKHOUSE:8123"
/container/envs add list=ENV_HS key=AUTH_EXPORT_TABLE value="hotspot.auth_events"
/container/envs add list=ENV_HS key=AUTH_EXPORT_USER value="hotspot"
/container/envs add list=ENV_HS key=AUTH_EXPORT_PASSWORD value="СИЛЬНЫЙ-ПАРОЛЬ"
/container/envs add list=ENV_HS key=AUTH_EXPORT_INTERVAL value="30s"
/container/envs add list=ENV_HS key=AUTH_EXPORT_BATCH value="500"
```

Затем перезапустите контейнер.

Для Docker:

```bash
docker run -d \
  -e AUTH_EXPORT_URL=http://IP-CLICKHOUSE:8123 \
  -e AUTH_EXPORT_TABLE=hotspot.auth_events \
  -e AUTH_EXPORT_USER=hotspot \
  -e AUTH_EXPORT_PASSWORD='СИЛЬНЫЙ-ПАРОЛЬ' \
  ...
```

## 5. Как работает отправка

- События сначала пишутся в SQLite `auth_events`.
- Фоновая задача забирает неотправленные строки пакетами.
- Отправляет их в ClickHouse в формате `JSONEachRow`.
- После успешной вставки помечает строки как отправленные.
- При ошибке ClickHouse строки остаются в очереди и повторяются через `AUTH_EXPORT_INTERVAL`.

Таблица создаётся автоматически при первом запуске, если у пользователя есть права. Если таблица уже существует, используется она.

Время в `created_at` хранится в UTC.

## 6. Буфер логов

- Выгруженные события авторизации и завершённые сессии хранятся в SQLite `AUTH_LOG_BUFFER_HOURS` часов, затем удаляются.
- Невыгруженные записи не удаляются, даже если ClickHouse недоступен дольше этого срока.
- Если самое старое невыгруженное событие старше `AUTH_LOG_BUFFER_HOURS`, в админке появляется предупреждение, а в лог пишется `auth export backlog`.
- После восстановления ClickHouse очередь автоматически отправляется.

## 7. NetFlow

NetFlow не хранится в контейнере. Записи собираются в память и отправляются в ClickHouse. Без `NETFLOW_EXPORT_URL` сбор не запускается.

```text
NETFLOW_ENABLED=true
NETFLOW_LISTEN=:2055
NETFLOW_ALLOWED_SOURCES=172.16.40.1/32
NETFLOW_EXPORT_URL=http://IP-CLICKHOUSE:8123
NETFLOW_EXPORT_TABLE=hotspot.netflow
NETFLOW_EXPORT_USER=hotspot
NETFLOW_EXPORT_PASSWORD=СИЛЬНЫЙ-ПАРОЛЬ
NETFLOW_EXPORT_INTERVAL=30s
NETFLOW_EXPORT_BATCH=1000
```

Очередь NetFlow ограничена 50 000 записей. Если ClickHouse недоступен, старые записи отбрасываются с предупреждением `netflow queue overflow`.

## 8. Проверка

```bash
clickhouse-client --query "
SELECT created_at, kind, username, ip, mac, reason
FROM hotspot.auth_events
ORDER BY created_at DESC
LIMIT 20"
```

Количество событий:

```bash
clickhouse-client --query "SELECT count() FROM hotspot.auth_events"
```

Если записей нет:

- проверьте `AUTH_EXPORT_URL`;
- проверьте, что контейнер видит ClickHouse по HTTP;
- посмотрите логи контейнера: `auth export`;
- проверьте права пользователя ClickHouse на `INSERT` и `CREATE TABLE`.

## 9. Срок хранения и выгрузка

Авторизации в SQLite удаляются по общему сроку хранения логов (`LOG_RETENTION_DAYS`, по умолчанию 365 дней). ClickHouse хранит данные независимо.

Срок хранения в ClickHouse задаётся в админке:

**Настройки → ClickHouse: хранение логов авторизаций → Объём хранения, дней.**

Значение хранится в SQLite (`clickhouse_log_retention_days`) и применяется как TTL к таблицам `auth_events` и `session_logs`. Для изменения TTL пользователю ClickHouse нужно право `ALTER`.

Ручная выгрузка: кнопка **«Выгрузить логи сейчас»** в настройках или на странице ClickHouse. Автоматическая выгрузка выполняется по `AUTH_EXPORT_INTERVAL`.

При необходимости TTL можно задать вручную:

```sql
ALTER TABLE hotspot.auth_events
MODIFY TTL created_at + INTERVAL 365 DAY;

ALTER TABLE hotspot.session_logs
MODIFY TTL started_at + INTERVAL 365 DAY;
```

## 10. Полезные запросы

Последние неудачные авторизации:

```sql
SELECT created_at, username, ip, mac, reason
FROM hotspot.auth_events
WHERE kind = 'radius_reject'
ORDER BY created_at DESC
LIMIT 100;
```

Активность по дням:

```sql
SELECT toDate(created_at) AS day, count() AS events
FROM hotspot.auth_events
GROUP BY day
ORDER BY day DESC;
```

Успешные RADIUS-авторизации:

```sql
SELECT created_at, username, ip, mac
FROM hotspot.auth_events
WHERE kind = 'radius_accept'
ORDER BY created_at DESC
LIMIT 100;
```

Последние сессии:

```sql
SELECT started_at, ended_at, phone, mac, nas_name, plan_name,
       session_time, input_octets, output_octets
FROM hotspot.session_logs
ORDER BY started_at DESC
LIMIT 100;
```
