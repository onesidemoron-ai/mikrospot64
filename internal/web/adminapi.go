package web

import (
	"context"
	"net/http"
	"time"

	"hotspot/internal/model"
	"hotspot/internal/store"
)

func (s *Server) apiAdminSessions(w http.ResponseWriter, r *http.Request) {
	sessions, err := s.store.ListActiveSessions(500)
	if err != nil {
		s.writeError(w, r, http.StatusInternalServerError, "internal_error", "Не удалось загрузить сессии.")
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"sessions": sessions})
}

func (s *Server) apiAdminSessionDisconnect(w http.ResponseWriter, r *http.Request) {
	acctID := r.PathValue("id")
	sess, err := s.store.GetSessionByAcctID(acctID)
	if err != nil {
		s.writeError(w, r, http.StatusNotFound, "not_found", "Сессия не найдена.")
		return
	}
	if s.radius == nil {
		s.writeError(w, r, http.StatusServiceUnavailable, "radius_unavailable", "RADIUS не запущен.")
		return
	}
	if err := s.radius.DisconnectSession(sess); err != nil {
		s.audit(r, "session.disconnect", acctID)
		s.writeJSON(w, http.StatusOK, map[string]any{
			"status":  "ok",
			"warning": "Сессия закрыта в панели. NAS не подтвердил отключение: " + err.Error(),
		})
		return
	}
	s.audit(r, "session.disconnect", acctID)
	s.writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

func (s *Server) apiAdminReport(w http.ResponseWriter, r *http.Request) {
	loc := s.cfg.Location
	kind := r.PathValue("kind")
	switch kind {
	case "traffic":
		weekAgo := time.Now().Add(-7 * 24 * time.Hour).In(loc).Format("2006-01-02")
		top, _ := s.store.TrafficByUser(weekAgo, 20)
		dst, _ := s.store.TopDestinations(store.Now()-7*86400, 20)
		s.writeJSON(w, http.StatusOK, map[string]any{"users": top, "destinations": dst})
	case "sms":
		summary := s.store.SMSSummary(startOfToday(loc))
		messages, _ := s.store.ListSMSMessages(50)
		s.writeJSON(w, http.StatusOK, map[string]any{"today": summary, "messages": messages})
	case "conversion":
		funnel := s.store.AuthCounters(startOfToday(loc))
		s.writeJSON(w, http.StatusOK, funnel)
	default:
		s.writeError(w, r, http.StatusNotFound, "not_found", "Неизвестный отчёт.")
	}
}

func (s *Server) apiAdminBackup(w http.ResponseWriter, r *http.Request) {
	path, err := s.store.Backup(s.cfg.BackupsDir)
	if err != nil {
		s.writeError(w, r, http.StatusInternalServerError, "backup_failed", err.Error())
		return
	}
	s.audit(r, "backup.create", path)
	s.writeJSON(w, http.StatusCreated, map[string]any{"status": "ok", "file": path})
}

func (s *Server) apiAdminBackupDownload(w http.ResponseWriter, r *http.Request) {
	s.adminBackupDownload(w, r)
}

func (s *Server) apiAdminHelp(w http.ResponseWriter, r *http.Request) {
	kind := r.PathValue("kind")
	switch kind {
	case "sms":
		s.writeJSON(w, http.StatusOK, map[string]any{
			"title": "SMS-шлюзы",
			"providers": []string{
				"SMS.RU — api_type=smsru, base_url=https://sms.ru/sms/send, нужен api_id",
				"SMSC.ru — generic HTTP, обычно JSON или form-urlencoded",
				"Тинькофф/Т-Business SMS — generic HTTP с Bearer-токеном",
				"Megafon / MTS / Beeline Business — generic HTTP по договору",
				"Twilio — generic HTTP, Basic Auth, JSON",
				"Vonage (Nexmo) — generic HTTP, JSON",
				"MessageBird — generic HTTP, Bearer",
			},
			"steps": []string{
				"Выберите провайдера и получите API-ключ и подпись отправителя.",
				"Создайте шлюз: api_type=generic или smsru, укажите base_url и способ авторизации.",
				"Шаблон тела: {\"to\":\"{{phone_e164}}\",\"message\":\"{{text}}\",\"from\":\"{{sender}}\"}.",
				"Путь к ID сообщения: например data.id; путь статуса: status.",
				"Укажите webhook /webhooks/sms/<code> и секрет подписи HMAC-SHA256.",
				"Отправьте тестовое SMS из админки.",
			},
		})
	case "db":
		s.writeJSON(w, http.StatusOK, map[string]any{
			"title": "Размер базы данных",
			"steps": []string{
				"Пустая база со схемой и индексами: около 0,4 МБ.",
				"Один активный пользователь: около 2,2 КБ без истории.",
				"Одна завершённая сессия с событиями: около 0,9–1 КБ.",
				"С ClickHouse история в SQLite ограничена AUTH_LOG_BUFFER_HOURS (по умолчанию 24 ч).",
				"Без ClickHouse история хранится LOG_RETENTION_DAYS (по умолчанию 365 дней).",
				"NetFlow в SQLite не хранится и в оценку не входит.",
			},
		})
	case "law":
		s.writeJSON(w, http.StatusOK, map[string]any{
			"title": "Соблюдение законодательства РФ",
			"steps": []string{
				"Идентифицируйте гостя до выхода в интернет: звонок, СМС, купон/ваучер или логин.",
				"Храните журналы сессий и трафика на своём сервере, задайте срок хранения.",
				"Разграничьте доступ администраторов: роли, TOTP, CIDR и журнал действий.",
				"Разместите политику обработки данных и текст согласия на своей странице входа.",
				"Подайте уведомление оператора персональных данных в Роскомнадзор.",
			},
			"notes": []string{
				"126-ФЗ «О связи» — идентификация пользователей.",
				"ПП РФ № 2606 и № 2607 — действующие правила оказания услуг связи.",
				"152-ФЗ — персональные данные, согласие, локализация и защита.",
				"ПП РФ № 758 и № 801 утратили силу в январе 2022 года.",
				"Материал не является юридической консультацией.",
			},
		})
	case "sip":
		s.writeJSON(w, http.StatusOK, map[string]any{
			"title": "SIP-транк для входящих звонков",
			"steps": []string{
				"Получите у оператора номер DID, логин, пароль и хост SIP-сервера.",
				"Создайте транк, укажите DID, номер телефона для звонка и режим регистрации digest или ip.",
				"Разрешите входящие с IP оператора (allowed_cidr) и отключите SIP ALG на роутере.",
				"Пробросьте UDP/TCP 5060 на этот сервер и проверьте REGISTER кнопкой теста.",
				"Выберите режим завершения: reject (486), silent (180+486) или answer_then_bye (200+BYE).",
				"Позвоните на номер телефона с номера, который ввели на портале, и проверьте авторизацию.",
			},
			"notes": []string{
				"Оператор может не передавать Caller-ID при отклонённом звонке — уточните это заранее.",
				"Исходящие звонки намеренно отключены.",
			},
		})
	default:
		s.writeError(w, r, http.StatusNotFound, "not_found", "Неизвестный раздел справки.")
	}
}

func (s *Server) apiAdminSMSTest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Phone string `json:"phone"`
	}
	_ = decodeJSON(r, &req)
	if req.Phone == "" {
		req.Phone = r.FormValue("phone")
	}
	if err := s.sendTestSMS(r, r.PathValue("id"), req.Phone); err != nil {
		s.writeError(w, r, http.StatusBadGateway, "sms_test_failed", err.Error())
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

func (s *Server) apiAdminSIPTest(w http.ResponseWriter, r *http.Request) {
	if s.sip == nil {
		s.writeError(w, r, http.StatusServiceUnavailable, "sip_unavailable", "SIP-сервер не запущен.")
		return
	}
	status, err := s.sip.TestRegistration(context.Background(), r.PathValue("id"))
	if err != nil {
		s.writeJSON(w, http.StatusBadGateway, map[string]any{"status": "failed", "error": err.Error(), "code": status.Code})
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "code": status.Code})
}

func (s *Server) apiAdminPlans(w http.ResponseWriter, r *http.Request) {
	plans, err := s.store.ListPlans(false)
	if err != nil {
		s.writeError(w, r, http.StatusInternalServerError, "internal_error", "Не удалось загрузить тарифы.")
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"plans": plans})
}

var _ = model.SettingSiteName
