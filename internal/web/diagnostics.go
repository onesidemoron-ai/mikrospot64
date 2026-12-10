package web

import (
	"fmt"
	"net/http"
	"sort"
	"strings"

	"hotspot/internal/model"
	"hotspot/internal/store"
)

type diagEvent struct {
	At     int64
	Kind   string
	Title  string
	Detail string
}

func authEventTitle(kind string) string {
	switch kind {
	case "radius_accept":
		return "Авторизация разрешена"
	case "radius_reject":
		return "Отказ авторизации"
	case "coa_ok":
		return "CoA применён"
	case "coa_fail":
		return "Ошибка CoA"
	case "ad_break":
		return "Обрыв для рекламы"
	case "quota_exhausted":
		return "Трафик исчерпан"
	case "post_limit":
		return "Включён режим после лимита"
	case "expired":
		return "Срок тарифа истёк"
	}
	return kind
}

func (s *Server) adminUserDiagnostics(w http.ResponseWriter, r *http.Request) {
	userID := strings.TrimSpace(r.URL.Query().Get("user_id"))
	if userID == "" {
		redirectMsg(w, r, "/users", "", "Не указан пользователь")
		return
	}
	user, err := s.store.GetUser(userID)
	if err != nil {
		redirectMsg(w, r, "/users", "", "Пользователь не найден")
		return
	}

	data := map[string]any{
		"Title": "Диагностика",
		"Page":  "users",
		"User":  user,
		"Phone": s.displayPhone(user.PhoneEnc),
	}

	var ent model.Entitlement
	var plan model.Plan
	hasEnt := false
	_ = s.store.ActivateOfflineTime(userID, store.Now())
	if e, eerr := s.store.GetActiveEntitlement(userID); eerr == nil {
		ent, hasEnt = e, true
	} else if e, eerr := s.store.GetLatestEntitlement(userID); eerr == nil {
		ent, hasEnt = e, true
	}
	if hasEnt {
		if p, perr := s.store.GetPlan(ent.PlanID); perr == nil {
			plan = p
		}
		data["Entitlement"] = ent
		data["Plan"] = plan
		data["HasEntitlement"] = true
		data["Manual"] = manualOverrides(ent, plan)
		data["RemainingSec"] = store.RemainingSeconds(ent.EndsAt, plan.DurationSec)
	}

	sessions, _ := s.store.ListSessionsForUser(userID, 30)
	grants, _ := s.store.ListGrantsForUser(userID, 30)
	events, _ := s.store.ListAuthEvents(userID, 100)
	audit, _ := s.store.ListAuditForEntity(userID, 60)

	var timeline []diagEvent
	for _, e := range events {
		detail := e.Reason
		if e.Detail != "" {
			if detail != "" {
				detail += " · "
			}
			detail += e.Detail
		}
		if e.IP != "" {
			if detail != "" {
				detail += " · "
			}
			detail += e.IP
		}
		timeline = append(timeline, diagEvent{At: e.CreatedAt, Kind: e.Kind, Title: authEventTitle(e.Kind), Detail: detail})
	}
	for _, a := range audit {
		timeline = append(timeline, diagEvent{
			At: a.TS, Kind: "admin", Title: "Действие администратора",
			Detail: a.Action + " (" + a.Actor + ")",
		})
	}
	for _, g := range grants {
		detail := g.Username + " · " + g.Kind
		if g.UsedAt > 0 {
			detail += " · использован"
		}
		timeline = append(timeline, diagEvent{
			At: g.CreatedAt, Kind: "grant", Title: "Выданы данные доступа", Detail: detail,
		})
	}
	for _, sess := range sessions {
		status := "сессия"
		if sess.Active {
			status = "активная сессия"
		}
		detail := sess.IP
		if sess.MAC != "" {
			detail += " · " + sess.MAC
		}
		if sess.TerminateCause != "" {
			detail += " · " + sess.TerminateCause
		}
		detail += fmt.Sprintf(" · вход %d МБ / выход %d МБ", sess.InputOctets/(1024*1024), sess.OutputOctets/(1024*1024))
		timeline = append(timeline, diagEvent{At: sess.StartedAt, Kind: "session", Title: status, Detail: detail})
	}
	sort.SliceStable(timeline, func(i, j int) bool { return timeline[i].At > timeline[j].At })
	if len(timeline) > 200 {
		timeline = timeline[:200]
	}

	data["Sessions"] = sessions
	data["Timeline"] = timeline
	data["Grants"] = grants
	s.adminPage(w, r, "admin_diagnostics", data)
}
