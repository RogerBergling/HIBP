package server

import (
	"fmt"
	"net/http"
	"strings"
	"time"
)

type hostMaintenanceRequest struct {
	HostIDs []string `json:"host_ids"`
	Minutes int      `json:"minutes"`
	Until   string   `json:"until"`
	Reason  string   `json:"reason"`
	Global  bool     `json:"global"`
}

func normalizeMaintenanceHostIDs(ids []string) []string {
	seen := make(map[string]bool, len(ids))
	result := make([]string, 0, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		result = append(result, id)
		if len(result) >= 500 {
			break
		}
	}
	return result
}

func (s *Server) handleSetHostMaintenance(w http.ResponseWriter, r *http.Request) {
	var request hostMaintenanceRequest
	if err := decodeJSON(w, r, &request); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	reason := strings.TrimSpace(request.Reason)
	if len(reason) > 200 {
		writeError(w, http.StatusBadRequest, "maintenance reason must be at most 200 characters")
		return
	}
	now := time.Now().UTC()
	var until time.Time
	if strings.TrimSpace(request.Until) != "" {
		parsed, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(request.Until))
		if err != nil {
			writeError(w, http.StatusBadRequest, "until must be an RFC3339 timestamp")
			return
		}
		until = parsed.UTC()
	} else {
		minutes := request.Minutes
		if minutes == 0 {
			minutes = 60
		}
		if minutes < 1 || minutes > 10080 {
			writeError(w, http.StatusBadRequest, "minutes must be between 1 and 10080")
			return
		}
		until = now.Add(time.Duration(minutes) * time.Minute)
	}
	if !until.After(now) {
		writeError(w, http.StatusBadRequest, "maintenance must end in the future")
		return
	}
	untilValue := until.Format(time.RFC3339Nano)
	if request.Global {
		if err := s.store.SetSetting("fleet", "monitor.maintenance_until", untilValue); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if err := s.store.SetSetting("fleet", "monitor.maintenance_reason", reason); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		_ = s.store.AddAudit(s.auditActor(r), "host-maintenance-start", "fleet", "all",
			fmt.Sprintf("global until=%s reason=%q", untilValue, reason))
		writeJSON(w, http.StatusOK, map[string]any{
			"updated": 1, "global": true, "until": untilValue, "reason": reason,
		})
		return
	}
	hostIDs := normalizeMaintenanceHostIDs(request.HostIDs)
	if len(hostIDs) == 0 {
		writeError(w, http.StatusBadRequest, "select at least one host")
		return
	}
	for _, hostID := range hostIDs {
		if _, err := s.store.GetHost(hostID); err != nil {
			writeError(w, http.StatusNotFound, "host not found: "+hostID)
			return
		}
	}
	for _, hostID := range hostIDs {
		scope := "host:" + hostID
		if err := s.store.SetSetting(scope, "monitor.maintenance_until", untilValue); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if err := s.store.SetSetting(scope, "monitor.maintenance_reason", reason); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	_ = s.store.AddAudit(s.auditActor(r), "host-maintenance-start", "hosts", "bulk",
		fmt.Sprintf("hosts=%d until=%s reason=%q", len(hostIDs), untilValue, reason))
	writeJSON(w, http.StatusOK, map[string]any{
		"updated": len(hostIDs), "until": untilValue, "reason": reason,
	})
}

func (s *Server) handleClearHostMaintenance(w http.ResponseWriter, r *http.Request) {
	var request hostMaintenanceRequest
	if err := decodeJSON(w, r, &request); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if request.Global {
		if err := s.store.DeleteSetting("fleet", "monitor.maintenance_until"); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if err := s.store.DeleteSetting("fleet", "monitor.maintenance_reason"); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		_ = s.store.AddAudit(s.auditActor(r), "host-maintenance-end", "fleet", "all", "global")
		writeJSON(w, http.StatusOK, map[string]any{"cleared": 1, "global": true})
		return
	}
	hostIDs := normalizeMaintenanceHostIDs(request.HostIDs)
	if len(hostIDs) == 0 {
		writeError(w, http.StatusBadRequest, "select at least one host")
		return
	}
	cleared := 0
	for _, hostID := range hostIDs {
		if _, err := s.store.GetHost(hostID); err != nil {
			writeError(w, http.StatusNotFound, "host not found: "+hostID)
			return
		}
	}
	for _, hostID := range hostIDs {
		scope := "host:" + hostID
		if err := s.store.DeleteSetting(scope, "monitor.maintenance_until"); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if err := s.store.DeleteSetting(scope, "monitor.maintenance_reason"); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		cleared++
	}
	_ = s.store.AddAudit(s.auditActor(r), "host-maintenance-end", "hosts", "bulk",
		fmt.Sprintf("hosts=%d", cleared))
	writeJSON(w, http.StatusOK, map[string]any{"cleared": cleared})
}
