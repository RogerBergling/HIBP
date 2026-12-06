package server

import (
	"encoding/csv"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

const maxWebMonitorImport = 500

type webMonitorImportRequest struct {
	Data               string   `json:"data"`
	URLs               []string `json:"urls"`
	IntervalSeconds    *int     `json:"interval_seconds"`
	WarningMS          *float64 `json:"warning_ms"`
	CriticalMS         *float64 `json:"critical_ms"`
	RepeatMinutes      *int     `json:"repeat_minutes"`
	CooldownMinutes    *int     `json:"cooldown_minutes"`
	InsecureSkipVerify bool     `json:"insecure_skip_verify"`
	DryRun             bool     `json:"dry_run"`
}

type webMonitorImportItem struct {
	URL       string `json:"url"`
	Name      string `json:"name,omitempty"`
	Action    string `json:"action"`
	Error     string `json:"error,omitempty"`
	MonitorID string `json:"monitor_id,omitempty"`
}

type webMonitorImportResponse struct {
	DryRun  bool                   `json:"dry_run"`
	Created int                    `json:"created"`
	Skipped int                    `json:"skipped"`
	Errors  int                    `json:"errors"`
	Items   []webMonitorImportItem `json:"items"`
}

type webMonitorImportEntry struct {
	Name string
	URL  string
}

// normalizeWebMonitorURL accepts bare hostnames as HTTPS URLs, removes
// fragments and a root trailing slash, and rejects credentials and non-HTTP
// schemes. The normalized form is used for duplicate detection and storage.
func normalizeWebMonitorURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("empty URL")
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("invalid URL: %w", err)
	}
	parsed.Scheme = strings.ToLower(parsed.Scheme)
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", errors.New("URL must use http:// or https://")
	}
	if parsed.User != nil {
		return "", errors.New("URL must not contain credentials")
	}
	if parsed.Host == "" {
		return "", errors.New("URL is missing a host")
	}
	parsed.Host = strings.ToLower(parsed.Host)
	parsed.Fragment = ""
	if parsed.Path == "/" {
		parsed.Path = ""
	}
	return parsed.String(), nil
}

func webMonitorName(normalized string) string {
	parsed, err := url.Parse(normalized)
	if err != nil {
		return normalized
	}
	name := parsed.Host
	path := strings.TrimSuffix(parsed.EscapedPath(), "/")
	if path != "" {
		name += path
	}
	if parsed.RawQuery != "" {
		name += "?" + parsed.RawQuery
	}
	if len(name) > 120 {
		name = name[:117] + "..."
	}
	return name
}

func uniqueWebMonitorName(name string, used map[string]bool) string {
	base := name
	if base == "" {
		base = "Web monitor"
	}
	candidate := base
	for index := 2; used[candidate]; index++ {
		suffix := fmt.Sprintf(" (%d)", index)
		prefix := base
		if len(prefix)+len(suffix) > 120 {
			prefix = prefix[:120-len(suffix)]
		}
		candidate = prefix + suffix
	}
	used[candidate] = true
	return candidate
}

// parseWebMonitorImportData accepts one URL per line, optional "Name,URL" CSV
// records, and lines beginning with # as comments.
func parseWebMonitorImportData(data string) []webMonitorImportEntry {
	reader := csv.NewReader(strings.NewReader(data))
	reader.FieldsPerRecord = -1
	reader.TrimLeadingSpace = true
	reader.LazyQuotes = true
	records, err := reader.ReadAll()
	if err != nil {
		records = nil
		for _, line := range strings.Split(data, "\n") {
			records = append(records, []string{line})
		}
	}
	entries := make([]webMonitorImportEntry, 0, len(records))
	for recordIndex, record := range records {
		if len(record) == 0 {
			continue
		}
		if recordIndex == 0 {
			first := strings.ToLower(strings.TrimSpace(record[0]))
			second := ""
			if len(record) > 1 {
				second = strings.ToLower(strings.TrimSpace(record[1]))
			}
			if (first == "url" && second == "") || (first == "name" && second == "url") ||
				(first == "url" && second == "name") {
				continue
			}
		}
		line := strings.TrimSpace(strings.Join(record, ","))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		entry := webMonitorImportEntry{URL: strings.TrimSpace(record[0])}
		if len(record) > 1 {
			first := strings.TrimSpace(record[0])
			firstHasScheme := strings.HasPrefix(strings.ToLower(first), "http://") ||
				strings.HasPrefix(strings.ToLower(first), "https://")
			if firstHasScheme {
				// Rejoin a URL that itself contained a comma.
				entry.URL = strings.TrimSpace(strings.Join(record, ","))
			} else {
				for index := 1; index < len(record); index++ {
					value := strings.TrimSpace(strings.Join(record[index:], ","))
					if strings.Contains(value, "://") || strings.Contains(value, ".") {
						entry.Name = strings.TrimSpace(strings.Join(record[:index], ","))
						entry.URL = value
						break
					}
				}
				if entry.URL == first && len(record) > 1 {
					entry.URL = strings.TrimSpace(record[len(record)-1])
					entry.Name = strings.TrimSpace(strings.Join(record[:len(record)-1], ","))
				}
			}
		}
		if entry.Name == "#" || strings.HasPrefix(entry.Name, "#") {
			continue
		}
		entries = append(entries, entry)
	}
	return entries
}

func (s *Server) handleImportWebMonitors(w http.ResponseWriter, r *http.Request) {
	var request webMonitorImportRequest
	if err := decodeJSON(w, r, &request); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	interval := 60
	if request.IntervalSeconds != nil {
		interval = *request.IntervalSeconds
	}
	if interval < 30 || interval > 86400 {
		writeError(w, http.StatusBadRequest, "interval_seconds must be between 30 and 86400")
		return
	}
	warning := 400.0
	if request.WarningMS != nil {
		warning = *request.WarningMS
	}
	critical := 500.0
	if request.CriticalMS != nil {
		critical = *request.CriticalMS
	}
	if warning < 0 || critical < 0 || (critical > 0 && warning > critical) {
		writeError(w, http.StatusBadRequest, "latency thresholds must be 0 or 0 <= warning <= critical")
		return
	}
	repeat := 60
	if request.RepeatMinutes != nil {
		repeat = *request.RepeatMinutes
	}
	cooldown := 15
	if request.CooldownMinutes != nil {
		cooldown = *request.CooldownMinutes
	}
	if repeat < 0 || repeat > 10080 || cooldown < 0 || cooldown > 1440 {
		writeError(w, http.StatusBadRequest, "repeat/cooldown minutes are out of range")
		return
	}
	var entries []webMonitorImportEntry
	if len(request.URLs) > 0 {
		for _, value := range request.URLs {
			entries = append(entries, webMonitorImportEntry{URL: value})
		}
	} else {
		entries = parseWebMonitorImportData(request.Data)
	}
	if len(entries) == 0 {
		writeError(w, http.StatusBadRequest, "no web URLs were provided")
		return
	}
	if len(entries) > maxWebMonitorImport {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("at most %d URLs can be imported at once", maxWebMonitorImport))
		return
	}

	existingMonitors, err := s.store.ListMonitors()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	existingTargets := make(map[string]bool)
	usedNames := make(map[string]bool)
	for _, monitor := range existingMonitors {
		usedNames[monitor.Name] = true
		if monitor.Type != "http" {
			continue
		}
		normalized, err := normalizeWebMonitorURL(monitor.Target)
		if err != nil {
			normalized = strings.TrimSpace(monitor.Target)
		}
		existingTargets[normalized] = true
	}

	response := webMonitorImportResponse{
		DryRun: request.DryRun,
		Items:  make([]webMonitorImportItem, 0, len(entries)),
	}
	seen := make(map[string]bool)
	for _, entry := range entries {
		item := webMonitorImportItem{URL: strings.TrimSpace(entry.URL)}
		normalized, err := normalizeWebMonitorURL(entry.URL)
		if err != nil {
			item.Action = "invalid"
			item.Error = err.Error()
			response.Errors++
			response.Items = append(response.Items, item)
			continue
		}
		item.URL = normalized
		name := strings.TrimSpace(entry.Name)
		if name == "" {
			name = webMonitorName(normalized)
		}
		if len(name) > 120 {
			name = name[:117] + "..."
		}
		item.Name = name
		if seen[normalized] {
			item.Action = "duplicate"
			response.Skipped++
			response.Items = append(response.Items, item)
			continue
		}
		seen[normalized] = true
		if existingTargets[normalized] {
			item.Action = "exists"
			response.Skipped++
			response.Items = append(response.Items, item)
			continue
		}
		item.Name = uniqueWebMonitorName(name, usedNames)
		if request.DryRun {
			item.Action = "create"
			response.Created++
			response.Items = append(response.Items, item)
			continue
		}
		monitor, err := s.validateMonitor(monitorRequest{
			Name: item.Name, Type: "http", Target: normalized,
			Warning: warning, Critical: critical,
			IntervalSeconds: interval, RepeatMinutes: repeat, CooldownMinutes: cooldown,
			Enabled: true, InsecureSkipVerify: request.InsecureSkipVerify,
		}, "")
		if err != nil {
			item.Action = "invalid"
			item.Error = err.Error()
			response.Errors++
			response.Items = append(response.Items, item)
			continue
		}
		created, err := s.store.CreateMonitor(monitor)
		if err != nil {
			item.Action = "invalid"
			item.Error = err.Error()
			response.Errors++
			response.Items = append(response.Items, item)
			continue
		}
		item.Action = "created"
		item.MonitorID = created.ID
		response.Created++
		response.Items = append(response.Items, item)
	}
	if response.Created > 0 && !request.DryRun {
		_ = s.store.AddAudit(s.auditActor(r), "monitor-import", "monitors", "web",
			fmt.Sprintf("created=%d skipped=%d errors=%d", response.Created, response.Skipped, response.Errors))
	}
	writeJSON(w, http.StatusOK, response)
}
