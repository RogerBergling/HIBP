package store

import (
	"errors"
	"strings"

	"github.com/RogerBergling/hibp/internal/crypto"
)

// HostEvent is one normalized monitoring/security event. Raw log lines are
// intentionally bounded and stored only in this redacted shape.
type HostEvent struct {
	ID                  int64  `json:"id"`
	HostID              string `json:"host_id"`
	EventID             string `json:"event_id"`
	Source              string `json:"source"`
	Category            string `json:"category"`
	Severity            string `json:"severity"`
	Unit                string `json:"unit,omitempty"`
	Username            string `json:"username,omitempty"`
	RemoteIP            string `json:"remote_ip,omitempty"`
	Message             string `json:"message,omitempty"`
	OccurredAt          string `json:"occurred_at"`
	ReceivedAt          string `json:"received_at"`
	OriginalCategory    string `json:"original_category,omitempty"`
	OriginalSeverity    string `json:"original_severity,omitempty"`
	PolicyID            string `json:"policy_id,omitempty"`
	PolicyName          string `json:"policy_name,omitempty"`
	Suppressed          bool   `json:"suppressed"`
	Guardrail           bool   `json:"guardrail"`
	AcknowledgedAt      string `json:"acknowledged_at,omitempty"`
	AcknowledgedBy      string `json:"acknowledged_by,omitempty"`
	AcknowledgementNote string `json:"acknowledgement_note,omitempty"`
}

func (s *Store) AddHostEvents(hostID string, events []HostEvent) error {
	if hostID == "" {
		return errors.New("host id is required")
	}
	if len(events) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	now := crypto.Now()
	for _, event := range events {
		event.EventID = strings.TrimSpace(event.EventID)
		if event.EventID == "" {
			continue
		}
		if event.Source == "" {
			event.Source = "unknown"
		}
		if event.Category == "" {
			event.Category = "log"
		}
		if event.Category == "auth_failure" {
			// Authentication failures are critical regardless of which
			// collector or device produced the event. A policy may never
			// suppress or downgrade them.
			event.Severity = "critical"
			event.Suppressed = false
			event.Guardrail = true
		}
		if event.Category == "security_threat" {
			// Security threats are always critical and cannot be suppressed.
			event.Severity = "critical"
			event.Suppressed = false
			event.Guardrail = true
		}
		if event.Severity == "" {
			event.Severity = "info"
		}
		if event.Guardrail {
			// Guardrailed events are never suppressed, even if a caller
			// bypassed the policy engine.
			event.Suppressed = false
		}
		if event.OccurredAt == "" {
			event.OccurredAt = now
		}
		if event.Message == "" {
			event.Message = "event without message"
		}
		if len(event.Message) > 4096 {
			event.Message = event.Message[:4096]
		}
		suppressed := 0
		if event.Suppressed {
			suppressed = 1
		}
		guardrail := 0
		if event.Guardrail {
			guardrail = 1
		}
		if _, err := tx.Exec(`INSERT OR IGNORE INTO host_events
			(host_id,event_id,source,category,severity,unit,username,remote_ip,message,occurred_at,received_at,
			 original_category,original_severity,policy_id,policy_name,suppressed,guardrail,
			 acknowledged_at,acknowledged_by,acknowledgement_note)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			hostID, event.EventID, event.Source, event.Category, event.Severity,
			event.Unit, event.Username, event.RemoteIP, event.Message, event.OccurredAt, now,
			event.OriginalCategory, event.OriginalSeverity, event.PolicyID, event.PolicyName,
			suppressed, guardrail, event.AcknowledgedAt, event.AcknowledgedBy, event.AcknowledgementNote); err != nil {
			_ = tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) ListHostEvents(limit int) ([]HostEvent, error) {
	return s.ListHostEventsQuery(limit, HostEventFilter{})
}

// HostLastSyslog returns the most recent accepted syslog timestamp per host.
// It is independent of the bounded event list, so a noisy host cannot hide
// another host's syslog activity.
func (s *Store) HostLastSyslog() (map[string]string, error) {
	rows, err := s.db.Query(`SELECT host_id,MAX(occurred_at) FROM host_events
		WHERE source='syslog' GROUP BY host_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	last := make(map[string]string)
	for rows.Next() {
		var hostID, occurredAt string
		if err := rows.Scan(&hostID, &occurredAt); err != nil {
			return nil, err
		}
		if hostID != "" && occurredAt != "" {
			last[hostID] = occurredAt
		}
	}
	return last, rows.Err()
}

// HostEventFilter selects retained events for the dashboard. HostIDs can be
// included or excluded; an empty list covers all hosts.
type HostEventFilter struct {
	Since             string
	Severity          string
	IncludeSuppressed bool
	HostIDs           []string
	ExcludeHosts      bool
}

func hostEventClauses(filter HostEventFilter, withSeverity bool) ([]string, []any) {
	clauses := make([]string, 0, 4)
	args := []any{}
	if filter.Since != "" {
		clauses = append(clauses, "occurred_at>=?")
		args = append(args, filter.Since)
	}
	if withSeverity && filter.Severity != "" {
		clauses = append(clauses, "severity=?")
		args = append(args, filter.Severity)
	}
	if !filter.IncludeSuppressed {
		clauses = append(clauses, "suppressed=0")
	}
	if len(filter.HostIDs) > 0 {
		seen := make(map[string]bool, len(filter.HostIDs))
		hostIDs := make([]string, 0, len(filter.HostIDs))
		for _, hostID := range filter.HostIDs {
			hostID = strings.TrimSpace(hostID)
			if hostID == "" || seen[hostID] {
				continue
			}
			seen[hostID] = true
			hostIDs = append(hostIDs, hostID)
		}
		if len(hostIDs) > 0 {
			placeholders := make([]string, len(hostIDs))
			for index, hostID := range hostIDs {
				placeholders[index] = "?"
				args = append(args, hostID)
			}
			operator := "IN"
			if filter.ExcludeHosts {
				operator = "NOT IN"
			}
			clauses = append(clauses, "host_id "+operator+" ("+strings.Join(placeholders, ",")+")")
		}
	}
	return clauses, args
}

func whereClause(clauses []string) string {
	if len(clauses) == 0 {
		return ""
	}
	return " WHERE " + strings.Join(clauses, " AND ")
}

// ListHostEventsFiltered optionally restricts the list to one severity so a
// dashboard severity filter can reach events older than the newest page.
// Suppressed events are excluded.
func (s *Store) ListHostEventsFiltered(limit int, since, severity string) ([]HostEvent, error) {
	return s.ListHostEventsQuery(limit, HostEventFilter{Since: since, Severity: severity})
}

// ListHostEventsFilteredIncludingSuppressed returns events with an explicit
// choice about suppressed rows. Suppressed events are always retained.
func (s *Store) ListHostEventsFilteredIncludingSuppressed(limit int, since, severity string, includeSuppressed bool) ([]HostEvent, error) {
	return s.ListHostEventsQuery(limit, HostEventFilter{
		Since: since, Severity: severity, IncludeSuppressed: includeSuppressed,
	})
}

// ListHostEventsQuery applies the dashboard window, severity, suppression, and
// host include/exclude filters.
func (s *Store) ListHostEventsQuery(limit int, filter HostEventFilter) ([]HostEvent, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	query := `SELECT id,host_id,event_id,source,category,severity,unit,username,
		remote_ip,message,occurred_at,received_at,original_category,original_severity,
		policy_id,policy_name,suppressed,guardrail,acknowledged_at,acknowledged_by,
		acknowledgement_note FROM host_events`
	clauses, args := hostEventClauses(filter, true)
	query += whereClause(clauses)
	query += " ORDER BY id DESC LIMIT ?"
	args = append(args, limit)
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	events := make([]HostEvent, 0, limit)
	for rows.Next() {
		var event HostEvent
		var suppressed, guardrail int
		if err := rows.Scan(&event.ID, &event.HostID, &event.EventID, &event.Source, &event.Category,
			&event.Severity, &event.Unit, &event.Username, &event.RemoteIP, &event.Message,
			&event.OccurredAt, &event.ReceivedAt, &event.OriginalCategory, &event.OriginalSeverity,
			&event.PolicyID, &event.PolicyName, &suppressed, &guardrail,
			&event.AcknowledgedAt, &event.AcknowledgedBy, &event.AcknowledgementNote); err != nil {
			return nil, err
		}
		event.Suppressed = suppressed == 1
		event.Guardrail = guardrail == 1
		events = append(events, event)
	}
	return events, rows.Err()
}

// HostEventSummaryItem groups events by category or host.
type HostEventSummaryItem struct {
	Name     string `json:"name"`
	Total    int    `json:"total"`
	Critical int    `json:"critical"`
	Warning  int    `json:"warning"`
}

// HostEventSummary powers the security dashboard. Counts cover the requested
// time window, not just the bounded event list.
type HostEventSummary struct {
	Total                int                    `json:"total"`
	Critical             int                    `json:"critical"`
	Warning              int                    `json:"warning"`
	Info                 int                    `json:"info"`
	Other                int                    `json:"other"`
	Suppressed           int                    `json:"suppressed"`
	Acknowledged         int                    `json:"acknowledged"`
	AcknowledgedCritical int                    `json:"acknowledged_critical"`
	AcknowledgedWarning  int                    `json:"acknowledged_warning"`
	AcknowledgedInfo     int                    `json:"acknowledged_info"`
	AcknowledgedOther    int                    `json:"acknowledged_other"`
	LastOccurredAt       string                 `json:"last_occurred_at"`
	LastCritical         string                 `json:"last_critical"`
	LastWarning          string                 `json:"last_warning"`
	LastInfo             string                 `json:"last_info"`
	Categories           []HostEventSummaryItem `json:"categories"`
	Hosts                []HostEventSummaryItem `json:"hosts"`
}

// SummarizeHostEvents aggregates visible events for the security dashboard.
// Suppressed events are excluded.
func (s *Store) SummarizeHostEvents(since string) (HostEventSummary, error) {
	return s.SummarizeHostEventsIncludingSuppressed(since, false)
}

// SummarizeHostEventsIncludingSuppressed aggregates events and reports how many
// suppressed events are retained. An empty since value covers every retained
// event.
func (s *Store) SummarizeHostEventsIncludingSuppressed(since string, includeSuppressed bool) (HostEventSummary, error) {
	return s.SummarizeHostEventsQuery(HostEventFilter{Since: since, IncludeSuppressed: includeSuppressed})
}

// SummarizeHostEventsQuery aggregates the same filtered view as the event list.
func (s *Store) SummarizeHostEventsQuery(filter HostEventFilter) (HostEventSummary, error) {
	summary := HostEventSummary{
		Categories: make([]HostEventSummaryItem, 0),
		Hosts:      make([]HostEventSummaryItem, 0),
	}
	filters, args := hostEventClauses(filter, false)
	where := whereClause(filters)
	suppressedFilter := filter
	suppressedFilter.IncludeSuppressed = true
	suppressedClauses, suppressedArgs := hostEventClauses(suppressedFilter, false)
	suppressedClauses = append(suppressedClauses, "suppressed=1")
	suppressedQuery := "SELECT COUNT(*) FROM host_events" + whereClause(suppressedClauses)
	if err := s.db.QueryRow(suppressedQuery, suppressedArgs...).Scan(&summary.Suppressed); err != nil {
		return summary, err
	}
	ackQuery := "SELECT severity,COUNT(*) FROM host_events"
	if where == "" {
		ackQuery += " WHERE acknowledged_at<>''"
	} else {
		ackQuery += where + " AND acknowledged_at<>''"
	}
	ackQuery += " GROUP BY severity"
	ackRows, err := s.db.Query(ackQuery, args...)
	if err != nil {
		return summary, err
	}
	for ackRows.Next() {
		var severity string
		var count int
		if err := ackRows.Scan(&severity, &count); err != nil {
			_ = ackRows.Close()
			return summary, err
		}
		summary.Acknowledged += count
		switch severity {
		case "critical":
			summary.AcknowledgedCritical = count
		case "warning":
			summary.AcknowledgedWarning = count
		case "info":
			summary.AcknowledgedInfo = count
		default:
			summary.AcknowledgedOther += count
		}
	}
	if err := ackRows.Close(); err != nil {
		return summary, err
	}
	rows, err := s.db.Query(`SELECT severity,COUNT(*),COALESCE(MAX(occurred_at),'')
		FROM host_events`+where+` GROUP BY severity`, args...)
	if err != nil {
		return summary, err
	}
	for rows.Next() {
		var severity, last string
		var count int
		if err := rows.Scan(&severity, &count, &last); err != nil {
			_ = rows.Close()
			return summary, err
		}
		summary.Total += count
		switch severity {
		case "critical":
			summary.Critical = count
			summary.LastCritical = last
		case "warning":
			summary.Warning = count
			summary.LastWarning = last
		case "info":
			summary.Info = count
			summary.LastInfo = last
		default:
			summary.Other += count
		}
	}
	if err := rows.Close(); err != nil {
		return summary, err
	}
	if err := s.db.QueryRow(`SELECT COALESCE(MAX(occurred_at),'') FROM host_events`+where,
		args...).Scan(&summary.LastOccurredAt); err != nil {
		return summary, err
	}
	categoryRows, err := s.db.Query(`SELECT category,COUNT(*),
		SUM(CASE WHEN severity='critical' THEN 1 ELSE 0 END),
		SUM(CASE WHEN severity='warning' THEN 1 ELSE 0 END)
		FROM host_events`+where+` GROUP BY category
		ORDER BY SUM(CASE WHEN severity='critical' THEN 1 ELSE 0 END) DESC,
		COUNT(*) DESC,category LIMIT 8`, args...)
	if err != nil {
		return summary, err
	}
	for categoryRows.Next() {
		var item HostEventSummaryItem
		if err := categoryRows.Scan(&item.Name, &item.Total, &item.Critical, &item.Warning); err != nil {
			_ = categoryRows.Close()
			return summary, err
		}
		summary.Categories = append(summary.Categories, item)
	}
	if err := categoryRows.Close(); err != nil {
		return summary, err
	}
	hostRows, err := s.db.Query(`SELECT host_id,COUNT(*),
		SUM(CASE WHEN severity='critical' THEN 1 ELSE 0 END),
		SUM(CASE WHEN severity='warning' THEN 1 ELSE 0 END)
		FROM host_events`+where+` GROUP BY host_id
		ORDER BY SUM(CASE WHEN severity='critical' THEN 1 ELSE 0 END) DESC,
		COUNT(*) DESC,host_id LIMIT 8`, args...)
	if err != nil {
		return summary, err
	}
	for hostRows.Next() {
		var item HostEventSummaryItem
		if err := hostRows.Scan(&item.Name, &item.Total, &item.Critical, &item.Warning); err != nil {
			_ = hostRows.Close()
			return summary, err
		}
		summary.Hosts = append(summary.Hosts, item)
	}
	return summary, hostRows.Close()
}

func (s *Store) CountHostEventsSince(hostID, category, since string) (int, error) {
	var count int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM host_events
		WHERE host_id=? AND category=? AND occurred_at>=? AND suppressed=0`,
		hostID, category, since).Scan(&count)
	return count, err
}

// CountHostEventsMatching counts events from a source whose message contains
// the supplied text. An empty contains value matches every event from the
// source. Suppressed events do not trigger monitors.
func (s *Store) CountHostEventsMatching(hostID, source, contains, since string) (int, error) {
	query := `SELECT COUNT(*) FROM host_events WHERE host_id=? AND occurred_at>=? AND suppressed=0`
	args := []any{hostID, since}
	if source != "" {
		query += " AND source LIKE ?"
		args = append(args, source+"%")
	}
	if contains != "" {
		query += " AND instr(lower(message), lower(?)) > 0"
		args = append(args, contains)
	}
	var count int
	err := s.db.QueryRow(query, args...).Scan(&count)
	return count, err
}

// AcknowledgeHostEvent marks one retained event as reviewed without changing
// its severity, category, suppression, or monitor behavior.
func (s *Store) AcknowledgeHostEvent(id int64, actor, note, at string) (bool, error) {
	result, err := s.db.Exec(`UPDATE host_events SET acknowledged_at=?, acknowledged_by=?,
		acknowledgement_note=? WHERE id=?`, at, actor, note, id)
	if err != nil {
		return false, err
	}
	rows, _ := result.RowsAffected()
	return rows > 0, nil
}

func (s *Store) UnacknowledgeHostEvent(id int64) (bool, error) {
	result, err := s.db.Exec(`UPDATE host_events SET acknowledged_at='', acknowledged_by='',
		acknowledgement_note='' WHERE id=?`, id)
	if err != nil {
		return false, err
	}
	rows, _ := result.RowsAffected()
	return rows > 0, nil
}

func eventIDPlaceholders(ids []int64) (string, []any) {
	seen := make(map[int64]bool, len(ids))
	args := make([]any, 0, len(ids))
	placeholders := make([]string, 0, len(ids))
	for _, id := range ids {
		if id <= 0 || seen[id] {
			continue
		}
		seen[id] = true
		placeholders = append(placeholders, "?")
		args = append(args, id)
	}
	return strings.Join(placeholders, ","), args
}

func (s *Store) AcknowledgeHostEvents(ids []int64, actor, note, at string) (int64, error) {
	placeholders, args := eventIDPlaceholders(ids)
	if placeholders == "" {
		return 0, nil
	}
	args = append([]any{at, actor, note}, args...)
	result, err := s.db.Exec(`UPDATE host_events SET acknowledged_at=?, acknowledged_by=?,
		acknowledgement_note=? WHERE id IN (`+placeholders+`)`, args...)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

func (s *Store) UnacknowledgeHostEvents(ids []int64) (int64, error) {
	placeholders, args := eventIDPlaceholders(ids)
	if placeholders == "" {
		return 0, nil
	}
	result, err := s.db.Exec(`UPDATE host_events SET acknowledged_at='', acknowledged_by='',
		acknowledgement_note='' WHERE id IN (`+placeholders+`)`, args...)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

// ClearHostEvents deletes security/service event history. An empty hostID
// clears every host. The action is audited by the caller.
func (s *Store) ClearHostEvents(hostID string) (int64, error) {
	query := "DELETE FROM host_events"
	args := []any{}
	if strings.TrimSpace(hostID) != "" {
		query += " WHERE host_id=?"
		args = append(args, hostID)
	}
	result, err := s.db.Exec(query, args...)
	if err != nil {
		return 0, err
	}
	deleted, _ := result.RowsAffected()
	return deleted, nil
}

func (s *Store) DeleteHostEventsBefore(cutoff string) error {
	_, err := s.db.Exec("DELETE FROM host_events WHERE received_at < ?", cutoff)
	return err
}

func (s *Store) DeleteHostEventsBeforeForHost(hostID, cutoff string) error {
	_, err := s.db.Exec("DELETE FROM host_events WHERE host_id=? AND received_at < ?", hostID, cutoff)
	return err
}
