package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/crypt0rr/tailstate/internal/model"
	"github.com/crypt0rr/tailstate/internal/store"
)

func (s *Server) history(w http.ResponseWriter, r *http.Request) {
	csrf, ok := s.requireAuth(w, r, false)
	if !ok {
		return
	}
	filter := historyFilter(r)
	history, err := s.store.ListHistory(r.Context(), filter)
	if err != nil {
		http.Error(w, "load history", http.StatusInternalServerError)
		return
	}
	data := pageData{
		CSRF:              csrf,
		History:           history,
		HistoryFilter:     filter,
		HistoryCollectors: knownCollectors(),
		HistoryEventTypes: []string{"created", "changed", "removed"},
		HistorySeverities: []string{string(model.SeverityHigh), string(model.SeverityMedium), string(model.SeverityLow)},
		Error:             historyFilterError(r),
	}
	data.HistoryFrom, data.HistoryTo = historyDateValues(filter)
	data.EvidenceSigningKeyID, _ = s.store.EvidenceSigningKeyID(r.Context())
	if history.HasNext {
		data.HistoryNextURL = historyURL(filter, history.NextCursor)
	}
	if history.HasPrev {
		data.HistoryPrevURL = historyNewerURL(filter, history.PrevCursor)
	}
	data.HistorySkipped = historySkipped(filter, history.SkippedBatches)
	data.HistoryExportURL = historyExportURL(filter)
	data.HistoryExportFields = historyExportFields(filter)
	s.render(w, "history", data)
}

func (s *Server) historyExport(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAuth(w, r, false); !ok {
		return
	}
	if problems := evidenceQueryProblems(url.ParseQuery(r.URL.RawQuery)); len(problems) > 0 {
		http.Error(w, "history export refused: "+strings.Join(problems, " "), http.StatusBadRequest)
		return
	}
	filter := evidenceExportFilter(r)
	pack, err := s.store.ExportEvidencePack(r.Context(), filter)
	if err != nil {
		var tooLarge *store.EvidenceBatchTooLargeError
		if errors.As(err, &tooLarge) {
			http.Error(w, fmt.Sprintf("history export is too large: batch %[1]d alone exceeds the evidence pack size limit. To export the older batches without it, enter %[1]d as the next cursor under \"Download next part\" on the History page. To export part of batch %[1]d, narrow the filters, for example to one collector or resource; this helps only while the batch's complete ledger payload fits in a pack.", tooLarge.BatchID), http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "export history", http.StatusInternalServerError)
		return
	}
	filename := "tailstate-drift-evidence-" + time.Now().UTC().Format("20060102T150405Z")
	var part struct {
		Truncated  bool  `json:"truncated"`
		NextCursor int64 `json:"next_cursor"`
	}
	if err := json.Unmarshal(pack, &part); err == nil && part.Truncated && part.NextCursor > 0 {
		// A partial pack names its continuation cursor in the file name and
		// in headers, so the operator (or a script following rel="next") can
		// request the next part with the same filters.
		next := strconv.FormatInt(part.NextCursor, 10)
		filename += "-next-" + next
		w.Header().Set("X-TailState-Evidence-Next-Cursor", next)
		w.Header().Set("Link", "<"+historyExportPartURL(filter, part.NextCursor, filter.Limit)+`>; rel="next"`)
	}
	filename += ".json"
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(pack)
}

// historyDateLayout is the format of the History page's from/to date
// filters (an HTML date input). Dates are whole UTC days; "to" is inclusive.
const historyDateLayout = "2006-01-02"

// evidenceExportFilter is the History filter for an evidence pack, shared by
// the History download and the API. Exports default to the largest pack; a
// smaller positive "limit" is honored so a script can request smaller parts.
func evidenceExportFilter(r *http.Request) store.HistoryFilter {
	filter := historyFilter(r)
	filter.Limit = 0
	if limit, ok := historyLimit(r.URL.Query().Get("limit")); ok {
		filter.Limit = limit
	}
	return filter
}

// maxHistoryLimit is the largest number of batches in one API history page or
// evidence pack.
const maxHistoryLimit = 100

// historyLimit parses a "limit" value. A limit above the maximum, however
// large, is reduced to it.
func historyLimit(value string) (int, bool) {
	limit, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil && !errors.Is(err, strconv.ErrRange) {
		return 0, false
	}
	return min(limit, maxHistoryLimit), limit > 0
}

// historyID parses a batch ID or cursor value of at least minimum.
func historyID(value string, minimum int64) (int64, bool) {
	id, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
	return id, err == nil && id >= minimum
}

func historyFilter(r *http.Request) store.HistoryFilter {
	query := r.URL.Query()
	filter := store.HistoryFilter{
		Collector:  strings.TrimSpace(query.Get("collector")),
		EventType:  strings.TrimSpace(query.Get("event_type")),
		ResourceID: strings.TrimSpace(query.Get("resource")),
		Limit:      20,
	}
	if cursor, ok := historyID(query.Get("cursor"), 0); ok {
		filter.Cursor = cursor
	}
	if batch, ok := historyID(query.Get("batch"), 1); ok {
		filter.BatchID = batch
	}
	if severity, ok := model.ParseSeverity(query.Get("severity")); ok {
		filter.Severity = string(severity)
	}
	if after, ok := historyID(query.Get("after"), 0); ok && filter.Cursor == 0 {
		filter.After = after
	}
	if from, err := time.Parse(historyDateLayout, strings.TrimSpace(query.Get("from"))); err == nil {
		filter.From = from
	}
	if to, err := time.Parse(historyDateLayout, strings.TrimSpace(query.Get("to"))); err == nil {
		// The bound after 9999-12-31 would be in the year 10000, which sorts
		// before every stored time because times are compared as text. No
		// stored change is later than that day, so the range stays open.
		if until := to.AddDate(0, 0, 1); until.Year() <= 9999 {
			filter.Until = until
		}
	}
	return filter
}

// historyQueryProblems explains each filter or paging value that is present
// but not valid. historyFilter ignores such a value. The API refuses it,
// because a client would otherwise silently receive more than it asked for.
// An empty value counts as absent: the History form submits every field.
//
// parseErr is the error of url.ParseQuery, which leaves out a value that it
// cannot decode, such as "severity=high%". Without it that value would look
// absent.
func historyQueryProblems(query url.Values, parseErr error) []string {
	var problems []string
	if parseErr != nil {
		problems = append(problems, "The query string has a value that cannot be decoded; write % as %25 and ; as %3B.")
	}
	check := func(name, want string, valid func(value string) bool) {
		if value := strings.TrimSpace(query.Get(name)); value != "" && !valid(value) {
			problems = append(problems, "The "+name+" value must be "+want+".")
		}
	}
	for _, name := range []string{"from", "to"} {
		check(name, "a date in the YYYY-MM-DD format", func(value string) bool {
			_, err := time.Parse(historyDateLayout, value)
			return err == nil
		})
	}
	check("severity", "high, medium, or low", func(value string) bool {
		_, ok := model.ParseSeverity(value)
		return ok
	})
	check("batch", "a batch ID of 1 or more", func(value string) bool {
		_, ok := historyID(value, 1)
		return ok
	})
	for _, name := range []string{"cursor", "after"} {
		check(name, "a batch ID, or 0 to start at the newest batch", func(value string) bool {
			_, ok := historyID(value, 0)
			return ok
		})
	}
	check("limit", "a whole number of 1 or more", func(value string) bool {
		_, ok := historyLimit(value)
		return ok
	})
	return problems
}

// evidenceQueryProblems is historyQueryProblems for an evidence export. An
// export only pages towards older batches, so it refuses "after" instead of
// ignoring it. The value 0 asks for nothing and stays valid.
func evidenceQueryProblems(query url.Values, parseErr error) []string {
	after := strings.TrimSpace(query.Get("after"))
	query.Del("after")
	problems := historyQueryProblems(query, parseErr)
	if after != "" && after != "0" {
		problems = append(problems, "An evidence export does not support the after value; use cursor to page towards older batches.")
	}
	return problems
}

// historyFilterError tells a History page user which values historyFilter
// ignored, and that a reversed date range cannot match anything.
func historyFilterError(r *http.Request) string {
	query, parseErr := url.ParseQuery(r.URL.RawQuery)
	messages := historyQueryProblems(query, parseErr)
	if len(messages) > 0 {
		messages = append(messages, "Values that are not valid were ignored.")
	}
	from, fromErr := time.Parse(historyDateLayout, strings.TrimSpace(query.Get("from")))
	to, toErr := time.Parse(historyDateLayout, strings.TrimSpace(query.Get("to")))
	if fromErr == nil && toErr == nil && to.Before(from) {
		messages = append(messages, "The end date is before the start date, so no changes can match.")
	}
	return strings.Join(messages, " ")
}

// historyDateValues returns the from/to form values for a filter.
func historyDateValues(filter store.HistoryFilter) (string, string) {
	var from, to string
	if !filter.From.IsZero() {
		from = filter.From.UTC().Format(historyDateLayout)
	}
	if !filter.Until.IsZero() {
		to = filter.Until.UTC().AddDate(0, 0, -1).Format(historyDateLayout)
	}
	return from, to
}

// historyQuery encodes the filters shared by page links and exports.
func historyQuery(filter store.HistoryFilter) url.Values {
	values := url.Values{}
	if filter.BatchID > 0 {
		values.Set("batch", strconv.FormatInt(filter.BatchID, 10))
	}
	if filter.Collector != "" {
		values.Set("collector", filter.Collector)
	}
	if filter.EventType != "" {
		values.Set("event_type", filter.EventType)
	}
	if filter.ResourceID != "" {
		values.Set("resource", filter.ResourceID)
	}
	if filter.Severity != "" {
		values.Set("severity", filter.Severity)
	}
	from, to := historyDateValues(filter)
	if from != "" {
		values.Set("from", from)
	}
	if to != "" {
		values.Set("to", to)
	}
	return values
}

// historyURL links to the page of batches older than cursor.
func historyURL(filter store.HistoryFilter, cursor int64) string {
	values := historyQuery(filter)
	values.Set("cursor", strconv.FormatInt(cursor, 10))
	return "/history?" + values.Encode()
}

// historyNewerURL links to the page of batches newer than after.
func historyNewerURL(filter store.HistoryFilter, after int64) string {
	values := historyQuery(filter)
	values.Set("after", strconv.FormatInt(after, 10))
	return "/history?" + values.Encode()
}

// historySkippedBatch is a batch that is too large for one History page. URL
// opens that batch alone with the active filters, so it can be narrowed; it is
// empty when the page already shows only that batch.
type historySkippedBatch struct {
	ID  int64
	URL string
}

func historySkipped(filter store.HistoryFilter, ids []int64) []historySkippedBatch {
	skipped := make([]historySkippedBatch, 0, len(ids))
	for _, id := range ids {
		batch := historySkippedBatch{ID: id}
		if filter.BatchID == 0 {
			single := filter
			single.BatchID = id
			batch.URL = "/history?" + historyQuery(single).Encode()
		}
		skipped = append(skipped, batch)
	}
	return skipped
}

// historyExportPartURL requests the evidence pack part that follows a
// partial pack whose next_cursor is cursor, keeping the same filters.
func historyExportPartURL(filter store.HistoryFilter, cursor int64, limit int) string {
	values := historyQuery(filter)
	values.Set("cursor", strconv.FormatInt(cursor, 10))
	if limit > 0 {
		values.Set("limit", strconv.Itoa(limit))
	}
	return "/history/export?" + values.Encode()
}

// historyExportField is a hidden form field that carries a History filter
// into the "Download next part" form.
type historyExportField struct {
	Name  string
	Value string
}

func historyExportFields(filter store.HistoryFilter) []historyExportField {
	values := historyQuery(filter)
	names := make([]string, 0, len(values))
	for name := range values {
		names = append(names, name)
	}
	sort.Strings(names)
	fields := make([]historyExportField, 0, len(names))
	for _, name := range names {
		fields = append(fields, historyExportField{Name: name, Value: values.Get(name)})
	}
	return fields
}

func historyExportURL(filter store.HistoryFilter) string {
	values := historyQuery(filter)
	if filter.Cursor > 0 {
		values.Set("cursor", strconv.FormatInt(filter.Cursor, 10))
	}
	if encoded := values.Encode(); encoded != "" {
		return "/history/export?" + encoded
	}
	return "/history/export"
}
