package keyissuer

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
)

const maxWebhookBodyBytes = 16 * 1024

// WebhookConfig configures the HTTP key-issuing endpoint.
type WebhookConfig struct {
	Token             string
	AllowedRequesters []string
}

// WebhookHandler serves POST /bot/issue-key for external bots (such as OpenClaw / WeChat).
type WebhookHandler struct {
	service *Service
	token   []byte
	allowed map[string]struct{}
}

type webhookIssueRequest struct {
	Requester  string `json:"requester"`
	Hostname   string `json:"hostname"`
	TTL        string `json:"ttl"`
	TTLSeconds int64  `json:"ttl_seconds"`
	Note       string `json:"note"`
}

type webhookErrorResponse struct {
	Error             string `json:"error"`
	RetryAfterSeconds int64  `json:"retry_after_seconds,omitempty"`
}

// NewWebhookHandler constructs an authenticated HTTP handler for issuing one-time keys.
func NewWebhookHandler(service *Service, cfg WebhookConfig) *WebhookHandler {
	allowed := make(map[string]struct{}, len(cfg.AllowedRequesters))
	for _, r := range cfg.AllowedRequesters {
		trimmed := strings.TrimSpace(r)
		if trimmed != "" {
			allowed[trimmed] = struct{}{}
		}
	}

	return &WebhookHandler{
		service: service,
		token:   []byte(cfg.Token),
		allowed: allowed,
	}
}

// ServeHTTP handles POST /bot/issue-key.
func (h *WebhookHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")

	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeJSON(w, http.StatusMethodNotAllowed, webhookErrorResponse{
			Error: "method not allowed; use POST",
		})

		return
	}

	if !h.authorized(r) {
		log.Warn().
			Str("component", "key_issuer").
			Str("channel", "webhook").
			Str("remote_addr", r.RemoteAddr).
			Msg("rejected webhook key request with invalid token")
		writeJSON(w, http.StatusUnauthorized, webhookErrorResponse{
			Error: "unauthorized",
		})

		return
	}

	var payload webhookIssueRequest

	body, err := io.ReadAll(io.LimitReader(r.Body, maxWebhookBodyBytes+1))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, webhookErrorResponse{
			Error: "failed to read request body",
		})

		return
	}

	if len(body) > maxWebhookBodyBytes {
		writeJSON(w, http.StatusRequestEntityTooLarge, webhookErrorResponse{
			Error: "request body too large",
		})

		return
	}

	if len(strings.TrimSpace(string(body))) > 0 {
		err := json.Unmarshal(body, &payload)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, webhookErrorResponse{
				Error: "invalid JSON body",
			})

			return
		}
	}

	requester := strings.TrimSpace(payload.Requester)
	if requester == "" {
		requester = "webhook"
	}

	if len(h.allowed) > 0 {
		if _, ok := h.allowed[requester]; !ok {
			log.Warn().
				Str("component", "key_issuer").
				Str("channel", "webhook").
				Str("requester", requester).
				Msg("rejected webhook key request from disallowed requester")
			writeJSON(w, http.StatusForbidden, webhookErrorResponse{
				Error: "requester is not in allowed_requesters",
			})

			return
		}
	}

	var requestedTTL time.Duration

	switch {
	case strings.TrimSpace(payload.TTL) != "":
		d, err := time.ParseDuration(strings.TrimSpace(payload.TTL))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, webhookErrorResponse{
				Error: "invalid ttl duration format (use e.g. 15m or 1h)",
			})

			return
		}

		requestedTTL = d
	case payload.TTLSeconds > 0:
		requestedTTL = time.Duration(payload.TTLSeconds) * time.Second
	case payload.TTLSeconds < 0:
		writeJSON(w, http.StatusBadRequest, webhookErrorResponse{
			Error: "ttl_seconds must be positive",
		})

		return
	}

	issued, err := h.service.Issue(r.Context(), IssueRequest{
		Channel:   "webhook",
		Requester: requester,
		Hostname:  payload.Hostname,
		TTL:       requestedTTL,
		Note:      payload.Note,
	})
	if err != nil {
		if rlErr, ok := errors.AsType[*RateLimitError](err); ok {
			secs := max(int64(math.Ceil(rlErr.RetryAfter.Seconds())), 1)
			w.Header().Set("Retry-After", strconv.FormatInt(secs, 10))
			writeJSON(w, http.StatusTooManyRequests, webhookErrorResponse{
				Error:             rlErr.Error(),
				RetryAfterSeconds: secs,
			})

			return
		}

		if errors.Is(err, ErrInvalidHostname) || errors.Is(err, ErrInvalidTTL) {
			writeJSON(w, http.StatusBadRequest, webhookErrorResponse{
				Error: err.Error(),
			})

			return
		}

		writeJSON(w, http.StatusInternalServerError, webhookErrorResponse{
			Error: "failed to issue one-time key",
		})

		return
	}

	writeJSON(w, http.StatusOK, issued)
}

func (h *WebhookHandler) authorized(r *http.Request) bool {
	if len(h.token) == 0 {
		return false
	}

	provided := strings.TrimSpace(r.Header.Get("X-Issuer-Token"))
	if provided == "" {
		authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
		if len(authHeader) > len("Bearer ") &&
			strings.EqualFold(authHeader[:len("Bearer ")], "Bearer ") {
			provided = strings.TrimSpace(authHeader[len("Bearer "):])
		}
	}

	if provided == "" {
		return false
	}

	return subtle.ConstantTimeCompare([]byte(provided), h.token) == 1
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	raw, err := json.Marshal(payload)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)

		return
	}

	w.WriteHeader(status)

	_, _ = w.Write(append(raw, '\n'))
}
