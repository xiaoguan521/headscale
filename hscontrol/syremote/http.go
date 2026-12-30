package syremote

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
)

const (
	maxJSONBodyBytes   = 64 * 1024
	authRateLimitCount = 20
	authRateWindow     = time.Minute
)

// Handler exposes the SyRemote HTTP JSON API mounted under /syremote/api.
type Handler struct {
	svc        *Service
	router     chi.Router
	authLimits *ipRateLimiter
}

// NewHandler constructs an [http.Handler] for the SyRemote API.
func NewHandler(svc *Service) *Handler {
	h := &Handler{
		svc:        svc,
		authLimits: newIPRateLimiter(authRateLimitCount, authRateWindow),
	}

	r := chi.NewRouter()
	r.Get("/health", h.handleHealth)
	r.Post("/auth/register", h.handleRegister)
	r.Post("/auth/login", h.handleLogin)
	r.Get("/auth/me", h.withAuthAllowPendingPassword(h.handleMe))
	r.Post(
		"/auth/change-password",
		h.withAuthAllowPendingPassword(h.handleChangePassword),
	)

	r.Post("/devices/enroll", h.withAuth(h.handleEnrollDevice))
	r.Get("/devices", h.withAuth(h.handleListDevices))
	r.Patch("/devices/{id}", h.withAuth(h.handleRenameDevice))
	r.Delete("/devices/{id}", h.withAuth(h.handleDeleteDevice))

	r.Get("/assist/self", h.withAuth(h.handleAssistSelf))
	r.Post("/assist/config", h.withAuth(h.handleAssistConfig))
	r.Post("/assist/connect", h.withAuth(h.handleAssistConnect))
	r.Get("/assist/grants", h.withAuth(h.handleAssistGrants))
	r.Delete("/assist/grants/{id}", h.withAuth(h.handleRevokeGrant))

	r.Post("/admin/invite-codes", h.handleCreateInviteCode)
	r.Post("/admin/bind-account", h.handleBindAccount)
	r.Post("/admin/reset-password", h.handleResetPassword)

	h.router = r

	return h
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.router.ServeHTTP(w, r)
}

func (h *Handler) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, h.svc.Health())
}

func (h *Handler) handleRegister(w http.ResponseWriter, r *http.Request) {
	if !h.authLimits.allow("reg:"+clientIP(r), h.svc.now()) {
		//nolint:gosmopolitan
		writeError(w, apiErr(http.StatusTooManyRequests, "RATE_LIMITED", "请求过于频繁，请稍后再试"))

		return
	}

	var req RegisterRequest

	err := decodeJSON(w, r, &req)
	if err != nil {
		writeError(w, err)

		return
	}

	resp, err := h.svc.Register(req)
	if err != nil {
		writeError(w, err)

		return
	}

	writeJSON(w, http.StatusCreated, resp)
}

func (h *Handler) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !h.authLimits.allow("login:"+clientIP(r), h.svc.now()) {
		//nolint:gosmopolitan
		writeError(w, apiErr(http.StatusTooManyRequests, "RATE_LIMITED", "请求过于频繁，请稍后再试"))

		return
	}

	var req LoginRequest

	err := decodeJSON(w, r, &req)
	if err != nil {
		writeError(w, err)

		return
	}

	resp, err := h.svc.Login(req)
	if err != nil {
		writeError(w, err)

		return
	}

	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) handleMe(w http.ResponseWriter, _ *http.Request, acc *Account) {
	writeJSON(w, http.StatusOK, map[string]any{
		"account": h.svc.Me(acc),
	})
}

func (h *Handler) handleChangePassword(
	w http.ResponseWriter,
	r *http.Request,
	acc *Account,
) {
	var req ChangePasswordRequest

	err := decodeJSON(w, r, &req)
	if err != nil {
		writeError(w, err)

		return
	}

	resp, err := h.svc.ChangePassword(acc, req)
	if err != nil {
		writeError(w, err)

		return
	}

	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) handleEnrollDevice(
	w http.ResponseWriter,
	_ *http.Request,
	acc *Account,
) {
	resp, err := h.svc.EnrollDevice(acc)
	if err != nil {
		writeError(w, err)

		return
	}

	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) handleListDevices(
	w http.ResponseWriter,
	r *http.Request,
	acc *Account,
) {
	devices, err := h.svc.ListDevices(acc)
	if err != nil {
		writeError(w, err)

		return
	}

	// A ledger read failure is not a switch back to local enforcement.
	for i := range devices {
		d := &devices[i]
		if d.DeviceID == "" {
			continue
		}

		d.QuotaSource = "local"
		if manager := h.svc.opts.RelayQuota; manager != nil {
			d.QuotaSource = "server"

			status, e := manager.StatusContext(r.Context(), d.ID)
			if e == nil {
				d.RelayQuota = &status
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"devices": devices,
	})
}

func (h *Handler) handleRenameDevice(
	w http.ResponseWriter,
	r *http.Request,
	acc *Account,
) {
	nodeID, err := parseUintParam(r, "id")
	if err != nil {
		//nolint:gosmopolitan
		writeError(w, apiErr(http.StatusBadRequest, "INVALID_NODE_ID", "无效的设备 ID"))

		return
	}

	var req struct {
		Name        string            `json:"name"`
		DisplayName string            `json:"displayName"`
		Binding     DeviceExpectation `json:"binding"`
	}

	err = decodeJSON(w, r, &req)
	if err != nil {
		writeError(w, err)

		return
	}

	// New clients send only displayName, so a legacy server cannot rename DNS.
	if req.DisplayName == "" {
		req.DisplayName = req.Name
	}

	dev, err := h.svc.RenameDevice(acc, nodeID, req.DisplayName, req.Binding)
	if err != nil {
		writeError(w, err)

		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"device": dev,
	})
}

func (h *Handler) handleDeleteDevice(
	w http.ResponseWriter,
	r *http.Request,
	acc *Account,
) {
	nodeID, err := parseUintParam(r, "id")
	if err != nil {
		//nolint:gosmopolitan
		writeError(w, apiErr(http.StatusBadRequest, "INVALID_NODE_ID", "无效的设备 ID"))

		return
	}

	var req struct {
		Binding DeviceExpectation `json:"binding"`
	}

	err = decodeJSON(w, r, &req)
	if err != nil {
		writeError(w, err)
		return
	}

	err = h.svc.DeleteDevice(acc, nodeID, req.Binding)
	if err != nil {
		writeError(w, err)

		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *Handler) handleAssistSelf(w http.ResponseWriter, r *http.Request, acc *Account) {
	nodeID, _ := strconv.ParseUint(strings.TrimSpace(r.URL.Query().Get("nodeId")), 10, 64)
	nodeKey := strings.TrimSpace(r.URL.Query().Get("nodeKey"))

	resp, err := h.svc.GetAssistSelf(acc, nodeID, nodeKey)
	if err != nil {
		writeError(w, err)

		return
	}

	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) handleAssistConfig(
	w http.ResponseWriter,
	r *http.Request,
	acc *Account,
) {
	var req AssistConfigRequest

	err := decodeJSON(w, r, &req)
	if err != nil {
		writeError(w, err)

		return
	}

	resp, err := h.svc.UpdateAssistConfig(acc, req)
	if err != nil {
		writeError(w, err)

		return
	}

	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) handleAssistConnect(
	w http.ResponseWriter,
	r *http.Request,
	acc *Account,
) {
	if !h.authLimits.allow("assist:"+clientIP(r), h.svc.now()) {
		//nolint:gosmopolitan
		writeError(w, apiErr(http.StatusTooManyRequests, "RATE_LIMITED", "请求过于频繁，请稍后再试"))

		return
	}

	var req AssistConnectRequest

	err := decodeJSON(w, r, &req)
	if err != nil {
		writeError(w, err)

		return
	}

	resp, err := h.svc.ConnectAssist(acc, req)
	if err != nil {
		writeError(w, err)

		return
	}

	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) handleAssistGrants(
	w http.ResponseWriter,
	r *http.Request,
	acc *Account,
) {
	nodeID, _ := strconv.ParseUint(strings.TrimSpace(r.URL.Query().Get("nodeId")), 10, 64)
	nodeKey := strings.TrimSpace(r.URL.Query().Get("nodeKey"))

	grants, err := h.svc.ListAssistGrants(acc, nodeID, nodeKey)
	if err != nil {
		writeError(w, err)

		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"grants": grants,
	})
}

func (h *Handler) handleRevokeGrant(
	w http.ResponseWriter,
	r *http.Request,
	acc *Account,
) {
	grantID, err := parseUintParam(r, "id")
	if err != nil {
		//nolint:gosmopolitan
		writeError(w, apiErr(http.StatusBadRequest, "INVALID_GRANT_ID", "无效的协助连接 ID"))

		return
	}

	err = h.svc.RevokeAssistGrant(acc, grantID)
	if err != nil {
		writeError(w, err)

		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *Handler) handleCreateInviteCode(w http.ResponseWriter, r *http.Request) {
	actor, err := h.authorizeAdmin(r)
	if err != nil {
		writeError(w, err)

		return
	}

	var req CreateInviteCodeRequest

	err = decodeJSON(w, r, &req)
	if err != nil {
		writeError(w, err)

		return
	}

	row, err := h.svc.CreateInviteCode(actor, req)
	if err != nil {
		writeError(w, err)

		return
	}

	writeJSON(w, http.StatusCreated, row)
}

func (h *Handler) handleResetPassword(w http.ResponseWriter, r *http.Request) {
	_, err := h.authorizeAdmin(r)
	if err != nil {
		writeError(w, err)

		return
	}

	var req ResetPasswordRequest

	err = decodeJSON(w, r, &req)
	if err != nil {
		writeError(w, err)

		return
	}

	resp, err := h.svc.ResetPassword(req.Username)
	if err != nil {
		writeError(w, err)

		return
	}

	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) handleBindAccount(w http.ResponseWriter, r *http.Request) {
	_, err := h.authorizeAdmin(r)
	if err != nil {
		writeError(w, err)

		return
	}

	var req BindAccountRequest

	err = decodeJSON(w, r, &req)
	if err != nil {
		writeError(w, err)

		return
	}

	info, err := h.svc.BindExistingHeadscaleUser(req)
	if err != nil {
		writeError(w, err)

		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"account": info,
	})
}

// --- Middleware & Helpers ---

func (h *Handler) withAuth(
	next func(http.ResponseWriter, *http.Request, *Account),
) http.HandlerFunc {
	return h.withAuthAllowPendingPassword(
		func(w http.ResponseWriter, r *http.Request, acc *Account) {
			if acc.MustChangePassword {
				//nolint:gosmopolitan
				writeError(
					w,
					apiErr(
						http.StatusForbidden,
						"PASSWORD_CHANGE_REQUIRED",
						"请先修改临时密码后再继续操作",
					),
				)

				return
			}

			next(w, r, acc)
		},
	)
}

func (h *Handler) withAuthAllowPendingPassword(
	next func(http.ResponseWriter, *http.Request, *Account),
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token := extractBearer(r)
		if token == "" {
			//nolint:gosmopolitan
			writeError(w, apiErr(http.StatusUnauthorized, "UNAUTHORIZED", "请先登录账号"))

			return
		}

		acc, err := h.svc.AuthenticateToken(token)
		if err != nil {
			writeError(w, err)

			return
		}

		next(w, r, acc)
	}
}

func (h *Handler) authorizeAdmin(r *http.Request) (string, error) {
	adminHeader := strings.TrimSpace(r.Header.Get("X-SyRemote-Admin-Token"))
	if adminHeader == "" {
		adminHeader = extractBearer(r)
	}

	if h.svc.opts.AdminToken != "" &&
		subtle.ConstantTimeCompare(
			[]byte(adminHeader),
			[]byte(h.svc.opts.AdminToken),
		) == 1 {
		return "admin-token", nil
	}

	// Also allow an authenticated account with IsAdmin == true.
	token := extractBearer(r)
	if token != "" {
		acc, err := h.svc.AuthenticateToken(token)
		if err == nil && acc.IsAdmin {
			return "user:" + acc.Username, nil
		}
	}

	//nolint:gosmopolitan
	return "", apiErr(http.StatusForbidden, "ADMIN_REQUIRED", "需要管理员权限")
}

func extractBearer(r *http.Request) string {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
		return strings.TrimSpace(auth[7:])
	}

	return ""
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	dec := json.NewDecoder(r.Body)

	err := dec.Decode(dst)
	if err != nil {
		//nolint:gosmopolitan
		return apiErr(http.StatusBadRequest, "INVALID_JSON", "请求体格式无效")
	}

	return nil
}

func parseUintParam(r *http.Request, name string) (uint64, error) {
	return strconv.ParseUint(strings.TrimSpace(chi.URLParam(r, name)), 10, 64)
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}

	return strings.TrimSpace(r.RemoteAddr)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	//nolint:errchkjson
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, err error) {
	if ae, ok := errors.AsType[*APIError](err); ok {
		writeJSON(w, ae.Status, map[string]any{
			"error":     ae.Message,
			"errorCode": ae.Code,
		})

		return
	}

	writeJSON(w, http.StatusInternalServerError, map[string]any{
		//nolint:gosmopolitan
		"error":     "服务器内部错误",
		"errorCode": "INTERNAL_ERROR",
	})
}
