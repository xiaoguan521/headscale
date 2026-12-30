package keyissuer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
)

const (
	defaultTelegramAPIBase = "https://api.telegram.org"
	maxTelegramRespBytes   = 2 * 1024 * 1024
)

var (
	errTelegramAPIFailed  = errors.New("telegram API returned ok=false")
	errTelegramHTTPStatus = errors.New("telegram API returned non-2xx HTTP status")
	// ErrInviteCodeDisabled is returned when account registration invite codes are unavailable.
	ErrInviteCodeDisabled = errors.New("syremote invite code issuer is disabled")
	// ErrResetPasswordDisabled is returned when account password resets are unavailable.
	ErrResetPasswordDisabled = errors.New("syremote password reset is disabled")
	// ErrAccountNotFound is returned when the requested account does not exist.
	ErrAccountNotFound = errors.New("syremote account not found")
)

// InviteCodeResult describes a newly created SyRemote account registration invite code.
type InviteCodeResult struct {
	Code      string
	MaxUses   int
	Plan      string
	ExpiresAt *time.Time
}

// ResetPasswordResult describes a newly reset SyRemote account temporary password.
type ResetPasswordResult struct {
	Username          string
	TemporaryPassword string
}

// CreateInviteCodeFunc creates a SyRemote account registration invite code.
type CreateInviteCodeFunc func(
	ctx context.Context,
	createdBy string,
	maxUses int,
	ttlHours int,
	plan string,
) (InviteCodeResult, error)

// ResetPasswordFunc resets a SyRemote account password to a temporary password
// and forces the user to set a new password on next login.
type ResetPasswordFunc func(
	ctx context.Context,
	username string,
) (ResetPasswordResult, error)

// TelegramConfig configures the built-in Telegram long-polling bot.
type TelegramConfig struct {
	BotToken         string
	RelayToken       string
	AllowedUserIDs   []int64
	AllowedChatIDs   []int64
	PollTimeout      time.Duration
	APIBaseURL       string
	HTTPClient       *http.Client
	CreateInviteCode CreateInviteCodeFunc
	ResetPassword    ResetPasswordFunc
}

// TelegramBot polls the Telegram Bot API and issues one-time keys to allowed users.
type TelegramBot struct {
	service          *Service
	token            string
	relayToken       string
	apiBaseURL       string
	pollTimeout      time.Duration
	allowedUsers     map[int64]struct{}
	allowedChats     map[int64]struct{}
	client           *http.Client
	createInviteCode CreateInviteCodeFunc
	resetPassword    ResetPasswordFunc
}

// NewTelegramBot constructs a TelegramBot with fail-closed user authorization.
func NewTelegramBot(service *Service, cfg TelegramConfig) *TelegramBot {
	base := strings.TrimRight(strings.TrimSpace(cfg.APIBaseURL), "/")
	if base == "" {
		base = defaultTelegramAPIBase
	}

	pollTimeout := cfg.PollTimeout
	if pollTimeout < 5*time.Second {
		pollTimeout = 30 * time.Second
	}

	client := http.Client{Timeout: pollTimeout + 15*time.Second}
	if cfg.HTTPClient != nil {
		client = *cfg.HTTPClient
	}
	// A redirect can replay a sendMessage body containing an enrollment key.
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	users := make(map[int64]struct{}, len(cfg.AllowedUserIDs))
	for _, id := range cfg.AllowedUserIDs {
		if id > 0 {
			users[id] = struct{}{}
		}
	}

	chats := make(map[int64]struct{}, len(cfg.AllowedChatIDs))
	for _, id := range cfg.AllowedChatIDs {
		if id != 0 {
			chats[id] = struct{}{}
		}
	}

	return &TelegramBot{
		service:          service,
		token:            strings.TrimSpace(cfg.BotToken),
		relayToken:       strings.TrimSpace(cfg.RelayToken),
		apiBaseURL:       base,
		pollTimeout:      pollTimeout,
		allowedUsers:     users,
		allowedChats:     chats,
		client:           &client,
		createInviteCode: cfg.CreateInviteCode,
		resetPassword:    cfg.ResetPassword,
	}
}

type tgUpdate struct {
	UpdateID int64      `json:"update_id"`
	Message  *tgMessage `json:"message"`
}

type tgMessage struct {
	MessageID int64   `json:"message_id"`
	From      *tgUser `json:"from"`
	Chat      tgChat  `json:"chat"`
	Text      string  `json:"text"`
}

type tgUser struct {
	ID        int64  `json:"id"`
	Username  string `json:"username"`
	FirstName string `json:"first_name"`
}

type tgChat struct {
	ID   int64  `json:"id"`
	Type string `json:"type"`
}

type tgGetUpdatesReq struct {
	Offset         int64    `json:"offset,omitempty"`
	Timeout        int      `json:"timeout"`
	AllowedUpdates []string `json:"allowed_updates"`
}

type tgGetUpdatesResp struct {
	OK     bool       `json:"ok"`
	Result []tgUpdate `json:"result"`
}

type tgSendMessageReq struct {
	ChatID                int64  `json:"chat_id"`
	Text                  string `json:"text"`
	ReplyToMessageID      int64  `json:"reply_to_message_id,omitempty"`
	DisableWebPagePreview bool   `json:"disable_web_page_preview"`
}

type tgAPIResp struct {
	OK bool `json:"ok"`
}

// Run polls Telegram for updates until ctx is cancelled.
func (b *TelegramBot) Run(ctx context.Context) {
	if (b.token == "" && b.relayToken == "") || len(b.allowedUsers) == 0 {
		log.Warn().
			Str("component", "key_issuer").
			Str("channel", "telegram").
			Msg("telegram key issuer not started: missing credential or allowed_user_ids")

		return
	}

	log.Info().
		Str("component", "key_issuer").
		Str("channel", "telegram").
		Int("allowed_users", len(b.allowedUsers)).
		Int("allowed_chats", len(b.allowedChats)).
		Dur("poll_timeout", b.pollTimeout).
		Msg("started telegram key issuer long-polling loop")

	var offset int64

	backoff := 2 * time.Second

	for {
		if ctx.Err() != nil {
			return
		}

		updates, err := b.getUpdates(ctx, offset)
		if err != nil {
			if ctx.Err() != nil {
				return
			}

			log.Warn().
				Str("component", "key_issuer").
				Str("channel", "telegram").
				Str("error", b.sanitizeError(err)).
				Dur("retry_in", backoff).
				Msg("telegram getUpdates failed")

			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}

			backoff = min(backoff*2, 30*time.Second)

			continue
		}

		backoff = 2 * time.Second

		for _, upd := range updates {
			if upd.UpdateID >= offset {
				offset = upd.UpdateID + 1
			}

			if upd.Message != nil {
				b.handleMessage(ctx, upd.Message)
			}
		}
	}
}

//nolint:gosmopolitan // Intentional Chinese Telegram bot replies.
func (b *TelegramBot) handleMessage(ctx context.Context, msg *tgMessage) {
	if msg == nil || msg.From == nil {
		return
	}

	cmd, arg := parseTelegramCommand(msg.Text)
	if cmd == "" {
		return
	}

	userID := msg.From.ID
	chatID := msg.Chat.ID

	if !b.isAuthorized(userID, chatID) {
		log.Warn().
			Str("component", "key_issuer").
			Str("channel", "telegram").
			Int64("user_id", userID).
			Int64("chat_id", chatID).
			Str("username", msg.From.Username).
			Str("command", cmd).
			Msg("rejected unauthorized telegram key request")

		reply := fmt.Sprintf(
			"未授权访问。\n你的 Telegram User ID: %d\n当前 Chat ID: %d\n请联系管理员将 User ID 加入 key_issuer.telegram.allowed_user_ids。",
			userID,
			chatID,
		)
		b.reply(ctx, chatID, msg.MessageID, reply)

		return
	}

	requester := strconv.FormatInt(userID, 10)

	switch cmd {
	case "/start", "/help":
		helpText := "SyRemote / Headscale 一次性授权 Key 机器人\n\n" +
			"可用命令：\n" +
			"/key [设备名] — 生成一个一次性短期入网链接（可粘贴到 SyRemote）\n"
		if b.createInviteCode != nil {
			helpText += "/invite_free [次数] [小时数] — 生成普通版（free）账号注册邀请码（默认 1 次，0 小时不过期）\n"
			helpText += "/invite_pro [次数] [小时数] — 生成 Pro 专业版账号注册邀请码（默认 1 次，0 小时不过期）\n"
			helpText += "/invite [次数] [小时数] [pro|free] — 通用邀请码命令\n"
		}

		if b.resetPassword != nil {
			helpText += "/resetpwd <用户名> — 重置账号为临时密码（首次登录必须修改）\n"
		}

		helpText += "/quota — 查看当前 24 小时剩余签发额度\n" +
			"/help — 显示此帮助\n\n" +
			fmt.Sprintf("当前 User ID: %d", userID)
		b.reply(ctx, chatID, msg.MessageID, helpText)

	case "/invite":
		b.handleInviteCommand(ctx, msg, requester, "")

	case "/invite_free":
		b.handleInviteCommand(ctx, msg, requester, "free")

	case "/invite_pro":
		b.handleInviteCommand(ctx, msg, requester, "pro")

	case "/resetpwd", "/resetpw":
		b.handleResetPasswordCommand(ctx, msg, arg, requester)

	case "/quota":
		q := b.service.Quota("telegram", requester)

		var sb strings.Builder

		sb.WriteString("当前签发配额状态：\n")

		if q.DailyLimit > 0 {
			fmt.Fprintf(
				&sb,
				"- 24小时额度：已用 %d / %d（剩余 %d）\n",
				q.UsedToday,
				q.DailyLimit,
				q.RemainingToday,
			)
		} else {
			fmt.Fprintf(&sb, "- 24小时额度：不限（24小时内已签发 %d 次）\n", q.UsedToday)
		}

		if q.CooldownRemain > 0 {
			fmt.Fprintf(&sb, "- 冷却中：请 %s 后重试\n", q.CooldownRemain.Round(time.Second))
		} else {
			sb.WriteString("- 冷却状态：可立即签发\n")
		}

		fmt.Fprintf(&sb, "- 默认有效期：%s\n", q.DefaultTTL)

		if len(q.Tags) > 0 {
			fmt.Fprintf(&sb, "- 附加标签：%s\n", strings.Join(q.Tags, ", "))
		}

		b.reply(ctx, chatID, msg.MessageID, strings.TrimSpace(sb.String()))

	case "/key", "/getkey":
		issued, err := b.service.Issue(ctx, IssueRequest{
			Channel:   "telegram",
			Requester: requester,
			Hostname:  arg,
			Note:      msg.From.Username,
		})
		if err != nil {
			if rlErr, ok := errors.AsType[*RateLimitError](err); ok {
				b.reply(ctx, chatID, msg.MessageID, "请求过于频繁或已达上限："+rlErr.Error())

				return
			}

			if errors.Is(err, ErrInvalidHostname) {
				b.reply(
					ctx,
					chatID,
					msg.MessageID,
					"设备名格式无效：仅支持 1-63 位小写字母、数字和连字符（不能以连字符开头或结尾）。\n示例：/key office-pc",
				)

				return
			}

			b.reply(ctx, chatID, msg.MessageID, "生成一次性 Key 失败，请稍后重试或检查 Headscale 日志。")

			return
		}

		var sb strings.Builder

		sb.WriteString("已生成一次性短期入网凭证（仅可使用一次）：\n\n")
		fmt.Fprintf(&sb, "SyRemote 入网链接（直接复制粘贴）：\n%s\n\n", issued.InviteURL)
		fmt.Fprintf(&sb, "Auth Key：\n%s\n\n", issued.Key)
		fmt.Fprintf(
			&sb,
			"有效期：%s（过期时间 %s UTC）\n",
			time.Duration(issued.TTLSeconds)*time.Second,
			issued.ExpiresAt.UTC().Format("2006-01-02 15:04:05"),
		)

		if issued.Hostname != "" {
			fmt.Fprintf(&sb, "预设设备名：%s\n", issued.Hostname)
		}

		if len(issued.Tags) > 0 {
			fmt.Fprintf(&sb, "标签：%s\n", strings.Join(issued.Tags, ", "))
		}

		if issued.DailyLimit > 0 {
			fmt.Fprintf(&sb, "24小时剩余次数：%d / %d", issued.RemainingToday, issued.DailyLimit)
		}

		b.reply(ctx, chatID, msg.MessageID, strings.TrimSpace(sb.String()))
	}
}

func (b *TelegramBot) isAuthorized(userID, chatID int64) bool {
	if _, ok := b.allowedUsers[userID]; !ok {
		return false
	}

	if len(b.allowedChats) > 0 {
		if _, ok := b.allowedChats[chatID]; !ok {
			return false
		}
	}

	return true
}

func (b *TelegramBot) getUpdates(ctx context.Context, offset int64) ([]tgUpdate, error) {
	reqPayload := tgGetUpdatesReq{
		Offset:         offset,
		Timeout:        int(b.pollTimeout / time.Second),
		AllowedUpdates: []string{"message"},
	}

	var resp tgGetUpdatesResp

	err := b.callAPI(ctx, "getUpdates", reqPayload, &resp)
	if err != nil {
		return nil, err
	}

	if !resp.OK {
		return nil, fmt.Errorf("%w: getUpdates", errTelegramAPIFailed)
	}

	return resp.Result, nil
}

func (b *TelegramBot) reply(ctx context.Context, chatID, replyToID int64, text string) {
	reqPayload := tgSendMessageReq{
		ChatID:                chatID,
		Text:                  text,
		ReplyToMessageID:      replyToID,
		DisableWebPagePreview: true,
	}

	var resp tgAPIResp

	err := b.callAPI(ctx, "sendMessage", reqPayload, &resp)
	if err != nil {
		log.Warn().
			Str("component", "key_issuer").
			Str("channel", "telegram").
			Int64("chat_id", chatID).
			Str("error", b.sanitizeError(err)).
			Msg("failed to send telegram reply")

		return
	}

	if !resp.OK {
		log.Warn().
			Str("component", "key_issuer").
			Str("channel", "telegram").
			Int64("chat_id", chatID).
			Msg("telegram sendMessage returned ok=false")
	}
}

func (b *TelegramBot) callAPI(
	ctx context.Context,
	method string,
	body any,
	out any,
) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}

	// Only the Worker knows the BotFather token in relay mode. Neither
	// credential belongs in the incoming Worker URL or its access logs.
	endpoint := b.apiBaseURL + "/" + method
	if b.relayToken == "" {
		endpoint = fmt.Sprintf("%s/bot%s/%s", b.apiBaseURL, b.token, method)
	}

	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		endpoint,
		bytes.NewReader(raw),
	)
	if err != nil {
		return err
	}

	req.Header.Set("Content-Type", "application/json")

	if b.relayToken != "" {
		req.Header.Set("Authorization", "Bearer "+b.relayToken)
	}

	res, err := b.client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(res.Body, maxTelegramRespBytes))
	if err != nil {
		return err
	}

	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return fmt.Errorf("%w: %s HTTP %d", errTelegramHTTPStatus, method, res.StatusCode)
	}

	if out != nil {
		err := json.Unmarshal(respBytes, out)
		if err != nil {
			return fmt.Errorf("decoding telegram %s response: %w", method, err)
		}
	}

	return nil
}

func (b *TelegramBot) sanitizeError(err error) string {
	if err == nil {
		return ""
	}

	msg := err.Error()

	for _, secret := range []string{b.token, b.relayToken} {
		if secret != "" {
			msg = strings.ReplaceAll(msg, secret, "<redacted>")
		}
	}

	return msg
}

//nolint:gosmopolitan // Intentional Chinese Telegram bot replies.
func (b *TelegramBot) handleInviteCommand(
	ctx context.Context,
	msg *tgMessage,
	requester string,
	forcedPlan string,
) {
	chatID := msg.Chat.ID
	if b.createInviteCode == nil {
		b.reply(ctx, chatID, msg.MessageID, "当前未启用 SyRemote 账号注册邀请码功能。")

		return
	}

	maxUses, ttlHours, plan, ok := parseInviteArgsForPlan(msg.Text, forcedPlan)
	if !ok {
		usage := "参数格式无效。\n用法：/invite [次数] [小时数] [pro|free]\n示例：/invite（1次普通版）、/invite pro（1次Pro版）、/invite 3 24 pro（3次，24小时，Pro版）"
		if forcedPlan == "pro" {
			usage = "参数格式无效。\n用法：/invite_pro [次数] [小时数]\n示例：/invite_pro（1次不过期）、/invite_pro 3 24（3次，24小时有效）"
		} else if forcedPlan == "free" {
			usage = "参数格式无效。\n用法：/invite_free [次数] [小时数]\n示例：/invite_free（1次不过期）、/invite_free 3 24（3次，24小时有效）"
		}
		b.reply(
			ctx,
			chatID,
			msg.MessageID,
			usage,
		)

		return
	}

	inv, err := b.createInviteCode(ctx, "telegram:"+requester, maxUses, ttlHours, plan)
	if err != nil {
		if errors.Is(err, ErrInviteCodeDisabled) {
			b.reply(
				ctx,
				chatID,
				msg.MessageID,
				"当前未启用 SyRemote 账号注册功能（syremote.enabled），无法生成注册邀请码。",
			)

			return
		}

		log.Warn().
			Str("component", "key_issuer").
			Str("channel", "telegram").
			Str("requester", requester).
			Str("error", b.sanitizeError(err)).
			Msg("failed to create syremote invite code")
		b.reply(ctx, chatID, msg.MessageID, "生成注册邀请码失败，请稍后重试或检查 Headscale 日志。")

		return
	}

	var sb strings.Builder

	planLabel := "普通版 (free)"
	if strings.EqualFold(inv.Plan, "pro") || (inv.Plan == "" && plan == "pro") {
		planLabel = "Pro 专业版 (pro)"
	}

	sb.WriteString("已生成 SyRemote 账号注册邀请码：\n\n")
	fmt.Fprintf(&sb, "邀请码：%s\n", inv.Code)
	fmt.Fprintf(&sb, "账户方案：%s\n", planLabel)
	fmt.Fprintf(&sb, "可用次数：%d 次\n", inv.MaxUses)

	if inv.ExpiresAt != nil {
		fmt.Fprintf(&sb, "过期时间：%s UTC", inv.ExpiresAt.UTC().Format("2006-01-02 15:04:05"))
	} else {
		sb.WriteString("有效期：永久有效")
	}

	b.reply(ctx, chatID, msg.MessageID, sb.String())
}

//nolint:gosmopolitan // Intentional Chinese Telegram bot replies.
func (b *TelegramBot) handleResetPasswordCommand(
	ctx context.Context,
	msg *tgMessage,
	username string,
	requester string,
) {
	chatID := msg.Chat.ID
	if b.resetPassword == nil {
		b.reply(ctx, chatID, msg.MessageID, "当前未启用 SyRemote 密码重置功能。")

		return
	}

	target := strings.TrimSpace(username)
	if target == "" {
		b.reply(ctx, chatID, msg.MessageID, "请输入要重置密码的用户名。\n示例：/resetpwd alice")

		return
	}

	res, err := b.resetPassword(ctx, target)
	if err != nil {
		if errors.Is(err, ErrResetPasswordDisabled) {
			b.reply(
				ctx,
				chatID,
				msg.MessageID,
				"当前未启用 SyRemote 账号服务（syremote.enabled），无法重置密码。",
			)

			return
		}

		if errors.Is(err, ErrAccountNotFound) {
			b.reply(ctx, chatID, msg.MessageID, "未找到账号："+target)

			return
		}

		log.Warn().
			Str("component", "key_issuer").
			Str("channel", "telegram").
			Str("requester", requester).
			Str("error", b.sanitizeError(err)).
			Msg("failed to reset syremote account password")
		b.reply(ctx, chatID, msg.MessageID, "重置密码失败，请稍后重试或检查 Headscale 日志。")

		return
	}

	reply := fmt.Sprintf(
		"已重置账号密码：\n\n用户名：%s\n临时密码：%s\n\n旧的登录状态已失效，对方使用临时密码首次登录后必须重新设置新密码。",
		res.Username,
		res.TemporaryPassword,
	)
	b.reply(ctx, chatID, msg.MessageID, reply)
}

func parseInviteArgs(text string) (int, int, string, bool) {
	return parseInviteArgsForPlan(text, "")
}

func parseInviteArgsForPlan(text string, forcedPlan string) (int, int, string, bool) {
	fields := strings.Fields(strings.TrimSpace(text))
	if len(fields) > 4 {
		return 0, 0, "", false
	}

	maxUses := 1
	ttlHours := 0
	plan := "free"

	args := fields[1:]
	if forcedPlan == "pro" || forcedPlan == "free" {
		plan = forcedPlan
		if len(args) > 2 {
			return 0, 0, "", false
		}
	} else {
		if len(args) > 0 {
			last := strings.ToLower(args[len(args)-1])
			if last == "pro" || last == "free" {
				plan = last
				args = args[:len(args)-1]
			}
		}

		if len(args) > 2 {
			return 0, 0, "", false
		}
	}

	if len(args) >= 1 {
		n, err := strconv.Atoi(args[0])
		if err != nil || n < 1 {
			return 0, 0, "", false
		}

		maxUses = n
	}

	if len(args) >= 2 {
		n, err := strconv.Atoi(args[1])
		if err != nil || n < 0 {
			return 0, 0, "", false
		}

		ttlHours = n
	}

	return maxUses, ttlHours, plan, true
}

func parseTelegramCommand(text string) (string, string) {
	trimmed := strings.TrimSpace(text)
	if !strings.HasPrefix(trimmed, "/") {
		return "", ""
	}

	fields := strings.Fields(trimmed)
	if len(fields) == 0 {
		return "", ""
	}

	cmd := strings.ToLower(fields[0])
	if at := strings.IndexByte(cmd, '@'); at > 0 {
		cmd = cmd[:at]
	}

	arg := ""
	if len(fields) > 1 {
		arg = fields[1]
	}

	return cmd, arg
}
