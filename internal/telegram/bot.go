package telegram

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"html"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/passtuck/backend-go/internal/database"
	"github.com/passtuck/backend-go/internal/security"
)

const (
	CodeTTL      = 10 * time.Minute
	codeAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	codeLen      = 8
)

type mode int

const (
	modeNone mode = iota
	modeSupport
	modeCode
	modeChat
)

type Bot struct {
	client      *Client
	db          *database.DB
	log         *slog.Logger
	appURL      string
	supportChat int64
	onSupport   func()

	mu       sync.Mutex
	username string
	modes    map[int64]mode
	pending  map[int64]string
	ops      []string
}

type Options struct {
	Token       string
	AppURL      string
	SupportChat int64
	Operators   []string
	OnSupport   func()
}

func New(db *database.DB, log *slog.Logger, o Options) *Bot {
	if o.Token == "" {
		return nil
	}
	return &Bot{
		client:      NewClient(o.Token),
		db:          db,
		log:         log,
		appURL:      strings.TrimRight(o.AppURL, "/"),
		supportChat: o.SupportChat,
		onSupport:   o.OnSupport,
		modes:       map[int64]mode{},
		pending:     map[int64]string{},
		ops:         o.Operators,
	}
}

func (b *Bot) Username() string {
	if b == nil {
		return ""
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.username
}

func (b *Bot) miniApp() bool { return strings.HasPrefix(b.appURL, "https://") }

func (b *Bot) Run(ctx context.Context) {
	if b == nil {
		return
	}
	for {
		me, err := b.client.GetMe(ctx)
		if err == nil {
			b.mu.Lock()
			b.username = me.Username
			b.mu.Unlock()
			break
		}
		b.log.Warn("telegram: getMe failed", "error", err)
		if !sleep(ctx, 30*time.Second) {
			return
		}
	}
	b.setup(ctx)
	b.log.Info("telegram bot started", "username", b.Username())
	var offset int64
	for ctx.Err() == nil {
		updates, err := b.client.GetUpdates(ctx, offset)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			b.log.Warn("telegram: getUpdates failed", "error", err)
			sleep(ctx, 5*time.Second)
			continue
		}
		for _, u := range updates {
			offset = u.UpdateID + 1
			b.handle(ctx, u)
		}
	}
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func (b *Bot) setup(ctx context.Context) {
	_ = b.client.DeleteCommands(ctx)
	_ = b.client.SetDescription(ctx,
		"Паролі вашої команди в Telegram. Відкривайте сховище, керуйте акаунтом і пишіть у підтримку.",
		"Passtuck — менеджер паролів для команд.\n\n🔐 Відкривайте своє сховище прямо в Telegram — паролі розшифровуються лише на вашому пристрої.\n📱 Прив’яжіть акаунт за номером телефону.\n🆘 Пишіть у підтримку — відповімо тут же.\n\nНатисніть «Почати».")
	if b.miniApp() {
		_ = b.client.SetMenuButton(ctx, "Сховище", b.appURL+"/")
	} else {
		_ = b.client.DefaultMenuButton(ctx)
	}
}

const (
	btnVault   = "🔐 Сховище"
	btnAccount = "👤 Мій акаунт"
	btnLink    = "🔗 Прив’язати акаунт"
	btnSupport = "🆘 Підтримка"
)

func (b *Bot) keyboard(linked bool) ReplyKeyboard {
	var rows [][]KeyboardButton
	if linked && b.miniApp() {
		rows = append(rows, []KeyboardButton{{Text: btnVault, WebApp: &WebApp{URL: b.appURL + "/"}}})
	}
	if linked {
		rows = append(rows, []KeyboardButton{{Text: btnAccount}, {Text: btnSupport}})
	} else {
		rows = append(rows, []KeyboardButton{{Text: btnLink}}, []KeyboardButton{{Text: btnSupport}})
	}
	return ReplyKeyboard{Keyboard: rows, ResizeKeyboard: true, IsPersistent: true, Placeholder: "Оберіть дію на кнопках 👇"}
}

func (b *Bot) onButton(ctx context.Context, m *Message, text string) bool {
	chat := m.Chat.ID
	switch text {
	case btnAccount:
		b.setMode(chat, modeNone)
		b.sendAccount(ctx, chat, 0, m.From.ID)
	case btnLink:
		b.setMode(chat, modeNone)
		b.askCode(ctx, chat, m.From)
	case btnSupport:
		b.setMode(chat, modeNone)
		b.askSupport(ctx, chat)
	case btnVault:
		b.setMode(chat, modeNone)
		_, _ = b.client.Send(ctx, chat, "🔐 Сховище відкривається прямо в Telegram, щойно Passtuck отримає публічну адресу з HTTPS. Поки що відкрийте його в браузері чи застосунку.", nil)
	default:
		return false
	}
	return true
}

func (b *Bot) handle(ctx context.Context, u Update) {
	defer func() {
		if v := recover(); v != nil {
			b.log.Error("telegram: handler panicked", "panic", v)
		}
	}()
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	switch {
	case u.CallbackQuery != nil:
		b.onCallback(ctx, u.CallbackQuery)
	case u.Message != nil:
		b.onMessage(ctx, u.Message)
	}
}

func (b *Bot) setMode(chat int64, m mode) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if m == modeNone {
		delete(b.modes, chat)
	} else {
		b.modes[chat] = m
	}
}

func (b *Bot) getMode(chat int64) mode {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.modes[chat]
}

func (b *Bot) setPending(chat int64, code string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if code == "" {
		delete(b.pending, chat)
	} else {
		b.pending[chat] = code
	}
}

func (b *Bot) takePending(chat int64) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	c := b.pending[chat]
	delete(b.pending, chat)
	return c
}

func (b *Bot) onMessage(ctx context.Context, m *Message) {
	if m.Chat.Type != "private" || m.From == nil || m.From.IsBot {
		return
	}
	chat := m.Chat.ID
	b.remember(ctx, m.From, chat)

	if m.Contact != nil {
		b.onContact(ctx, m)
		return
	}
	text := strings.TrimSpace(m.Text)
	if b.onButton(ctx, m, text) {
		return
	}
	if strings.HasPrefix(text, "/") {
		cmd, arg, _ := strings.Cut(text, " ")
		cmd, _, _ = strings.Cut(cmd, "@")
		b.setMode(chat, modeNone)
		switch cmd {
		case "/start":
			if code, ok := strings.CutPrefix(strings.TrimSpace(arg), "link_"); ok {
				b.startLink(ctx, m.From, chat, code)
				return
			}
			b.sendMenu(ctx, chat, m.From, "")
		case "/link":
			b.askCode(ctx, chat, m.From)
		case "/account":
			b.sendAccount(ctx, chat, 0, m.From.ID)
		case "/support":
			b.askSupport(ctx, chat)
		default:
			b.sendMenu(ctx, chat, m.From, "")
		}
		return
	}
	switch b.getMode(chat) {
	case modeSupport, modeChat:
		b.forwardSupport(ctx, m)
	case modeCode:
		b.startLink(ctx, m.From, chat, text)
	default:
		if b.recentChat(ctx, chat) {
			b.forwardSupport(ctx, m)
			return
		}
		b.sendMenu(ctx, chat, m.From, "Оберіть дію на кнопках нижче 👇")
	}
}

func (b *Bot) onCallback(ctx context.Context, q *CallbackQuery) {
	_ = b.client.Answer(ctx, q.ID, "")
	if q.Message == nil {
		return
	}
	chat, msg := q.Message.Chat.ID, q.Message.MessageID
	b.remember(ctx, &q.From, chat)
	data := q.Data
	switch {
	case data == "menu":
		b.setMode(chat, modeNone)
		text, kb := b.menu(ctx, &q.From, "")
		_ = b.client.Edit(ctx, chat, msg, text, kb)
	case data == "link":
		b.askCode(ctx, chat, &q.From)
	case data == "phone":
		b.askPhone(ctx, chat, "")
	case data == "account":
		b.sendAccount(ctx, chat, msg, q.From.ID)
	case data == "unlink":
		_ = b.client.Edit(ctx, chat, msg, "Відв’язати Telegram від акаунта Passtuck?\n\nСховище в Telegram стане недоступним, доки ви не прив’яжете його знову.", &InlineKeyboard{InlineKeyboard: [][]InlineButton{
			{{Text: "Так, відв’язати", CallbackData: "unlink_yes"}},
			{{Text: "⬅️ Назад", CallbackData: "account"}},
		}})
	case data == "unlink_yes":
		_, _ = b.db.Exec(ctx, `DELETE FROM telegram_links WHERE tg_user_id = $1`, q.From.ID)
		_ = b.client.Edit(ctx, chat, msg, "Telegram відв’язано від акаунта Passtuck.", nil)
		b.sendMenu(ctx, chat, &q.From, "")
	case data == "support":
		b.askSupport(ctx, chat)
	case data == "cancel":
		b.setMode(chat, modeNone)
		b.setPending(chat, "")
		text, kb := b.menu(ctx, &q.From, "Скасовано.")
		_ = b.client.Edit(ctx, chat, msg, text, kb)
	}
}

func (b *Bot) remember(ctx context.Context, u *User, chat int64) {
	_, err := b.db.Exec(ctx, `
		INSERT INTO telegram_contacts (tg_user_id, chat_id, username, first_name) VALUES ($1, $2, $3, $4)
		ON CONFLICT (tg_user_id) DO UPDATE SET chat_id = EXCLUDED.chat_id, username = EXCLUDED.username, first_name = EXCLUDED.first_name, updated_at = now()`,
		u.ID, chat, u.Username, u.FirstName)
	if err != nil {
		b.log.Warn("telegram: remember contact", "error", err)
	}
	_, _ = b.db.Exec(ctx, `UPDATE telegram_links SET chat_id = $2, username = $3 WHERE tg_user_id = $1`, u.ID, chat, u.Username)
}

type linked struct {
	email, phone string
	at           time.Time
}

func (b *Bot) linkOf(ctx context.Context, tgUser int64) (*linked, error) {
	var l linked
	var phone *string
	err := b.db.QueryRow(ctx, `
		SELECT u.email, c.phone, t.linked_at FROM telegram_links t
		JOIN users u ON u.id = t.user_id
		LEFT JOIN telegram_contacts c ON c.tg_user_id = t.tg_user_id
		WHERE t.tg_user_id = $1`, tgUser).Scan(&l.email, &phone, &l.at)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if phone != nil {
		l.phone = *phone
	}
	return &l, nil
}

func (b *Bot) phoneOf(ctx context.Context, tgUser int64) string {
	var phone *string
	_ = b.db.QueryRow(ctx, `SELECT phone FROM telegram_contacts WHERE tg_user_id = $1`, tgUser).Scan(&phone)
	if phone == nil {
		return ""
	}
	return *phone
}

func (b *Bot) openButton() []InlineButton {
	if b.miniApp() {
		return []InlineButton{{Text: "🔐 Відкрити сховище", WebApp: &WebApp{URL: b.appURL + "/"}}}
	}
	return nil
}

func (b *Bot) menu(ctx context.Context, u *User, note string) (string, *InlineKeyboard) {
	l, _ := b.linkOf(ctx, u.ID)
	var sb strings.Builder
	if note != "" {
		sb.WriteString(note + "\n\n")
	}
	sb.WriteString("🔐 <b>Passtuck</b> — паролі вашої команди під рукою.\n\n")
	var rows [][]InlineButton
	if l != nil {
		sb.WriteString(fmt.Sprintf("Акаунт: <b>%s</b>\n", html.EscapeString(l.email)))
		if b.isOperator(ctx, u.ID) {
			sb.WriteString("🎧 Ви — оператор підтримки: сповіщення про звернення приходять сюди, відповідати — у Passtuck Root.\n")
		}
		if b.miniApp() {
			sb.WriteString("Відкрийте сховище — паролі розшифруються лише на вашому пристрої.")
		} else {
			sb.WriteString(fmt.Sprintf("Відкрийте сховище: %s", html.EscapeString(b.appURL)))
		}
		if open := b.openButton(); open != nil {
			rows = append(rows, open)
		}
		rows = append(rows, []InlineButton{{Text: "👤 Мій акаунт", CallbackData: "account"}, {Text: "🆘 Підтримка", CallbackData: "support"}})
	} else {
		sb.WriteString("Прив’яжіть акаунт Passtuck, щоб відкривати сховище прямо в Telegram. Знадобиться номер телефону й код із застосунку або кнопка на сайті.")
		rows = append(rows, []InlineButton{{Text: "🔗 Прив’язати акаунт", CallbackData: "link"}})
		rows = append(rows, []InlineButton{{Text: "🆘 Підтримка", CallbackData: "support"}})
	}
	return sb.String(), &InlineKeyboard{InlineKeyboard: rows}
}

func (b *Bot) sendMenu(ctx context.Context, chat int64, u *User, note string) {
	text, _ := b.menu(ctx, u, note)
	l, _ := b.linkOf(ctx, u.ID)
	_, _ = b.client.Send(ctx, chat, text+"\n\n👇 Кнопки керування — внизу екрана.", b.keyboard(l != nil))
}

func (b *Bot) askPhone(ctx context.Context, chat int64, lead string) {
	if lead == "" {
		lead = "📱 Підтвердіть номер телефону — натисніть кнопку нижче. Telegram надішле лише номер, прив’язаний до вашого акаунта."
	}
	_, _ = b.client.Send(ctx, chat, lead, ReplyKeyboard{
		Keyboard:        [][]KeyboardButton{{{Text: "📱 Поділитися номером", RequestContact: true}}},
		ResizeKeyboard:  true,
		OneTimeKeyboard: true,
	})
}

func (b *Bot) askCode(ctx context.Context, chat int64, u *User) {
	if l, _ := b.linkOf(ctx, u.ID); l != nil {
		b.sendAccount(ctx, chat, 0, u.ID)
		return
	}
	b.setMode(chat, modeCode)
	text := "🔗 <b>Прив’язка акаунта</b>\n\n1. Відкрийте Passtuck → «Налаштування» → «Telegram».\n2. Натисніть «Підключити Telegram» — бот відкриється сам.\n\nАбо надішліть сюди 8-значний код, який там показано."
	kb := &InlineKeyboard{InlineKeyboard: [][]InlineButton{}}
	if b.miniApp() {
		kb.InlineKeyboard = append(kb.InlineKeyboard, []InlineButton{{Text: "Відкрити Passtuck", WebApp: &WebApp{URL: b.appURL + "/"}}})
	}
	kb.InlineKeyboard = append(kb.InlineKeyboard, []InlineButton{{Text: "❌ Скасувати", CallbackData: "cancel"}})
	_, _ = b.client.Send(ctx, chat, text, kb)
}

func normalizeCode(s string) string {
	s = strings.ToUpper(strings.TrimSpace(s))
	s = strings.NewReplacer("-", "", " ", "").Replace(s)
	return s
}

func (b *Bot) startLink(ctx context.Context, u *User, chat int64, raw string) {
	code := normalizeCode(raw)
	if len(code) != codeLen || strings.Trim(code, codeAlphabet) != "" {
		b.setMode(chat, modeCode)
		_, _ = b.client.Send(ctx, chat, "Це не схоже на код. Він складається з 8 символів, наприклад <code>K7QH-2MXP</code>. Спробуйте ще раз.", &InlineKeyboard{InlineKeyboard: [][]InlineButton{{{Text: "❌ Скасувати", CallbackData: "cancel"}}}})
		return
	}
	b.setMode(chat, modeNone)
	if b.phoneOf(ctx, u.ID) == "" {
		b.setPending(chat, code)
		b.askPhone(ctx, chat, "📱 Останній крок: підтвердіть номер телефону кнопкою нижче. Так ми переконаємося, що це саме ваш Telegram.")
		return
	}
	b.finishLink(ctx, u, chat, code)
}

func (b *Bot) finishLink(ctx context.Context, u *User, chat int64, code string) {
	var userID, email string
	err := b.db.Tx(ctx, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			DELETE FROM telegram_link_codes WHERE code_hash = $1 AND expires_at > now()
			RETURNING user_id::text`, security.HashToken(code)).Scan(&userID)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM telegram_links WHERE tg_user_id = $1 OR user_id = $2`, u.ID, userID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO telegram_links (user_id, tg_user_id, chat_id, username) VALUES ($1, $2, $3, $4)`, userID, u.ID, chat, u.Username); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT email FROM users WHERE id = $1`, userID).Scan(&email)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		_, _ = b.client.Send(ctx, chat, "Код не підійшов або вже минув. Створіть новий у Passtuck → «Налаштування» → «Telegram».", &InlineKeyboard{InlineKeyboard: [][]InlineButton{{{Text: "🔗 Спробувати ще", CallbackData: "link"}}, {{Text: "⬅️ Головне меню", CallbackData: "menu"}}}})
		return
	}
	if err != nil {
		b.log.Error("telegram: link account", "error", err)
		_, _ = b.client.Send(ctx, chat, "Не вдалося прив’язати акаунт. Спробуйте ще раз за хвилину.", nil)
		return
	}
	_, _ = b.db.Exec(ctx, `INSERT INTO user_events (user_id, email, kind, details) VALUES ($1, $2, 'telegram.link', jsonb_build_object('tg', $3::bigint))`, userID, email, u.ID)
	b.sendMenu(ctx, chat, u, fmt.Sprintf("✅ Telegram прив’язано до <b>%s</b>.", html.EscapeString(email)))
}

func (b *Bot) onContact(ctx context.Context, m *Message) {
	chat := m.Chat.ID
	if m.Contact.UserID != m.From.ID {
		_, _ = b.client.Send(ctx, chat, "Надішліть, будь ласка, свій номер — кнопкою «📱 Поділитися номером», а не чужий контакт.", nil)
		return
	}
	phone := m.Contact.PhoneNumber
	if !strings.HasPrefix(phone, "+") {
		phone = "+" + phone
	}
	if _, err := b.db.Exec(ctx, `UPDATE telegram_contacts SET phone = $2, phone_at = now() WHERE tg_user_id = $1`, m.From.ID, phone); err != nil {
		b.log.Error("telegram: save phone", "error", err)
	}
	if code := b.takePending(chat); code != "" {
		_, _ = b.client.Send(ctx, chat, "✅ Номер підтверджено.", nil)
		b.finishLink(ctx, m.From, chat, code)
		return
	}
	b.sendMenu(ctx, chat, m.From, "✅ Номер підтверджено.")
}

func maskPhone(p string) string {
	if len(p) <= 6 {
		return p
	}
	return p[:4] + strings.Repeat("•", len(p)-6) + p[len(p)-2:]
}

func (b *Bot) sendAccount(ctx context.Context, chat, msg int64, tgUser int64) {
	l, err := b.linkOf(ctx, tgUser)
	if err != nil {
		b.log.Error("telegram: load link", "error", err)
		return
	}
	var text string
	var kb *InlineKeyboard
	if l == nil {
		text = "Telegram ще не прив’язано до акаунта Passtuck."
		kb = &InlineKeyboard{InlineKeyboard: [][]InlineButton{{{Text: "🔗 Прив’язати акаунт", CallbackData: "link"}}, {{Text: "⬅️ Головне меню", CallbackData: "menu"}}}}
	} else {
		phone := "не підтверджено"
		if l.phone != "" {
			phone = maskPhone(l.phone)
		}
		text = fmt.Sprintf("👤 <b>Мій акаунт</b>\n\nEmail: <b>%s</b>\nТелефон: %s\nПрив’язано: %s", html.EscapeString(l.email), html.EscapeString(phone), l.at.Format("02.01.2006"))
		rows := [][]InlineButton{}
		if open := b.openButton(); open != nil {
			rows = append(rows, open)
		}
		if l.phone == "" {
			rows = append(rows, []InlineButton{{Text: "📱 Підтвердити номер", CallbackData: "phone"}})
		}
		rows = append(rows, []InlineButton{{Text: "🔓 Відв’язати Telegram", CallbackData: "unlink"}}, []InlineButton{{Text: "⬅️ Головне меню", CallbackData: "menu"}})
		kb = &InlineKeyboard{InlineKeyboard: rows}
	}
	if msg != 0 {
		_ = b.client.Edit(ctx, chat, msg, text, kb)
		return
	}
	_, _ = b.client.Send(ctx, chat, text, kb)
}

func (b *Bot) operators(ctx context.Context) []int64 {
	if len(b.ops) == 0 {
		return nil
	}
	rows, err := b.db.Query(ctx, `
		SELECT t.chat_id FROM telegram_links t JOIN users u ON u.id = t.user_id
		WHERE lower(u.email) = ANY($1)`, b.ops)
	if err != nil {
		b.log.Warn("telegram: load operators", "error", err)
		return nil
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			out = append(out, id)
		}
	}
	return out
}

func (b *Bot) isOperator(ctx context.Context, chat int64) bool {
	for _, id := range b.operators(ctx) {
		if id == chat {
			return true
		}
	}
	return false
}

func (b *Bot) supportTargets(ctx context.Context, from int64) []int64 {
	var out []int64
	if b.supportChat != 0 {
		out = append(out, b.supportChat)
	}
	for _, id := range b.operators(ctx) {
		if id != from {
			out = append(out, id)
		}
	}
	return out
}

func (b *Bot) askSupport(ctx context.Context, chat int64) {
	b.setMode(chat, modeSupport)
	_, _ = b.client.Send(ctx, chat, "🆘 <b>Підтримка</b>\n\nНапишіть одним повідомленням ваше звернення — і ми вам допоможемо. Відповідь прийде сюди, у цей чат.\n\n⚠️ Ніколи не надсилайте паролі, майстер-пароль чи скриншоти, на яких їх видно, — підтримка їх не потребує.", &InlineKeyboard{InlineKeyboard: [][]InlineButton{{{Text: "❌ Скасувати", CallbackData: "cancel"}}}})
}

func (b *Bot) recentChat(ctx context.Context, chat int64) bool {
	var ok bool
	_ = b.db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM telegram_messages WHERE chat_id = $1 AND at > now() - interval '24 hours')`, chat).Scan(&ok)
	return ok
}

func messageBody(m *Message) string {
	text := strings.TrimSpace(m.Text)
	if text == "" {
		text = strings.TrimSpace(m.Caption)
	}
	if m.Text == "" {
		text = strings.TrimSpace("📎 вкладення (див. у Telegram) " + text)
	}
	if r := []rune(text); len(r) > 4000 {
		text = string(r[:4000])
	}
	return text
}

func (b *Bot) forwardSupport(ctx context.Context, m *Message) {
	chat := m.Chat.ID
	first := b.getMode(chat) == modeSupport
	b.setMode(chat, modeChat)
	body := messageBody(m)
	if _, err := b.db.Exec(ctx, `INSERT INTO telegram_messages (chat_id, body) VALUES ($1, $2)`, chat, body); err != nil {
		b.log.Error("telegram: save support message", "error", err)
		_, _ = b.client.Send(ctx, chat, "Не вдалося надіслати звернення. Спробуйте ще раз за хвилину.", nil)
		return
	}
	if b.onSupport != nil {
		b.onSupport()
	}
	if !first {
		return
	}
	who := html.EscapeString(strings.TrimSpace(m.From.FirstName + " " + m.From.LastName))
	if m.From.Username != "" {
		who += " (@" + html.EscapeString(m.From.Username) + ")"
	}
	note := fmt.Sprintf("🆘 <b>Нове звернення</b> від %s\n\n%s\n\nВідповісти — у Passtuck Root → «Чат».", who, html.EscapeString(body))
	for _, target := range b.supportTargets(ctx, chat) {
		_, _ = b.client.Send(ctx, target, note, nil)
	}
	_, _ = b.client.Send(ctx, chat, "✅ Отримали! Відповімо тут, у цьому чаті. Можете дописати деталі — ми все побачимо.", nil)
}

func (b *Bot) Reply(ctx context.Context, chat int64, author, text string) error {
	if b == nil {
		return errors.New("telegram bot disabled")
	}
	if _, err := b.client.Send(ctx, chat, "💬 <b>Підтримка Passtuck:</b>\n\n"+html.EscapeString(text), nil); err != nil {
		return err
	}
	b.setMode(chat, modeChat)
	if _, err := b.db.Exec(ctx, `INSERT INTO telegram_messages (chat_id, from_support, author, body) VALUES ($1, true, $2, $3)`, chat, author, text); err != nil {
		return err
	}
	if b.onSupport != nil {
		b.onSupport()
	}
	return nil
}

func NewCode() string {
	buf := make([]byte, codeLen)
	_, _ = rand.Read(buf)
	out := make([]byte, codeLen)
	for i, v := range buf {
		out[i] = codeAlphabet[int(v)%len(codeAlphabet)]
	}
	return string(out)
}

func (b *Bot) Notify(ctx context.Context, userID, text string) {
	if b == nil {
		return
	}
	var chat int64
	if err := b.db.QueryRow(ctx, `SELECT chat_id FROM telegram_links WHERE user_id = $1`, userID).Scan(&chat); err != nil {
		return
	}
	_, _ = b.client.Send(ctx, chat, text, nil)
}

func MaskPhone(p string) string { return maskPhone(p) }
