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
)

type Bot struct {
	client      *Client
	db          *database.DB
	log         *slog.Logger
	appURL      string
	siteURL     string
	supportChat int64
	supportMail string

	mu       sync.Mutex
	username string
	modes    map[int64]mode
	pending  map[int64]string
}

type Options struct {
	Token       string
	AppURL      string
	SiteURL     string
	SupportChat int64
	SupportMail string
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
		siteURL:     strings.TrimRight(o.SiteURL, "/"),
		supportChat: o.SupportChat,
		supportMail: o.SupportMail,
		modes:       map[int64]mode{},
		pending:     map[int64]string{},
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
	_ = b.client.SetCommands(ctx, [][2]string{
		{"start", "Головне меню"},
		{"link", "Прив’язати акаунт Passtuck"},
		{"account", "Мій акаунт"},
		{"support", "Написати в підтримку"},
		{"faq", "Питання й відповіді"},
	})
	_ = b.client.SetDescription(ctx,
		"Паролі вашої команди в Telegram. Відкривайте сховище, керуйте акаунтом і пишіть у підтримку.",
		"Passtuck — менеджер паролів для команд.\n\n🔐 Відкривайте своє сховище прямо в Telegram — паролі розшифровуються лише на вашому пристрої.\n📱 Прив’яжіть акаунт за номером телефону.\n🆘 Пишіть у підтримку — відповімо тут же.\n\nНатисніть «Почати».")
	if b.miniApp() {
		_ = b.client.SetMenuButton(ctx, "Сховище", b.appURL+"/")
	}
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
	if b.supportChat != 0 && m.Chat.ID == b.supportChat {
		b.relayAnswer(ctx, m)
		return
	}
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
		case "/faq":
			b.sendFAQ(ctx, chat, 0)
		default:
			b.sendMenu(ctx, chat, m.From, "")
		}
		return
	}
	switch b.getMode(chat) {
	case modeSupport:
		b.forwardSupport(ctx, m)
	case modeCode:
		b.startLink(ctx, m.From, chat, text)
	default:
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
		_ = b.client.Edit(ctx, chat, msg, "Telegram відв’язано від акаунта Passtuck.", &InlineKeyboard{InlineKeyboard: [][]InlineButton{{{Text: "⬅️ Головне меню", CallbackData: "menu"}}}})
	case data == "support":
		b.askSupport(ctx, chat)
	case data == "cancel":
		b.setMode(chat, modeNone)
		b.setPending(chat, "")
		text, kb := b.menu(ctx, &q.From, "Скасовано.")
		_ = b.client.Edit(ctx, chat, msg, text, kb)
	case data == "faq":
		b.sendFAQ(ctx, chat, msg)
	case strings.HasPrefix(data, "faq:"):
		b.sendAnswer(ctx, chat, msg, strings.TrimPrefix(data, "faq:"))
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

func (b *Bot) siteButton(text, path string) InlineButton {
	return InlineButton{Text: text, URL: b.siteURL + path}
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
	rows = append(rows,
		[]InlineButton{{Text: "❓ Питання й відповіді", CallbackData: "faq"}},
		[]InlineButton{b.siteButton("💳 Тарифи", "/pricing"), b.siteButton("⬇️ Завантажити", "/download")},
	)
	return sb.String(), &InlineKeyboard{InlineKeyboard: rows}
}

func (b *Bot) sendMenu(ctx context.Context, chat int64, u *User, note string) {
	text, kb := b.menu(ctx, u, note)
	_, _ = b.client.Send(ctx, chat, text, kb)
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
	_, _ = b.client.Send(ctx, chat, "✅ Номер підтверджено.", RemoveKeyboard{RemoveKeyboard: true})
	if code := b.takePending(chat); code != "" {
		b.finishLink(ctx, m.From, chat, code)
		return
	}
	b.sendMenu(ctx, chat, m.From, "")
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

func (b *Bot) askSupport(ctx context.Context, chat int64) {
	if b.supportChat == 0 {
		_, _ = b.client.Send(ctx, chat, fmt.Sprintf("🆘 <b>Підтримка</b>\n\nНапишіть нам на %s — відповімо якнайшвидше.", html.EscapeString(b.supportMail)), &InlineKeyboard{InlineKeyboard: [][]InlineButton{
			{b.siteButton("❓ Питання й відповіді", "/faq")},
			{{Text: "⬅️ Головне меню", CallbackData: "menu"}},
		}})
		return
	}
	b.setMode(chat, modeSupport)
	_, _ = b.client.Send(ctx, chat, "🆘 <b>Підтримка</b>\n\nОпишіть питання одним повідомленням — можна з фото чи скриншотом. Ми відповімо тут же.\n\n⚠️ Ніколи не надсилайте паролі чи майстер-пароль — підтримка їх не потребує.", &InlineKeyboard{InlineKeyboard: [][]InlineButton{{{Text: "❌ Скасувати", CallbackData: "cancel"}}}})
}

func (b *Bot) forwardSupport(ctx context.Context, m *Message) {
	chat := m.Chat.ID
	b.setMode(chat, modeNone)
	who := html.EscapeString(strings.TrimSpace(m.From.FirstName + " " + m.From.LastName))
	if m.From.Username != "" {
		who += " (@" + html.EscapeString(m.From.Username) + ")"
	}
	header := fmt.Sprintf("🆘 Звернення від %s\nTelegram ID: <code>%d</code>", who, m.From.ID)
	if l, _ := b.linkOf(ctx, m.From.ID); l != nil {
		header += "\nАкаунт: " + html.EscapeString(l.email)
		if l.phone != "" {
			header += "\nТелефон: " + html.EscapeString(l.phone)
		}
	} else if p := b.phoneOf(ctx, m.From.ID); p != "" {
		header += "\nТелефон: " + html.EscapeString(p)
	}
	header += "\n\nЩоб відповісти, зробіть reply на це або наступне повідомлення."
	h, err := b.client.Send(ctx, b.supportChat, header, nil)
	if err != nil {
		b.log.Error("telegram: forward support header", "error", err)
		_, _ = b.client.Send(ctx, chat, fmt.Sprintf("Не вдалося надіслати звернення. Напишіть нам на %s.", html.EscapeString(b.supportMail)), nil)
		return
	}
	copied, err := b.client.Copy(ctx, b.supportChat, chat, m.MessageID, h.MessageID)
	if err != nil {
		b.log.Error("telegram: forward support message", "error", err)
	}
	_, _ = b.db.Exec(ctx, `INSERT INTO telegram_support (support_message_id, chat_id) VALUES ($1, $3), ($2, $3) ON CONFLICT DO NOTHING`, h.MessageID, copied, chat)
	_, _ = b.client.Send(ctx, chat, "✅ Отримали! Відповімо тут, у цьому чаті.", &InlineKeyboard{InlineKeyboard: [][]InlineButton{{{Text: "⬅️ Головне меню", CallbackData: "menu"}}}})
}

func (b *Bot) relayAnswer(ctx context.Context, m *Message) {
	if m.ReplyToMessage == nil || m.From == nil || m.From.IsBot {
		return
	}
	var chat int64
	if err := b.db.QueryRow(ctx, `SELECT chat_id FROM telegram_support WHERE support_message_id = $1`, m.ReplyToMessage.MessageID).Scan(&chat); err != nil {
		return
	}
	if _, err := b.client.Send(ctx, chat, "💬 <b>Відповідь підтримки Passtuck:</b>", nil); err != nil {
		b.log.Warn("telegram: relay header", "error", err)
		return
	}
	if _, err := b.client.Copy(ctx, chat, m.Chat.ID, m.MessageID, 0); err != nil {
		b.log.Warn("telegram: relay answer", "error", err)
		return
	}
	_, _ = b.client.Send(ctx, chat, "Залишилися питання?", &InlineKeyboard{InlineKeyboard: [][]InlineButton{{{Text: "🆘 Написати ще", CallbackData: "support"}, {Text: "⬅️ Меню", CallbackData: "menu"}}}})
}

var faq = []struct{ q, a string }{
	{"Чи бачить бот мої паролі?", "Ні. Бот лише відкриває ваше сховище. Паролі розшифровуються на вашому пристрої майстер-паролем — ні бот, ні сервер Passtuck, ні Telegram їх не бачать."},
	{"Навіщо номер телефону?", "Щоб переконатися, що Telegram прив’язує саме власник акаунта, і щоб підтримка швидше вас знайшла. Telegram надсилає лише номер вашого власного акаунта."},
	{"Як прив’язати акаунт?", "У Passtuck відкрийте «Налаштування» → «Telegram» і натисніть «Підключити Telegram». Або надішліть боту код, який там показано, і підтвердіть номер телефону."},
	{"Як відв’язати Telegram?", "У боті: «Мій акаунт» → «Відв’язати Telegram». Або в Passtuck: «Налаштування» → «Telegram» → «Відв’язати»."},
	{"Що робити, якщо забув майстер-пароль?", "Відновити доступ можна лише ключем відновлення, який видають під час реєстрації. Скидання через бот чи email немає — ми не маємо доступу до ваших даних."},
	{"Чи безпечно відкривати сховище в Telegram?", "Так. Це той самий Passtuck: дані шифруються AES-256-GCM на вашому пристрої, обмін ключами в команді — постквантовий ML-KEM-768. Після бездіяльності сховище блокується саме."},
}

func (b *Bot) sendFAQ(ctx context.Context, chat, msg int64) {
	rows := make([][]InlineButton, 0, len(faq)+2)
	for i, f := range faq {
		rows = append(rows, []InlineButton{{Text: f.q, CallbackData: fmt.Sprintf("faq:%d", i)}})
	}
	rows = append(rows, []InlineButton{b.siteButton("📚 Усі 150+ відповідей", "/faq")}, []InlineButton{{Text: "⬅️ Головне меню", CallbackData: "menu"}})
	kb := &InlineKeyboard{InlineKeyboard: rows}
	text := "❓ <b>Питання й відповіді</b>\n\nОберіть питання:"
	if msg != 0 {
		_ = b.client.Edit(ctx, chat, msg, text, kb)
		return
	}
	_, _ = b.client.Send(ctx, chat, text, kb)
}

func (b *Bot) sendAnswer(ctx context.Context, chat, msg int64, idx string) {
	var i int
	if _, err := fmt.Sscanf(idx, "%d", &i); err != nil || i < 0 || i >= len(faq) {
		return
	}
	f := faq[i]
	_ = b.client.Edit(ctx, chat, msg, fmt.Sprintf("❓ <b>%s</b>\n\n%s", html.EscapeString(f.q), html.EscapeString(f.a)), &InlineKeyboard{InlineKeyboard: [][]InlineButton{
		{{Text: "⬅️ До питань", CallbackData: "faq"}, {Text: "🆘 Підтримка", CallbackData: "support"}},
	}})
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
