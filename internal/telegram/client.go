package telegram

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

type Client struct {
	token string
	http  *http.Client
}

func NewClient(token string) *Client {
	return &Client{token: token, http: &http.Client{Timeout: 70 * time.Second}}
}

type apiResponse struct {
	OK          bool            `json:"ok"`
	Result      json.RawMessage `json:"result"`
	Description string          `json:"description"`
}

func (c *Client) call(ctx context.Context, method string, params any, out any) error {
	body, err := json.Marshal(params)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.telegram.org/bot"+c.token+"/"+method, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("telegram %s: request failed", method)
	}
	defer res.Body.Close()
	var r apiResponse
	if err := json.NewDecoder(res.Body).Decode(&r); err != nil {
		return fmt.Errorf("telegram %s: bad response", method)
	}
	if !r.OK {
		return fmt.Errorf("telegram %s: %s", method, r.Description)
	}
	if out != nil {
		return json.Unmarshal(r.Result, out)
	}
	return nil
}

type User struct {
	ID        int64  `json:"id"`
	IsBot     bool   `json:"is_bot"`
	FirstName string `json:"first_name"`
	LastName  string `json:"last_name"`
	Username  string `json:"username"`
}

type Chat struct {
	ID   int64  `json:"id"`
	Type string `json:"type"`
}

type Contact struct {
	PhoneNumber string `json:"phone_number"`
	UserID      int64  `json:"user_id"`
}

type Message struct {
	MessageID      int64    `json:"message_id"`
	From           *User    `json:"from"`
	Chat           Chat     `json:"chat"`
	Text           string   `json:"text"`
	Caption        string   `json:"caption"`
	Contact        *Contact `json:"contact"`
	ReplyToMessage *Message `json:"reply_to_message"`
}

type CallbackQuery struct {
	ID      string   `json:"id"`
	From    User     `json:"from"`
	Message *Message `json:"message"`
	Data    string   `json:"data"`
}

type Update struct {
	UpdateID      int64          `json:"update_id"`
	Message       *Message       `json:"message"`
	CallbackQuery *CallbackQuery `json:"callback_query"`
}

type WebApp struct {
	URL string `json:"url"`
}

type InlineButton struct {
	Text         string  `json:"text"`
	CallbackData string  `json:"callback_data,omitempty"`
	URL          string  `json:"url,omitempty"`
	WebApp       *WebApp `json:"web_app,omitempty"`
}

type InlineKeyboard struct {
	InlineKeyboard [][]InlineButton `json:"inline_keyboard"`
}

type KeyboardButton struct {
	Text           string  `json:"text"`
	RequestContact bool    `json:"request_contact,omitempty"`
	WebApp         *WebApp `json:"web_app,omitempty"`
}

type ReplyKeyboard struct {
	Keyboard        [][]KeyboardButton `json:"keyboard"`
	ResizeKeyboard  bool               `json:"resize_keyboard"`
	IsPersistent    bool               `json:"is_persistent,omitempty"`
	Placeholder     string             `json:"input_field_placeholder,omitempty"`
	OneTimeKeyboard bool               `json:"one_time_keyboard"`
}

type RemoveKeyboard struct {
	RemoveKeyboard bool `json:"remove_keyboard"`
}

func (c *Client) GetMe(ctx context.Context) (User, error) {
	var u User
	err := c.call(ctx, "getMe", map[string]any{}, &u)
	return u, err
}

func (c *Client) GetUpdates(ctx context.Context, offset int64) ([]Update, error) {
	var out []Update
	err := c.call(ctx, "getUpdates", map[string]any{"offset": offset, "timeout": 50, "allowed_updates": []string{"message", "callback_query"}}, &out)
	return out, err
}

func (c *Client) Send(ctx context.Context, chatID int64, text string, markup any) (Message, error) {
	p := map[string]any{"chat_id": chatID, "text": text, "parse_mode": "HTML", "link_preview_options": map[string]any{"is_disabled": true}}
	if markup != nil {
		p["reply_markup"] = markup
	}
	var m Message
	err := c.call(ctx, "sendMessage", p, &m)
	return m, err
}

func (c *Client) Edit(ctx context.Context, chatID, messageID int64, text string, markup *InlineKeyboard) error {
	p := map[string]any{"chat_id": chatID, "message_id": messageID, "text": text, "parse_mode": "HTML", "link_preview_options": map[string]any{"is_disabled": true}}
	if markup != nil {
		p["reply_markup"] = markup
	}
	return c.call(ctx, "editMessageText", p, nil)
}

func (c *Client) Answer(ctx context.Context, callbackID, text string) error {
	return c.call(ctx, "answerCallbackQuery", map[string]any{"callback_query_id": callbackID, "text": text}, nil)
}

func (c *Client) Copy(ctx context.Context, toChat, fromChat, messageID int64, replyTo int64) (int64, error) {
	p := map[string]any{"chat_id": toChat, "from_chat_id": fromChat, "message_id": messageID}
	if replyTo != 0 {
		p["reply_parameters"] = map[string]any{"message_id": replyTo, "allow_sending_without_reply": true}
	}
	var out struct {
		MessageID int64 `json:"message_id"`
	}
	err := c.call(ctx, "copyMessage", p, &out)
	return out.MessageID, err
}

func (c *Client) SetCommands(ctx context.Context, cmds [][2]string) error {
	list := make([]map[string]string, 0, len(cmds))
	for _, x := range cmds {
		list = append(list, map[string]string{"command": x[0], "description": x[1]})
	}
	return c.call(ctx, "setMyCommands", map[string]any{"commands": list}, nil)
}

func (c *Client) DeleteCommands(ctx context.Context) error {
	return c.call(ctx, "deleteMyCommands", map[string]any{}, nil)
}

func (c *Client) DefaultMenuButton(ctx context.Context) error {
	return c.call(ctx, "setChatMenuButton", map[string]any{"menu_button": map[string]any{"type": "default"}}, nil)
}

func (c *Client) SetMenuButton(ctx context.Context, text, url string) error {
	return c.call(ctx, "setChatMenuButton", map[string]any{"menu_button": map[string]any{"type": "web_app", "text": text, "web_app": WebApp{URL: url}}}, nil)
}

func (c *Client) SetDescription(ctx context.Context, short, long string) error {
	if err := c.call(ctx, "setMyShortDescription", map[string]any{"short_description": short}, nil); err != nil {
		return err
	}
	return c.call(ctx, "setMyDescription", map[string]any{"description": long}, nil)
}
