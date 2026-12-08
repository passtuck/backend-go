package telegram

import (
	"strings"
	"testing"
)

func TestMessageBody(t *testing.T) {
	if got := messageBody(&Message{Text: "  привіт "}); got != "привіт" {
		t.Fatalf("text: %q", got)
	}
	if got := messageBody(&Message{Caption: "скрін"}); got != "📎 вкладення (див. у Telegram) скрін" {
		t.Fatalf("caption: %q", got)
	}
	if got := messageBody(&Message{}); got != "📎 вкладення (див. у Telegram)" {
		t.Fatalf("empty: %q", got)
	}
	if got := messageBody(&Message{Text: strings.Repeat("я", 5000)}); len([]rune(got)) != 4000 {
		t.Fatalf("long: %d", len([]rune(got)))
	}
}
