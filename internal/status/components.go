package status

import (
	"context"
	"strings"
)

var LatencyComponents = []string{"landing", "app", "api"}

const (
	TelegramURL  = "https://api.telegram.org"
	BreachURL    = "https://api.pwnedpasswords.com/range/00000"
	DownloadsURL = "https://github.com/passtuck/download/releases/latest"
)

type Targets struct {
	SiteURL string
	AppURL  string
	SelfURL string
	PingDB  func(ctx context.Context) error
}

func optionalHTTP(url string) Probe {
	if strings.TrimSpace(url) == "" {
		return nil
	}
	return HTTPProbe(url)
}

func BuildComponents(t Targets) []Component {
	var ping Probe
	if t.PingDB != nil {
		ping = FuncProbe(t.PingDB)
	}
	all := []Component{
		{ID: "landing", Group: "site", Probe: optionalHTTP(t.SiteURL)},
		{ID: "app", Group: "site", Probe: optionalHTTP(t.AppURL)},
		{ID: "api", Group: "api", Probe: optionalHTTP(t.SelfURL)},
		{ID: "database", Group: "api", Probe: ping},
		{ID: "telegram", Group: "services", Probe: HTTPProbe(TelegramURL)},
		{ID: "breach", Group: "services", Probe: HTTPProbe(BreachURL)},
		{ID: "downloads", Group: "services", Probe: HTTPProbe(DownloadsURL)},
	}
	components := make([]Component, 0, len(all))
	for _, c := range all {
		if c.Probe != nil {
			components = append(components, c)
		}
	}
	return components
}
