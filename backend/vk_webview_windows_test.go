package backend

import "testing"

func TestIsVkLoggedIn(t *testing.T) {
	tests := []struct {
		name string
		uri  string
		want bool
	}{
		{"vk.com feed", "https://m.vk.com/feed", true},
		{"vk.ru feed", "https://m.vk.ru/feed", true},
		{"feed with query and fragment", "https://m.vk.ru/feed?from=login#top", true},
		{"uppercase host", "https://M.VK.RU/feed", true},
		{"explicit port", "https://m.vk.ru:443/feed", true},
		{"mobile home", "https://m.vk.ru/", false},
		{"login confirmation", "https://m.vk.ru/login?next=https://m.vk.ru/feed", false},
		{"similar path", "https://m.vk.ru/feedback", false},
		{"unrelated host with VK URL in query", "https://example.com/feed?next=https://m.vk.com/feed", false},
		{"host suffix", "https://m.vk.ru.example.com/feed", false},
		{"user info", "https://example.com@m.vk.ru/feed", false},
		{"non-HTTPS", "http://m.vk.ru/feed", false},
		{"malformed URL", "https://m.vk.ru/%zz", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isVkLoggedIn(tt.uri); got != tt.want {
				t.Errorf("isVkLoggedIn(%q) = %v, want %v", tt.uri, got, tt.want)
			}
		})
	}
}
