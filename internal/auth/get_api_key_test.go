package auth

import (
	"net/http"
	"testing"
)

func TestGetAPIKey(t *testing.T) {
	tests := []struct {
		name      string
		header    string
		wantKey   string
		wantError string
	}{
		{
			name:    "Valid API key",
			header:  "ApiKey abc123",
			wantKey: "abc123",
		},
		{
			name:      "Missing authorization header",
			wantError: "no authorization header included",
		},
		{
			name:      "Missing API key",
			header:    "ApiKey",
			wantError: "malformed authorization header",
		},
		{
			name:      "Invalid authentication scheme",
			header:    "Bearer abc123",
			wantError: "malformed authorization header",
		},
		{
			name:      "Incorrect capitalization",
			header:    "apikey abc123",
			wantError: "malformed authorization header",
		},
		{
			name:      "API key without scheme",
			header:    "abc123",
			wantError: "malformed authorization header",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			headers := http.Header{}
			if tt.header != "" {
				headers.Set("Authorization", tt.header)
			}

			key, err := GetAPIKey(headers)

			if tt.wantError != "" {
				if err == nil {
					t.Fatalf("expected error %q, got nil", tt.wantError)
				}

				if err.Error() != tt.wantError {
					t.Errorf("expected error %q, got %q",
						tt.wantError, err.Error())
				}
			} else if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if key != tt.wantKey {
				t.Errorf("expected key %q, got %q", tt.wantKey, key)
			}
		})
	}
}
