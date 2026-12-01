package gke

import (
	"encoding/json"
	"fmt"

	"golang.org/x/oauth2/google"
)

// allowedTokenURIs are the Google OAuth2 token endpoints used by service account keys.
// An empty token_uri makes the oauth2 library use https://oauth2.googleapis.com/token.
var allowedTokenURIs = map[string]bool{
	"":                                    true,
	"https://oauth2.googleapis.com/token": true,
	// Used by older service account keys.
	"https://accounts.google.com/o/oauth2/token": true,
}

// serviceAccountKeyFields uses encoding/json, like the oauth2 library, so duplicate keys with different casing
// resolve to the same value that the library would use.
type serviceAccountKeyFields struct {
	Type                           string          `json:"type"`
	TokenURI                       string          `json:"token_uri"`
	TokenURL                       json.RawMessage `json:"token_url"`
	TokenInfoURL                   json.RawMessage `json:"token_info_url"`
	RevokeURL                      json.RawMessage `json:"revoke_url"`
	CredentialSource               json.RawMessage `json:"credential_source"`
	ServiceAccountImpersonationURL json.RawMessage `json:"service_account_impersonation_url"`
	ServiceAccountImpersonation    json.RawMessage `json:"service_account_impersonation"`
	SourceCredentials              json.RawMessage `json:"source_credentials"`
	Delegates                      json.RawMessage `json:"delegates"`
	// The oauth2 library tries OAuth client configs under these keys before checking the credential type.
	Web       json.RawMessage `json:"web"`
	Installed json.RawMessage `json:"installed"`
}

// validateServiceAccountKey ensures credential is a Google service account key that cannot make the oauth2
// library read local files, impersonate another account, or send token requests outside Google.
func validateServiceAccountKey(credential []byte) error {
	var key serviceAccountKeyFields
	if err := json.Unmarshal(credential, &key); err != nil {
		return fmt.Errorf("cannot parse credentials")
	}

	if key.Type != string(google.ServiceAccount) {
		return fmt.Errorf("credentials must be a %s key", google.ServiceAccount)
	}

	disallowed := []struct {
		name  string
		value json.RawMessage
	}{
		{"token_url", key.TokenURL},
		{"token_info_url", key.TokenInfoURL},
		{"revoke_url", key.RevokeURL},
		{"credential_source", key.CredentialSource},
		{"service_account_impersonation_url", key.ServiceAccountImpersonationURL},
		{"service_account_impersonation", key.ServiceAccountImpersonation},
		{"source_credentials", key.SourceCredentials},
		{"delegates", key.Delegates},
		{"web", key.Web},
		{"installed", key.Installed},
	}
	for _, field := range disallowed {
		if len(field.value) > 0 {
			return fmt.Errorf("credentials must not contain %s", field.name)
		}
	}

	if !allowedTokenURIs[key.TokenURI] {
		return fmt.Errorf("credentials token_uri must be a Google OAuth2 token endpoint")
	}

	return nil
}
