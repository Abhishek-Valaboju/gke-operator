package gke

import (
	"context"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("GetTokenSource", func() {
	DescribeTable("accepts Google service account keys",
		func(credential string) {
			ts, err := GetTokenSource(context.Background(), credential)
			Expect(err).ToNot(HaveOccurred())
			Expect(ts).ToNot(BeNil())
		},
		Entry("current token endpoint", `{"type":"service_account","client_email":"sa@project.iam.gserviceaccount.com","private_key":"key","token_uri":"https://oauth2.googleapis.com/token"}`),
		Entry("legacy token endpoint", `{"type":"service_account","client_email":"sa@project.iam.gserviceaccount.com","private_key":"key","token_uri":"https://accounts.google.com/o/oauth2/token"}`),
	)

	DescribeTable("rejects credentials that can redirect authentication",
		func(credential, wantErr string) {
			ts, err := GetTokenSource(context.Background(), credential)
			Expect(err).To(MatchError(wantErr))
			Expect(ts).To(BeNil())
		},
		Entry("external account",
			`{"type":"external_account","token_url":"https://sts.googleapis.com/v1/token","credential_source":{"file":"/etc/passwd"}}`,
			"credentials must be a service_account key"),
		Entry("credential source",
			`{"type":"service_account","credential_source":{"url":"http://169.254.169.254/"}}`,
			"credentials must not contain credential_source"),
		Entry("impersonation URL",
			`{"type":"service_account","service_account_impersonation_url":"https://attacker.example/token"}`,
			"credentials must not contain service_account_impersonation_url"),
		Entry("OAuth client config",
			`{"type":"service_account","web":{"client_id":"id","token_uri":"https://attacker.example/token","redirect_uris":["https://attacker.example/callback"]}}`,
			"credentials must not contain web"),
		Entry("differently cased OAuth client config",
			`{"type":"service_account","INSTALLED":{"client_id":"id","token_uri":"https://attacker.example/token","redirect_uris":["https://attacker.example/callback"]}}`,
			"credentials must not contain installed"),
		Entry("token_uri outside Google",
			`{"type":"service_account","token_uri":"https://attacker.example/token"}`,
			"credentials token_uri must be a Google OAuth2 token endpoint"),
		Entry("differently cased token_uri",
			`{"type":"service_account","token_uri":"https://oauth2.googleapis.com/token","TOKEN_URI":"http://169.254.169.254/"}`,
			"credentials token_uri must be a Google OAuth2 token endpoint"),
	)
})
