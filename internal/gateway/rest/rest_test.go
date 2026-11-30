package rest

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	cloudevents "github.com/cloudevents/sdk-go/v2"
	"github.com/cloudevents/sdk-go/v2/binding"
	cehttp "github.com/cloudevents/sdk-go/v2/protocol/http"
	ce "github.com/eclipse-xfsc/cloud-event-provider"
	crypto "github.com/eclipse-xfsc/crypto-provider-service/pkg/messaging"
	"github.com/eclipse-xfsc/oid4-vci-authorization-bridge/v2/internal/config"
	"github.com/eclipse-xfsc/oid4-vci-authorization-bridge/v2/internal/database"
	"github.com/eclipse-xfsc/oid4-vci-authorization-bridge/v2/internal/health"
	"github.com/eclipse-xfsc/oid4-vci-authorization-bridge/v2/internal/security"
	"github.com/eclipse-xfsc/oid4-vci-authorization-bridge/v2/internal/token"
	"github.com/eclipse-xfsc/oid4-vci-authorization-bridge/v2/pkg/messaging"
	"github.com/eclipse-xfsc/oid4-vci-vp-library/model/credential"
	"github.com/eclipse-xfsc/oid4-vci-vp-library/model/oauth"
)

const testCode = "code-1"

// memoryDB stores authorizations as JSON, like the Redis implementation.
type memoryDB struct {
	mu    sync.Mutex
	items map[string]messaging.Authentication
}

func (d *memoryDB) SaveAuth(_ context.Context, key string, auth messaging.Authentication, _ time.Duration) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	b, err := json.Marshal(auth)
	if err != nil {
		return err
	}
	var stored messaging.Authentication
	if err := json.Unmarshal(b, &stored); err != nil {
		return err
	}
	d.items[key] = stored
	return nil
}

func (d *memoryDB) GetAuth(_ context.Context, key string) (*messaging.Authentication, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	auth, ok := d.items[key]
	if !ok {
		return nil, database.ErrKeyNotFound
	}
	return &auth, nil
}

func (d *memoryDB) DeleteAuth(_ context.Context, key string) (bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, ok := d.items[key]
	delete(d.items, key)
	return ok, nil
}

func (d *memoryDB) Health(context.Context) error { return nil }

// newTestAPI returns the REST API with an in-memory store holding one
// pre-authorized code, and a signer that answers every request with a token.
func newTestAPI(t *testing.T, configurations []credential.CredentialConfigurationIdentifier) (API, *memoryDB) {
	t.Helper()

	signerServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		event := cloudevents.NewEvent()
		event.SetID("1")
		event.SetSource("signer")
		event.SetType(crypto.SignerServiceSignTokenType)
		if err := event.SetData(cloudevents.ApplicationJSON, crypto.CreateTokenReply{Token: []byte("access-token-1")}); err != nil {
			t.Error(err)
			return
		}
		if err := cehttp.WriteResponseWriter(context.Background(), binding.ToMessage(&event), http.StatusOK, w); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(signerServer.Close)

	previousTTL := config.CurrentPreAuthBridgeConfig.DefaultTtlInMin
	config.CurrentPreAuthBridgeConfig.DefaultTtlInMin = 5
	t.Cleanup(func() { config.CurrentPreAuthBridgeConfig.DefaultTtlInMin = previousTTL })

	state := &health.State{}
	signer, err := token.NewSigner(ce.Config{
		Protocol: ce.ProtocolTypeHttp,
		Settings: ce.HttpConfig{Url: signerServer.URL, Port: 1, Path: "x"},
	}, state)
	if err != nil {
		t.Fatal(err)
	}

	db := &memoryDB{items: map[string]messaging.Authentication{}}
	if err := db.SaveAuth(context.Background(), testCode, messaging.Authentication{
		Code:                     testCode,
		ExpiresAt:                time.Now().Add(time.Hour),
		CredentialConfigurations: configurations,
	}, 0); err != nil {
		t.Fatal(err)
	}

	return NewRestApi(*security.NewAuthHandler(db), signer, state), db
}

func requestToken(t *testing.T, api API, authorizationDetails string) (int, oauth.Token) {
	t.Helper()

	form := url.Values{
		"grant_type":          {string(oauth.PreAuthorizedCodeGrant)},
		"pre-authorized_code": {testCode},
	}
	if authorizationDetails != "" {
		form.Set("authorization_details", authorizationDetails)
	}

	req := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := api.fbr.Test(req, -1)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	var tokenResponse oauth.Token
	if resp.StatusCode == http.StatusOK {
		if err := json.NewDecoder(resp.Body).Decode(&tokenResponse); err != nil {
			t.Fatal(err)
		}
	}
	return resp.StatusCode, tokenResponse
}

func TestTokenResponseReturnsTheStoredCredentialIdentifier(t *testing.T) {
	api, db := newTestAPI(t, []credential.CredentialConfigurationIdentifier{{Id: "SDJWTCredential"}})

	status, tokenResponse := requestToken(t, api,
		`[{"type":"openid_credential","credential_configuration_id":"SDJWTCredential"}]`)
	if status != http.StatusOK {
		t.Fatalf("unexpected status: %d", status)
	}

	if len(tokenResponse.AuthorizationDetails) != 1 {
		t.Fatalf("expected one authorization_details entry, got %+v", tokenResponse.AuthorizationDetails)
	}
	identifiers := tokenResponse.AuthorizationDetails[0].CredentialIdentifiers
	if len(identifiers) != 1 || identifiers[0] == "" {
		t.Fatalf("credential_identifiers must be a non-empty array, got %v", identifiers)
	}

	// The Credential Endpoint resolves the identifier from the authorization
	// stored under the Access Token.
	valid, _, auth, err := security.NewAuthHandler(db).ValidateAuth(context.Background(), tokenResponse.AccessToken)
	if err != nil || !valid {
		t.Fatalf("access token does not validate: %v %v", valid, err)
	}
	stored := auth.CredentialConfigurations[0].CredentialIdentifiers
	if len(stored) != 1 || stored[0] != identifiers[0] {
		t.Fatalf("stored credential identifiers %v differ from the returned %v", stored, identifiers)
	}

	if _, found := db.items[testCode]; found {
		t.Fatal("pre-authorized code must be consumed")
	}
}

func TestTokenResponseKeepsCredentialIdentifiersOfTheOffer(t *testing.T) {
	api, _ := newTestAPI(t, []credential.CredentialConfigurationIdentifier{
		{Id: "SDJWTCredential", CredentialIdentifiers: []string{"dataset-1"}},
	})

	status, tokenResponse := requestToken(t, api,
		`[{"type":"openid_credential","credential_configuration_id":"SDJWTCredential"}]`)
	if status != http.StatusOK {
		t.Fatalf("unexpected status: %d", status)
	}

	if len(tokenResponse.AuthorizationDetails) != 1 {
		t.Fatalf("expected one authorization_details entry, got %+v", tokenResponse.AuthorizationDetails)
	}
	identifiers := tokenResponse.AuthorizationDetails[0].CredentialIdentifiers
	if len(identifiers) != 1 || identifiers[0] != "dataset-1" {
		t.Fatalf("expected the offered credential identifier, got %v", identifiers)
	}
}

func TestTokenResponseWithoutAuthorizationDetailsOmitsThem(t *testing.T) {
	api, _ := newTestAPI(t, []credential.CredentialConfigurationIdentifier{{Id: "SDJWTCredential"}})

	status, tokenResponse := requestToken(t, api, "")
	if status != http.StatusOK {
		t.Fatalf("unexpected status: %d", status)
	}
	if tokenResponse.AccessToken == "" {
		t.Fatal("expected an access token")
	}
	if tokenResponse.AuthorizationDetails != nil {
		t.Fatalf("authorization_details without credential_identifiers must be omitted, got %+v",
			tokenResponse.AuthorizationDetails)
	}
}

func TestTokenRequestWithUnauthorizedCredentialIdentifierIsRejected(t *testing.T) {
	api, _ := newTestAPI(t, []credential.CredentialConfigurationIdentifier{{Id: "SDJWTCredential"}})

	status, _ := requestToken(t, api,
		`[{"type":"openid_credential","credential_configuration_id":"SDJWTCredential","credential_identifiers":["unknown"]}]`)
	if status != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", status)
	}
}
