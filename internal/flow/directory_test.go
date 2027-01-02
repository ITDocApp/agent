package flow

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/itdocapp/agent/internal/remote"
	"github.com/itdocapp/agent/internal/tlsutil"
)

// The same account: its GUID in Microsoft byte order, as AD and Entra give it.
var (
	accountGUID = []byte{0xe0, 0x04, 0x25, 0x3f, 0x89, 0x4f, 0xd3, 0x11, 0x9a, 0x0c, 0x03, 0x05, 0xe8, 0x2c, 0x33, 0x01}
	accountSID  = "S-1-5-21-1004336348-1177238915-682003330-1104"
)

type fakeDirectory struct {
	searches []Search
}

func (d *fakeDirectory) Search(_ context.Context, search Search) ([]map[string]any, error) {
	d.searches = append(d.searches, search)
	if strings.Contains(search.Filter, "objectCategory=computer") {
		return []map[string]any{
			{"dn": "CN=PC-0042,OU=Sede", "objectSid": "S-1-5-21-1-2-3-2001", "name": "PC-0042", "dNSHostName": "pc-0042.azienda.local", "operatingSystem": "Windows 11 Pro", "operatingSystemVersion": "10.0 (22631)"},
			{"dn": "CN=SRV-FS01,OU=Sede", "objectSid": "S-1-5-21-1-2-3-2002", "name": "SRV-FS01", "operatingSystem": "Windows Server 2022 Standard"},
		}, nil
	}
	return []map[string]any{
		{
			"dn": "CN=Mario Rossi,OU=Sede", "objectSid": accountSID, "objectGUID": GUIDText(accountGUID), "sAMAccountName": "mrossi",
			"userPrincipalName": "mrossi@azienda.it", "givenName": "Mario", "sn": "Rossi", "mail": "Mario.Rossi@azienda.it",
			"telephoneNumber": "+39 030 1234567", "title": "Sistemista", "department": "IT", "employeeID": "E042", "userAccountControl": "512",
		},
		{"dn": "CN=Anna Bianchi,OU=Sede", "objectSid": "S-1-5-21-1-2-3-1105", "givenName": "Anna", "sn": "Bianchi", "userAccountControl": "514"},
		// A service account without a name is not a person.
		{"dn": "CN=svc-backup,OU=Sede", "objectSid": "S-1-5-21-1-2-3-1106", "sAMAccountName": "svc-backup", "userAccountControl": "66048"},
	}, nil
}

func (d *fakeDirectory) Close() error { return nil }

func TestActiveDirectoryTemplate(t *testing.T) {
	directory := &fakeDirectory{}
	trace := NewTrace()
	inventory, err := Read(context.Background(), systemTemplate(t, "active-directory"), Config{
		Name: "ad", Endpoint: "ldaps://dc01.azienda.local:636", Trace: trace,
		Options:    map[string]any{"base_dn": "OU=Sede,DC=azienda,DC=local"},
		Credential: remote.Credential{Kind: "username_password", Username: "svc-itdoc@azienda.local", Secret: map[string]string{"password": "ad-pass"}},
		DialLDAP:   func(context.Context) (LDAPSession, error) { return directory, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(directory.searches) != 2 || directory.searches[0].Base != "OU=Sede,DC=azienda,DC=local" || directory.searches[0].Scope != "sub" || directory.searches[0].PageSize != 500 {
		t.Fatalf("searches: %+v", directory.searches)
	}
	if len(inventory.People) != 2 {
		t.Fatalf("people: %+v", inventory.People)
	}
	mario, anna := inventory.People[0], inventory.People[1]
	if mario.Key != "ad:"+accountSID || mario.FirstName != "Mario" || mario.Email != "Mario.Rossi@azienda.it" || mario.Department != "IT" || mario.EmployeeCode != "E042" || !*mario.Active {
		t.Fatalf("mario: %+v", mario)
	}
	wantKeys := []string{"sid:" + strings.ToLower(accountSID), "guid:3f2504e0-4f89-11d3-9a0c-0305e82c3301"}
	if strings.Join(mario.MatchKeys, " ") != strings.Join(wantKeys, " ") || strings.Join(mario.ProbableKeys, " ") != "email:mario.rossi@azienda.it" {
		t.Fatalf("keys: %v %v", mario.MatchKeys, mario.ProbableKeys)
	}
	if *anna.Active || anna.Email != "" || len(anna.ProbableKeys) != 0 {
		t.Fatalf("anna: %+v", anna)
	}
	if len(inventory.Devices) != 2 || inventory.Devices[0].DeviceType != "workstation" || inventory.Devices[1].DeviceType != "server" ||
		inventory.Devices[0].OSName != "Windows 11 Pro 10.0 (22631)" || inventory.Devices[1].OSName != "Windows Server 2022 Standard" {
		t.Fatalf("devices: %+v", inventory.Devices)
	}
	raw, _ := json.Marshal(trace)
	if strings.Contains(string(raw), "ad-pass") || !strings.Contains(string(raw), "ldap search sub") {
		t.Fatalf("trace: %s", raw)
	}
}

func TestLDAPValuesCannotChangeTheFilter(t *testing.T) {
	if got := EscapeFilter("a*)(uid=*"); got != `a\2a\29\28uid=\2a` {
		t.Fatal(got)
	}
	if got := EscapeDN("OU=x,DC=y\"+"); got != `OU=x,DC=y\22\2b` {
		t.Fatal(got)
	}
}

// fakeGraph answers like Microsoft Graph and its token service: the users
// in two pages, the first one after a 429.
func fakeGraph(t *testing.T) (graph, login *httptest.Server, throttled *atomic.Int32) {
	t.Helper()
	throttled = &atomic.Int32{}
	login = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Method != http.MethodPost || r.URL.Path != "/tenant-1/oauth2/v2.0/token" || r.PostForm.Get("grant_type") != "client_credentials" ||
			r.PostForm.Get("client_id") != "app-1" || r.PostForm.Get("client_secret") != "graph-secret" || r.PostForm.Get("scope") != "https://graph.microsoft.com/.default" {
			http.Error(w, `{"error":"invalid_client"}`, http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"token_type":"Bearer","expires_in":3599,"access_token":"graph-token"}`))
	}))
	graph = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer graph-token" || r.Method != http.MethodGet {
			http.Error(w, "{}", http.StatusUnauthorized)
			return
		}
		base := "https://" + r.Host
		switch {
		case r.URL.Path == "/v1.0/users" && r.URL.Query().Get("$skiptoken") == "":
			if throttled.Add(1) == 1 {
				w.Header().Set("Retry-After", "1")
				http.Error(w, "{}", http.StatusTooManyRequests)
				return
			}
			_, _ = w.Write([]byte(`{"value":[
				{"id":"u-1","givenName":"Mario","surname":"Rossi","displayName":"Mario Rossi","mail":"mario.rossi@azienda.it","userPrincipalName":"mrossi@azienda.it",
				 "businessPhones":["+39 030 1234567"],"accountEnabled":true,"userType":"Member","onPremisesSyncEnabled":true,
				 "onPremisesSecurityIdentifier":"` + accountSID + `","onPremisesImmutableId":"` + base64.StdEncoding.EncodeToString(accountGUID) + `"},
				{"id":"u-2","givenName":"Ospite","surname":"Esterno","userType":"Guest","accountEnabled":true}
			],"@odata.nextLink":"` + base + `/v1.0/users?$select=id&$top=999&$skiptoken=page2"}`))
		case r.URL.Path == "/v1.0/users":
			_, _ = w.Write([]byte(`{"value":[
				{"id":"u-3","displayName":"Luca Verdi","mail":"luca.verdi@azienda.it","accountEnabled":false,"userType":"Member","onPremisesSyncEnabled":null}
			]}`))
		case r.URL.Path == "/v1.0/devices":
			_, _ = w.Write([]byte(`{"value":[
				{"id":"d-1","deviceId":"dev-1","displayName":"NB-0007","operatingSystem":"Windows","operatingSystemVersion":"10.0.22631","accountEnabled":true,"trustType":"AzureAd"},
				{"id":"d-2","deviceId":"dev-2","displayName":"iPhone di Mario","operatingSystem":"iOS","operatingSystemVersion":"18.1","accountEnabled":true},
				{"id":"d-3","deviceId":"dev-3","displayName":"Vecchio","operatingSystem":"Windows","accountEnabled":false}
			]}`))
		case r.URL.Path == "/v1.0/deviceManagement/managedDevices":
			_, _ = w.Write([]byte(`{"value":[{"azureADDeviceId":"dev-1","serialNumber":"5CD1234XYZ","manufacturer":"HP","model":"EliteBook 840 G9","userPrincipalName":"mrossi@azienda.it"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	return graph, login, throttled
}

// hostClient sends the requests to a declared host to a test server.
func hostClient(t *testing.T, routes map[string]*httptest.Server) func(string) (*http.Client, error) {
	return func(host string) (*http.Client, error) {
		server, ok := routes[strings.TrimSuffix(host, ":443")]
		if !ok {
			t.Fatalf("unexpected host %s", host)
		}
		target, _ := url.Parse(server.URL)
		// server.Client() is shared by every caller: wrap its transport in a new
		// client instead of changing it, or parallel steps race on it.
		next := server.Client().Transport
		return &http.Client{Transport: roundTripper(func(request *http.Request) (*http.Response, error) {
			request.URL.Host = target.Host
			return next.RoundTrip(request)
		})}, nil
	}
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(request *http.Request) (*http.Response, error) { return f(request) }

func TestEntraIDTemplate(t *testing.T) {
	graph, login, throttled := fakeGraph(t)
	defer graph.Close()
	defer login.Close()
	client, err := tlsutil.ClientFor(graph.URL, tlsutil.Fingerprint(graph.Certificate()), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	trace := NewTrace()
	inventory, err := Read(context.Background(), systemTemplate(t, "entra-id"), Config{
		Name: "entra", Endpoint: graph.URL, HTTP: client, Trace: trace,
		HostClient: hostClient(t, map[string]*httptest.Server{"login.microsoftonline.com": login}),
		Credential: remote.Credential{Kind: "oauth_client", Username: "app-1", Secret: map[string]string{"client_secret": "graph-secret"}, Options: map[string]any{"tenant_id": "tenant-1"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if throttled.Load() != 2 {
		t.Fatalf("the throttled page was asked %d times", throttled.Load())
	}
	if len(inventory.People) != 2 {
		t.Fatalf("people (the guest is left out): %+v", inventory.People)
	}
	mario, luca := inventory.People[0], inventory.People[1]
	// The same keys as the AD account: both land on one person.
	wantKeys := []string{"sid:" + strings.ToLower(accountSID), "guid:3f2504e0-4f89-11d3-9a0c-0305e82c3301"}
	if mario.Key != "entra:u-1" || strings.Join(mario.MatchKeys, " ") != strings.Join(wantKeys, " ") || !*mario.Synced || !*mario.Active || mario.Phone != "+39 030 1234567" {
		t.Fatalf("mario: %+v", mario)
	}
	if luca.DisplayName != "Luca Verdi" || *luca.Active || *luca.Synced || len(luca.MatchKeys) != 0 || luca.ProbableKeys[0] != "email:luca.verdi@azienda.it" {
		t.Fatalf("luca: %+v", luca)
	}
	if len(inventory.Devices) != 2 {
		t.Fatalf("devices (the disabled one is left out): %+v", inventory.Devices)
	}
	notebook, phone := inventory.Devices[0], inventory.Devices[1]
	if notebook.SerialNumber != "5CD1234XYZ" || notebook.Model != "EliteBook 840 G9" || notebook.PrimaryUser != "mrossi@azienda.it" || notebook.DeviceType != "workstation" {
		t.Fatalf("notebook: %+v", notebook)
	}
	if phone.DeviceType != "mobile" || phone.SerialNumber != "" || phone.OSName != "iOS 18.1" {
		t.Fatalf("phone: %+v", phone)
	}
	raw, _ := json.Marshal(trace)
	if strings.Contains(string(raw), "graph-secret") || strings.Contains(string(raw), "graph-token") {
		t.Fatalf("the trace shows a secret: %s", raw)
	}
}

func TestANextPageOnAnotherHostIsRefused(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"value":[{"id":"1"}],"next":"https://evil.example/steal"}`))
	}))
	defer server.Close()
	client, _ := tlsutil.ClientFor(server.URL, tlsutil.Fingerprint(server.Certificate()), nil, 0)
	var template Template
	_ = json.Unmarshal([]byte(`{"protocol":"http","credential_kind":"api_token","definition":{
		"steps":[{"id":"list","path":"/items","select":"value","paginate":{"next":"next"}}],
		"inventory":{"hosts":{"from":"steps.list","fields":{"key":"item.id"}}}}}`), &template)
	_, err := Read(context.Background(), template, Config{Endpoint: server.URL, HTTP: client, Credential: remote.Credential{Kind: "api_token"}})
	if err == nil || !strings.Contains(err.Error(), "evil.example is not declared") {
		t.Fatalf("err = %v", err)
	}
}
