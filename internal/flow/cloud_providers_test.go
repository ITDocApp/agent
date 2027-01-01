package flow

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"crypto"

	"github.com/itdocapp/agent/internal/remote"
	"github.com/itdocapp/agent/internal/tlsutil"
)

// The example of the AWS documentation (IAM ListUsers, Signature V4).
func TestSignatureV4MatchesTheAWSExample(t *testing.T) {
	request, _ := http.NewRequest(http.MethodGet, "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08", nil)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	at, _ := time.Parse("20060102T150405Z", "20150830T123600Z")
	signV4(request, "AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "us-east-1", "iam", at)
	want := "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
	if got := request.Header.Get("Authorization"); got != want {
		t.Fatalf("got %s", got)
	}
}

func TestXMLAnswersReadLikeJSON(t *testing.T) {
	answer, err := parseXML([]byte(`<?xml version="1.0"?><R xmlns="x"><set><item><id>a</id><tags><item><k>Name</k></item></tags></item></set><empty/><twice>1</twice><twice>2</twice></R>`))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(answer)
	if string(raw) != `{"R":{"empty":"","set":{"item":[{"id":"a","tags":{"item":[{"k":"Name"}]}}]},"twice":["1","2"]}}` {
		t.Fatalf("got %s", raw)
	}
	if _, err := parseXML([]byte(`<a><b></a>`)); err == nil {
		t.Fatal("broken XML was read")
	}
}

func TestAWSTemplate(t *testing.T) {
	var unsigned int
	scope := regexp.MustCompile(`^AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE0000000001/\d{8}/([a-z0-9-]+)/ec2/aws4_request, SignedHeaders=host;x-amz-date, Signature=`)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		signed := scope.FindStringSubmatch(r.Header.Get("Authorization"))
		if signed == nil {
			unsigned++
			http.Error(w, "<Response/>", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "text/xml;charset=UTF-8")
		// The region the request was signed for: the one of its host.
		switch signed[1] + " " + r.URL.Query().Get("Action") + r.URL.Query().Get("NextToken") {
		case "us-east-1 DescribeRegions":
			_, _ = w.Write([]byte(`<?xml version="1.0"?><DescribeRegionsResponse><regionInfo>
<item><regionName>eu-south-1</regionName><regionEndpoint>ec2.eu-south-1.amazonaws.com</regionEndpoint></item>
<item><regionName>eu-west-1</regionName><regionEndpoint>ec2.eu-west-1.amazonaws.com</regionEndpoint></item></regionInfo></DescribeRegionsResponse>`))
		case "eu-south-1 DescribeInstances":
			_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?>
<DescribeInstancesResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/"><reservationSet><item><instancesSet><item>
<instanceId>i-0abc</instanceId><instanceState><name>running</name></instanceState><privateDnsName>ip-10-20-1-5.eu-south-1.compute.internal</privateDnsName>
<platformDetails>Linux/UNIX</platformDetails><tagSet><item><key>Name</key><value>web01</value></item></tagSet></item></instancesSet></item></reservationSet>
<nextToken>p2</nextToken></DescribeInstancesResponse>`))
		case "eu-south-1 DescribeInstancesp2":
			_, _ = w.Write([]byte(`<?xml version="1.0"?><DescribeInstancesResponse><reservationSet><item><instancesSet>
<item><instanceId>i-0def</instanceId><instanceState><name>stopped</name></instanceState></item>
<item><instanceId>i-0old</instanceId><instanceState><name>terminated</name></instanceState></item></instancesSet></item></reservationSet></DescribeInstancesResponse>`))
		case "eu-west-1 DescribeInstances":
			_, _ = w.Write([]byte(`<?xml version="1.0"?><DescribeInstancesResponse><reservationSet><item><instancesSet>
<item><instanceId>i-0irl</instanceId><instanceState><name>running</name></instanceState></item></instancesSet></item></reservationSet></DescribeInstancesResponse>`))
		case "eu-south-1 DescribeVpcs":
			_, _ = w.Write([]byte(`<?xml version="1.0"?><DescribeVpcsResponse><vpcSet><item><vpcId>vpc-1</vpcId><isDefault>false</isDefault>
<cidrBlockAssociationSet><item><cidrBlock>10.20.0.0/16</cidrBlock></item></cidrBlockAssociationSet><tagSet><item><key>Name</key><value>produzione</value></item></tagSet></item></vpcSet></DescribeVpcsResponse>`))
		case "eu-west-1 DescribeVpcs":
			_, _ = w.Write([]byte(`<?xml version="1.0"?><DescribeVpcsResponse><vpcSet/></DescribeVpcsResponse>`))
		case "eu-south-1 DescribeSubnets":
			_, _ = w.Write([]byte(`<?xml version="1.0"?><DescribeSubnetsResponse><subnetSet><item><subnetId>subnet-1</subnetId><vpcId>vpc-1</vpcId>
<cidrBlock>10.20.1.0/24</cidrBlock><availabilityZone>eu-south-1a</availabilityZone></item></subnetSet></DescribeSubnetsResponse>`))
		default:
			http.Error(w, "<Response/>", http.StatusInternalServerError)
		}
	}))
	defer server.Close()
	client, _ := tlsutil.ClientFor(server.URL, tlsutil.Fingerprint(server.Certificate()), nil, 0)

	inventory, err := Read(context.Background(), systemTemplate(t, "aws"), Config{
		Name: "aws", Endpoint: server.URL, HTTP: client,
		HostClient: hostClient(t, map[string]*httptest.Server{"ec2.eu-south-1.amazonaws.com": server, "ec2.eu-west-1.amazonaws.com": server}),
		Credential: remote.Credential{Kind: "aws_access_key", Username: "AKIAEXAMPLE0000000001", Secret: map[string]string{"secret_access_key": "s3cr3t"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if unsigned > 0 {
		t.Fatalf("%d requests without a valid signature", unsigned)
	}
	vms := inventory.VirtualMachines
	if len(vms) != 3 || vms[0].Key != "aws:i-0abc" || vms[0].Name != "web01" || vms[0].PowerState != "running" || vms[0].OSName != "Linux/UNIX" ||
		vms[1].Name != "i-0def" || vms[1].PowerState != "stopped" || vms[2].Key != "aws:i-0irl" {
		t.Fatalf("vms: %+v", vms)
	}
	if len(inventory.Networks) != 1 || inventory.Networks[0].Name != "produzione" || inventory.Networks[0].AddressSpace[0] != "10.20.0.0/16" || inventory.Networks[0].Region != "eu-south-1" {
		t.Fatalf("networks: %+v", inventory.Networks)
	}
	// The subnets of eu-west-1 could not be read: optional, the others stay.
	if len(inventory.Subnets) != 1 || inventory.Subnets[0].NetworkKey != "aws:vpc-1" || inventory.Subnets[0].Prefix != "10.20.1.0/24" || inventory.Subnets[0].Facts["zone"] != "eu-south-1a" {
		t.Fatalf("subnets: %+v", inventory.Subnets)
	}
}

func TestAHostLabelValueStaysOneLabel(t *testing.T) {
	r := &run{template: Template{Definition: Definition{Hosts: []string{"ec2.*.amazonaws.com"}}}, expressions: newExpressions(), config: Config{Endpoint: "https://ec2.eu-south-1.amazonaws.com"}}
	for _, region := range []string{"evil.com/x", "eu.evil", "", "-a"} {
		if address, err := r.absolute("https://ec2.{{ item }}.amazonaws.com/?Action=X", map[string]any{"item": region}); err == nil {
			t.Fatalf("%q gave %s", region, address)
		}
	}
	if address, err := r.absolute("https://ec2.{{ item }}.amazonaws.com/?Action=X", map[string]any{"item": "EU-West-1"}); err != nil || address != "https://ec2.eu-west-1.amazonaws.com/?Action=X" {
		t.Fatalf("%s %v", address, err)
	}
	if r.declared("ec2.amazonaws.com") || r.declared("ec2.a.b.amazonaws.com") || !r.declared("ec2.us-east-2.amazonaws.com") {
		t.Fatal("the wildcard must stand for exactly one label")
	}
}

func TestGoogleCloudTemplate(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))

	login := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		parts := strings.Split(r.PostForm.Get("assertion"), ".")
		if r.PostForm.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" || len(parts) != 3 {
			http.Error(w, "{}", http.StatusBadRequest)
			return
		}
		signature, _ := base64.RawURLEncoding.DecodeString(parts[2])
		digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		if rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, digest[:], signature) != nil {
			http.Error(w, "{}", http.StatusUnauthorized)
			return
		}
		payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
		var claims map[string]any
		_ = json.Unmarshal(payload, &claims)
		if claims["iss"] != "itdoc@azienda.iam.gserviceaccount.com" || claims["aud"] != "https://oauth2.googleapis.com/token" ||
			claims["scope"] != "https://www.googleapis.com/auth/cloud-platform.read-only" || claims["exp"].(float64)-claims["iat"].(float64) != 3600 {
			http.Error(w, "{}", http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte(`{"access_token":"gcp-token","expires_in":3599}`))
	}))
	defer login.Close()

	projects := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer gcp-token" || r.URL.Query().Get("filter") != "lifecycleState:ACTIVE" {
			http.Error(w, "{}", http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"projects":[{"projectId":"azienda-prod"},{"projectId":"azienda-vuoto"}]}`))
	}))
	defer projects.Close()

	const base = "https://www.googleapis.com/compute/v1/projects/azienda-prod"
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer gcp-token" {
			http.Error(w, "{}", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path + "?" + r.URL.Query().Get("pageToken") {
		case "/compute/v1/projects/azienda-prod/aggregated/instances?":
			_, _ = w.Write([]byte(`{"items":{"zones/europe-west8-a":{"instances":[{"id":"1234567890","name":"web01","status":"RUNNING",
				"disks":[{"boot":true,"diskSizeGb":"20","licenses":["` + base + `/global/licenses/debian-12-bookworm"]}]}]},
				"zones/europe-west8-b":{"warning":{"code":"NO_RESULTS_ON_PAGE"}}},"nextPageToken":"t2"}`))
		case "/compute/v1/projects/azienda-prod/aggregated/instances?t2":
			_, _ = w.Write([]byte(`{"items":{"zones/europe-west8-b":{"instances":[{"id":"222","name":"db01","status":"TERMINATED"}]}}}`))
		case "/compute/v1/projects/azienda-prod/global/networks?":
			_, _ = w.Write([]byte(`{"items":[{"name":"default","selfLink":"` + base + `/global/networks/default"}]}`))
		case "/compute/v1/projects/azienda-prod/aggregated/subnetworks?":
			_, _ = w.Write([]byte(`{"items":{"regions/europe-west8":{"subnetworks":[{"name":"default","selfLink":"` + base + `/regions/europe-west8/subnetworks/default",
				"network":"` + base + `/global/networks/default","ipCidrRange":"10.198.0.0/20","gatewayAddress":"10.198.0.1","region":"` + base + `/regions/europe-west8"}]}}}`))
		case "/compute/v1/projects/azienda-vuoto/aggregated/instances?":
			// A project without Compute Engine: left out, the others stay.
			http.Error(w, `{"error":{"code":403,"message":"Compute Engine API has not been used in project"}}`, http.StatusForbidden)
		default:
			http.NotFound(w, r)
		}
	}))
	defer api.Close()
	client, _ := tlsutil.ClientFor(api.URL, tlsutil.Fingerprint(api.Certificate()), nil, 0)

	inventory, err := Read(context.Background(), systemTemplate(t, "google-cloud"), Config{
		Name: "gcp", Endpoint: api.URL, HTTP: client,
		HostClient: hostClient(t, map[string]*httptest.Server{"oauth2.googleapis.com": login, "cloudresourcemanager.googleapis.com": projects}),
		Credential: remote.Credential{Kind: "service_account", Username: "itdoc@azienda.iam.gserviceaccount.com", Secret: map[string]string{"private_key": keyPEM}},
	})
	if err != nil {
		t.Fatal(err)
	}

	// One project only, and it has no Compute Engine: the reading fails
	// instead of reporting that every VM is gone.
	_, err = Read(context.Background(), systemTemplate(t, "google-cloud"), Config{
		Name: "gcp", Endpoint: api.URL, HTTP: client, Options: map[string]any{"project_id": "azienda-vuoto"},
		HostClient: hostClient(t, map[string]*httptest.Server{"oauth2.googleapis.com": login, "cloudresourcemanager.googleapis.com": projects}),
		Credential: remote.Credential{Kind: "service_account", Username: "itdoc@azienda.iam.gserviceaccount.com", Secret: map[string]string{"private_key": keyPEM}},
	})
	if err == nil || !strings.Contains(err.Error(), "no item could be read") {
		t.Fatalf("a project that cannot be read: %v", err)
	}
	vms := inventory.VirtualMachines
	if len(vms) != 2 || vms[0].Key != "gcp:1234567890" || vms[0].PowerState != "running" || *vms[0].DiskGB != 20 || vms[0].OSName != "debian-12-bookworm" || vms[1].PowerState != "stopped" {
		t.Fatalf("vms: %+v", vms)
	}
	if len(inventory.Networks) != 1 || inventory.Networks[0].Key != "gcp:azienda-prod/global/networks/default" {
		t.Fatalf("networks: %+v", inventory.Networks)
	}
	subnet := inventory.Subnets[0]
	if subnet.NetworkKey != inventory.Networks[0].Key || subnet.Prefix != "10.198.0.0/20" || subnet.Gateway != "10.198.0.1" || subnet.Facts["region"] != "europe-west8" {
		t.Fatalf("subnets: %+v", inventory.Subnets)
	}
}

func TestAPrivateKeyIsNeverInTheTrace(t *testing.T) {
	if _, err := privateKey("not a key"); err == nil || strings.Contains(err.Error(), "not a key") {
		t.Fatalf("error: %v", err)
	}
}
