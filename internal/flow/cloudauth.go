package flow

import (
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

// JWT is a signed assertion for an OAuth2 token service (Google service
// accounts): the agent signs the claims with the private key of the
// credential (secret private_key) and the login body takes it as
// {{ login.assertion }}. iat and exp are added by the agent.
type JWT struct {
	Claims   map[string]string `json:"claims"`
	Lifetime int               `json:"lifetime"` // seconds, at most an hour
}

// AWS signs every request with Signature Version 4: the access key id is
// the username of the credential, the secret secret_access_key.
type AWS struct {
	Service string `json:"service"`
	Region  string `json:"region"` // may hold {{ }} placeholders
}

var awsName = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)

func (r *run) assertion(jwt *JWT) (string, error) {
	key, err := privateKey(r.config.Credential.Secret["private_key"])
	if err != nil {
		return "", err
	}
	lifetime := jwt.Lifetime
	if lifetime <= 0 || lifetime > 3600 {
		lifetime = 3600
	}
	now := time.Now()
	claims := map[string]any{"iat": now.Unix(), "exp": now.Add(time.Duration(lifetime) * time.Second).Unix()}
	for name, text := range jwt.Claims {
		if name == "iat" || name == "exp" {
			continue
		}
		value, err := r.expressions.render(text, r.credentialData(), nil)
		if err != nil {
			return "", err
		}
		claims[name] = value
	}
	return signJWT(key, claims)
}

func signJWT(key *rsa.PrivateKey, claims map[string]any) (string, error) {
	header, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT"})
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	unsigned := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(unsigned))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	return unsigned + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

// privateKey reads an RSA key in PEM (PKCS#8, as Google gives it, or PKCS#1).
func privateKey(text string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(strings.ReplaceAll(text, `\n`, "\n")))
	if block == nil {
		return nil, errors.New("the credential has no private key in PEM form")
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("the private key of the credential cannot be read")
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("the private key of the credential is not RSA")
	}
	return key, nil
}

// awsSigner returns the signer of the requests, with the region rendered.
func (r *run) awsSigner(aws *AWS) (func(*http.Request, time.Time), error) {
	if aws == nil || !awsName.MatchString(aws.Service) {
		return nil, errors.New("aws_sigv4 needs the service")
	}
	region := ""
	if aws.Region != "" {
		var err error
		if region, err = r.expressions.render(aws.Region, r.credentialData(), nil); err != nil {
			return nil, err
		}
		if !awsName.MatchString(region) {
			return nil, fmt.Errorf("%q is not an AWS region", region)
		}
	}
	access, secret := r.config.Credential.Username, r.config.Credential.Secret["secret_access_key"]
	if access == "" || secret == "" {
		return nil, errors.New("the credential has no access key")
	}
	return func(request *http.Request, at time.Time) {
		signing := region
		if signing == "" {
			signing = regionOf(request.URL.Hostname(), aws.Service)
		}
		signV4(request, access, secret, signing, aws.Service, at)
	}, nil
}

// regionOf reads the region from a regional endpoint of the service, such
// as ec2.eu-south-1.amazonaws.com; us-east-1 for a global one.
func regionOf(host, service string) string {
	labels := strings.Split(strings.ToLower(host), ".")
	if len(labels) >= 4 && labels[0] == service && awsName.MatchString(labels[1]) && labels[2] == "amazonaws" {
		return labels[1]
	}
	return "us-east-1"
}

// signV4 signs a request without a body (GET), as AWS documents it.
func signV4(request *http.Request, access, secret, region, service string, at time.Time) {
	stamp := at.UTC().Format("20060102T150405Z")
	day := stamp[:8]
	request.Header.Set("X-Amz-Date", stamp)

	headers := map[string]string{"host": request.URL.Host, "x-amz-date": stamp}
	if value := request.Header.Get("Content-Type"); value != "" {
		headers["content-type"] = value
	}
	names := make([]string, 0, len(headers))
	for name := range headers {
		names = append(names, name)
	}
	sort.Strings(names)
	var canonicalHeaders strings.Builder
	for _, name := range names {
		canonicalHeaders.WriteString(name + ":" + strings.TrimSpace(headers[name]) + "\n")
	}
	signed := strings.Join(names, ";")

	path := request.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	payload := sha256.Sum256(nil)
	canonical := strings.Join([]string{request.Method, path, canonicalQuery(request.URL.Query()), canonicalHeaders.String(), signed, hex.EncodeToString(payload[:])}, "\n")
	digest := sha256.Sum256([]byte(canonical))
	scope := day + "/" + region + "/" + service + "/aws4_request"
	toSign := "AWS4-HMAC-SHA256\n" + stamp + "\n" + scope + "\n" + hex.EncodeToString(digest[:])

	key := hmacSHA256([]byte("AWS4"+secret), day)
	for _, part := range []string{region, service, "aws4_request"} {
		key = hmacSHA256(key, part)
	}
	signature := hex.EncodeToString(hmacSHA256(key, toSign))
	request.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+access+"/"+scope+", SignedHeaders="+signed+", Signature="+signature)
}

func canonicalQuery(values url.Values) string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var parts []string
	for _, key := range keys {
		list := append([]string(nil), values[key]...)
		sort.Strings(list)
		for _, value := range list {
			parts = append(parts, awsEscape(key)+"="+awsEscape(value))
		}
	}
	return strings.Join(parts, "&")
}

func awsEscape(text string) string {
	return strings.ReplaceAll(url.QueryEscape(text), "+", "%20")
}

func hmacSHA256(key []byte, text string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(text))
	return mac.Sum(nil)
}
