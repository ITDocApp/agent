package flow

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/itdocapp/agent/internal/api"
	"github.com/itdocapp/agent/internal/remote"
)

const (
	// maxBody bounds one HTTP answer.
	maxBody = 16 << 20
	// maxRequests bounds the requests of one reading (for_each included).
	maxRequests = 20_000
	// concurrency of the requests of a for_each step.
	concurrency = 4
)

// Shell runs an approved command on the system of an SSH integration.
type Shell interface {
	RunApproved(ctx context.Context, command string) (string, error)
	Close()
}

// SNMPSession reads a device of an SNMP integration (collect.SNMP).
type SNMPSession interface {
	Get(oid string) (any, error)
	WalkFirst(oid string) (any, error)
	Table(columns map[string]string, reindexOID string) (map[string]map[string]any, error)
	Close()
}

// Config is what a reading gets: the address and name of the integration,
// the credential in clear (memory only) and the client bound to the address.
type Config struct {
	Name       string
	Endpoint   string
	Credential remote.Credential
	// Options of the integration (a base DN, a region): integration.options.
	Options map[string]any
	// HTTP is bound to the endpoint: it refuses any other host and redirects.
	HTTP *http.Client
	// HostClient gives the client of a host the template declares (a
	// sign-in service): bound to that host, with a valid certificate only.
	HostClient func(host string) (*http.Client, error)
	// DialLDAP opens the LDAP session to the endpoint, signed in.
	DialLDAP func(ctx context.Context) (LDAPSession, error)
	// DialSSH opens the SSH connection to the endpoint.
	DialSSH func(ctx context.Context) (Shell, error)
	// DialSNMP opens the SNMP session to the endpoint.
	DialSNMP func(ctx context.Context) (SNMPSession, error)
	// Trace, when set, records the requests of a test reading.
	Trace *Trace
}

// Read makes one reading of a system with its template.
func Read(ctx context.Context, template Template, config Config) (api.Inventory, error) {
	if config.Credential.Kind != template.CredentialKind {
		return api.Inventory{}, fmt.Errorf("the template signs in with a %s credential, not %s", template.CredentialKind, config.Credential.Kind)
	}
	r := &run{
		template:    template,
		config:      config,
		expressions: newExpressions(),
		steps:       map[string]any{},
		vars:        map[string]any{},
		perItem:     map[string][]any{},
		regexes:     map[string]*regexp.Regexp{},
		lookups:     map[string]map[string]any{},
	}

	var err error
	switch template.Protocol {
	case "http":
		err = r.readHTTP(ctx)
	case "ssh":
		err = r.readSSH(ctx)
	case "snmp":
		err = r.readSNMP(ctx)
	case "ldap":
		err = r.readLDAP(ctx)
	default:
		err = fmt.Errorf("unknown protocol %q", template.Protocol)
	}
	if err != nil {
		return api.Inventory{}, err
	}

	for name, field := range template.Definition.Vars {
		value, err := r.field(field, r.data(nil, nil))
		if err != nil {
			return api.Inventory{}, fmt.Errorf("vars.%s: %w", name, err)
		}
		r.vars[name] = value
	}
	return r.mapInventory()
}

type run struct {
	template    Template
	config      Config
	expressions *expressions

	steps   map[string]any   // answer of each step, by id
	perItem map[string][]any // answers of for_each steps, one per item
	vars    map[string]any

	headers  map[string]string // sent with every request after sign-in
	sign     func(*http.Request, time.Time)
	requests int

	mu      sync.Mutex
	regexes map[string]*regexp.Regexp
	lookups map[string]map[string]any
	clients map[string]*http.Client // of the declared hosts
}

func (r *run) options() map[string]any {
	if r.config.Options == nil {
		return map[string]any{}
	}
	return r.config.Options
}

func (r *run) data(item any, each map[string]any) map[string]any {
	data := map[string]any{
		"steps":       r.steps,
		"vars":        r.vars,
		"integration": map[string]any{"name": r.config.Name, "endpoint": r.config.Endpoint, "options": r.options()},
	}
	if item != nil {
		data["item"] = item
	}
	if each != nil {
		data["each"] = each
	}
	return data
}

// --- HTTP -----------------------------------------------------------------

func (r *run) readHTTP(ctx context.Context) error {
	if r.config.HTTP == nil {
		return errors.New("no HTTP client for the integration")
	}
	if err := r.signIn(ctx); err != nil {
		return fmt.Errorf("sign-in: %w", err)
	}
	defer r.logout(ctx)
	for _, step := range r.template.Definition.Steps {
		if err := r.httpStep(ctx, step); err != nil {
			return fmt.Errorf("step %s: %w", step.ID, err)
		}
	}
	return nil
}

func (r *run) credentialData() map[string]any {
	secret := map[string]any{}
	for key, value := range r.config.Credential.Secret {
		secret[key] = value
	}
	options := map[string]any{}
	for key, value := range r.config.Credential.Options {
		options[key] = value
	}
	return map[string]any{
		"credential":  map[string]any{"username": r.config.Credential.Username, "secret": secret, "options": options},
		"integration": map[string]any{"name": r.config.Name, "endpoint": r.config.Endpoint, "options": r.options()},
	}
}

func (r *run) signIn(ctx context.Context) error {
	auth := r.template.Definition.Auth
	if auth == nil {
		auth = &Auth{Type: "none"}
	}
	headers, err := r.renderHeaders(auth.Headers, r.credentialData())
	if err != nil {
		return err
	}
	r.headers = headers

	switch auth.Type {
	case "none", "header", "":
		return nil
	case "basic":
		r.headers["Authorization"] = basicAuth(r.config.Credential)
		return nil
	case "aws_sigv4":
		r.sign, err = r.awsSigner(auth.AWS)
		return err
	case "login":
	default:
		return fmt.Errorf("unknown sign-in %q", auth.Type)
	}

	login := auth.Login
	if login == nil {
		return errors.New("no login request")
	}
	var path string
	if login.URL != "" {
		path, err = r.absolute(login.URL, r.credentialData())
	} else {
		path, err = r.path(login.Path, r.credentialData())
	}
	if err != nil {
		return err
	}
	var body []byte
	requestHeaders := map[string]string{}
	for key, value := range r.headers {
		requestHeaders[key] = value
	}
	loginHeaders, err := r.renderHeaders(login.Headers, r.credentialData())
	if err != nil {
		return err
	}
	for key, value := range loginHeaders {
		requestHeaders[key] = value
	}
	if len(login.Body) > 0 {
		bodyData := r.credentialData()
		if login.JWT != nil {
			assertion, err := r.assertion(login.JWT)
			if err != nil {
				return err
			}
			bodyData["login"] = map[string]any{"assertion": assertion}
		}
		fields := map[string]string{}
		for key, text := range login.Body {
			if fields[key], err = r.expressions.render(text, bodyData, nil); err != nil {
				return err
			}
		}
		if login.Form {
			form := url.Values{}
			for key, value := range fields {
				form.Set(key, value)
			}
			body = []byte(form.Encode())
			requestHeaders["Content-Type"] = "application/x-www-form-urlencoded"
		} else {
			body, _ = json.Marshal(fields)
			requestHeaders["Content-Type"] = "application/json"
		}
	}
	if login.Basic {
		requestHeaders["Authorization"] = basicAuth(r.config.Credential)
	}

	answer, header, err := r.do(ctx, "login", http.MethodPost, path, body, requestHeaders)
	if err != nil {
		return err
	}
	token := ""
	switch {
	case login.Token.Header != "":
		token = header.Get(login.Token.Header)
	case login.Token.Body != "":
		value, err := r.expressions.search(login.Token.Body, answer)
		if err != nil {
			return err
		}
		token = stringify(value)
	}
	cookie := ""
	if login.Token.Cookie != "" {
		for _, line := range header.Values("Set-Cookie") {
			if parsed, err := http.ParseSetCookie(line); err == nil && parsed.Name == login.Token.Cookie {
				cookie = parsed.Value
			}
		}
		if cookie == "" {
			return fmt.Errorf("the login answer sets no %s cookie", login.Token.Cookie)
		}
	} else if token == "" {
		return errors.New("the login answer has no session token")
	}

	session, err := r.renderHeaders(auth.SessionHeaders, map[string]any{"session": map[string]any{"token": token, "cookie": cookie}})
	if err != nil {
		return err
	}
	for key, value := range session {
		// A header whose value came out empty (a token this system
		// version does not send) is left out.
		if value != "" {
			r.headers[key] = value
		}
	}
	return nil
}

// logout closes the session, even when the reading failed or was stopped;
// an error only goes in the trace.
func (r *run) logout(ctx context.Context) {
	auth := r.template.Definition.Auth
	if auth == nil || auth.Type != "login" || auth.Logout == nil {
		return
	}
	method := strings.ToUpper(auth.Logout.Method)
	if method == "" {
		method = http.MethodPost
	}
	if method != http.MethodPost && method != http.MethodDelete {
		return
	}
	path, err := r.path(auth.Logout.Path, r.data(nil, nil))
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	_, _, _ = r.do(ctx, "logout", method, path, nil, r.headers)
}

func (r *run) renderHeaders(templates map[string]string, data any) (map[string]string, error) {
	headers := map[string]string{}
	for name, text := range templates {
		value, err := r.expressions.render(text, data, nil)
		if err != nil {
			return nil, err
		}
		if strings.ContainsAny(name+value, "\r\n\x00") {
			return nil, fmt.Errorf("header %s would break the request", name)
		}
		headers[name] = value
	}
	return headers, nil
}

func (r *run) httpStep(ctx context.Context, step Step) error {
	if step.ForEach == "" && step.Paginate != nil {
		answer, err := r.pages(ctx, step, r.data(nil, nil))
		if err != nil && !step.Optional {
			return err
		}
		r.steps[step.ID] = answer
		return nil
	}
	if step.ForEach == "" {
		answer, err := r.get(ctx, step, r.data(nil, nil))
		if err != nil && !step.Optional {
			return err
		}
		r.steps[step.ID] = answer
		return nil
	}

	source, err := r.expressions.search(step.ForEach, r.data(nil, nil))
	if err != nil {
		return err
	}
	items, _ := source.([]any)
	if r.requests+len(items) > maxRequests {
		return fmt.Errorf("more than %d requests in one reading", maxRequests)
	}
	r.requests += len(items)

	answers := make([]any, len(items))
	errs := make([]error, len(items))
	work := make(chan int)
	var wg sync.WaitGroup
	for range concurrency {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for index := range work {
				if step.Paginate != nil {
					answers[index], errs[index] = r.pages(ctx, step, r.data(items[index], nil))
				} else {
					answers[index], errs[index] = r.get(ctx, step, r.data(items[index], nil))
				}
			}
		}()
	}
	for index := range items {
		work <- index
	}
	close(work)
	wg.Wait()

	failed := 0
	for _, err := range errs {
		if err != nil {
			failed++
		}
	}
	switch {
	case step.SkipFailed && failed == len(items):
		return fmt.Errorf("step %s: no item could be read: %w", step.ID, errors.Join(append(errs, errors.New("nothing to read"))...))
	case step.SkipFailed:
		for index, err := range errs {
			if err != nil {
				answers[index] = nil
			}
		}
	case !step.Optional && failed > 0:
		return errors.Join(errs...)
	}
	if step.Flatten != "" {
		r.steps[step.ID] = flatten(items, answers, step.Flatten)
		return nil
	}
	r.steps[step.ID] = answers
	r.perItem[step.ID] = answers
	return nil
}

// flatten joins the lists read for each item; every object of them gets
// its item under key, so the mapping knows where it was read from.
func flatten(items, answers []any, key string) []any {
	joined := []any{}
	for index, answer := range answers {
		list, ok := answer.([]any)
		if !ok {
			continue
		}
		for _, element := range list {
			if object, ok := element.(map[string]any); ok {
				copied := make(map[string]any, len(object)+1)
				for name, value := range object {
					copied[name] = value
				}
				copied[key] = items[index]
				element = copied
			}
			joined = append(joined, element)
		}
	}
	return joined
}

func (r *run) get(ctx context.Context, step Step, data map[string]any) (any, error) {
	path, err := r.target(step.Path, data)
	if err != nil {
		return nil, err
	}
	answer, _, err := r.do(ctx, step.ID, http.MethodGet, path, nil, r.headers)
	if err != nil {
		return nil, err
	}
	if step.Select == "" {
		return answer, nil
	}
	return r.expressions.search(step.Select, answer)
}

const maxPages = 1000

// pages reads a list over its pages and joins them: select gives the list
// of each page, next (over the whole answer of the page) the next page.
func (r *run) pages(ctx context.Context, step Step, data map[string]any) (any, error) {
	first, err := r.target(step.Path, data)
	if err != nil {
		return nil, err
	}
	limit := step.Paginate.MaxPages
	if limit <= 0 || limit > maxPages {
		limit = maxPages
	}
	joined := []any{}
	target := first
	for page := 0; page < limit; page++ {
		r.mu.Lock()
		r.requests++
		tooMany := r.requests > maxRequests
		r.mu.Unlock()
		if tooMany {
			return nil, fmt.Errorf("more than %d requests in one reading", maxRequests)
		}
		answer, _, err := r.do(ctx, step.ID, http.MethodGet, target, nil, r.headers)
		if err != nil {
			return joined, err
		}
		list := answer
		if step.Select != "" {
			if list, err = r.expressions.search(step.Select, answer); err != nil {
				return joined, err
			}
		}
		if elements, ok := list.([]any); ok {
			joined = append(joined, elements...)
			if len(joined) > maxObjects {
				return joined, fmt.Errorf("more than %d objects in one list", maxObjects)
			}
		}
		next, err := r.expressions.search(step.Paginate.Next, answer)
		if err != nil {
			return joined, err
		}
		token := stringify(next)
		if !truthy(next) || token == "" {
			return joined, nil
		}
		if step.Paginate.Param != "" {
			target = withQuery(first, step.Paginate.Param, token)
		} else if target, err = r.absoluteURL(token); err != nil {
			return joined, err
		}
	}
	return joined, fmt.Errorf("more than %d pages", limit)
}

// withQuery sets one query parameter of a path (the token of the next page).
func withQuery(path, name, value string) string {
	base, query, _ := strings.Cut(path, "?")
	values, _ := url.ParseQuery(query)
	values.Set(name, value)
	return base + "?" + values.Encode()
}

// target is the path of a step on the system, or an absolute address on
// a declared host (another region or service of the same cloud).
func (r *run) target(text string, data any) (string, error) {
	if strings.HasPrefix(text, "https://") {
		return r.absolute(text, data)
	}
	return r.path(text, data)
}

var hostLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// absolute renders an absolute address of a declared host, values escaped.
// A label of the host can be a value (ec2.{{ item.regionName }}.amazonaws.com):
// it must be one plain DNS label, so it cannot reach another domain.
func (r *run) absolute(text string, data any) (string, error) {
	rest, ok := strings.CutPrefix(text, "https://")
	if !ok {
		return "", fmt.Errorf("%q is not an https address", text)
	}
	host, path, _ := strings.Cut(rest, "/")
	var failure error
	host = placeholder.ReplaceAllStringFunc(host, func(match string) string {
		value, err := r.expressions.render(match, data, nil)
		value = strings.ToLower(value)
		if err == nil && !hostLabel.MatchString(value) {
			err = fmt.Errorf("%q is not a host name label", value)
		}
		if err != nil {
			failure = err
		}
		return value
	})
	if failure != nil {
		return "", failure
	}
	rendered, err := r.path("/"+path, data)
	if err != nil {
		return "", err
	}
	return r.absoluteURL("https://" + host + rendered)
}

// absoluteURL accepts an address the system gave (the next page) only on
// the system itself or on a declared host.
func (r *run) absoluteURL(address string) (string, error) {
	parsed, err := url.Parse(address)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || strings.ContainsAny(address, " \r\n\\") {
		return "", fmt.Errorf("address %q refused", address)
	}
	if !r.sameHost(parsed) && !r.declared(parsed.Hostname()) {
		return "", fmt.Errorf("host %s is not declared by the template", parsed.Hostname())
	}
	// A credential bound to some hosts goes to no other, declared or not.
	if !r.sameHost(parsed) && !r.config.Credential.AllowedAt(parsed.Hostname()) {
		return "", fmt.Errorf("host %s is not among the targets allowed for the credential", parsed.Hostname())
	}
	parsed.Fragment = ""
	return parsed.String(), nil
}

// declared: one of the hosts of the template; * stands for one label.
func (r *run) declared(host string) bool {
	labels := strings.Split(strings.ToLower(host), ".")
	for _, declared := range r.template.Definition.Hosts {
		pattern := strings.Split(strings.ToLower(declared), ".")
		if len(pattern) != len(labels) {
			continue
		}
		match := true
		for index, label := range pattern {
			if label != labels[index] && (label != "*" || !hostLabel.MatchString(labels[index])) {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func (r *run) sameHost(target *url.URL) bool {
	endpoint, err := url.Parse(r.config.Endpoint)
	if err != nil {
		return false
	}
	port := func(u *url.URL) string {
		if u.Port() == "" {
			return "443"
		}
		return u.Port()
	}
	return strings.EqualFold(endpoint.Hostname(), target.Hostname()) && port(endpoint) == port(target)
}

// client is the one of the endpoint, or of the declared host of target.
func (r *run) client(target string) (*http.Client, error) {
	parsed, err := url.Parse(target)
	if err != nil {
		return nil, err
	}
	if r.sameHost(parsed) {
		return r.config.HTTP, nil
	}
	host := strings.ToLower(parsed.Host)
	if !r.declared(parsed.Hostname()) || r.config.HostClient == nil {
		return nil, fmt.Errorf("host %s is not declared by the template", parsed.Hostname())
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if client, ok := r.clients[host]; ok {
		return client, nil
	}
	client, err := r.config.HostClient(host)
	if err != nil {
		return nil, err
	}
	if r.clients == nil {
		r.clients = map[string]*http.Client{}
	}
	r.clients[host] = client
	return client, nil
}

// path renders a path template: values are escaped, so they cannot add a
// segment, a query or another host.
func (r *run) path(text string, data any) (string, error) {
	pathPart, queryPart, hasQuery := strings.Cut(text, "?")
	path, err := r.expressions.render(pathPart, data, url.PathEscape)
	if err != nil {
		return "", err
	}
	if hasQuery {
		query, err := r.expressions.render(queryPart, data, url.QueryEscape)
		if err != nil {
			return "", err
		}
		path += "?" + query
	}
	if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") || strings.ContainsAny(path, " \r\n#\\") {
		return "", fmt.Errorf("path %q leaves the system", path)
	}
	return path, nil
}

// do makes one request, to a path of the system or an absolute address
// that absoluteURL accepted. Only GET, and POST for the sign-in. A system
// that asks to slow down (429, 503 with Retry-After) is waited for.
func (r *run) do(ctx context.Context, stepID, method, target string, body []byte, headers map[string]string) (answer any, header http.Header, err error) {
	started := time.Now()
	entry := TraceEntry{Step: stepID, Request: method + " " + target}
	defer func() {
		if err != nil {
			entry.Error = err.Error()
		}
		r.config.Trace.add(entry, started)
	}()
	if method != http.MethodGet && method != http.MethodPost && (method != http.MethodDelete || stepID != "logout") {
		return nil, nil, fmt.Errorf("method %s not allowed", method)
	}
	address := target
	if strings.HasPrefix(target, "/") {
		address = strings.TrimRight(r.config.Endpoint, "/") + target
	}
	client, err := r.client(address)
	if err != nil {
		return nil, nil, err
	}

	var response *http.Response
	var raw []byte
	for attempt := 0; ; attempt++ {
		var reader io.Reader
		if body != nil {
			reader = bytes.NewReader(body)
		}
		request, err := http.NewRequestWithContext(ctx, method, address, reader)
		if err != nil {
			return nil, nil, err
		}
		request.Header.Set("Accept", "application/json, text/xml;q=0.9")
		for name, value := range headers {
			request.Header.Set(name, value)
		}
		if r.sign != nil && stepID != "login" {
			r.sign(request, time.Now())
		}
		response, err = client.Do(request)
		if err != nil {
			return nil, nil, err
		}
		raw, err = io.ReadAll(io.LimitReader(response.Body, maxBody+1))
		response.Body.Close()
		if err != nil {
			return nil, nil, err
		}
		wait, retry := retryAfter(response)
		if !retry || attempt == maxRetries {
			break
		}
		select {
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		case <-time.After(wait):
		}
	}

	entry.Status, entry.Bytes = response.StatusCode, len(raw)
	if stepID != "login" {
		// The login answer can hold the session token: never shown.
		entry.Sample, entry.Truncated = sample(raw)
	}
	if len(raw) > maxBody {
		return nil, nil, fmt.Errorf("%s %s: answer larger than %d bytes", method, target, maxBody)
	}
	switch {
	case response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden:
		return nil, nil, fmt.Errorf("%s %s: access denied (%d): check the credential and its permissions", method, target, response.StatusCode)
	case response.StatusCode < 200 || response.StatusCode > 299:
		return nil, nil, fmt.Errorf("%s %s: status %d", method, target, response.StatusCode)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, response.Header, nil
	}
	if isXML(response.Header.Get("Content-Type"), raw) {
		if answer, err = parseXML(raw); err != nil {
			return nil, nil, fmt.Errorf("%s %s: the XML answer cannot be read", method, target)
		}
		return answer, response.Header, nil
	}
	if err := json.Unmarshal(raw, &answer); err != nil {
		return nil, nil, fmt.Errorf("%s %s: the answer is not JSON", method, target)
	}
	return answer, response.Header, nil
}

// isXML: AWS answers in XML (text/xml), the rest in JSON.
func isXML(contentType string, raw []byte) bool {
	if strings.Contains(contentType, "xml") {
		return true
	}
	return contentType == "" && bytes.HasPrefix(bytes.TrimSpace(raw), []byte("<?xml"))
}

const (
	maxRetries = 3
	maxWait    = 60 * time.Second
)

// retryAfter: how long a system that is throttling asks to wait.
func retryAfter(response *http.Response) (time.Duration, bool) {
	if response.StatusCode != http.StatusTooManyRequests && response.StatusCode != http.StatusServiceUnavailable {
		return 0, false
	}
	seconds, err := strconv.Atoi(strings.TrimSpace(response.Header.Get("Retry-After")))
	if err != nil {
		if response.StatusCode == http.StatusServiceUnavailable {
			return 0, false
		}
		seconds = 5
	}
	wait := time.Duration(seconds) * time.Second
	if wait < time.Second {
		wait = time.Second
	}
	return min(wait, maxWait), true
}

func basicAuth(credential remote.Credential) string {
	request, _ := http.NewRequest(http.MethodGet, "https://x", nil)
	request.SetBasicAuth(credential.Username, credential.Secret["password"])
	return request.Header.Get("Authorization")
}

// --- SSH ------------------------------------------------------------------

func (r *run) readSSH(ctx context.Context) error {
	if r.config.DialSSH == nil {
		return errors.New("SSH is not available on this agent")
	}
	shell, err := r.config.DialSSH(ctx)
	if err != nil {
		return err
	}
	defer shell.Close()

	for _, step := range r.template.Definition.Steps {
		answer, err := r.sshStep(ctx, shell, step)
		if err != nil {
			if !step.Optional {
				return fmt.Errorf("step %s: %w", step.ID, err)
			}
			answer = nil
		}
		r.steps[step.ID] = answer
	}
	return nil
}

func (r *run) sshStep(ctx context.Context, shell Shell, step Step) (any, error) {
	if step.Command == "" || strings.ContainsAny(step.Command, "\r\n\x00") {
		return nil, errors.New("not an approved command")
	}
	started := time.Now()
	output, err := shell.RunApproved(ctx, step.Command)
	entry := TraceEntry{Step: step.ID, Request: "ssh: " + step.Command, Bytes: len(output)}
	entry.Sample, entry.Truncated = sample(output)
	if err != nil {
		entry.Error = err.Error()
	}
	r.config.Trace.add(entry, started)
	if err != nil {
		return nil, err
	}
	answer, err := r.parse(step.Parse, output)
	if err != nil {
		return nil, err
	}
	if step.Select == "" {
		return answer, nil
	}
	return r.expressions.search(step.Select, answer)
}

func (r *run) parse(parse Parse, output string) (any, error) {
	switch parse.Mode {
	case "json":
		var answer any
		if err := json.Unmarshal([]byte(output), &answer); err != nil {
			return nil, errors.New("the output is not JSON")
		}
		return answer, nil
	case "regex":
		pattern, err := r.regex(parse.Regex)
		if err != nil {
			return nil, err
		}
		names := pattern.SubexpNames()
		rows := []any{}
		for _, line := range strings.Split(output, "\n") {
			match := pattern.FindStringSubmatch(strings.TrimRight(line, "\r"))
			if match == nil {
				continue
			}
			row := map[string]any{}
			for index, name := range names {
				if name != "" {
					row[name] = strings.TrimSpace(match[index])
				}
			}
			rows = append(rows, row)
		}
		return rows, nil
	default: // lines
		lines := []any{}
		for _, line := range strings.Split(output, "\n") {
			if line = strings.TrimSpace(line); line != "" {
				lines = append(lines, line)
			}
		}
		return lines, nil
	}
}

// --- SNMP -----------------------------------------------------------------

func (r *run) readSNMP(ctx context.Context) error {
	if r.config.DialSNMP == nil {
		return errors.New("SNMP is not available on this agent")
	}
	session, err := r.config.DialSNMP(ctx)
	if err != nil {
		return err
	}
	defer session.Close()

	for _, step := range r.template.Definition.Steps {
		if err := ctx.Err(); err != nil {
			return err
		}
		started := time.Now()
		answer, request, err := snmpStep(session, step)
		entry := TraceEntry{Step: step.ID, Request: request}
		if err != nil {
			entry.Error = err.Error()
		} else {
			entry.Sample, entry.Truncated = sample(answer)
		}
		r.config.Trace.add(entry, started)
		if err != nil {
			if !step.Optional {
				return fmt.Errorf("step %s: %w", step.ID, err)
			}
			answer = nil
		}
		if err == nil && step.Select != "" {
			if answer, err = r.expressions.search(step.Select, answer); err != nil {
				return fmt.Errorf("step %s: %w", step.ID, err)
			}
		}
		r.steps[step.ID] = answer
	}
	return nil
}

// snmpStep reads one step: values as JSON numbers and text, rows of a
// table in the order of their index, each with its index.
func snmpStep(session SNMPSession, step Step) (any, string, error) {
	switch {
	case len(step.Table) > 0:
		rows, err := session.Table(step.Table, step.Index)
		if err != nil {
			return nil, "snmp: table", err
		}
		indexes := make([]string, 0, len(rows))
		for index := range rows {
			indexes = append(indexes, index)
		}
		sort.Slice(indexes, func(i, j int) bool { return lessOID(indexes[i], indexes[j]) })
		list := make([]any, 0, len(rows))
		for _, index := range indexes {
			row := map[string]any{"index": index}
			for name, value := range rows[index] {
				row[name] = plain(value)
			}
			list = append(list, row)
		}
		return list, fmt.Sprintf("snmp: table (%d rows)", len(list)), nil
	case len(step.Get) > 0 || len(step.First) > 0:
		object := map[string]any{}
		for name, oid := range step.Get {
			value, err := session.Get(oid)
			if err != nil {
				return nil, "snmp: get " + oid, err
			}
			object[name] = plain(value)
		}
		for name, oid := range step.First {
			value, err := session.WalkFirst(oid)
			if err != nil {
				return nil, "snmp: walk " + oid, err
			}
			object[name] = plain(value)
		}
		return object, "snmp: get", nil
	default:
		return nil, "snmp", errors.New("an SNMP step reads get, first or table")
	}
}

// plain turns SNMP integers into JSON numbers, as JMESPath compares them.
func plain(value any) any {
	switch v := value.(type) {
	case int64:
		return float64(v)
	case int:
		return float64(v)
	case uint64:
		return float64(v)
	default:
		return v
	}
}

// lessOID orders row indexes as numbers, part by part (2 before 10).
func lessOID(a, b string) bool {
	left, right := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(left) && i < len(right); i++ {
		if left[i] == right[i] {
			continue
		}
		if len(left[i]) != len(right[i]) {
			return len(left[i]) < len(right[i])
		}
		return left[i] < right[i]
	}
	return len(left) < len(right)
}
