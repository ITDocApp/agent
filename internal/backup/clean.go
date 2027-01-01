// Package backup saves device configurations: it reads them over SSH with
// the driver's fixed command, removes what changes on every read, masks
// secrets and reports the result to ITDoc.
package backup

import (
	"regexp"
	"strings"
)

// Masked replaces a secret value.
const Masked = "<removed>"

var ansi = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)

// volatile lines change on every read without any change of configuration.
var volatile = map[string][]*regexp.Regexp{
	"cisco_ios": {
		regexp.MustCompile(`^Building configuration`),
		regexp.MustCompile(`^Current configuration\s*:`),
		regexp.MustCompile(`^! (Last configuration change|NVRAM config last updated|No configuration change since last restart)`),
		regexp.MustCompile(`^\s*ntp clock-period`),
	},
	"aruba": {
		regexp.MustCompile(`^Current configuration:?\s*$`),
		regexp.MustCompile(`^; .* Configuration Editor; Created on release`),
		regexp.MustCompile(`^!(Version|export-password)`),
	},
	"routeros": {
		regexp.MustCompile(`^# \S+ \S+ by RouterOS`),
		regexp.MustCompile(`^# (\d{4}-\d{2}-\d{2}|[a-z]{3}/\d{2}/\d{4}) \d{2}:\d{2}:\d{2} by `),
		regexp.MustCompile(`^# software id = `),
	},
	"fortigate": {
		regexp.MustCompile(`^#conf_file_ver=`),
		regexp.MustCompile(`^--More--`),
	},
	"opnsense": {
		regexp.MustCompile(`^\s*<revision>`),
		regexp.MustCompile(`^\s*<time>\d+(\.\d+)?</time>\s*$`),
	},
}

// Normalize removes terminal noise and volatile lines, so that an unchanged
// device gives the same text (and hash) every time.
func Normalize(driver, text string) string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "")
	text = ansi.ReplaceAllString(text, "")
	lines := strings.Split(text, "\n")
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimRight(line, " \t")
		if isVolatile(driver, line) {
			continue
		}
		out = append(out, line)
	}
	for len(out) > 0 && out[0] == "" {
		out = out[1:]
	}
	for len(out) > 0 && out[len(out)-1] == "" {
		out = out[:len(out)-1]
	}
	if len(out) == 0 {
		return ""
	}
	return strings.Join(out, "\n") + "\n"
}

func isVolatile(driver, line string) bool {
	for _, pattern := range volatile[driver] {
		if pattern.MatchString(line) {
			return true
		}
	}
	return false
}

type rule struct {
	pattern *regexp.Regexp
	// replace keeps group 1 (what precedes the secret) and group 3 if present.
	replace string
}

// Secret words; the value that follows is masked.
const secretWords = `password|passwd|secret|passphrase|psksecret|pre-shared-key|key-string|community|auth-key|authentication-key|md5-key|priv-key|private-key|wpa-passphrase|psk|tacacs-server key|radius-server key|server-key|shared-secret`

var lineRules = map[string][]rule{
	"cisco_ios": {
		{regexp.MustCompile(`(?i)^(\s*(?:enable |username \S+ .*?)?(?:secret|password)\s+(?:\d+\s+)?)\S+(.*)$`), "${1}" + Masked + "${2}"},
		{regexp.MustCompile(`(?i)^(\s*snmp-server community\s+)\S+(.*)$`), "${1}" + Masked + "${2}"},
		{regexp.MustCompile(`(?i)^(\s*snmp-server user \S+ \S+ .*?\b(?:auth \S+|priv \S+(?: \d+)?)\s+)\S+(.*)$`), "${1}" + Masked + "${2}"},
		{regexp.MustCompile(`(?i)^(\s*(?:key-string|key|server-private \S+ key|crypto isakmp key|pre-shared-key(?: local| remote)?|ip ospf (?:message-digest-key \d+ md5|authentication-key)|neighbor \S+ password|tacacs-server key|radius-server key|key 7)\s+(?:\d+\s+)?)\S+(.*)$`), "${1}" + Masked + "${2}"},
	},
	"aruba": {
		{regexp.MustCompile(`(?i)^(\s*(?:user \S+ .*?|enable )?(?:password|secret|key|community)\s+(?:ciphertext\s+|plaintext\s+|sha1\s+|sha256\s+|\d+\s+)?)\S+(.*)$`), "${1}" + Masked + "${2}"},
		{regexp.MustCompile(`(?i)^(\s*snmp-server community\s+)\S+(.*)$`), "${1}" + Masked + "${2}"},
	},
	"fortigate": {
		{regexp.MustCompile(`(?i)^(\s*set \S*(?:` + secretWords + `|key)\S*\s+)(?:ENC\s+)?.+$`), "${1}" + Masked},
		{regexp.MustCompile(`(?i)^(\s*set private-key\s+)".*$`), "${1}" + Masked},
	},
	"routeros": {
		{regexp.MustCompile(`(?i)((?:` + secretWords + `|authentication-key|wpa2?-pre-shared-key|secret)=)("[^"]*"|\S+)`), "${1}" + Masked},
	},
}

var xmlSecret = regexp.MustCompile(`(?is)<((?:[a-z0-9_:-]*)(?:password|passwd|secret|passphrase|psk|pre-shared-key|presharedkey|prv|privatekey|private-key|apikey|community|sharedkey|key|bcrypt-hash|otp_seed|crypted_password))>([^<]*)</([a-z0-9_:-]+)>`)

// genericSecret masks "secret-word value" pairs in any text.
var genericSecret = regexp.MustCompile(`(?i)\b((?:` + secretWords + `)\s*[:=]?\s+)(\S+)`)

// pemBlock is a private key or certificate key in the text.
var pemBlock = regexp.MustCompile(`(?s)-----BEGIN ([A-Z0-9 ]*PRIVATE KEY)-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)

// Mask replaces passwords, keys and communities with a placeholder. The
// rules are per driver, plus generic ones for anything they miss.
func Mask(driver, text string) string {
	text = pemBlock.ReplaceAllString(text, "-----BEGIN ${1}-----\n"+Masked+"\n-----END ${1}-----")

	if driver == "opnsense" {
		return xmlSecret.ReplaceAllStringFunc(text, func(match string) string {
			parts := xmlSecret.FindStringSubmatch(match)
			if strings.TrimSpace(parts[2]) == "" {
				return match
			}
			return "<" + parts[1] + ">" + Masked + "</" + parts[3] + ">"
		})
	}

	lines := strings.Split(text, "\n")
	for i, line := range lines {
		masked := false
		for _, r := range lineRules[driver] {
			if r.pattern.MatchString(line) {
				line = r.pattern.ReplaceAllString(line, r.replace)
				masked = true
			}
		}
		if !masked && driver != "routeros" {
			line = genericSecret.ReplaceAllStringFunc(line, func(match string) string {
				parts := genericSecret.FindStringSubmatch(match)
				if parts[2] == Masked {
					return match
				}
				return parts[1] + Masked
			})
		}
		lines[i] = line
	}
	return strings.Join(lines, "\n")
}
