// Package masker redacts credential-shaped values from locally-read Tomcat
// config files (server.xml, context.xml, setenv.sh, *.properties) and from
// log/error text, per docs/architecture.md "Secret masking". Stdlib only.
package masker

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// Redacted is the fixed replacement token for any masked value.
const Redacted = "[REDACTED]"

// sensitiveKeySuffixes are matched against a normalized (lowercased,
// punctuation-stripped) key/attribute/tag name. A key is sensitive if its
// normalized form ends with one of these words, so "dbPassword" and
// "javax.net.ssl.keyStorePassword" match but "passwordExpiryDays" and
// "tokenTimeoutSec" do not (the sensitive word is not at the end).
var sensitiveKeySuffixes = []string{
	"password",
	"passwd",
	"pwd",
	"secret",
	"token",
	"apikey",
	"keystorepass",
	"keystorepassword",
	"truststorepass",
	"truststorepassword",
	"privatekey",
	"connectionpassword",
	"accesskey",
	"credential",
	"authorization",
}

// sensitiveExtensions are never opened/read at all; their contents are
// skipped entirely, not masked. ".htpasswd"/".htdigest" are whole-filename
// suffixes (Apache/Nginx basic/digest auth credential files), matched the
// same way as a normal extension.
var sensitiveExtensions = []string{".key", ".pem", ".jks", ".p12", ".pfx", ".htpasswd", ".htdigest"}

// IsSensitiveFile reports whether path has an extension whose contents must
// never be read (private keys, certificates, keystores).
func IsSensitiveFile(path string) bool {
	lower := strings.ToLower(path)
	for _, ext := range sensitiveExtensions {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}

func normalizeKey(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func isSensitiveKey(name string) bool {
	normalized := normalizeKey(name)
	if normalized == "" {
		return false
	}
	for _, suffix := range sensitiveKeySuffixes {
		if strings.HasSuffix(normalized, suffix) {
			return true
		}
	}
	return false
}

// maskQuotedOrBareValue redacts value, preserving a surrounding matched pair
// of double or single quotes if present.
func maskQuotedOrBareValue(value string) string {
	if len(value) >= 2 {
		if value[0] == '"' && value[len(value)-1] == '"' {
			return `"` + Redacted + `"`
		}
		if value[0] == '\'' && value[len(value)-1] == '\'' {
			return "'" + Redacted + "'"
		}
	}
	return Redacted
}

// attrRe matches `name="value"` or `name='value'` pairs, multiline-safe
// (negated character classes match newlines in Go's RE2 by default).
var attrRe = regexp.MustCompile(`([A-Za-z_][\w.:-]*)\s*=\s*("[^"]*"|'[^']*')`)

func maskAttrsFunc(text string, sensitive func(key string) bool) string {
	return attrRe.ReplaceAllStringFunc(text, func(match string) string {
		sub := attrRe.FindStringSubmatch(match)
		key, value := sub[1], sub[2]
		if !sensitive(key) {
			return match
		}
		return key + "=" + maskQuotedOrBareValue(value)
	})
}

// parameterTagRe matches a Tomcat-style <Parameter .../> or <Parameter ...>
// element, so a non-credential-named "value" attribute can still be masked
// when the sibling "name" attribute is itself credential-shaped (e.g.
// <Parameter name="demo.api.token" value="..."/>).
var parameterTagRe = regexp.MustCompile(`(?s)<Parameter\b[^>]*>`)
var nameAttrRe = regexp.MustCompile(`\bname\s*=\s*("([^"]*)"|'([^']*)')`)
var valueAttrRe = regexp.MustCompile(`\bvalue\s*=\s*("[^"]*"|'[^']*')`)

func maskParameterTags(text string) string {
	return parameterTagRe.ReplaceAllStringFunc(text, func(tag string) string {
		nameMatch := nameAttrRe.FindStringSubmatch(tag)
		if nameMatch == nil {
			return tag
		}
		name := nameMatch[2] + nameMatch[3]
		if !isSensitiveKey(name) {
			return tag
		}
		return valueAttrRe.ReplaceAllStringFunc(tag, func(valAttr string) string {
			sub := valueAttrRe.FindStringSubmatch(valAttr)
			return "value=" + maskQuotedOrBareValue(sub[1])
		})
	})
}

// elementTextRe matches a simple element text node, e.g. <Password>x</Password>.
var elementTextRe = regexp.MustCompile(`(?s)<([A-Za-z][\w.-]*)>([^<]*)</([A-Za-z][\w.-]*)>`)

func maskElementText(text string) string {
	return elementTextRe.ReplaceAllStringFunc(text, func(match string) string {
		sub := elementTextRe.FindStringSubmatch(match)
		openTag, closeTag := sub[1], sub[3]
		if !strings.EqualFold(openTag, closeTag) || !isSensitiveKey(openTag) {
			return match
		}
		return "<" + openTag + ">" + Redacted + "</" + closeTag + ">"
	})
}

// MaskXML masks credential-shaped XML attributes and element text nodes in
// Tomcat server.xml / context.xml content. Multiline tags are supported.
func MaskXML(text string) string {
	if text == "" {
		return ""
	}
	text = maskParameterTags(text)
	text = maskAttrsFunc(text, isSensitiveKey)
	text = maskElementText(text)
	text = maskEmbeddedCredentials(text)
	return text
}

// propertyLineRe splits a properties line into prefix/key/separator/value,
// supporting both `key=value` and `key: value` forms with surrounding
// whitespace around the separator.
var propertyLineRe = regexp.MustCompile(`^(\s*)([^#!=:\s][^=:]*?)(\s*[:=]\s*)(.*)$`)

// MaskProperties masks credential-shaped values in `*.properties` content.
// Comment lines (leading `#` or `!`) are preserved verbatim.
func MaskProperties(text string) string {
	if text == "" {
		return ""
	}
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "!") {
			continue
		}
		m := propertyLineRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		prefix, key, sep, value := m[1], m[2], m[3], m[4]
		if !isSensitiveKey(key) {
			continue
		}
		lines[i] = prefix + key + sep + maskQuotedOrBareValue(value)
	}
	return strings.Join(lines, "\n")
}

// shellAssignRe matches `export KEY=value` or bare `KEY=value` lines.
var shellAssignRe = regexp.MustCompile(`^(\s*(?:export\s+)?)([A-Za-z_][A-Za-z0-9_]*)(=)(.*)$`)

// jvmDFlagRe matches a `-Dkey=value` JVM system property, stopping the value
// at the next whitespace run (sufficient for CATALINA_OPTS/JAVA_OPTS strings
// composed of space-separated flags).
var jvmDFlagRe = regexp.MustCompile(`-D([A-Za-z0-9_.]+)=(\S+)`)

func maskJVMDFlags(text string) string {
	return jvmDFlagRe.ReplaceAllStringFunc(text, func(match string) string {
		sub := jvmDFlagRe.FindStringSubmatch(match)
		key, value := sub[1], sub[2]
		if !isSensitiveKey(key) {
			return match
		}
		// A trailing quote not mirrored at the start of value belongs to the
		// enclosing shell assignment (e.g. CATALINA_OPTS="... -Dkey=val"),
		// not to this -D value — keep it outside the redaction.
		trailing := ""
		if n := len(value); n > 0 {
			last := value[n-1]
			if (last == '"' || last == '\'') && (n == 1 || value[0] != last) {
				trailing = string(last)
			}
		}
		return "-D" + key + "=" + Redacted + trailing
	})
}

// MaskShell masks credential-shaped environment variable assignments in
// setenv.sh content, including JVM -D system properties embedded inside
// CATALINA_OPTS / JAVA_OPTS values.
func MaskShell(text string) string {
	if text == "" {
		return ""
	}
	text = maskJVMDFlags(text)
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		m := shellAssignRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		prefix, key, eq, value := m[1], m[2], m[3], m[4]
		if !isSensitiveKey(key) {
			continue
		}
		lines[i] = prefix + key + eq + maskQuotedOrBareValue(value)
	}
	return strings.Join(lines, "\n")
}

var bearerBasicRe = regexp.MustCompile(`(?i)(authorization\s*:\s*)(?:bearer|basic)\s+\S+`)

func maskBearerBasic(text string) string {
	return bearerBasicRe.ReplaceAllStringFunc(text, func(match string) string {
		sub := bearerBasicRe.FindStringSubmatch(match)
		return sub[1] + Redacted
	})
}

// sensitiveValueDirectiveRe matches Nginx/Apache directives whose single
// value argument is itself credential-shaped and must be redacted in full:
// Nginx `ssl_certificate_key`/`ssl_password_file`, Apache (case-insensitive)
// `SSLCertificateKeyFile`/`AuthUserFile`/`AuthDigestFile`. Plain
// `ssl_certificate`/`SSLCertificateFile` (public cert paths) are
// deliberately not matched.
var sensitiveValueDirectiveRe = regexp.MustCompile(`(?i)^(\s*)(ssl_certificate_key|ssl_password_file|sslcertificatekeyfile|authuserfile|authdigestfile)(\s+)([^\s;]+)(;?\s*)$`)

func maskValueDirective(line string) string {
	m := sensitiveValueDirectiveRe.FindStringSubmatch(line)
	if m == nil {
		return line
	}
	return m[1] + m[2] + m[3] + Redacted + m[5]
}

// authHeaderDirectiveRe matches Nginx `proxy_set_header Authorization ...;`
// and Apache `RequestHeader <action> Authorization ...` directives, whose
// trailing header value (often quoted) must be redacted.
var authHeaderDirectiveRe = regexp.MustCompile(`(?i)^(\s*(?:proxy_set_header\s+Authorization|RequestHeader\s+\S+\s+Authorization)\s+)(.+?)(;?\s*)$`)

func maskAuthHeaderDirective(line string) string {
	m := authHeaderDirectiveRe.FindStringSubmatch(line)
	if m == nil {
		return line
	}
	return m[1] + maskQuotedOrBareValue(m[2]) + m[3]
}

// jdbcUserinfoRe matches a URL userinfo credential, e.g. //user:pass@host.
var jdbcUserinfoRe = regexp.MustCompile(`//([\w.-]+):([^@\s"'<>]+)@`)

// jdbcParamRe matches a `;password=...` or `&pwd=...` style JDBC parameter.
var jdbcParamRe = regexp.MustCompile(`(?i)([;&?])(password|pwd)=([^;&\s"'<>]*)`)

func maskEmbeddedCredentials(text string) string {
	text = jdbcUserinfoRe.ReplaceAllString(text, "//${1}:"+Redacted+"@")
	text = jdbcParamRe.ReplaceAllStringFunc(text, func(match string) string {
		sub := jdbcParamRe.FindStringSubmatch(match)
		return sub[1] + sub[2] + "=" + Redacted
	})
	return text
}

// inlineKVRe matches a generic `key=value`, `key: value` token inside free
// text (log/error lines), used by MaskLine for secrets not already handled
// by the more specific auth/JDBC patterns above.
var inlineKVRe = regexp.MustCompile(`\b([A-Za-z][A-Za-z0-9_.-]*)(\s*(?:=|:)\s*)("[^"]*"|'[^']*'|[^\s;&,"']+)`)

func maskInlineKV(text string) string {
	return inlineKVRe.ReplaceAllStringFunc(text, func(match string) string {
		sub := inlineKVRe.FindStringSubmatch(match)
		key, sep, value := sub[1], sub[2], sub[3]
		if !isSensitiveKey(key) {
			return match
		}
		return key + sep + maskQuotedOrBareValue(value)
	})
}

// MaskLine masks credential-shaped content in a single log/error line:
// Authorization headers, JDBC URL userinfo/parameter credentials, and
// generic inline key=value / key: value secrets.
func MaskLine(line string) string {
	if line == "" {
		return ""
	}
	line = maskBearerBasic(line)
	line = maskEmbeddedCredentials(line)
	line = maskValueDirective(line)
	line = maskAuthHeaderDirective(line)
	line = MaskURLs(line)
	line = maskInlineKV(line)
	return line
}

// MaskText applies MaskLine to each line of multiline text (e.g. a
// catalina.out healthcheck log tail), preserving line boundaries.
func MaskText(text string) string {
	if text == "" {
		return ""
	}
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		lines[i] = MaskLine(line)
	}
	return strings.Join(lines, "\n")
}

// sensitiveQueryParams are matched case-insensitively against a URL query
// parameter name; any match has its value redacted in full.
var sensitiveQueryParams = map[string]bool{
	"token":                true,
	"sig":                  true,
	"signature":            true,
	"key":                  true,
	"apikey":               true,
	"api_key":              true,
	"access_token":         true,
	"x-amz-signature":      true,
	"x-amz-credential":     true,
	"x-amz-security-token": true,
}

// bareURLRe matches an absolute http(s) URL embedded in free text, used by
// MaskURLs to find candidates for maskOneURL without requiring the whole
// input to itself be a URL.
var bareURLRe = regexp.MustCompile(`https?://[^\s"'<>]+`)

// urlUserinfoRe matches a URL's scheme and userinfo, e.g. "https://user:pass@".
var urlUserinfoRe = regexp.MustCompile(`^(https?://)[^/@\s]*@`)

// urlQueryParamRe matches a single `name=value` query parameter (the
// leading '?' or '&' separator, the name, and the value up to the next '&'
// or the end of string), so each can be checked against
// sensitiveQueryParams and, if sensitive, have only its value redacted —
// in place, preserving every other parameter's position and encoding
// untouched.
var urlQueryParamRe = regexp.MustCompile(`([?&])([^=&]+)=([^&]*)`)

// MaskURLs redacts userinfo (scheme://[REDACTED]@host) and sensitive query
// parameters (case-insensitive name match against sensitiveQueryParams,
// e.g. "token", "sig", "x-amz-signature") in every absolute http(s) URL
// found in text, via direct in-place string substitution (never
// round-tripped through net/url, which would percent-encode "[REDACTED]"'s
// brackets). Public certificate directives (ssl_certificate,
// SSLCertificateFile) are plain paths, never URLs, so they are never
// touched by this function.
func MaskURLs(text string) string {
	if text == "" {
		return ""
	}
	return bareURLRe.ReplaceAllStringFunc(text, maskOneURL)
}

func maskOneURL(raw string) string {
	raw = urlUserinfoRe.ReplaceAllString(raw, "${1}"+Redacted+"@")
	raw = urlQueryParamRe.ReplaceAllStringFunc(raw, func(param string) string {
		m := urlQueryParamRe.FindStringSubmatch(param)
		sep, name := m[1], m[2]
		if !sensitiveQueryParams[strings.ToLower(name)] {
			return param
		}
		return sep + name + "=" + Redacted
	})
	return raw
}

// MaskAndTruncate masks the full string first (via MaskText, whose
// per-line MaskLine already masks embedded URLs via MaskURLs), then
// truncates the masked result to at most maxBytes bytes on a valid UTF-8
// rune boundary. Masking before truncating ensures a secret is never left
// half-redacted by a cut that lands inside it.
func MaskAndTruncate(s string, maxBytes int) string {
	masked := MaskText(s)
	if len(masked) <= maxBytes || maxBytes <= 0 {
		return masked
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(masked[cut]) {
		cut--
	}
	return masked[:cut]
}
