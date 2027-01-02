package masker

import (
	"strings"
	"testing"
	"unicode/utf8"
)

const redacted = "[REDACTED]"

func TestIsSensitiveFile(t *testing.T) {
	cases := []struct {
		name string
		path string
		want bool
	}{
		{"lower key", "/opt/tomcat/certs/server.key", true},
		{"upper KEY", "/opt/tomcat/certs/SERVER.KEY", true},
		{"mixed Pem", "/opt/tomcat/certs/server.Pem", true},
		{"jks", "/opt/java/lib/truststore.jks", true},
		{"p12", "/opt/tomcat/certs/client.P12", true},
		{"pfx", "/opt/tomcat/certs/client.pfx", true},
		{"xml not sensitive", "/opt/tomcat/conf/server.xml", false},
		{"properties not sensitive", "/opt/tomcat/conf/app.properties", false},
		{"sh not sensitive", "/opt/tomcat/bin/setenv.sh", false},
		{"no extension", "/opt/tomcat/bin/catalina", false},
		{"no extension with key word", "/opt/tomcat/bin/keyfile", false},
		{"htpasswd", "/etc/nginx/.htpasswd", true},
		{"htdigest", "/etc/apache2/.htdigest", true},
		{"uppercase htpasswd", "/etc/nginx/.HTPASSWD", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := IsSensitiveFile(c.path); got != c.want {
				t.Errorf("IsSensitiveFile(%q) = %v, want %v", c.path, got, c.want)
			}
		})
	}
}

func TestMaskXML(t *testing.T) {
	cases := []struct {
		name       string
		in         string
		wantHas    []string
		wantNotHas []string
	}{
		{
			name: "double quoted password attribute",
			in:   `<Resource username="demo_user" password="FAKE_DB_PASS_DO_NOT_USE" type="javax.sql.DataSource"/>`,
			wantHas: []string{
				`username="demo_user"`,
				`password="` + redacted + `"`,
				`type="javax.sql.DataSource"`,
			},
			wantNotHas: []string{"FAKE_DB_PASS_DO_NOT_USE"},
		},
		{
			name: "single quoted password attribute",
			in:   `<Resource password='FAKE_DB_PASS_DO_NOT_USE'/>`,
			wantHas: []string{
				`password='` + redacted + `'`,
			},
			wantNotHas: []string{"FAKE_DB_PASS_DO_NOT_USE"},
		},
		{
			name: "multiline tag",
			in: "<Resource name=\"jdbc/DemoDB\" auth=\"Container\"\n" +
				"          username=\"demo_user\" password=\"FAKE_DB_PASS_DO_NOT_USE\"\n" +
				"          url=\"jdbc:postgresql://demo_user:FAKE_DB_PASS_DO_NOT_USE@db.demo.internal:5432/appdb\"/>",
			wantHas: []string{
				`name="jdbc/DemoDB"`,
				`auth="Container"`,
				`password="` + redacted + `"`,
			},
			wantNotHas: []string{"FAKE_DB_PASS_DO_NOT_USE"},
		},
		{
			name: "keystore and truststore attributes",
			in:   `<Connector keystorePass="FAKE_KS_PASS" truststorePass="FAKE_TS_PASS" keystoreFile="/opt/tomcat/certs/server.jks"/>`,
			wantHas: []string{
				`keystorePass="` + redacted + `"`,
				`truststorePass="` + redacted + `"`,
				`keystoreFile="/opt/tomcat/certs/server.jks"`,
			},
			wantNotHas: []string{"FAKE_KS_PASS", "FAKE_TS_PASS"},
		},
		{
			name: "parameter value element not attribute",
			in:   `<Parameter name="demo.api.token" value="FAKE_API_TOKEN_DEMO_ONLY" override="false"/>`,
			wantHas: []string{
				`name="demo.api.token"`,
				`value="` + redacted + `"`,
				`override="false"`,
			},
			wantNotHas: []string{"FAKE_API_TOKEN_DEMO_ONLY"},
		},
		{
			name: "harmless lookalike attribute untouched",
			in:   `<Context passwordExpiryDays="90" maxThreads="200" keyStoreType="JKS" tokenHeaderName="X-Token"/>`,
			wantHas: []string{
				`passwordExpiryDays="90"`,
				`maxThreads="200"`,
				`keyStoreType="JKS"`,
				`tokenHeaderName="X-Token"`,
			},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := MaskXML(c.in)
			for _, want := range c.wantHas {
				if !strings.Contains(got, want) {
					t.Errorf("MaskXML(%q) = %q, want contains %q", c.in, got, want)
				}
			}
			for _, notWant := range c.wantNotHas {
				if strings.Contains(got, notWant) {
					t.Errorf("MaskXML(%q) = %q, want NOT contains %q", c.in, got, notWant)
				}
			}
		})
	}
}

func TestMaskProperties(t *testing.T) {
	cases := []struct {
		name       string
		in         string
		wantHas    []string
		wantNotHas []string
	}{
		{
			name: "equals form",
			in:   "db.password=FAKE_DB_PASS_DO_NOT_USE",
			wantHas: []string{
				"db.password=" + redacted,
			},
			wantNotHas: []string{"FAKE_DB_PASS_DO_NOT_USE"},
		},
		{
			name: "colon form with spaces",
			in:   "api.token  :  FAKE_API_TOKEN_DEMO_ONLY",
			wantHas: []string{
				"api.token  :  " + redacted,
			},
			wantNotHas: []string{"FAKE_API_TOKEN_DEMO_ONLY"},
		},
		{
			name: "quoted value",
			in:   `app.secret="FAKE_SECRET_VALUE"`,
			wantHas: []string{
				`app.secret="` + redacted + `"`,
			},
			wantNotHas: []string{"FAKE_SECRET_VALUE"},
		},
		{
			name: "unicode and special chars in password",
			in:   "db.password=f@k3_P@ss\u00e9_123!#%",
			wantHas: []string{
				"db.password=" + redacted,
			},
			wantNotHas: []string{"f@k3_P@ss\u00e9_123!#%"},
		},
		{
			name: "comment lines preserved",
			in:   "# repin demo lab — synthetic secret-masker fixture.\n! another comment style\ndb.password=FAKE_DB_PASS_DO_NOT_USE",
			wantHas: []string{
				"# repin demo lab — synthetic secret-masker fixture.",
				"! another comment style",
				"db.password=" + redacted,
			},
			wantNotHas: []string{"FAKE_DB_PASS_DO_NOT_USE"},
		},
		{
			name: "false positive lookalike keys preserved",
			in: "passwordExpiryDays=90\n" +
				"maxThreads=200\n" +
				"tokenTimeoutSec=300\n" +
				"secretRotationHours=24\n" +
				"passwordPolicy=strict\n" +
				"keyStoreType=JKS\n" +
				"trustStoreType=JKS\n" +
				"tokenHeaderName=X-Token",
			wantHas: []string{
				"passwordExpiryDays=90",
				"maxThreads=200",
				"tokenTimeoutSec=300",
				"secretRotationHours=24",
				"passwordPolicy=strict",
				"keyStoreType=JKS",
				"trustStoreType=JKS",
				"tokenHeaderName=X-Token",
			},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := MaskProperties(c.in)
			for _, want := range c.wantHas {
				if !strings.Contains(got, want) {
					t.Errorf("MaskProperties(%q) = %q, want contains %q", c.in, got, want)
				}
			}
			for _, notWant := range c.wantNotHas {
				if strings.Contains(got, notWant) {
					t.Errorf("MaskProperties(%q) = %q, want NOT contains %q", c.in, got, notWant)
				}
			}
		})
	}
}

func TestMaskShell(t *testing.T) {
	cases := []struct {
		name       string
		in         string
		wantHas    []string
		wantNotHas []string
	}{
		{
			name: "export double quoted",
			in:   `export DEMO_DB_PASSWORD="FAKE_DB_PASS_DO_NOT_USE"`,
			wantHas: []string{
				`export DEMO_DB_PASSWORD="` + redacted + `"`,
			},
			wantNotHas: []string{"FAKE_DB_PASS_DO_NOT_USE"},
		},
		{
			name: "export unquoted",
			in:   `export DEMO_API_TOKEN=FAKE_API_TOKEN_DEMO_ONLY`,
			wantHas: []string{
				`export DEMO_API_TOKEN=` + redacted,
			},
			wantNotHas: []string{"FAKE_API_TOKEN_DEMO_ONLY"},
		},
		{
			name: "plain assignment no export",
			in:   `DEMO_SECRET="FAKE_SECRET_123"`,
			wantHas: []string{
				`DEMO_SECRET="` + redacted + `"`,
			},
			wantNotHas: []string{"FAKE_SECRET_123"},
		},
		{
			name: "jvm -D flag double quoted in CATALINA_OPTS",
			in:   `export CATALINA_OPTS="-Djavax.net.ssl.keyStorePassword=FAKE_KS_PASS -Dapp.name=demo"`,
			wantHas: []string{
				`-Djavax.net.ssl.keyStorePassword=` + redacted,
				`-Dapp.name=demo`,
			},
			wantNotHas: []string{"FAKE_KS_PASS"},
		},
		{
			name: "jvm -D flag value abuts the enclosing closing quote",
			in:   `CATALINA_OPTS="$CATALINA_OPTS -Djavax.net.ssl.keyStorePassword=FAKE_KS_PASS_123"`,
			wantHas: []string{
				`-Djavax.net.ssl.keyStorePassword=` + redacted + `"`,
			},
			wantNotHas: []string{"FAKE_KS_PASS_123"},
		},
		{
			name: "jvm -D flag single quoted token in JAVA_OPTS",
			in:   `export JAVA_OPTS='-Dapp.token='"'"'FAKE_APP_TOKEN'"'"' -Xmx512m'`,
			wantHas: []string{
				redacted,
				"-Xmx512m",
			},
			wantNotHas: []string{"FAKE_APP_TOKEN"},
		},
		{
			name: "harmless lookalike env vars untouched",
			in:   "export DEMO_MAX_THREADS=\"200\"\nexport DEMO_TOKEN_TIMEOUT_SEC=\"300\"",
			wantHas: []string{
				`export DEMO_MAX_THREADS="200"`,
				`export DEMO_TOKEN_TIMEOUT_SEC="300"`,
			},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := MaskShell(c.in)
			for _, want := range c.wantHas {
				if !strings.Contains(got, want) {
					t.Errorf("MaskShell(%q) = %q, want contains %q", c.in, got, want)
				}
			}
			for _, notWant := range c.wantNotHas {
				if strings.Contains(got, notWant) {
					t.Errorf("MaskShell(%q) = %q, want NOT contains %q", c.in, got, notWant)
				}
			}
		})
	}
}

func TestMaskLine(t *testing.T) {
	cases := []struct {
		name       string
		in         string
		wantHas    []string
		wantNotHas []string
	}{
		{
			name:       "bearer token",
			in:         "Authorization: Bearer abc123.def456.ghi789",
			wantHas:    []string{"Authorization: " + redacted},
			wantNotHas: []string{"abc123.def456.ghi789"},
		},
		{
			name:       "basic auth",
			in:         "Authorization: Basic ZGVtbzpzZWNyZXQ=",
			wantHas:    []string{"Authorization: " + redacted},
			wantNotHas: []string{"ZGVtbzpzZWNyZXQ="},
		},
		{
			name:       "jdbc userinfo style",
			in:         "connecting to jdbc:postgresql://demo_user:FAKE_DB_PASS_DO_NOT_USE@db.demo.internal:5432/appdb",
			wantHas:    []string{"demo_user:" + redacted + "@db.demo.internal"},
			wantNotHas: []string{"FAKE_DB_PASS_DO_NOT_USE"},
		},
		{
			name:       "jdbc password param",
			in:         "url=jdbc:mysql://db.demo.internal:3306/appdb;password=FAKE_DB_PASS_DO_NOT_USE;user=demo",
			wantHas:    []string{"password=" + redacted},
			wantNotHas: []string{"FAKE_DB_PASS_DO_NOT_USE"},
		},
		{
			name:       "jdbc pwd query param",
			in:         "jdbc:sqlserver://db.demo.internal:1433;databaseName=appdb&pwd=FAKE_DB_PASS_DO_NOT_USE",
			wantHas:    []string{"pwd=" + redacted},
			wantNotHas: []string{"FAKE_DB_PASS_DO_NOT_USE"},
		},
		{
			name:       "inline key=value secret",
			in:         "startup failed token=FAKE_API_TOKEN_DEMO_ONLY after retry",
			wantHas:    []string{"token=" + redacted},
			wantNotHas: []string{"FAKE_API_TOKEN_DEMO_ONLY"},
		},
		{
			name:       "inline key: value secret",
			in:         "config loaded secret: FAKE_SECRET_VALUE done",
			wantHas:    []string{"secret: " + redacted},
			wantNotHas: []string{"FAKE_SECRET_VALUE"},
		},
		{
			name:    "fatal log pattern untouched",
			in:      "FATAL java.lang.UnsupportedClassVersionError: Demo has been compiled by a more recent version",
			wantHas: []string{"UnsupportedClassVersionError"},
		},
		{
			name:    "harmless lookalike inline key untouched",
			in:      "maxThreads=200 tokenTimeoutSec=300 passwordExpiryDays=90",
			wantHas: []string{"maxThreads=200", "tokenTimeoutSec=300", "passwordExpiryDays=90"},
		},
		{
			name:       "nginx ssl_certificate_key directive",
			in:         "    ssl_certificate_key /etc/nginx/ssl/FAKE_DEMO_KEY.key;",
			wantHas:    []string{"ssl_certificate_key " + redacted + ";"},
			wantNotHas: []string{"FAKE_DEMO_KEY"},
		},
		{
			name:       "nginx ssl_password_file directive",
			in:         "ssl_password_file /etc/nginx/ssl/FAKE_PASSFILE;",
			wantHas:    []string{"ssl_password_file " + redacted + ";"},
			wantNotHas: []string{"FAKE_PASSFILE"},
		},
		{
			name:       "nginx proxy_set_header Authorization directive",
			in:         `proxy_set_header Authorization "Bearer FAKE_PROXY_TOKEN_DO_NOT_USE";`,
			wantHas:    []string{`proxy_set_header Authorization "` + redacted + `";`},
			wantNotHas: []string{"FAKE_PROXY_TOKEN_DO_NOT_USE"},
		},
		{
			name:       "apache SSLCertificateKeyFile directive",
			in:         "SSLCertificateKeyFile /etc/httpd/ssl/FAKE_DEMO_KEY.key",
			wantHas:    []string{"SSLCertificateKeyFile " + redacted},
			wantNotHas: []string{"FAKE_DEMO_KEY"},
		},
		{
			name:       "apache AuthUserFile directive",
			in:         "AuthUserFile /etc/httpd/FAKE_HTPASSWD_PATH/.htpasswd",
			wantHas:    []string{"AuthUserFile " + redacted},
			wantNotHas: []string{"FAKE_HTPASSWD_PATH"},
		},
		{
			name:       "apache AuthDigestFile directive case-insensitive",
			in:         "authdigestfile /etc/httpd/FAKE_HTDIGEST_PATH/.htdigest",
			wantHas:    []string{"authdigestfile " + redacted},
			wantNotHas: []string{"FAKE_HTDIGEST_PATH"},
		},
		{
			name:       "apache RequestHeader Authorization directive",
			in:         `RequestHeader set Authorization "Basic FAKE_BASIC_DO_NOT_USE"`,
			wantHas:    []string{`RequestHeader set Authorization "` + redacted + `"`},
			wantNotHas: []string{"FAKE_BASIC_DO_NOT_USE"},
		},
		{
			name:    "benign nginx ssl_certificate untouched",
			in:      "ssl_certificate /etc/nginx/fullchain.pem;",
			wantHas: []string{"ssl_certificate /etc/nginx/fullchain.pem;"},
		},
		{
			name:    "benign apache SSLCertificateFile untouched",
			in:      "SSLCertificateFile /etc/httpd/cert.pem",
			wantHas: []string{"SSLCertificateFile /etc/httpd/cert.pem"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := MaskLine(c.in)
			for _, want := range c.wantHas {
				if !strings.Contains(got, want) {
					t.Errorf("MaskLine(%q) = %q, want contains %q", c.in, got, want)
				}
			}
			for _, notWant := range c.wantNotHas {
				if strings.Contains(got, notWant) {
					t.Errorf("MaskLine(%q) = %q, want NOT contains %q", c.in, got, notWant)
				}
			}
		})
	}
}

func TestMaskTextMultiline(t *testing.T) {
	in := "line one is fine\n" +
		"Authorization: Bearer abc.def.ghi\n" +
		"maxThreads=200\n" +
		"password=FAKE_DB_PASS_DO_NOT_USE\n"
	got := MaskText(in)
	if strings.Contains(got, "abc.def.ghi") {
		t.Errorf("MaskText did not redact bearer token: %q", got)
	}
	if strings.Contains(got, "FAKE_DB_PASS_DO_NOT_USE") {
		t.Errorf("MaskText did not redact password: %q", got)
	}
	if !strings.Contains(got, "maxThreads=200") {
		t.Errorf("MaskText incorrectly redacted harmless key: %q", got)
	}
	if !strings.Contains(got, "line one is fine") {
		t.Errorf("MaskText altered unrelated line: %q", got)
	}
}

func TestEmptyInput(t *testing.T) {
	if got := MaskXML(""); got != "" {
		t.Errorf("MaskXML(\"\") = %q, want \"\"", got)
	}
	if got := MaskProperties(""); got != "" {
		t.Errorf("MaskProperties(\"\") = %q, want \"\"", got)
	}
	if got := MaskShell(""); got != "" {
		t.Errorf("MaskShell(\"\") = %q, want \"\"", got)
	}
	if got := MaskLine(""); got != "" {
		t.Errorf("MaskLine(\"\") = %q, want \"\"", got)
	}
	if got := MaskText(""); got != "" {
		t.Errorf("MaskText(\"\") = %q, want \"\"", got)
	}
}

func TestIdempotency(t *testing.T) {
	xmlIn := `<Resource password="` + redacted + `"/>`
	if got := MaskXML(xmlIn); got != xmlIn {
		t.Errorf("MaskXML not idempotent: got %q, want %q", got, xmlIn)
	}

	propsIn := "db.password=" + redacted
	if got := MaskProperties(propsIn); got != propsIn {
		t.Errorf("MaskProperties not idempotent: got %q, want %q", got, propsIn)
	}

	shellIn := `export DEMO_DB_PASSWORD="` + redacted + `"`
	if got := MaskShell(shellIn); got != shellIn {
		t.Errorf("MaskShell not idempotent: got %q, want %q", got, shellIn)
	}

	lineIn := "Authorization: " + redacted
	if got := MaskLine(lineIn); got != lineIn {
		t.Errorf("MaskLine not idempotent: got %q, want %q", got, lineIn)
	}
}

func TestMaskURLsRedactsUserinfoAndSensitiveQueryParams(t *testing.T) {
	cases := []struct {
		name     string
		in       string
		wantHas  []string
		wantGone []string
	}{
		{
			name:     "userinfo",
			in:       "fetching https://svc-user:sekrit-pass@example.test/artifact.tar.gz",
			wantHas:  []string{"https://" + redacted + "@example.test/artifact.tar.gz"},
			wantGone: []string{"svc-user", "sekrit-pass"},
		},
		{
			name:     "query token",
			in:       "GET https://example.test/artifact.tar.gz?token=sekrit-value&other=1",
			wantHas:  []string{"token=" + redacted},
			wantGone: []string{"sekrit-value"},
		},
		{
			name:     "x-amz-signature",
			in:       "https://s3.example.test/obj?X-Amz-Signature=deadbeef&X-Amz-Credential=abc",
			wantHas:  []string{redacted},
			wantGone: []string{"deadbeef", "abc"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := MaskURLs(c.in)
			for _, want := range c.wantHas {
				if !strings.Contains(got, want) {
					t.Errorf("MaskURLs(%q) = %q, want substring %q", c.in, got, want)
				}
			}
			for _, gone := range c.wantGone {
				if strings.Contains(got, gone) {
					t.Errorf("MaskURLs(%q) = %q, leaked %q", c.in, got, gone)
				}
			}
		})
	}
}

func TestMaskURLsPreservesPublicCertDirectives(t *testing.T) {
	line := "ssl_certificate /etc/nginx/certs/public.crt;"
	if got := MaskURLs(line); got != line {
		t.Errorf("MaskURLs must not touch ssl_certificate directives: got %q, want %q", got, line)
	}
	if got := MaskLine("SSLCertificateFile /etc/apache2/certs/public.crt"); strings.Contains(got, redacted) {
		t.Errorf("MaskLine must not redact SSLCertificateFile: got %q", got)
	}
}

func TestMaskAndTruncate(t *testing.T) {
	t.Run("masks secret even near truncation boundary", func(t *testing.T) {
		prefix := strings.Repeat("a", 10)
		secret := `password="sekrit-value-that-must-not-leak"`
		in := prefix + " " + secret
		got := MaskAndTruncate(in, len(prefix)+5)
		if strings.Contains(got, "sekrit-value") {
			t.Fatalf("MaskAndTruncate leaked a secret at the truncation boundary: %q", got)
		}
	})

	t.Run("truncates on a valid UTF-8 rune boundary", func(t *testing.T) {
		// "日本語" is three 3-byte runes; cutting at byte 4 would land mid-rune
		// without boundary-aware truncation.
		in := "日本語 rest of the line that keeps going"
		got := MaskAndTruncate(in, 4)
		if !utf8.ValidString(got) {
			t.Fatalf("MaskAndTruncate produced invalid UTF-8: %q (%v)", got, []byte(got))
		}
	})

	t.Run("no truncation needed", func(t *testing.T) {
		in := "short line"
		if got := MaskAndTruncate(in, 4096); got != in {
			t.Errorf("MaskAndTruncate(%q, 4096) = %q, want unchanged", in, got)
		}
	})
}
