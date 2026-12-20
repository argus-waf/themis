// The standard for open-appsec's WAF Comparison Project: OWASP CRS in Coraza at blocking paranoia levels 1 to 4 and
// libinjection on its own, each on its own localhost port, answering 403 to what it blocks and 200 "OK" to the rest.
//
//	go run . -crs DIR -coraza-conf FILE -port 9001
//
// CRS level N listens on port + N - 1 and libinjection on port + 4. CRS runs on the release's coraza.conf-recommended
// and crs-setup.conf.example with SecRuleEngine On and only the blocking paranoia level changed, so the inbound anomaly
// threshold is the default 5. libinjection reads the same field decomposition the engine scores
// (waf_engine.serving.slots as of v7.8 - path segments, query and form pairs, JSON strings, multipart parts, cookies
// and the non-standard headers) and blocks a request when any field reads as SQL injection or XSS.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"path/filepath"
	"strings"

	"github.com/corazawaf/coraza/v3"
	txhttp "github.com/corazawaf/coraza/v3/http"
	"github.com/corazawaf/libinjection-go"
)

const paranoiaRule = `SecAction "id:900000,phase:1,pass,t:none,nolog,setvar:tx.blocking_paranoia_level=%d"`

var slotHeaders = set("user-agent", "referer", "x-forwarded-for")

// only the headers a client sets freely are scored - these are the ones skipped, as in waf_engine.serving.slots
var standardHeaders = set(
	"a-im", "accept", "accept-charset", "accept-datetime", "accept-encoding", "accept-language",
	"access-control-request-headers", "access-control-request-method", "authorization", "cache-control",
	"connection", "content-disposition", "content-encoding", "content-language", "content-length",
	"content-location", "content-md5", "content-range", "content-type", "cookie", "date", "device-memory",
	"dnt", "downlink", "dpr", "early-data", "ect", "expect", "forwarded", "from", "host",
	"http2-settings", "if-match", "if-modified-since", "if-none-match", "if-range", "if-unmodified-since",
	"keep-alive", "max-forwards", "origin", "pragma", "prefer", "priority", "proxy-authorization",
	"proxy-connection", "purpose", "range", "referer", "rtt", "save-data", "sec-ch-prefers-color-scheme",
	"sec-ch-prefers-reduced-motion", "sec-ch-ua", "sec-ch-ua-arch", "sec-ch-ua-bitness",
	"sec-ch-ua-full-version", "sec-ch-ua-full-version-list", "sec-ch-ua-mobile", "sec-ch-ua-model",
	"sec-ch-ua-platform", "sec-ch-ua-platform-version", "sec-ch-ua-wow64", "sec-fetch-dest",
	"sec-fetch-mode", "sec-fetch-site", "sec-fetch-storage-access", "sec-fetch-user", "sec-gpc",
	"sec-purpose", "sec-websocket-extensions", "sec-websocket-key", "sec-websocket-protocol",
	"sec-websocket-version", "service-worker", "service-worker-navigation-preload", "te", "trailer",
	"transfer-encoding", "upgrade", "upgrade-insecure-requests", "user-agent", "via", "viewport-width",
	"warning", "width",
)

func set(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

func crs(rules, conf string, level int) (coraza.WAF, error) {
	return coraza.NewWAF(coraza.NewWAFConfig().
		WithDirectivesFromFile(conf).
		WithDirectives("SecRuleEngine On").
		WithDirectivesFromFile(filepath.Join(rules, "crs-setup.conf.example")).
		WithDirectives(fmt.Sprintf(paranoiaRule, level)).
		WithDirectives("Include " + filepath.Join(rules, "rules", "*.conf")))
}

func ok(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	_, _ = io.WriteString(w, "OK")
}

func unhex(c byte) (byte, bool) {
	switch {
	case '0' <= c && c <= '9':
		return c - '0', true
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10, true
	case 'A' <= c && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// an invalid escape stays as it is
func decode(s string, plus bool) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '+' && plus {
			b.WriteByte(' ')
			continue
		}
		if c == '%' && i+2 < len(s) {
			hi, ok1 := unhex(s[i+1])
			lo, ok2 := unhex(s[i+2])
			if ok1 && ok2 {
				b.WriteByte(hi<<4 | lo)
				i += 2
				continue
			}
		}
		b.WriteByte(c)
	}
	return b.String()
}

func pairs(s string) []string {
	var values []string
	for _, piece := range strings.Split(s, "&") {
		if _, value, found := strings.Cut(piece, "="); found {
			values = append(values, decode(value, true))
		}
	}
	return values
}

func jsonStrings(v any, out []string) []string {
	switch t := v.(type) {
	case string:
		out = append(out, t)
	case map[string]any:
		for _, x := range t {
			out = jsonStrings(x, out)
		}
	case []any:
		for _, x := range t {
			out = jsonStrings(x, out)
		}
	}
	return out
}

func slots(r *http.Request, body []byte) []string {
	target := r.RequestURI
	if !strings.HasPrefix(target, "/") {
		if i := strings.Index(target, "://"); i >= 0 {
			rest := target[i+3:]
			if j := strings.IndexAny(rest, "/?"); j >= 0 {
				target = rest[j:]
			} else {
				target = ""
			}
		}
	}
	path, query, hasQuery := strings.Cut(target, "?")
	var out []string
	for _, segment := range strings.Split(path, "/") {
		if segment != "" {
			out = append(out, decode(segment, false))
		}
	}
	if hasQuery {
		out = append(out, pairs(query)...)
	}
	for name, values := range r.Header {
		lower := strings.ToLower(name)
		for _, value := range values {
			if lower == "cookie" {
				for _, piece := range strings.Split(value, ";") {
					if _, v, found := strings.Cut(strings.TrimLeft(piece, " "), "="); found {
						out = append(out, decode(v, false))
					}
				}
			} else if slotHeaders[lower] || !standardHeaders[lower] {
				out = append(out, value)
			}
		}
	}
	if len(body) == 0 {
		return out
	}
	media, params, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	switch {
	case media == "application/x-www-form-urlencoded":
		out = append(out, pairs(string(body))...)
	case media == "application/json" || strings.HasSuffix(media, "+json"):
		var v any
		if json.Unmarshal(body, &v) == nil {
			out = jsonStrings(v, out)
		} else {
			out = append(out, string(body))
		}
	case media == "multipart/form-data":
		reader := multipart.NewReader(bytes.NewReader(body), params["boundary"])
		for {
			part, err := reader.NextRawPart()
			if err != nil {
				break
			}
			if name := part.FileName(); name != "" {
				out = append(out, name)
			}
			value, _ := io.ReadAll(part)
			out = append(out, string(value))
		}
	}
	return out
}

func libinjectionHandler(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	for _, s := range slots(r, body) {
		if sqli, _ := libinjection.IsSQLi(s); sqli || libinjection.IsXSS(s) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
	}
	ok(w, r)
}

// both loopback addresses - a client resolving localhost to ::1 first never waits on a refused connection
func serve(port int, handler http.Handler) {
	for _, host := range []string{"127.0.0.1", "::1"} {
		listener, err := net.Listen("tcp", net.JoinHostPort(host, fmt.Sprint(port)))
		if err != nil {
			log.Fatal(err)
		}
		go func() { log.Fatal(http.Serve(listener, handler)) }()
	}
}

func main() {
	rules := flag.String("crs", "", "CRS release directory - holds crs-setup.conf.example and rules/")
	conf := flag.String("coraza-conf", "", "Coraza's coraza.conf-recommended")
	port := flag.Int("port", 9001, "CRS level 1's port - level N listens on port + N - 1 and libinjection on port + 4")
	flag.Parse()
	for level := 1; level <= 4; level++ {
		waf, err := crs(*rules, *conf, level)
		if err != nil {
			log.Fatal(err)
		}
		serve(*port+level-1, txhttp.WrapHandler(waf, http.HandlerFunc(ok)))
		log.Printf("CRS paranoia level %d on localhost:%d", level, *port+level-1)
	}
	serve(*port+4, http.HandlerFunc(libinjectionHandler))
	log.Printf("libinjection on localhost:%d", *port+4)
	select {}
}
